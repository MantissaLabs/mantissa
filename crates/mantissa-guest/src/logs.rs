use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use tokio::sync::Notify;

use crate::model::{LogBatch, LogEntry, MAX_LOG_BYTES, Output};

pub(crate) const MAX_ENTRIES: usize = 4096;
pub(crate) const CHUNK: usize = 16 * 1024;

#[derive(Clone, Default)]
pub(crate) struct Logs(Rc<RefCell<Buffer>>, Rc<Notify>);

#[derive(Default)]
struct Buffer {
    entries: VecDeque<LogEntry>,
    bytes: usize,
    next: u64,
    closed: u8,
}

impl Logs {
    /// Marks where new output starts when a client attaches to a running workload.
    pub(crate) fn end_cursor(&self) -> u64 {
        self.0.borrow().next
    }

    /// Retains workload output while evicting old chunks when either buffer limit is reached.
    pub(crate) fn append(&self, output: Output, bytes: &[u8]) {
        let timestamp_nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| {
                duration.as_nanos().min(u64::MAX as u128) as u64
            });

        let mut buffer = self.0.borrow_mut();
        for bytes in bytes.chunks(CHUNK) {
            while buffer.bytes + bytes.len() > MAX_LOG_BYTES || buffer.entries.len() >= MAX_ENTRIES
            {
                if let Some(entry) = buffer.entries.pop_front() {
                    buffer.bytes -= entry.bytes.len();
                }
            }

            let cursor = buffer.next;
            buffer.next += 1;
            buffer.bytes += bytes.len();
            buffer.entries.push_back(LogEntry {
                cursor,
                output,
                bytes: bytes.to_vec(),
                timestamp_nanos,
            });
        }

        drop(buffer);
        self.1.notify_waiters();
    }

    /// Records one drained pipe so log followers finish only after both pipes close.
    pub(crate) fn close(&self) {
        self.0.borrow_mut().closed += 1;
        self.1.notify_waiters();
    }

    /// Signals EOF for a terminal or for a workload stopped before creating its streams.
    pub(crate) fn finish(&self) {
        self.0.borrow_mut().closed = 2;
        self.1.notify_waiters();
    }

    /// Returns retained chunks starting at the cursor and reports preceding output loss.
    /// Following readers wait for pipe activity until output is available or finished.
    pub(crate) async fn read(&self, cursor: u64, follow: bool) -> anyhow::Result<LogBatch> {
        loop {
            let changed = self.1.notified();
            let batch = {
                let buffer = self.0.borrow();
                anyhow::ensure!(cursor <= buffer.next, "log cursor is ahead of the guest");

                let first = buffer
                    .entries
                    .front()
                    .map_or(buffer.next, |entry| entry.cursor);
                let start = buffer
                    .entries
                    .partition_point(|entry| entry.cursor < cursor);
                let entries: Vec<_> = buffer.entries.range(start..).take(16).cloned().collect();

                LogBatch {
                    next_cursor: entries.last().map_or(buffer.next, |entry| entry.cursor + 1),
                    end_cursor: buffer.next,
                    truncated: cursor < first,
                    finished: buffer.closed == 2
                        && entries
                            .last()
                            .is_none_or(|entry| entry.cursor + 1 == buffer.next),
                    entries,
                }
            };

            if !follow || batch.finished || !batch.entries.is_empty() {
                return Ok(batch);
            }

            changed.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Slow readers receive an explicit gap while memory remains bounded.
    #[tokio::test]
    async fn reports_evicted_logs_and_finishes_after_both_pipes_close() {
        let logs = Logs::default();

        logs.append(Output::Stdout, &vec![b'a'; MAX_LOG_BYTES + CHUNK]);
        logs.close();

        let batch = logs.read(0, false).await.unwrap();

        assert!(batch.truncated);
        assert!(!batch.finished);
        assert_eq!(logs.0.borrow().bytes, MAX_LOG_BYTES);

        logs.close();
        let cursor = logs.0.borrow().next;
        let last = logs.read(cursor, true).await.unwrap();

        assert!(last.finished);
        assert!(logs.read(last.next_cursor + 1, false).await.is_err());
    }
}
