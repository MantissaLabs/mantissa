use std::sync::Arc;

use parking_lot::Mutex;
use tokio_util::task::task_tracker::{TaskTracker, TaskTrackerToken};

/// Tracks image choices that a submission has yet to save as a workload or controller revision.
#[derive(Clone, Default)]
pub(crate) struct WorkloadSubmissions {
    trackers: Arc<Mutex<SubmissionTrackers>>,
}

#[derive(Default)]
struct SubmissionTrackers {
    current: TaskTracker,
    waiting: Vec<TaskTracker>,
}

impl WorkloadSubmissions {
    /// Keeps a submission visible to retirement until it saves its image choices or fails.
    pub(crate) fn begin(&self) -> TaskTrackerToken {
        self.trackers.lock().current.token()
    }

    /// Waits for earlier submissions without holding up workloads submitted after the check begins.
    pub(crate) async fn wait_for_started(&self) {
        let waiting = {
            let mut trackers = self.trackers.lock();
            let previous = std::mem::take(&mut trackers.current);
            previous.close();

            // Keep earlier groups until they finish, even if a retirement request disconnects.
            trackers.waiting.retain(|group| !group.is_empty());
            if !previous.is_empty() {
                trackers.waiting.push(previous);
            }

            trackers.waiting.clone()
        };

        for group in waiting {
            group.wait().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::WorkloadSubmissions;

    /// Ensures a retirement check only waits for submissions that could have read the old state.
    #[tokio::test]
    async fn retirement_waits_for_earlier_submissions_only() {
        let submissions = WorkloadSubmissions::default();
        let earlier = submissions.begin();

        let check = submissions.wait_for_started();
        tokio::pin!(check);
        assert!(
            futures::poll!(&mut check).is_pending(),
            "an earlier submission is still in progress"
        );

        let later = submissions.begin();
        drop(earlier);

        assert!(
            futures::poll!(&mut check).is_ready(),
            "later submissions must not delay this check"
        );
        drop(later);
    }

    /// Ensures losing a client cannot make a retry overlook submissions still in progress.
    #[tokio::test]
    async fn retirement_retry_waits_after_a_check_is_cancelled() {
        let submissions = WorkloadSubmissions::default();
        let submission = submissions.begin();

        {
            let cancelled_check = submissions.wait_for_started();
            tokio::pin!(cancelled_check);
            assert!(
                futures::poll!(&mut cancelled_check).is_pending(),
                "the first check must wait for the submission"
            );
        }

        let retry = submissions.wait_for_started();
        tokio::pin!(retry);
        assert!(
            futures::poll!(&mut retry).is_pending(),
            "the retry must still wait for the submission"
        );

        drop(submission);
        assert!(
            futures::poll!(&mut retry).is_ready(),
            "retirement can proceed once the submission finishes"
        );
    }
}
