use anyhow::{Result, ensure};
use mantissa_protocol::guest as wire;

use crate::model::{ExecResult, Identity, LogBatch, LogEntry, Output, Phase, Status};

mod configuration;
mod policy;

pub(crate) use configuration::{configuration, put_configuration};

/// Encodes the identity that must match before the guest grants workload control.
pub(crate) fn put_identity(mut out: wire::identity::Builder<'_>, value: &Identity) {
    out.set_protocol(&value.protocol);
    out.set_build(&value.build);
    out.set_launch(&value.launch);
}

/// Reads the schema, build, and launch identifiers checked during the handshake.
pub(crate) fn identity(value: wire::identity::Reader<'_>) -> Result<Identity> {
    ensure!(
        value.get_protocol()?.len() <= 128
            && value.get_build()?.len() == 64
            && value.get_launch()?.len() <= 128,
        "guest identity byte limit"
    );

    Ok(Identity {
        protocol: value.get_protocol()?.to_str()?.into(),
        build: value.get_build()?.to_str()?.into(),
        launch: value.get_launch()?.to_str()?.into(),
    })
}

/// Writes command arguments separately so the guest does not need shell parsing.
pub(crate) fn put_command(mut out: capnp::text_list::Builder<'_>, command: &[String]) {
    for (index, value) in command.iter().enumerate() {
        out.set(index as u32, value);
    }
}

/// Reads bounded command arguments and rejects values Linux cannot execute.
pub(crate) fn command(value: capnp::text_list::Reader<'_>) -> Result<Vec<String>> {
    ensure!(value.len() <= 1024, "guest command has too many arguments");
    let bytes = value.iter().try_fold(0usize, |bytes, entry| {
        Ok::<_, capnp::Error>(bytes + entry?.len())
    })?;
    ensure!(bytes <= 128 * 1024, "guest command byte limit");

    let command = value
        .iter()
        .map(|entry| Ok(entry?.to_str()?.into()))
        .collect::<Result<Vec<_>>>()?;

    crate::linux::validate_command(&command)?;

    Ok(command)
}

/// Encodes the workload phase and retained process result for inspection replies.
pub(crate) fn put_status(mut out: wire::status::Builder<'_>, status: Status) {
    out.set_phase(match status.phase {
        Phase::AwaitingConfiguration => wire::Phase::AwaitingConfiguration,
        Phase::Configured => wire::Phase::Configured,
        Phase::Running => wire::Phase::Running,
        Phase::Stopping => wire::Phase::Stopping,
        Phase::Exited => wire::Phase::Exited,
    });
    out.set_pid(status.pid);
    out.set_exit_code(status.exit_code);
}

/// Reads the workload status and rejects phases the host cannot interpret.
pub(crate) fn status(value: wire::status::Reader<'_>) -> Result<Status> {
    let status = Status {
        phase: match value.get_phase()? {
            wire::Phase::AwaitingConfiguration => Phase::AwaitingConfiguration,
            wire::Phase::Configured => Phase::Configured,
            wire::Phase::Running => Phase::Running,
            wire::Phase::Stopping => Phase::Stopping,
            wire::Phase::Exited => Phase::Exited,
        },
        pid: value.get_pid(),
        exit_code: value.get_exit_code(),
    };
    ensure!(
        (0..=255).contains(&status.exit_code),
        "invalid guest exit status"
    );
    ensure!(
        status.pid != 1,
        "guest reports supervisor as application process"
    );

    match status.phase {
        Phase::AwaitingConfiguration | Phase::Configured => {
            ensure!(
                status.pid == 0 && status.exit_code == 0,
                "invalid guest preparation status"
            );
        }
        Phase::Running | Phase::Stopping => {
            ensure!(
                status.pid > 1 && status.exit_code == 0,
                "invalid guest running status"
            );
        }
        Phase::Exited => {}
    }

    Ok(status)
}

/// Encodes retained output chunks in the order observed by the supervisor.
pub(crate) fn put_logs(mut out: wire::log_batch::Builder<'_>, batch: &LogBatch) {
    out.set_next_cursor(batch.next_cursor);
    out.set_end_cursor(batch.end_cursor);
    out.set_finished(batch.finished);
    out.set_truncated(batch.truncated);

    let mut entries = out.init_entries(batch.entries.len() as u32);

    for (index, value) in batch.entries.iter().enumerate() {
        let mut entry = entries.reborrow().get(index as u32);
        entry.set_cursor(value.cursor);
        entry.set_output(match value.output {
            Output::Stdout => wire::Output::Stdout,
            Output::Stderr => wire::Output::Stderr,
        });
        entry.set_bytes(&value.bytes);
        entry.set_timestamp_nanos(value.timestamp_nanos);
    }
}

/// Reads log chunks with the next cursor and any indication of discarded output.
pub(crate) fn logs(value: wire::log_batch::Reader<'_>) -> Result<LogBatch> {
    let entries = value.get_entries()?;
    ensure!(entries.len() <= 16, "guest log entry count limit");

    for entry in entries {
        ensure!(
            entry.get_bytes()?.len() <= crate::logs::CHUNK,
            "guest log chunk byte limit"
        );
    }

    let batch = LogBatch {
        next_cursor: value.get_next_cursor(),
        end_cursor: value.get_end_cursor(),
        truncated: value.get_truncated(),
        finished: value.get_finished(),
        entries: value
            .get_entries()?
            .iter()
            .map(|entry| {
                Ok(LogEntry {
                    cursor: entry.get_cursor(),
                    output: match entry.get_output()? {
                        wire::Output::Stdout => Output::Stdout,
                        wire::Output::Stderr => Output::Stderr,
                    },
                    bytes: entry.get_bytes()?.to_vec(),
                    timestamp_nanos: entry.get_timestamp_nanos(),
                })
            })
            .collect::<Result<_>>()?,
    };

    ensure!(
        batch.next_cursor <= batch.end_cursor
            && batch.end_cursor - batch.next_cursor <= crate::logs::MAX_ENTRIES as u64,
        "guest log continuation exceeds the available output"
    );

    for entries in batch.entries.windows(2) {
        ensure!(
            entries[0].cursor.checked_add(1) == Some(entries[1].cursor),
            "guest log cursors are not consecutive"
        );
    }

    if let Some(last) = batch.entries.last() {
        ensure!(
            last.cursor.checked_add(1) == Some(batch.next_cursor),
            "guest log continuation cursor is invalid"
        );
    }

    Ok(batch)
}

/// Encodes the exec result so callers can distinguish exit, timeout, and output loss.
pub(crate) fn put_exec(mut out: wire::exec_result::Builder<'_>, value: &ExecResult) {
    out.set_exit_code(value.exit_code);
    out.set_timed_out(value.timed_out);
    out.set_truncated(value.truncated);
    out.set_stdout(&value.stdout);
    out.set_stderr(&value.stderr);
}

/// Reads the command result after a successful exec RPC, including partial output.
pub(crate) fn exec(value: wire::exec_result::Reader<'_>) -> Result<ExecResult> {
    ensure!(
        value.get_stdout()?.len() <= 1024 * 1024 && value.get_stderr()?.len() <= 1024 * 1024,
        "guest exec output byte limit"
    );
    ensure!(
        (0..=255).contains(&value.get_exit_code()),
        "invalid guest exec exit status"
    );

    Ok(ExecResult {
        exit_code: value.get_exit_code(),
        timed_out: value.get_timed_out(),
        truncated: value.get_truncated(),
        stdout: value.get_stdout()?.to_vec(),
        stderr: value.get_stderr()?.to_vec(),
    })
}
