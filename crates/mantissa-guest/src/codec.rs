use anyhow::{Result, ensure};
use mantissa_protocol::guest as wire;

use crate::model::{
    Configuration, ExecResult, Identity, LogBatch, LogEntry, Network, Output, Phase, Status,
};

/// Encodes the identity that must match before the guest grants workload control.
pub(crate) fn put_identity(mut out: wire::identity::Builder<'_>, value: &Identity) {
    out.set_protocol(&value.protocol);
    out.set_build(&value.build);
    out.set_launch(&value.launch);
}

/// Reads the schema, build, and launch identifiers checked during the handshake.
pub(crate) fn identity(value: wire::identity::Reader<'_>) -> Result<Identity> {
    Ok(Identity {
        protocol: value.get_protocol()?.to_str()?.into(),
        build: value.get_build()?.to_str()?.into(),
        launch: value.get_launch()?.to_str()?.into(),
    })
}

/// Encodes the workload settings sent before the supervisor can accept start.
pub(crate) fn put_configuration(mut out: wire::configuration::Builder<'_>, value: &Configuration) {
    put_command(
        out.reborrow().init_command(value.command.len() as u32),
        &value.command,
    );

    let mut environment = out
        .reborrow()
        .init_environment(value.environment.len() as u32);
    for (index, (name, value)) in value.environment.iter().enumerate() {
        let mut entry = environment.reborrow().get(index as u32);
        entry.set_name(name);
        entry.set_value(value);
    }

    out.set_directory(&value.directory);
    out.set_uid(value.uid);
    out.set_gid(value.gid);

    let mut networks = out.reborrow().init_networks(value.networks.len() as u32);
    for (index, value) in value.networks.iter().enumerate() {
        let mut entry = networks.reborrow().get(index as u32);
        entry.set_mac(&value.mac);
        entry.set_address(value.address.to_string());
        entry.set_prefix(value.prefix);
        entry.set_mtu(value.mtu);
    }

    let mut dns = out.init_dns_servers(value.dns_servers.len() as u32);
    for (index, address) in value.dns_servers.iter().enumerate() {
        dns.set(index as u32, address.to_string());
    }
}

/// Validates wire list sizes before allocating the host's workload configuration.
pub(crate) fn configuration(value: wire::configuration::Reader<'_>) -> Result<Configuration> {
    let environment = value.get_environment()?;
    let networks = value.get_networks()?;
    let dns = value.get_dns_servers()?;
    ensure!(
        environment.len() <= 256 && networks.len() <= 32 && dns.len() <= 8,
        "guest configuration exceeds supported limits"
    );

    let configuration = Configuration {
        command: command(value.get_command()?)?,
        environment: environment
            .iter()
            .map(|entry| {
                Ok((
                    entry.get_name()?.to_str()?.into(),
                    entry.get_value()?.to_str()?.into(),
                ))
            })
            .collect::<Result<_>>()?,
        directory: value.get_directory()?.to_str()?.into(),
        uid: value.get_uid(),
        gid: value.get_gid(),
        networks: networks
            .iter()
            .map(|entry| {
                Ok(Network {
                    mac: entry.get_mac()?.try_into()?,
                    address: entry.get_address()?.to_str()?.parse()?,
                    prefix: entry.get_prefix(),
                    mtu: entry.get_mtu(),
                })
            })
            .collect::<Result<_>>()?,
        dns_servers: dns
            .iter()
            .map(|entry| Ok(entry?.to_str()?.parse()?))
            .collect::<Result<_>>()?,
    };

    crate::linux::validate(&configuration)?;

    Ok(configuration)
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
    Ok(Status {
        phase: match value.get_phase()? {
            wire::Phase::AwaitingConfiguration => Phase::AwaitingConfiguration,
            wire::Phase::Configured => Phase::Configured,
            wire::Phase::Running => Phase::Running,
            wire::Phase::Stopping => Phase::Stopping,
            wire::Phase::Exited => Phase::Exited,
        },
        pid: value.get_pid(),
        exit_code: value.get_exit_code(),
    })
}

/// Encodes retained output chunks in the order observed by the supervisor.
pub(crate) fn put_logs(mut out: wire::log_batch::Builder<'_>, batch: &LogBatch) {
    out.set_next_cursor(batch.next_cursor);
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
    Ok(LogBatch {
        next_cursor: value.get_next_cursor(),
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
    })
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
    Ok(ExecResult {
        exit_code: value.get_exit_code(),
        timed_out: value.get_timed_out(),
        truncated: value.get_truncated(),
        stdout: value.get_stdout()?.to_vec(),
        stderr: value.get_stderr()?.to_vec(),
    })
}
