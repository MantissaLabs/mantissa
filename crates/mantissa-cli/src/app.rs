use anyhow::{Context, Result, anyhow};
use clap::Parser;
use mantissa::secrets::master_key::envelope::SecretPassphrase;
use mantissa_client::config::ClientConfig;
use mantissa_client::jobs::manifest::SecretReference;
use mantissa_client::tasks::RuntimeSandboxPolicy;
use std::io::{IsTerminal, Read};
use std::path::Path;
use tokio::task::LocalSet;
use zeroize::{Zeroize, Zeroizing};

use crate::cli::*;
use mantissa::config;
use mantissa::server::RunMode;

/// Parses process arguments, initializes shared runtime state, and dispatches CLI commands.
///
/// This keeps the binary crate thin while making the full command dispatcher reusable from
/// the library for tests and headless callers.
pub async fn run_cli() -> Result<()> {
    if let Err(error) = mantissa::logger::init() {
        eprintln!("logger init failed: {error}");
    }

    let args = MantissaCli::parse();
    run_cli_with_args(args).await
}

/// Resolves one CLI volume ownership flag set into the client-facing ownership contract.
fn resolve_filesystem_ownership(
    uid: Option<u32>,
    gid: Option<u32>,
    fs_group: Option<u32>,
) -> Result<mantissa_client::volumes::FilesystemOwnership> {
    if let Some(fs_group) = fs_group {
        if uid.is_some() || gid.is_some() {
            return Err(anyhow!("--fs-group cannot be combined with --uid or --gid"));
        }
        return Ok(mantissa_client::volumes::FilesystemOwnership::FsGroup { gid: fs_group });
    }

    match (uid, gid) {
        (None, None) => Ok(mantissa_client::volumes::FilesystemOwnership::Daemon),
        (Some(uid), Some(gid)) => {
            Ok(mantissa_client::volumes::FilesystemOwnership::User { uid, gid })
        }
        (Some(_), None) => Err(anyhow!("--uid requires --gid")),
        (None, Some(_)) => Err(anyhow!("--gid requires --uid")),
    }
}

/// Returns the state directory explicitly selected by one local daemon lifecycle command.
fn command_state_dir(cmd: &Command) -> Option<&std::path::PathBuf> {
    match cmd {
        Command::Init(init) => init.state_dir.as_ref(),
        Command::Status(args) => args.state_dir.as_ref(),
        Command::Shutdown(args) => args.state_dir.as_ref(),
        Command::Logs(args) => args.state_dir.as_ref(),
        _ => None,
    }
}

/// Executes the CLI command dispatcher for pre-parsed arguments.
///
/// Keeping this path in the library avoids compiling the application module graph through
/// both the binary and library crates.
pub async fn run_cli_with_args(args: MantissaCli) -> Result<()> {
    let local = LocalSet::new();
    let MantissaCli {
        config: config_arg,
        listen,
        name,
        verbosity,
        cmd,
    } = args;

    let config_path = config_arg.as_deref().map(Path::new);
    let (resolved_config, source) = config::load_config_with_source(config_path)?;
    config::set_global_config_with_source(resolved_config, source);

    if let Some(state_dir) = command_state_dir(&cmd) {
        mantissa_net::paths::set_state_dir_override(state_dir.clone())?;
    }

    let _config_watcher = config::spawn_config_watcher();

    // Global listen address (only used by `init`/daemon start)
    let mut cfg = ClientConfig::default();

    match cmd {
        Command::Init(init) => {
            if init.detach {
                let prompted_passphrase = if init.master_key_passphrase_file.is_none()
                    && init.master_key_passphrase_fd.is_none()
                {
                    Some(Zeroizing::new(read_master_key_passphrase_bytes(&init)?))
                } else {
                    None
                };
                local
                    .run_until(crate::daemon::start_detached(
                        crate::daemon::DetachedInitOptions {
                            config: config_arg.as_deref(),
                            listen: &listen,
                            name: name.as_deref(),
                            verbosity,
                            init: &init,
                            prompted_passphrase,
                        },
                    ))
                    .await?;
                return Ok(());
            }

            if init.reset_identity {
                let report =
                    mantissa::recovery::reset_identity(mantissa::recovery::ResetIdentityOptions {
                        state_dir: init.state_dir.clone(),
                    })
                    .await?;
                print!("{report}");
            }

            let state_dir =
                mantissa_net::paths::ensure_state_dir().map_err(|error| anyhow!("{error}"))?;
            let _metadata_guard = if init.daemon_child {
                None
            } else {
                Some(crate::daemon::record_foreground_start(&state_dir, &listen)?)
            };
            if init.restore_registry {
                mantissa::recovery::mark_registry_restore(&state_dir)?;
            }
            let master_key_passphrase = resolve_master_key_passphrase(&init)?;
            let rest_server = crate::rest::start_embedded(&init).await?;
            let rest_token_enabled = rest_server.is_some();
            if let Some(rest_server) = rest_server.as_ref() {
                println!(
                    "REST API: {}://{}",
                    rest_server.scheme(),
                    rest_server.local_addr()
                );
                println!("REST token: mantissa rest token show");
            }
            let advertise_addr = init.advertise.clone().or_else(config::advertise_addr);
            let daemon_result = local
                .run_until(mantissa::server::bootstrap::start(
                    listen,
                    advertise_addr,
                    RunMode::Blocking,
                    true,
                    master_key_passphrase,
                    rest_token_enabled,
                ))
                .await
                .map_err(|error| anyhow::anyhow!("{error}"));
            if let Some(rest_server) = rest_server {
                rest_server.shutdown().await;
            }
            daemon_result?;
        }

        Command::Status(args) => {
            local.run_until(crate::daemon::status(&args)).await?;
        }

        Command::Shutdown(args) => {
            local.run_until(crate::daemon::shutdown(&args)).await?;
        }

        Command::Logs(args) => {
            local.run_until(crate::daemon::logs(&args)).await?;
        }

        Command::Info(_info) => {
            local.run_until(crate::nodes::info(&cfg)).await?;
        }

        Command::Nodes { cmd } => match cmd {
            NodesCommand::List(n) => {
                cfg.cluster = n.cluster.clone();
                local.run_until(crate::nodes::list(&cfg)).await?;
            }
            NodesCommand::Status(args) => {
                local
                    .run_until(crate::nodes::status(&cfg, args.node_id))
                    .await?;
            }
            NodesCommand::Drain(args) => {
                local
                    .run_until(crate::nodes::drain(
                        &cfg,
                        args.node_id,
                        args.reason.as_deref(),
                        args.task_stop_timeout,
                        args.timeout,
                        args.no_wait,
                    ))
                    .await?;
            }
            NodesCommand::Evict(args) => {
                local
                    .run_until(crate::nodes::evict(&cfg, args.node_id))
                    .await?;
            }
            NodesCommand::Resume(args) => {
                local
                    .run_until(crate::nodes::resume(&cfg, args.node_id))
                    .await?;
            }
            NodesCommand::Labels(args) => {
                local
                    .run_until(crate::nodes::labels(
                        &cfg,
                        args.node_id,
                        &args.labels,
                        &args.remove,
                        args.replace,
                    ))
                    .await?;
            }
        },

        Command::Clusters { cmd } => match cmd {
            ClustersCommand::List => {
                local
                    .run_until(crate::clusters::list_clusters(&cfg))
                    .await?;
            }
            ClustersCommand::Name(n) => {
                local
                    .run_until(crate::clusters::set_cluster_name(
                        &cfg,
                        &n.cluster_id,
                        &n.name,
                    ))
                    .await?;
            }
            ClustersCommand::Merge(m) => {
                let wait = m.wait;
                let service_policy = match m.services {
                    MergeServicePolicyOpt::Rebalance => {
                        mantissa_client::clusters::MergeServicePolicy::Rebalance
                    }
                    MergeServicePolicyOpt::Preserve => {
                        mantissa_client::clusters::MergeServicePolicy::Preserve
                    }
                };
                local
                    .run_until(crate::clusters::merge_by_cluster_id(
                        &cfg,
                        &m.source_cluster_id,
                        &m.destination_cluster_id,
                        m.dry_run,
                        service_policy,
                        &m.dependency_operation_ids,
                        wait,
                    ))
                    .await?;
            }
            ClustersCommand::Split(s) => {
                let wait = s.wait;
                let request: mantissa_client::clusters::SplitCommandRequest = s.into();
                local
                    .run_until(crate::clusters::split(&cfg, &request, wait))
                    .await?;
            }
        },

        Command::Token { cmd } => match cmd {
            TokenCommand::Show => local.run_until(crate::token::show(&cfg)).await?,
            TokenCommand::Rotate => local.run_until(crate::token::rotate(&cfg)).await?,
        },

        Command::Rest { cmd } => match cmd {
            RestCommand::Token { cmd } => match cmd {
                RestTokenCommand::Show => local.run_until(crate::rest::show_token(&cfg)).await?,
                RestTokenCommand::Rotate => {
                    local.run_until(crate::rest::rotate_token(&cfg)).await?
                }
            },
        },

        Command::Images { cmd } => match cmd {
            crate::cli::ImagesCommand::List { repository } => {
                local
                    .run_until(crate::registry::list_images(&cfg, repository.as_deref()))
                    .await?;
            }
            crate::cli::ImagesCommand::Import {
                source,
                destination,
            } => {
                local
                    .run_until(crate::registry::import_image(&cfg, &source, &destination))
                    .await?;
            }
        },

        Command::Guest { cmd } => {
            local.run_until(crate::registry::guest(&cfg, cmd)).await?;
        }

        Command::Registry { cmd } => match cmd {
            RegistryCommand::Token { cmd } => {
                local.run_until(crate::registry::token(&cfg, cmd)).await?
            }
            RegistryCommand::CheckRetirement { images } => {
                local
                    .run_until(crate::registry::check_retirement(&cfg, &images))
                    .await?;
            }
            RegistryCommand::ReclaimRetired { images } => {
                local
                    .run_until(crate::registry::reclaim_retired(&cfg, &images))
                    .await?;
            }
        },

        Command::Tasks { cmd } => match cmd {
            TasksCommand::List(args) => {
                cfg.cluster = args.cluster.clone();
                let states: Vec<crate::tasks::TasksListState> =
                    args.states.iter().copied().map(Into::into).collect();
                local
                    .run_until(crate::tasks::list(
                        &cfg,
                        &states,
                        crate::tasks::TasksListOptions {
                            output: args.output.into(),
                            no_trunc: args.no_trunc,
                        },
                    ))
                    .await?;
            }
            TasksCommand::Inspect(args) => {
                local
                    .run_until(crate::tasks::inspect(&cfg, &args.task, args.details))
                    .await?;
            }
            TasksCommand::Logs(args) => {
                local
                    .run_until(crate::tasks::logs(
                        &cfg,
                        &args.id,
                        &crate::tasks::TaskLogsOptions {
                            follow: args.follow,
                            tail: &args.tail,
                            stdout: args.stdout,
                            stderr: args.stderr,
                            timestamps: args.timestamps,
                        },
                    ))
                    .await?;
            }
            TasksCommand::Attach(args) => {
                local
                    .run_until(crate::tasks::attach(
                        &cfg,
                        &args.id,
                        &crate::tasks::TaskAttachOptions {
                            logs: args.logs,
                            stream: !args.no_stream,
                            stdin: !args.no_stdin,
                            stdout: args.stdout,
                            stderr: args.stderr,
                            detach_keys: args.detach_keys.as_deref(),
                        },
                    ))
                    .await?;
            }
            TasksCommand::Exec(args) => {
                let options = (&args.options).into();
                local
                    .run_until(crate::tasks::exec(&cfg, &args.id, &options))
                    .await?;
            }
            TasksCommand::Start(args) => {
                let sandbox_policy = read_sandbox_policy(args.sandbox_policy.as_deref()).await?;

                local
                    .run_until(crate::tasks::start(
                        &cfg,
                        &crate::tasks::TaskStartOptions {
                            name: &args.name,
                            image: &args.image,
                            execution_platform: args.execution_platform.as_deref(),
                            isolation_mode: args.isolation_mode.as_deref(),
                            isolation_profile: args.isolation_profile.as_deref(),
                            sandbox_policy: sandbox_policy.as_ref(),
                            registry_auth: args.registry_auth.map(|name| SecretReference {
                                name,
                                version: None,
                            }),
                            command: &args.command,
                            cpu_millis: args.cpu_millis,
                            memory_bytes: args.memory_bytes,
                            gpu_count: args.gpu_count,
                            volumes: &args.volumes,
                        },
                    ))
                    .await?;
            }
            TasksCommand::Stop(args) => {
                local.run_until(crate::tasks::stop(&cfg, &args.id)).await?;
            }
        },

        Command::Jobs { cmd } => match cmd {
            JobsCommand::List => {
                local.run_until(crate::jobs::list(&cfg)).await?;
            }
            JobsCommand::Logs(args) => {
                local
                    .run_until(crate::jobs::logs(
                        &cfg,
                        &args.id,
                        &crate::jobs::JobLogsOptions {
                            follow: args.follow,
                            tail: &args.tail,
                            stdout: args.stdout,
                            stderr: args.stderr,
                            timestamps: args.timestamps,
                        },
                    ))
                    .await?;
            }
            JobsCommand::Inspect(args) => {
                local
                    .run_until(crate::jobs::inspect(&cfg, &args.id))
                    .await?;
            }
            JobsCommand::Wait(args) => {
                local
                    .run_until(crate::jobs::wait(&cfg, &args.id, args.timeout))
                    .await?;
            }
            JobsCommand::Run(args) => {
                let sandbox_policy = read_sandbox_policy(args.sandbox_policy.as_deref()).await?;

                local
                    .run_until(crate::jobs::run(
                        &cfg,
                        &crate::jobs::JobRunOptions {
                            manifest_path: args.manifest.as_deref(),
                            name: args.name.as_deref(),
                            image: args.image.as_deref(),
                            registry_auth: args.registry_auth.map(|name| SecretReference {
                                name,
                                version: None,
                            }),
                            command: &args.command,
                            tty: args.tty,
                            cpu_millis: args.cpu_millis,
                            memory_bytes: args.memory_bytes,
                            gpu_count: args.gpu_count,
                            max_retries: args.max_retries,
                            retry_backoff_secs: args.retry_backoff_secs,
                            execution_platform: &args.execution_platform,
                            isolation_mode: &args.isolation_mode,
                            isolation_profile: args.isolation_profile.as_deref(),
                            sandbox_policy: sandbox_policy.as_ref(),
                            volumes: &args.volumes,
                        },
                    ))
                    .await?;
            }
            JobsCommand::Cancel(args) => {
                local.run_until(crate::jobs::cancel(&cfg, &args.id)).await?;
            }
            JobsCommand::Delete(args) => {
                local.run_until(crate::jobs::delete(&cfg, &args.id)).await?;
            }
        },

        Command::Sandboxes { cmd } => local.run_until(crate::sandboxes::run(&cfg, cmd)).await?,
        Command::Agents { cmd } => match cmd {
            AgentsCommand::List => {
                local.run_until(crate::agents::list_sessions(&cfg)).await?;
            }
            AgentsCommand::Inspect(args) => {
                local
                    .run_until(crate::agents::inspect(&cfg, &args.id))
                    .await?;
            }
            AgentsCommand::Wait(args) => {
                local
                    .run_until(crate::agents::wait(
                        &cfg,
                        &args.id,
                        args.run_id,
                        args.timeout,
                    ))
                    .await?;
            }
            AgentsCommand::Logs(args) => {
                local
                    .run_until(crate::agents::logs(
                        &cfg,
                        &args.id,
                        &crate::agents::AgentLogsOptions {
                            follow: args.follow,
                            tail: &args.tail,
                            stdout: args.stdout,
                            stderr: args.stderr,
                            timestamps: args.timestamps,
                        },
                    ))
                    .await?;
            }
            AgentsCommand::Run(args) => {
                local
                    .run_until(crate::agents::run(
                        &cfg,
                        &crate::agents::AgentRunOptions {
                            ids: mantissa_client::agents::AgentSubmissionIds {
                                session_id: args.session_id,
                                run_id: args.run_id,
                            },
                            manifest_path: &args.manifest,
                        },
                    ))
                    .await?;
            }
            AgentsCommand::Submit(args) => {
                local
                    .run_until(crate::agents::submit(
                        &cfg,
                        &crate::agents::AgentSubmitOptions {
                            ids: mantissa_client::agents::AgentSubmissionIds {
                                session_id: args.session_id,
                                run_id: args.run_id,
                            },
                            filesystem_lifetime: args.filesystem_lifetime,
                            name: &args.name,
                            image: &args.image,
                            registry_auth: args.registry_auth.map(|name| SecretReference {
                                name,
                                version: None,
                            }),
                            command: &args.command,
                            tty: args.tty,
                            cpu_millis: args.cpu_millis,
                            memory_bytes: args.memory_bytes,
                            gpu_count: args.gpu_count,
                            execution_platform: &args.execution_platform,
                            isolation_mode: &args.isolation_mode,
                            isolation_profile: args.isolation_profile.as_deref(),
                            volumes: &args.volumes,
                            workspace_mount: args.workspace.as_deref(),
                            workspace_working_directory: args.workdir.as_deref(),
                            workspace_persistent: args.workspace_persistent,
                            allowed_tools: &args.allowed_tools,
                            allow_network: args.allow_network,
                            allow_pty: args.allow_pty,
                            allow_write: args.allow_write,
                            checkpoint_enabled: args.checkpoint_enabled,
                            checkpoint_interval_secs: args.checkpoint_interval_secs,
                            checkpoint_mount: args.checkpoint_mount.as_deref(),
                            require_user_input_between_runs: !args.auto_continue,
                            max_turns_per_run: args.max_turns_per_run,
                            idle_timeout_secs: args
                                .idle_timeout
                                .map(|duration| duration.as_secs() as u32),
                            initial_input: args.input.as_deref(),
                        },
                    ))
                    .await?;
            }
            AgentsCommand::Runs(args) => {
                local
                    .run_until(crate::agents::list_runs(&cfg, args.session_id))
                    .await?;
            }
            AgentsCommand::Input(args) => {
                local
                    .run_until(crate::agents::submit_input(
                        &cfg,
                        args.session_id,
                        &args.input,
                        args.run_id,
                        args.expected_version,
                    ))
                    .await?;
            }
            AgentsCommand::Snapshot(args) => {
                let snapshot = local
                    .run_until(mantissa_client::agents::publish_snapshot(
                        &cfg,
                        args.session_id,
                        args.run_id,
                        args.name.as_deref(),
                    ))
                    .await?;

                // Scripts pass stdout directly to --image.
                let run_id = snapshot.saved_run_id;
                let copies = snapshot.copies;
                eprintln!("Published saved run {run_id}, durable copies {copies}");
                crate::output::emit_line(snapshot.reference);
            }
            AgentsCommand::Cancel(args) => {
                local
                    .run_until(crate::agents::cancel(&cfg, &args.id))
                    .await?;
            }
            AgentsCommand::Close(args) => {
                local
                    .run_until(crate::agents::close(&cfg, &args.id))
                    .await?;
            }
            AgentsCommand::Delete(args) => {
                local
                    .run_until(crate::agents::delete(&cfg, &args.id))
                    .await?;
            }
        },

        Command::Scheduler { cmd } => match cmd {
            SchedulerCommand::Slots(args) => {
                local
                    .run_until(crate::scheduler::slots(
                        &cfg,
                        args.peer_id.as_deref(),
                        args.details,
                    ))
                    .await?;
            }
        },

        Command::Config { cmd } => match cmd {
            ConfigCommand::Show => {
                let source = config::global_config_source();
                let config_snapshot = config::global_config();
                let rendered = config::render_config_ron(&config_snapshot)?;
                let path = source
                    .path
                    .map(|value| value.display().to_string())
                    .unwrap_or_else(|| "<default>".to_string());
                println!(
                    "Config Source:\n  Path: {path}\n  Env overrides: {}\n\nConfig:\n{rendered}",
                    source.env_overrides
                );
            }
            ConfigCommand::Validate => {
                let config_snapshot = config::global_config();
                config_snapshot.validate()?;
                println!("Config OK");
            }
            ConfigCommand::Path => {
                let source = config::global_config_source();
                if let Some(path) = source.path {
                    println!("{}", path.display());
                } else {
                    println!("<default>");
                }
            }
        },

        Command::Services { cmd } => match cmd {
            ServicesCommand::Run(args) => {
                let manifest = crate::services::load_manifest_from_path(&args.manifest)?;
                local
                    .run_until(crate::services::run_manifest(
                        &cfg,
                        &manifest,
                        crate::services::ServiceRunOptions {
                            detach: args.detach,
                            timeout: args.timeout,
                        },
                    ))
                    .await?;
            }
            ServicesCommand::List(args) => {
                local
                    .run_until(crate::services::list(&cfg, args.all))
                    .await?;
            }
            ServicesCommand::Inspect(args) => {
                local
                    .run_until(crate::services::inspect(&cfg, &args.service, args.details))
                    .await?;
            }
            ServicesCommand::Tasks(args) => {
                local
                    .run_until(crate::services::tasks(
                        &cfg,
                        &args.service,
                        crate::tasks::TasksListOptions {
                            output: args.output.into(),
                            no_trunc: args.no_trunc,
                        },
                    ))
                    .await?;
            }
            ServicesCommand::Logs(args) => {
                local
                    .run_until(crate::services::logs(
                        &cfg,
                        &args.service,
                        args.template.as_deref(),
                        &crate::tasks::TaskLogsOptions {
                            follow: args.follow,
                            tail: &args.tail,
                            stdout: args.stdout,
                            stderr: args.stderr,
                            timestamps: args.timestamps,
                        },
                    ))
                    .await?;
            }
            ServicesCommand::Exec(args) => {
                let options = (&args.options).into();
                local
                    .run_until(crate::services::exec(
                        &cfg,
                        &args.service,
                        args.template.as_deref(),
                        args.replica,
                        &options,
                    ))
                    .await?;
            }
            ServicesCommand::Rollout { cmd } => match cmd {
                ServicesRolloutCommand::Status(args) => {
                    local
                        .run_until(crate::services::rollout_status(&cfg, &args.service))
                        .await?;
                }
            },
            ServicesCommand::Stop(args) => {
                local
                    .run_until(crate::services::stop(&cfg, &args.service))
                    .await?;
            }
        },

        Command::Secrets { cmd } => match cmd {
            SecretsCommand::Create(args) => {
                let SecretsCreateArgs {
                    name,
                    value,
                    description,
                    labels,
                } = args;
                local
                    .run_until(crate::secrets::create(
                        &cfg,
                        &name,
                        value,
                        description,
                        &labels,
                    ))
                    .await?;
            }
            SecretsCommand::Update(args) => {
                let SecretsCreateArgs {
                    name,
                    value,
                    description,
                    labels,
                } = args;
                local
                    .run_until(crate::secrets::update(
                        &cfg,
                        &name,
                        value,
                        description,
                        &labels,
                    ))
                    .await?;
            }
            SecretsCommand::List => {
                local.run_until(crate::secrets::list(&cfg)).await?;
            }
            SecretsCommand::Delete(args) => {
                local
                    .run_until(crate::secrets::delete(&cfg, &args.names))
                    .await?;
            }
            SecretsCommand::RotateMasterKey => {
                local
                    .run_until(crate::secrets::rotate_master_key(&cfg))
                    .await?;
            }
            SecretsCommand::Show(args) => {
                local
                    .run_until(crate::secrets::show(&cfg, &args.name, args.version))
                    .await?;
            }
        },

        Command::Networks { cmd } => match cmd {
            NetworksCommand::Create(args) => {
                let driver = match args.driver {
                    NetworkDriverOpt::Vxlan => mantissa_client::networks::NetworkDriver::Vxlan,
                    NetworkDriverOpt::Bridge => mantissa_client::networks::NetworkDriver::Bridge,
                };
                let realization = args.realization.map(|policy| match policy {
                    NetworkRealizationOpt::AllNodes => {
                        mantissa_client::networks::NetworkRealizationPolicy::AllNodes
                    }
                    NetworkRealizationOpt::OnDemand => {
                        mantissa_client::networks::NetworkRealizationPolicy::OnDemand
                    }
                });
                let request = mantissa_client::networks::NetworkCreateRequest {
                    name: args.name.clone(),
                    description: args.description.clone(),
                    driver,
                    subnet_cidr: args.subnet.clone(),
                    snat_source_cidrs: (args.no_snat_reservation
                        || !args.snat_source_cidrs.is_empty())
                    .then(|| args.snat_source_cidrs.clone()),
                    vni: args.vni,
                    mtu: args.mtu,
                    bpf_programs: args.bpf_programs.clone(),
                    sealed: args.sealed,
                    realization,
                };

                local
                    .run_until(crate::networks::create(&cfg, &request))
                    .await?;
            }
            NetworksCommand::Delete(args) => {
                local
                    .run_until(crate::networks::delete(&cfg, &args.selectors))
                    .await?;
            }
            NetworksCommand::List(_) => {
                local.run_until(crate::networks::list(&cfg)).await?;
            }
            NetworksCommand::Inspect(args) => {
                local
                    .run_until(crate::networks::inspect(&cfg, &args.id))
                    .await?;
            }
            NetworksCommand::Status(args) => {
                local
                    .run_until(crate::networks::peer_status(&cfg, &args.id))
                    .await?;
            }
            NetworksCommand::Attachments(args) => {
                local
                    .run_until(crate::networks::attachments(&cfg, &args.id))
                    .await?;
            }
            NetworksCommand::Provision { cmd } => {
                local
                    .run_until(crate::networks::provision(&cfg, cmd))
                    .await?;
            }
        },

        Command::Ingress { cmd } => match cmd {
            IngressCommand::Apply(args) => {
                local
                    .run_until(crate::ingress::apply(&cfg, &args.file))
                    .await?;
            }
            IngressCommand::List => {
                local.run_until(crate::ingress::list(&cfg)).await?;
            }
            IngressCommand::Inspect(args) => {
                local
                    .run_until(crate::ingress::inspect(&cfg, &args.selector))
                    .await?;
            }
            IngressCommand::Delete(args) => {
                local
                    .run_until(crate::ingress::delete(&cfg, &args.selector))
                    .await?;
            }
            IngressCommand::Endpoints(args) => {
                let filter = mantissa_client::ingress::IngressEndpointFilter {
                    service: args.service.clone(),
                    template: args.template.clone(),
                    pool: args.pool.clone(),
                    port: args.port,
                    ready_only: args.ready_only,
                };
                local
                    .run_until(crate::ingress::endpoints(&cfg, &filter))
                    .await?;
            }
        },

        Command::Volumes { cmd } => match cmd {
            VolumesCommand::Create(args) => {
                let ownership = resolve_filesystem_ownership(args.uid, args.gid, args.fs_group)?;
                let driver = match args.driver {
                    VolumeDriverOpt::Local => mantissa_client::volumes::VolumeCreateDriver::Local,
                    VolumeDriverOpt::Replicated => {
                        mantissa_client::volumes::VolumeCreateDriver::Replicated
                    }
                };
                let binding = match args.binding {
                    VolumeBindingOpt::Immediate => {
                        mantissa_client::volumes::VolumeBindingMode::Immediate
                    }
                    VolumeBindingOpt::WaitForFirstConsumer => {
                        mantissa_client::volumes::VolumeBindingMode::WaitForFirstConsumer
                    }
                };
                let reclaim = match args.reclaim {
                    VolumeReclaimOpt::Retain => {
                        mantissa_client::volumes::VolumeReclaimPolicy::Retain
                    }
                    VolumeReclaimOpt::Delete => {
                        mantissa_client::volumes::VolumeReclaimPolicy::Delete
                    }
                };
                local
                    .run_until(crate::volumes::create(
                        &cfg,
                        crate::volumes::VolumeCreateRequest {
                            name: args.name,
                            driver,
                            ownership,
                            filesystem: match args.filesystem {
                                ReplicatedVolumeFilesystemOpt::Ext4 => {
                                    mantissa_client::volumes::ReplicatedVolumeFilesystem::Ext4
                                }
                                ReplicatedVolumeFilesystemOpt::Xfs => {
                                    mantissa_client::volumes::ReplicatedVolumeFilesystem::Xfs
                                }
                            },
                            binding_mode: binding,
                            reclaim_policy: reclaim,
                            initial_capacity_bytes: args.capacity_bytes,
                            labels: Vec::new(),
                            node_selector: args.node,
                        },
                        &args.labels,
                    ))
                    .await?;
            }
            VolumesCommand::Import(args) => {
                local
                    .run_until(crate::volumes::import(
                        &cfg,
                        &args.name,
                        &args.node,
                        &args.path.to_string_lossy(),
                        args.capacity_bytes,
                        &args.labels,
                    ))
                    .await?;
            }
            VolumesCommand::List => {
                local.run_until(crate::volumes::list(&cfg)).await?;
            }
            VolumesCommand::Inspect(args) => {
                local
                    .run_until(crate::volumes::inspect(&cfg, &args.selector))
                    .await?;
            }
            VolumesCommand::Status(args) => {
                local
                    .run_until(crate::volumes::status(&cfg, &args.selector))
                    .await?;
            }
            VolumesCommand::Restore(args) => {
                local
                    .run_until(crate::volumes::restore(&cfg, &args.selector))
                    .await?;
            }
            VolumesCommand::Expand(args) => {
                local
                    .run_until(crate::volumes::expand(
                        &cfg,
                        &args.selector,
                        args.capacity_bytes,
                    ))
                    .await?;
            }
            VolumesCommand::Delete(args) => {
                local
                    .run_until(crate::volumes::delete(
                        &cfg,
                        &args.selector,
                        args.delete_data,
                    ))
                    .await?;
            }
        },

        Command::Join(join_args) => {
            cfg.join_token = join_args.join_token.clone();
            cfg.anchor = Some(join_args.anchor.clone());
            local.run_until(crate::nodes::join(&cfg)).await?;
        }

        Command::Leave(_) => {
            local.run_until(crate::nodes::leave(&cfg)).await?;
        }
    }

    Ok(())
}

/// Reads the same RON restrictions for raw task and job submissions.
async fn read_sandbox_policy(path: Option<&Path>) -> Result<Option<RuntimeSandboxPolicy>> {
    let Some(path) = path else {
        return Ok(None);
    };

    let policy = tokio::fs::read_to_string(path)
        .await
        .with_context(|| format!("read sandbox policy from {}", path.display()))?;

    Ok(Some(RuntimeSandboxPolicy::decode_env_value(&policy)?))
}

/// Resolves the passphrase used to unlock or initialize the local master key envelope.
fn resolve_master_key_passphrase(init: &InitArgs) -> Result<SecretPassphrase> {
    SecretPassphrase::new(read_master_key_passphrase_bytes(init)?)
        .map_err(|error| anyhow!("{error}"))
}

/// Reads passphrase bytes from the configured CLI source or interactive prompt.
fn read_master_key_passphrase_bytes(init: &InitArgs) -> Result<Vec<u8>> {
    let bytes = if let Some(path) = &init.master_key_passphrase_file {
        read_passphrase_file(path)?
    } else if let Some(fd) = init.master_key_passphrase_fd {
        read_passphrase_fd(fd)?
    } else {
        prompt_master_key_passphrase()?
    };

    let bytes = strip_trailing_newlines(bytes);
    let _validated = SecretPassphrase::new(bytes.clone()).map_err(|error| anyhow!("{error}"))?;
    Ok(bytes)
}

/// Prompts for a passphrase when Mantissa is attached to an interactive terminal.
fn prompt_master_key_passphrase() -> Result<Vec<u8>> {
    if !std::io::stdin().is_terminal() {
        return Err(anyhow!(
            "master key passphrase is required; use --master-key-passphrase-file or --master-key-passphrase-fd in non-interactive mode"
        ));
    }

    let state_exists = mantissa::store::path::default_db_path()
        .map(|path| path.exists())
        .unwrap_or(false);
    let passphrase = read_secret_line("Master key passphrase: ")
        .map_err(|error| anyhow!("failed to read master key passphrase: {error}"))?;
    if !state_exists {
        let mut confirm = read_secret_line("Confirm master key passphrase: ")
            .map_err(|error| anyhow!("failed to confirm master key passphrase: {error}"))?;
        if passphrase != confirm {
            confirm.zeroize();
            return Err(anyhow!("master key passphrases did not match"));
        }
        confirm.zeroize();
    }
    Ok(passphrase.into_bytes())
}

/// Reads one secret line from stdin without echo through the terminal helper crate.
fn read_secret_line(prompt: &str) -> Result<String> {
    rpassword::prompt_password(prompt).map_err(|error| anyhow!("{error}"))
}

/// Reads passphrase bytes from a file after validating regular file permissions.
fn read_passphrase_file(path: &Path) -> Result<Vec<u8>> {
    let mut file = std::fs::File::open(path).map_err(|error| {
        anyhow!(
            "failed to open master key passphrase file {}: {error}",
            path.display()
        )
    })?;
    validate_passphrase_file_permissions(path, &file)?;

    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|error| {
        anyhow!(
            "failed to read master key passphrase file {}: {error}",
            path.display()
        )
    })?;
    Ok(bytes)
}

/// Rejects regular passphrase files readable by group or other users on Unix hosts.
#[cfg(unix)]
fn validate_passphrase_file_permissions(path: &Path, file: &std::fs::File) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let metadata = file.metadata().map_err(|error| {
        anyhow!(
            "failed to inspect master key passphrase file {}: {error}",
            path.display()
        )
    })?;
    if metadata.file_type().is_file() && metadata.permissions().mode() & 0o044 != 0 {
        return Err(anyhow!(
            "master key passphrase file {} must not be readable by group or other users",
            path.display()
        ));
    }
    Ok(())
}

/// Accepts passphrase file permissions on platforms without Unix mode bits.
#[cfg(not(unix))]
fn validate_passphrase_file_permissions(_path: &Path, _file: &std::fs::File) -> Result<()> {
    Ok(())
}

/// Reads passphrase bytes from an inherited file descriptor on Unix hosts.
#[cfg(unix)]
fn read_passphrase_fd(fd: i32) -> Result<Vec<u8>> {
    use std::os::unix::io::FromRawFd;

    if fd < 0 {
        return Err(anyhow!("--master-key-passphrase-fd must be non-negative"));
    }
    let duplicated = unsafe { libc::dup(fd) };
    if duplicated < 0 {
        return Err(anyhow!(
            "failed to duplicate master key passphrase fd {fd}: {}",
            std::io::Error::last_os_error()
        ));
    }

    let mut file = unsafe { std::fs::File::from_raw_fd(duplicated) };
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|error| anyhow!("failed to read master key passphrase fd {fd}: {error}"))?;
    Ok(bytes)
}

/// Rejects file descriptor passphrase sources on unsupported platforms.
#[cfg(not(unix))]
fn read_passphrase_fd(_fd: i32) -> Result<Vec<u8>> {
    Err(anyhow!(
        "--master-key-passphrase-fd is only supported on Unix hosts"
    ))
}

/// Removes line terminators commonly left by files, pipes, and secret managers.
fn strip_trailing_newlines(mut bytes: Vec<u8>) -> Vec<u8> {
    while matches!(bytes.last(), Some(b'\n' | b'\r')) {
        bytes.pop();
    }
    bytes
}
