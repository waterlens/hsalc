mod config;
mod managed;
pub(crate) mod network;
mod policy;
mod profile;
mod runtime;
mod shell;
mod streams;

use anyhow::Result;

use crate::{
    cli::{
        AutostartCommand, Command, ConfigCommand, CoreCommand, NetworkCommand, ProfileCommand,
        ServiceCommand, SetupCommand, SystemProxyCommand, UpdateCommand,
    },
    client::ApiClient,
    managed::{
        operation::OperationLock, paths::AppPaths, runtime as managed_runtime,
        service as managed_service,
    },
    output::Output,
};

pub async fn run(
    client: &ApiClient,
    output: &Output,
    paths: &AppPaths,
    command: Command,
) -> Result<()> {
    let managed_sensitive = is_managed_self_operation(&command)
        || matches!(
            &command,
            Command::Config(args) if matches!(&args.command, ConfigCommand::Reload(_))
        )
        || matches!(
            &command,
            Command::Network(args) if matches!(
                &args.command,
                NetworkCommand::Tun(tun) if !matches!(
                    &tun.command,
                    crate::cli::TunCommand::Status | crate::cli::TunCommand::Prepare
                )
            )
        );
    let targets_managed = if managed_sensitive {
        targets_managed_controller(client, paths).await?
    } else {
        false
    };
    if targets_managed && is_managed_self_operation(&command) {
        anyhow::bail!(
            "controller self-management is disabled for a managed core; use the corresponding `hsalc core` command"
        );
    }
    if requires_current_user_context(&command, targets_managed) {
        managed_service::ensure_current_user_context()?;
    }
    let _operation = requires_lifecycle_lock(&command, targets_managed)
        .then(|| OperationLock::acquire(paths))
        .transpose()?;
    match command {
        Command::PrivilegedRun { .. } | Command::PrivilegedStop { .. } => {
            anyhow::bail!("privileged command escaped early dispatch")
        }
        Command::Setup(args) => managed::setup(client, output, paths, args).await,
        Command::Core(args) => managed::core(client, output, paths, args).await,
        Command::Service(args) => managed::service(output, paths, args).await,
        Command::Autostart(args) => managed::autostart(output, paths, args).await,
        Command::Network(args) => network::network(client, output, paths, args).await,
        Command::Completions(args) => {
            shell::completions(args);
            Ok(())
        }
        Command::Status => runtime::status(client, output).await,
        Command::Version => runtime::version(client, output).await,
        Command::Proxy(args) => policy::proxy(client, output, args).await,
        Command::Group(args) => policy::group(client, output, args).await,
        Command::Provider(args) => policy::provider(client, output, args).await,
        Command::Rule(args) => policy::rule(client, output, args).await,
        Command::Connection(args) => streams::connection(client, output, args).await,
        Command::Logs(args) => streams::logs(client, output, args).await,
        Command::Traffic(args) => streams::traffic(client, output, args).await,
        Command::Memory(args) => streams::memory(client, output, args).await,
        Command::Config(args) => config::config(client, output, args).await,
        Command::Profile(mut args) => {
            if args.data_dir.is_none() {
                args.data_dir = Some(paths.home().to_owned());
            }
            profile::profile(client, output, args).await
        }
        Command::Dns(args) => runtime::dns(client, output, args).await,
        Command::Cache(args) => runtime::cache(client, output, args).await,
        Command::Restart(args) => runtime::restart(client, output, args).await,
        Command::Update(args) => runtime::update(client, output, args).await,
        Command::Storage(args) => runtime::storage(client, output, args).await,
        Command::Debug(args) => runtime::debug(client, output, args).await,
        Command::Api(args) => runtime::api(client, output, args).await,
    }
}

fn requires_current_user_context(command: &Command, targets_managed: bool) -> bool {
    matches!(command, Command::Setup(_))
        || matches!(
            command,
            Command::Service(args) if !matches!(&args.command, ServiceCommand::Status)
        )
        || matches!(
            command,
            Command::Autostart(args) if !matches!(&args.command, AutostartCommand::Status)
        )
        || matches!(
            command,
            Command::Network(args) if match &args.command {
                NetworkCommand::SystemProxy(system) => {
                    !matches!(&system.command, SystemProxyCommand::Status)
                }
                NetworkCommand::Tun(tun) => {
                    matches!(&tun.command, crate::cli::TunCommand::Prepare)
                        || targets_managed
                            && !matches!(&tun.command, crate::cli::TunCommand::Status)
                }
                NetworkCommand::ProxyEnv(_) => false,
            }
        )
}

async fn targets_managed_controller(client: &ApiClient, paths: &AppPaths) -> Result<bool> {
    if !paths.core_metadata().exists() {
        return Ok(false);
    }
    let settings = managed_runtime::read_settings(paths).await?;
    Ok(client.matches_managed(&format!("http://{}", settings.controller_listen), paths))
}

fn is_managed_self_operation(command: &Command) -> bool {
    matches!(command, Command::Restart(_))
        || matches!(
            command,
            Command::Update(args) if matches!(&args.command, UpdateCommand::Core { .. })
        )
}

fn requires_lifecycle_lock(command: &Command, targets_managed: bool) -> bool {
    match command {
        Command::Setup(args) => !matches!(&args.command, Some(SetupCommand::Deinit(_))),
        Command::Core(args) => match &args.command {
            CoreCommand::Start(start) => !start.foreground,
            CoreCommand::Install(_)
            | CoreCommand::Update(_)
            | CoreCommand::Remove { .. }
            | CoreCommand::Stop(_)
            | CoreCommand::Restart(_)
            | CoreCommand::Doctor => true,
            _ => false,
        },
        Command::Service(args) => !matches!(&args.command, ServiceCommand::Status),
        Command::Profile(args) => matches!(
            &args.command,
            ProfileCommand::Add { .. }
                | ProfileCommand::Activate { .. }
                | ProfileCommand::Update { .. }
                | ProfileCommand::UpdateAll { .. }
                | ProfileCommand::Remove { .. }
        ),
        Command::Config(args) => {
            targets_managed && matches!(&args.command, ConfigCommand::Reload(_))
        }
        Command::Network(args) => match &args.command {
            NetworkCommand::SystemProxy(system) => {
                !matches!(&system.command, SystemProxyCommand::Status)
            }
            NetworkCommand::Tun(tun) => {
                matches!(&tun.command, crate::cli::TunCommand::Prepare)
                    || targets_managed && !matches!(&tun.command, crate::cli::TunCommand::Status)
            }
            NetworkCommand::ProxyEnv(_) => false,
        },
        _ => false,
    }
}
