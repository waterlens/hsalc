use std::{
    io::{self, IsTerminal, Write},
    path::Path,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use futures_util::StreamExt;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use super::{network, profile};
use crate::{
    cli::{
        AutostartArgs, AutostartCommand, CoreArgs, CoreChannel, CoreCommand, CoreInstallArgs,
        CoreLogsArgs, CoreStartArgs, CoreStopArgs, DeinitArgs, ProfileArgs, ProfileCommand,
        ServiceArgs, ServiceCommand, SetupArgs, SetupCommand,
    },
    client::ApiClient,
    failure,
    managed::{
        core::{CoreRelease, CoreStore, InstallResult, InstalledCore},
        operation::OperationLock,
        paths::{AppPaths, atomic_write, remove_file_if_exists},
        process, runtime as managed_runtime, service as managed_service, tun as managed_tun,
    },
    output::{Output, ResourceKind},
};

pub async fn setup(
    client: &ApiClient,
    output: &Output,
    paths: &AppPaths,
    mut args: SetupArgs,
) -> Result<()> {
    if let Some(SetupCommand::Deinit(deinit_args)) = args.command.take() {
        return deinit(output, paths, deinit_args).await;
    }

    output
        .track(
            "Preparing managed state",
            "hsalc setup",
            managed_runtime::ensure_initialized(paths),
        )
        .await?;
    let was_running = process::is_running(paths)?;
    let previous = CoreStore::new(paths.home().to_owned())?.current().await?;
    let tun_enabled = managed_runtime::read_settings(paths)
        .await?
        .tun
        .is_some_and(|tun| tun.enabled);
    let installed = output
        .track(
            "Installing and verifying Mihomo",
            "hsalc core install",
            install_core(paths, &args.core),
        )
        .await?;
    let selection_changed = selected_path(previous.as_ref()) != Some(installed.core.path.as_path());

    let setup_result = async {
        if tun_enabled {
            output
                .track_interactive(
                    "Preparing the selected core for TUN operation",
                    "hsalc network tun prepare",
                    managed_tun::prepare(paths),
                )
                .await?;
        }
        configure_setup(client, output, paths, &mut args, &installed).await
    }
    .await;
    let service_state = match setup_result {
        Ok(state) => state,
        Err(error) => {
            if selection_changed
                && let Err(rollback_error) =
                    rollback_selection_with_tun(paths, previous.as_ref(), tun_enabled).await
            {
                return Err(failure::aggregate(
                    "setup did not finish, and the previous core selection could not be restored; managed files were left in place for inspection",
                    error,
                    [("restoring the previous core selection", rollback_error)],
                ));
            }
            if was_running
                && let Err(restart_error) = restart_running(paths, Duration::from_secs(15)).await
            {
                return Err(failure::aggregate(
                    "setup did not finish; the previous core selection is intact, but it could not be restarted. Run `hsalc service status` and `hsalc core doctor`",
                    error,
                    [("restarting the previous core selection", restart_error)],
                ));
            }
            return Err(error);
        }
    };

    if args.system_proxy {
        output
            .track(
                "Enabling the operating-system proxy",
                "hsalc network system-proxy enable",
                network::enable_system_proxy_after_setup(paths),
            )
            .await?;
    }

    output.success(
        "setup",
        Some(&json!({
            "home": paths.home(),
            "core": installed.core,
            "installStatus": installed.status,
            "service": service_state,
            "running": process::is_running(paths)?,
            "systemProxy": args.system_proxy,
        })),
    )
}

async fn configure_setup(
    client: &ApiClient,
    output: &Output,
    paths: &AppPaths,
    args: &mut SetupArgs,
    installed: &InstallResult,
) -> Result<managed_service::ServiceState> {
    if let Some(source) = args.source.take() {
        let quiet = Output::new(output.format, true).with_color(output.color);
        output
            .track(
                "Importing and activating the profile",
                "hsalc profile add … --activate",
                profile::profile(
                    client,
                    &quiet,
                    ProfileArgs {
                        data_dir: Some(paths.home().to_owned()),
                        command: ProfileCommand::Add {
                            source,
                            name: args.name.take(),
                            force: args.core.force,
                            activate: true,
                            allow_invalid_cert: args.allow_invalid_cert,
                        },
                    },
                ),
            )
            .await?;
    }
    output
        .track(
            "Validating the managed configuration",
            "hsalc core doctor",
            prepare_validate_commit(paths, &installed.core),
        )
        .await?;

    let executable = std::env::current_exe().context("failed to locate the hsalc executable")?;
    if args.no_autostart {
        configure_without_autostart(output, paths, args.no_start).await
    } else {
        configure_with_autostart(output, paths, &executable, args.no_start).await
    }
}

async fn configure_without_autostart(
    output: &Output,
    paths: &AppPaths,
    no_start: bool,
) -> Result<managed_service::ServiceState> {
    if managed_service::is_installed_async(paths).await? {
        output
            .track(
                "Disabling automatic startup",
                "hsalc autostart disable",
                managed_service::set_autostart(paths, false),
            )
            .await?;
    }
    if !no_start {
        if managed_service::is_installed_async(paths).await? {
            output
                .track(
                    "Restarting the background service",
                    "hsalc service restart",
                    async {
                        let operation = managed_service::restart(paths).await;
                        complete_service_start(paths, Duration::from_secs(15), operation, false)
                            .await
                    },
                )
                .await?;
        } else {
            output
                .track(
                    "Starting the managed supervisor",
                    "hsalc core start",
                    restart_detached(paths, Duration::from_secs(15)),
                )
                .await?;
        }
    }
    managed_service::state_async(paths).await
}

async fn configure_with_autostart(
    output: &Output,
    paths: &AppPaths,
    executable: &Path,
    no_start: bool,
) -> Result<managed_service::ServiceState> {
    let installation = output
        .track(
            "Installing the background service",
            "hsalc service install",
            install_service(paths, executable, !no_start, true),
        )
        .await?;
    if !no_start {
        output
            .track(
                "Waiting for Mihomo to become healthy",
                "hsalc service start",
                complete_installed_service_start(paths, Duration::from_secs(15), &installation),
            )
            .await?;
    }
    managed_service::state_async(paths).await
}

async fn deinit(output: &Output, paths: &AppPaths, args: DeinitArgs) -> Result<()> {
    let home_exists = paths.managed_home_exists()?;
    let service = managed_service::state_async(paths).await?;
    let supervisor_running = process::is_running(paths)?;
    let supervisor_state_valid = process::status(paths).is_ok();

    if !args.yes {
        if output.format != crate::output::OutputFormat::Table || !io::stdin().is_terminal() {
            bail!(
                "complete removal requires confirmation; inspect with `hsalc setup deinit`, then rerun with `hsalc setup deinit --yes`"
            );
        }
        output.print(
            ResourceKind::Generic,
            &json!({
                "removal": {
                    "managedHome": paths.home(),
                    "homePresent": home_exists,
                    "serviceInstalled": service.installed,
                    "automaticStart": service.automatic_start,
                    "supervisorRunning": supervisor_running,
                    "supervisorStateValid": supervisor_state_valid,
                },
                "warning": "This removes managed profiles, configuration, downloaded cores, logs, locks, and service definitions.",
            }),
        )?;
        if !confirm_removal()? {
            return output.success("setup.deinit.cancelled", Some(&json!({"removed": false})));
        }
    }

    let operation = if home_exists {
        Some(OperationLock::acquire(paths)?)
    } else {
        None
    };
    let recovered_state = !supervisor_state_valid && !supervisor_running;
    if recovered_state {
        remove_file_if_exists(&paths.state()).await?;
        remove_file_if_exists(&paths.stop_request()).await?;
    }
    let stop_process = supervisor_running || (supervisor_state_valid && paths.state().exists());
    output
        .track(
            "Restoring operating-system proxy settings",
            "hsalc network system-proxy disable",
            network::restore_system_proxy_for_deinit(paths),
        )
        .await?;
    output
        .track(
            "Stopping managed processes and removing the service",
            "hsalc service uninstall",
            uninstall_service_for_deinit(paths, Duration::from_secs(15), stop_process),
        )
        .await?;
    output
        .track(
            "Removing privileged TUN preparation",
            "hsalc setup deinit",
            managed_tun::cleanup(paths),
        )
        .await?;
    drop(operation);

    let removed_home = output
        .track(
            "Removing managed files",
            "hsalc setup deinit",
            paths.remove_managed_home(),
        )
        .await?;
    output.success(
        "setup.deinit",
        Some(&json!({
            "home": paths.home(),
            "homeRemoved": removed_home,
            "recoveredStaleState": recovered_state,
            "serviceRemoved": true,
            "running": false,
        })),
    )
}

fn confirm_removal() -> Result<bool> {
    let mut stderr = io::stderr().lock();
    write!(stderr, "\nRemove everything listed above? [y/N] ")?;
    stderr.flush()?;
    let mut answer = String::new();
    io::stdin()
        .read_line(&mut answer)
        .context("failed to read confirmation")?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

pub async fn core(
    _client: &ApiClient,
    output: &Output,
    paths: &AppPaths,
    args: CoreArgs,
) -> Result<()> {
    match args.command {
        CoreCommand::Info => print_info(output, paths).await,
        CoreCommand::Install(install) => {
            install_selected_core(output, paths, &install, "hsalc core install").await
        }
        CoreCommand::Update(install) => {
            install_selected_core(output, paths, &install, "hsalc core update").await
        }
        CoreCommand::Verify => {
            let store = CoreStore::new(paths.home().to_owned())?;
            let verified = store
                .verify_current()
                .await?
                .context("no managed core is installed; run `hsalc core install`")?;
            output.print(ResourceKind::Generic, &serde_json::to_value(verified)?)
        }
        CoreCommand::Version => {
            let current = current_core(paths).await?;
            output.print(ResourceKind::Generic, &serde_json::to_value(current)?)
        }
        CoreCommand::Path => {
            let current = current_core(paths).await?;
            output.print(
                ResourceKind::Generic,
                &Value::String(current.path.display().to_string()),
            )
        }
        CoreCommand::Remove { all } => remove_all(output, paths, all).await,
        CoreCommand::Start(start) => start_core(output, paths, start).await,
        CoreCommand::Run => {
            let current = current_core(paths).await?;
            process::run_supervisor(paths, &current.path).await
        }
        CoreCommand::Stop(stop) => stop_core(output, paths, stop).await,
        CoreCommand::Restart(stop) => restart_core(output, paths, stop).await,
        CoreCommand::Logs(logs) => print_logs(paths, logs).await,
        CoreCommand::Doctor => doctor(output, paths).await,
    }
}

async fn install_selected_core(
    output: &Output,
    paths: &AppPaths,
    install: &CoreInstallArgs,
    command: &str,
) -> Result<()> {
    let was_running = process::is_running(paths)?;
    let previous = CoreStore::new(paths.home().to_owned())?.current().await?;
    let settings = managed_runtime::read_settings(paths).await?;
    let result = output
        .track(
            "Installing and verifying Mihomo",
            command,
            install_core(paths, install),
        )
        .await?;
    let selection_changed = selected_path(previous.as_ref()) != Some(result.core.path.as_path());
    if settings.tun.as_ref().is_some_and(|tun| tun.enabled)
        && let Err(error) = output
            .track_interactive(
                "Preparing the updated core for TUN operation",
                "hsalc network tun prepare",
                managed_tun::prepare(paths),
            )
            .await
    {
        if selection_changed
            && let Err(rollback_error) = rollback_selection_with_tun(
                paths,
                previous.as_ref(),
                settings.tun.as_ref().is_some_and(|tun| tun.enabled),
            )
            .await
        {
            return Err(failure::aggregate(
                "the updated core could not be prepared for TUN operation, and the previous selection could not be restored",
                error,
                [("restoring the previous core selection", rollback_error)],
            ));
        }
        return Err(error.context(
            "the updated core could not be prepared for TUN operation; the previous selection was restored",
        ));
    }
    if was_running
        && selection_changed
        && let Err(error) = restart_running(paths, Duration::from_secs(15)).await
    {
        if let Err(rollback_error) = rollback_selection_with_tun(
            paths,
            previous.as_ref(),
            settings.tun.as_ref().is_some_and(|tun| tun.enabled),
        )
        .await
        {
            return Err(failure::aggregate(
                "new core restart failed, and restoring the previous selection also failed",
                error,
                [("restoring the previous core selection", rollback_error)],
            ));
        }
        if let Err(restore_error) = restart_running(paths, Duration::from_secs(15)).await {
            return Err(failure::aggregate(
                "new core restart failed; the previous selection was restored, but restarting it also failed",
                error,
                [("restarting the previous core selection", restore_error)],
            ));
        }
        return Err(error.context(
            "new core was selected but restart failed; the previous selection was restored",
        ));
    }
    let action = if command.ends_with("update") {
        "core.update"
    } else {
        "core.install"
    };
    output.success(action, Some(&serde_json::to_value(result)?))
}

pub async fn service(output: &Output, paths: &AppPaths, args: ServiceArgs) -> Result<()> {
    match args.command {
        ServiceCommand::Install { no_start } => {
            preflight_current(paths).await?;
            let executable =
                std::env::current_exe().context("failed to locate the hsalc executable")?;
            let installation = output
                .track(
                    "Installing the background service",
                    "hsalc service install",
                    install_service(paths, &executable, !no_start, false),
                )
                .await?;
            if !no_start {
                output
                    .track(
                        "Waiting for Mihomo to become healthy",
                        "hsalc service start",
                        complete_installed_service_start(
                            paths,
                            Duration::from_secs(15),
                            &installation,
                        ),
                    )
                    .await?;
            }
            let state = managed_service::state_async(paths).await?;
            output.success("service.install", Some(&serde_json::to_value(state)?))
        }
        ServiceCommand::Uninstall => {
            let state = output
                .track(
                    "Stopping and removing the background service",
                    "hsalc service uninstall",
                    uninstall_service_and_stop(paths, Duration::from_secs(15)),
                )
                .await?;
            output.success("service.uninstall", Some(&serde_json::to_value(state)?))
        }
        ServiceCommand::Start => {
            preflight_current(paths).await?;
            output
                .track(
                    "Starting the background service",
                    "hsalc service start",
                    async {
                        let operation = managed_service::start(paths).await;
                        complete_service_start(paths, Duration::from_secs(15), operation, false)
                            .await
                    },
                )
                .await?;
            output.success("service.start", Some(&json!({"running": true})))
        }
        ServiceCommand::Stop => {
            output
                .track(
                    "Stopping the background service",
                    "hsalc service stop",
                    stop_service_and_supervisor(paths, Duration::from_secs(15)),
                )
                .await?;
            output.success("service.stop", Some(&json!({"running": false})))
        }
        ServiceCommand::Restart => {
            preflight_current(paths).await?;
            output
                .track(
                    "Restarting the background service",
                    "hsalc service restart",
                    async {
                        let operation = managed_service::restart(paths).await;
                        complete_service_start(paths, Duration::from_secs(15), operation, false)
                            .await
                    },
                )
                .await?;
            output.success("service.restart", Some(&json!({"running": true})))
        }
        ServiceCommand::Status => print_service_status(output, paths).await,
    }
}

pub async fn autostart(output: &Output, paths: &AppPaths, args: AutostartArgs) -> Result<()> {
    match args.command {
        AutostartCommand::Enable => {
            require_service_for_autostart(paths, "enabled").await?;
            let _operation = OperationLock::acquire(paths)?;
            let state = output
                .track(
                    "Enabling automatic startup",
                    "hsalc autostart enable",
                    managed_service::set_autostart(paths, true),
                )
                .await?;
            output.success("autostart.enable", Some(&serde_json::to_value(state)?))
        }
        AutostartCommand::Disable => {
            require_service_for_autostart(paths, "disabled").await?;
            let _operation = OperationLock::acquire(paths)?;
            let state = output
                .track(
                    "Disabling automatic startup",
                    "hsalc autostart disable",
                    managed_service::set_autostart(paths, false),
                )
                .await?;
            output.success("autostart.disable", Some(&serde_json::to_value(state)?))
        }
        AutostartCommand::Status => print_service_status(output, paths).await,
    }
}

async fn require_service_for_autostart(paths: &AppPaths, action: &str) -> Result<()> {
    if !managed_service::is_installed_async(paths).await? {
        bail!(
            "automatic startup cannot be {action} until the service is installed; run `hsalc service install` first"
        );
    }
    Ok(())
}

async fn install_core(paths: &AppPaths, args: &CoreInstallArgs) -> Result<InstallResult> {
    paths.ensure()?;
    let store = CoreStore::new(paths.home().to_owned())?;
    if let Some(source) = &args.from {
        return store.import_binary(source, args.force).await;
    }
    let release = if let Some(version) = &args.version {
        if !matches!(args.channel, CoreChannel::Stable) {
            bail!("--core-version can only be used with the stable channel");
        }
        CoreRelease::StableTag(version.clone())
    } else {
        match args.channel {
            CoreChannel::Stable => CoreRelease::StableLatest,
            CoreChannel::Alpha => CoreRelease::Alpha,
        }
    };
    store.install(release, args.force).await
}

async fn current_core(paths: &AppPaths) -> Result<InstalledCore> {
    CoreStore::new(paths.home().to_owned())?
        .verify_current()
        .await?
        .context("no managed core is installed; run `hsalc core install`")
}

async fn preflight_current(paths: &AppPaths) -> Result<InstalledCore> {
    let current = current_core(paths).await?;
    prepare_validate_commit(paths, &current).await?;
    Ok(current)
}

async fn validate_current_configuration(paths: &AppPaths, current: &InstalledCore) -> Result<()> {
    prepare_validate_commit(paths, current).await.map(|_| ())
}

async fn prepare_validate_commit(
    paths: &AppPaths,
    current: &InstalledCore,
) -> Result<managed_runtime::MaterializedConfig> {
    let _snapshot = managed_runtime::lock_profile_snapshot(paths).await?;
    let prepared = managed_runtime::prepare(paths).await?;
    let check = paths.home().join(format!(
        ".runtime-check-managed-{}.yaml",
        std::process::id()
    ));
    atomic_write(&check, &prepared.bytes, false).await?;
    let validation = process::validate_config(&current.path, paths, &check).await;
    let cleanup = remove_file_if_exists(&check).await;
    match (validation, cleanup) {
        (Err(error), Ok(())) | (Ok(()), Err(error)) => return Err(error),
        (Err(error), Err(cleanup_error)) => {
            return Err(failure::aggregate(
                "configuration validation failed, and its temporary file could not be removed",
                error,
                [("removing the validation file", cleanup_error)],
            ));
        }
        (Ok(()), Ok(())) => {}
    }
    managed_runtime::commit(&prepared).await?;
    managed_runtime::cleanup_snapshots(paths, &prepared.destination).await?;
    Ok(prepared)
}

async fn rollback_selection(paths: &AppPaths, previous: Option<&InstalledCore>) -> Result<()> {
    let Some(previous) = previous else {
        return Ok(());
    };
    let install_id = install_id(previous);
    CoreStore::new(paths.home().to_owned())?
        .select(&install_id)
        .await?;
    Ok(())
}

async fn rollback_selection_with_tun(
    paths: &AppPaths,
    previous: Option<&InstalledCore>,
    tun_enabled: bool,
) -> Result<()> {
    rollback_selection(paths, previous).await?;
    if tun_enabled && previous.is_some() {
        managed_tun::prepare(paths).await?;
    }
    Ok(())
}

fn install_id(core: &InstalledCore) -> String {
    core.metadata.install_id.clone()
}

fn selected_path(core: Option<&InstalledCore>) -> Option<&Path> {
    core.map(|core| core.path.as_path())
}

async fn start_core(output: &Output, paths: &AppPaths, args: CoreStartArgs) -> Result<()> {
    let current = current_core(paths).await?;
    if args.foreground {
        return process::run_supervisor(paths, &current.path).await;
    }
    if process::is_running(paths)? {
        wait_until_started(paths, Duration::from_secs(args.wait)).await?;
        network::resume_system_proxy(paths)
            .await
            .context("Mihomo is healthy, but the system proxy could not be reapplied")?;
        return output.success(
            "core.start",
            Some(&json!({"running": true, "unchanged": true})),
        );
    }
    validate_current_configuration(paths, &current).await?;
    if managed_service::is_installed_async(paths).await? {
        output
            .track(
                "Starting the background service",
                "hsalc service start",
                async {
                    let operation = managed_service::start(paths).await;
                    complete_service_start(paths, Duration::from_secs(args.wait), operation, false)
                        .await
                },
            )
            .await?;
    } else {
        output
            .track(
                "Starting the managed supervisor",
                "hsalc core start",
                start_detached(paths, Duration::from_secs(args.wait)),
            )
            .await?;
    }
    output.success("core.start", Some(&json!({"running": true})))
}

async fn stop_core(output: &Output, paths: &AppPaths, args: CoreStopArgs) -> Result<()> {
    output
        .track(
            "Stopping managed Mihomo",
            "hsalc core stop",
            stop_service_and_supervisor(paths, Duration::from_secs(args.timeout)),
        )
        .await?;
    output.success("core.stop", Some(&json!({"running": false})))
}

async fn restart_core(output: &Output, paths: &AppPaths, args: CoreStopArgs) -> Result<()> {
    output
        .track(
            "Restarting managed Mihomo",
            "hsalc core restart",
            restart_running(paths, Duration::from_secs(args.timeout)),
        )
        .await?;
    output.success("core.restart", Some(&json!({"running": true})))
}

async fn restart_running(paths: &AppPaths, timeout: Duration) -> Result<()> {
    preflight_current(paths).await?;
    if managed_service::is_installed_async(paths).await? {
        let operation = managed_service::restart(paths).await;
        complete_service_start(paths, timeout, operation, false).await
    } else {
        restart_detached(paths, timeout).await
    }
}

pub(super) async fn restart_after_tun_prepare(paths: &AppPaths) -> Result<()> {
    restart_running(paths, Duration::from_secs(15)).await
}

struct ServiceInstallation {
    newly_installed: bool,
}

async fn install_service(
    paths: &AppPaths,
    executable: &Path,
    start_now: bool,
    automatic_start: bool,
) -> Result<ServiceInstallation> {
    let newly_installed = !managed_service::is_installed_async(paths).await?;
    match managed_service::install(paths, executable, start_now, automatic_start).await {
        Ok(_) => Ok(ServiceInstallation { newly_installed }),
        Err(error) => {
            let cleanup = if newly_installed {
                uninstall_service_and_stop(paths, Duration::from_secs(15))
                    .await
                    .map(|_| ())
            } else if start_now {
                stop_service_and_supervisor(paths, Duration::from_secs(15)).await
            } else {
                Ok(())
            };
            Err(with_cleanup(
                error,
                cleanup,
                "failed to clean up the incomplete service installation",
            ))
        }
    }
}

async fn complete_installed_service_start(
    paths: &AppPaths,
    timeout: Duration,
    installation: &ServiceInstallation,
) -> Result<()> {
    match wait_until_started(paths, timeout).await {
        Ok(()) => network::resume_system_proxy(paths)
            .await
            .context("Mihomo is healthy, but the system proxy could not be reapplied"),
        Err(error) => {
            let cleanup = if installation.newly_installed {
                uninstall_service_and_stop(paths, timeout).await.map(|_| ())
            } else {
                stop_service_and_supervisor(paths, timeout).await
            };
            Err(with_cleanup(
                error,
                cleanup,
                "failed to clean up after the service did not become healthy",
            ))
        }
    }
}

async fn complete_service_start(
    paths: &AppPaths,
    timeout: Duration,
    operation: Result<()>,
    remove_on_failure: bool,
) -> Result<()> {
    if let Err(error) = operation {
        let cleanup = cleanup_service_start(paths, timeout, remove_on_failure).await;
        return Err(with_cleanup(
            error,
            cleanup,
            "failed to clean up after the service start failed",
        ));
    }
    if let Err(error) = wait_until_started(paths, timeout).await {
        let cleanup = cleanup_service_start(paths, timeout, remove_on_failure).await;
        return Err(with_cleanup(
            error,
            cleanup,
            "failed to clean up after the service did not become healthy",
        ));
    }
    network::resume_system_proxy(paths)
        .await
        .context("Mihomo is healthy, but the system proxy could not be reapplied")
}

async fn cleanup_service_start(paths: &AppPaths, timeout: Duration, remove: bool) -> Result<()> {
    if remove {
        uninstall_service_and_stop(paths, timeout).await.map(|_| ())
    } else {
        stop_service_and_supervisor(paths, timeout).await
    }
}

async fn start_detached(paths: &AppPaths, timeout: Duration) -> Result<()> {
    if let Err(error) = process::spawn_detached(paths) {
        let cleanup = process::request_stop(paths, timeout).await;
        return Err(with_cleanup(
            error,
            cleanup,
            "failed to clean up after the detached start failed",
        ));
    }
    if let Err(error) = wait_until_started(paths, timeout).await {
        let cleanup = process::request_stop(paths, timeout).await;
        return Err(with_cleanup(
            error,
            cleanup,
            "failed to stop the unhealthy detached supervisor",
        ));
    }
    network::resume_system_proxy(paths)
        .await
        .context("Mihomo is healthy, but the system proxy could not be reapplied")
}

async fn restart_detached(paths: &AppPaths, timeout: Duration) -> Result<()> {
    process::request_stop(paths, timeout).await?;
    start_detached(paths, timeout).await
}

async fn stop_service_and_supervisor(paths: &AppPaths, timeout: Duration) -> Result<()> {
    network::suspend_system_proxy(paths)
        .await
        .context("refusing to stop Mihomo while its managed system proxy cannot be restored")?;
    let (manager, supervisor) = tokio::join!(
        managed_service::stop(paths),
        process::request_stop(paths, timeout)
    );
    merge_manager_and_supervisor(manager, supervisor, "service stop")
}

async fn uninstall_service_and_stop(
    paths: &AppPaths,
    timeout: Duration,
) -> Result<managed_service::ServiceState> {
    network::suspend_system_proxy(paths)
        .await
        .context("refusing to remove the service while its system proxy cannot be restored")?;
    let (manager, supervisor) = tokio::join!(
        managed_service::uninstall(paths),
        process::request_stop(paths, timeout)
    );
    merge_manager_and_supervisor(manager, supervisor, "service uninstall")
}

async fn uninstall_service_for_deinit(
    paths: &AppPaths,
    timeout: Duration,
    stop_process: bool,
) -> Result<managed_service::ServiceState> {
    let supervisor = async {
        if stop_process {
            process::request_stop(paths, timeout).await
        } else {
            Ok(())
        }
    };
    let (manager, supervisor) = tokio::join!(managed_service::uninstall(paths), supervisor);
    merge_manager_and_supervisor(manager, supervisor, "service uninstall")
}

fn merge_manager_and_supervisor<T>(
    manager: Result<T>,
    supervisor: Result<()>,
    action: &str,
) -> Result<T> {
    match (manager, supervisor) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(error)) => Err(error.context(format!(
            "{action} completed, but the managed supervisor could not be stopped"
        ))),
        (Err(error), Err(supervisor_error)) => Err(failure::aggregate(
            format!(
                "{action} failed and the managed supervisor could not be stopped. Run `hsalc service status` before retrying"
            ),
            error,
            [("stopping the managed supervisor", supervisor_error)],
        )),
    }
}

fn with_cleanup(error: anyhow::Error, cleanup: Result<()>, context: &str) -> anyhow::Error {
    match cleanup {
        Ok(()) => error,
        Err(cleanup_error) => failure::aggregate(
            format!("{context}; managed files were left in place for inspection"),
            error,
            [("cleaning up the failed operation", cleanup_error)],
        ),
    }
}

async fn wait_until_started(paths: &AppPaths, timeout: Duration) -> Result<()> {
    let started = tokio::time::Instant::now();
    let expected = expected_core_version(&current_core(paths).await?);
    let settings = managed_runtime::read_settings(paths).await?;
    let secret = managed_runtime::read_secret(paths).await?;
    let endpoint = format!("http://{}/version", settings.controller_listen);
    let health = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(1))
        .timeout(Duration::from_secs(1))
        .user_agent(concat!("hsalc/", env!("CARGO_PKG_VERSION")));
    #[cfg(unix)]
    let health = health.unix_socket(paths.controller_socket());
    let health = health
        .build()
        .context("failed to create managed health client")?;
    loop {
        let state = process::status(paths)?;
        if state.running
            && state.core_pid.is_some()
            && let Ok(response) = health.get(&endpoint).bearer_auth(&secret).send().await
            && health_matches(response, expected.as_deref()).await
        {
            return Ok(());
        }
        if started.elapsed() >= timeout {
            let detail = state
                .last_error
                .unwrap_or_else(|| "no runtime error was recorded".to_owned());
            bail!("managed Mihomo did not start within {timeout:?}: {detail}");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn expected_core_version(core: &InstalledCore) -> Option<String> {
    core.metadata
        .release_tag
        .as_deref()
        .filter(|tag| *tag != "Prerelease-Alpha")
        .map(ToOwned::to_owned)
        .or_else(|| {
            core.metadata
                .version
                .split_ascii_whitespace()
                .find(|token| token.starts_with('v') || token.starts_with("alpha-"))
                .map(|token| {
                    token
                        .trim_matches(|character: char| {
                            !character.is_ascii_alphanumeric()
                                && !matches!(character, '.' | '-' | '_')
                        })
                        .to_owned()
                })
        })
}

async fn health_matches(response: reqwest::Response, expected: Option<&str>) -> bool {
    const MAX_HEALTH_BYTES: usize = 64 * 1024;
    if !response.status().is_success()
        || response
            .content_length()
            .is_some_and(|length| length > MAX_HEALTH_BYTES as u64)
    {
        return false;
    }
    let mut bytes = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let Ok(chunk) = chunk else {
            return false;
        };
        if bytes.len().saturating_add(chunk.len()) > MAX_HEALTH_BYTES {
            return false;
        }
        bytes.extend_from_slice(&chunk);
    }
    let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
        return false;
    };
    let Some(version) = value.get("version").and_then(Value::as_str) else {
        return false;
    };
    expected.is_none_or(|expected| version_matches(version, expected))
}

fn version_matches(actual: &str, expected: &str) -> bool {
    let expected = version_token(expected);
    !expected.is_empty()
        && actual
            .split_ascii_whitespace()
            .map(version_token)
            .any(|actual| actual.eq_ignore_ascii_case(expected))
}

fn version_token(value: &str) -> &str {
    value.trim_matches(|character: char| {
        !character.is_ascii_alphanumeric() && !matches!(character, '.' | '-' | '_')
    })
}

async fn print_info(output: &Output, paths: &AppPaths) -> Result<()> {
    let core = CoreStore::new(paths.home().to_owned())?.current().await?;
    let service = output
        .track(
            "Inspecting the background service",
            "hsalc service status",
            managed_service::state_async(paths),
        )
        .await?;
    let value = json!({
        "home": paths.home(),
        "core": core,
        "supervisor": process::status(paths)?,
        "service": service,
        "config": {
            "source": selected_config_source(paths).await?,
            "runtime": paths.runtime_config(),
        },
    });
    output.print(ResourceKind::Generic, &value)
}

async fn print_service_status(output: &Output, paths: &AppPaths) -> Result<()> {
    let service = output
        .track(
            "Inspecting the background service",
            "hsalc service status",
            managed_service::state_async(paths),
        )
        .await?;
    output.print(
        ResourceKind::Generic,
        &json!({
            "service": service,
            "supervisor": process::status(paths)?,
        }),
    )
}

async fn selected_config_source(paths: &AppPaths) -> Result<Option<String>> {
    Ok(managed_runtime::selected_source(paths)
        .await?
        .map(|source| source.display().to_string()))
}

async fn remove_all(output: &Output, paths: &AppPaths, all: bool) -> Result<()> {
    if !all {
        bail!("removing managed binaries requires --all");
    }
    let service = managed_service::state_async(paths).await?;
    if (service.definition_present || cfg!(target_os = "windows"))
        && let Some(error) = &service.manager_error
    {
        bail!(
            "could not verify background-service state: {error}; restore service-manager access or run `hsalc service uninstall` before removing managed binaries"
        );
    }
    if service.installed {
        bail!(
            "the background service is installed; run `hsalc service uninstall` before removing managed binaries"
        );
    }
    if process::is_running(paths)? {
        bail!("stop managed Mihomo with `hsalc core stop` before removing its binaries");
    }
    process::request_stop(paths, Duration::from_secs(15)).await?;
    output
        .track(
            "Removing privileged TUN preparation",
            "hsalc core remove --all",
            managed_tun::cleanup(paths),
        )
        .await?;
    let store = CoreStore::new(paths.home().to_owned())?;
    if let Some(current) = store.current().await? {
        let install_id = install_id(&current);
        store.remove_current(&install_id).await?;
    }
    match tokio::fs::remove_dir_all(paths.core_dir()).await {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("failed to remove managed core directory"),
    }
    output.success("core.remove", Some(&json!({"all": true})))
}

async fn doctor(output: &Output, paths: &AppPaths) -> Result<()> {
    let store = CoreStore::new(paths.home().to_owned())?;
    let current = store
        .verify_current()
        .await?
        .context("no managed core is installed; run `hsalc core install`")?;
    let materialized = output
        .track(
            "Validating the managed configuration",
            "hsalc core doctor",
            prepare_validate_commit(paths, &current),
        )
        .await?;
    let service = output
        .track(
            "Inspecting the background service",
            "hsalc service status",
            managed_service::state_async(paths),
        )
        .await?;
    output.print(
        ResourceKind::Generic,
        &json!({
            "ok": true,
            "home": paths.home(),
            "core": current,
            "configuration": {
                "source": materialized.source,
                "runtime": materialized.destination,
                "bytes": materialized.bytes.len(),
                "valid": true,
            },
            "supervisor": process::status(paths)?,
            "service": service,
        }),
    )
}

async fn print_logs(paths: &AppPaths, args: CoreLogsArgs) -> Result<()> {
    let bytes = process::tail_core_log(paths, args.lines).await?;
    let mut stdout = tokio::io::stdout();
    stdout
        .write_all(&bytes)
        .await
        .context("failed to write stdout")?;
    stdout.flush().await.context("failed to flush stdout")?;
    if !args.follow {
        return Ok(());
    }

    let mut offset = tokio::fs::metadata(paths.core_log())
        .await
        .map_or(0, |metadata| metadata.len());
    loop {
        tokio::select! {
            result = tokio::signal::ctrl_c() => {
                result.context("failed to listen for interruption")?;
                break;
            }
            () = tokio::time::sleep(Duration::from_millis(250)) => {
                let length = match tokio::fs::metadata(paths.core_log()).await {
                    Ok(metadata) => metadata.len(),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(error).context("failed to inspect managed log"),
                };
                if length < offset {
                    offset = 0;
                }
                if length == offset {
                    continue;
                }
                let mut file = tokio::fs::File::open(paths.core_log())
                    .await
                    .context("failed to open managed log")?;
                file.seek(std::io::SeekFrom::Start(offset))
                    .await
                    .context("failed to seek managed log")?;
                let mut chunk = vec![0_u8; usize::try_from(length - offset).unwrap_or(1024 * 1024).min(1024 * 1024)];
                let read = file.read(&mut chunk).await.context("failed to read managed log")?;
                stdout.write_all(&chunk[..read]).await.context("failed to write stdout")?;
                stdout.flush().await.context("failed to flush stdout")?;
                offset = offset.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_version_matching_uses_complete_tokens() {
        assert!(version_matches("v1.19.2", "v1.19.2"));
        assert!(version_matches("Mihomo v1.19.2 linux arm64", "v1.19.2"));
        assert!(version_matches("alpha-75eeba4", "alpha-75eeba4"));
        assert!(!version_matches("v1.19.20", "v1.19.2"));
        assert!(!version_matches("alpha-75eeba40", "alpha-75eeba4"));
    }

    #[test]
    fn cleanup_failure_preserves_both_error_chains() {
        let primary = anyhow::anyhow!("primary root").context("primary context");
        let cleanup: Result<()> = Err(anyhow::anyhow!("cleanup root").context("cleanup context"));
        let combined = with_cleanup(primary, cleanup, "cleanup failed");
        let operation = combined
            .downcast_ref::<failure::OperationFailure>()
            .unwrap();
        let primary = combined
            .chain()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        let cleanup = operation.related()[0]
            .error()
            .chain()
            .map(ToString::to_string)
            .collect::<Vec<_>>();

        assert!(primary.iter().any(|message| message == "primary context"));
        assert!(primary.iter().any(|message| message == "primary root"));
        assert!(cleanup.iter().any(|message| message == "cleanup context"));
        assert!(cleanup.iter().any(|message| message == "cleanup root"));
    }
}
