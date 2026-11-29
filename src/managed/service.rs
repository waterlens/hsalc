use std::{
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use serde::Serialize;
use sha2::{Digest, Sha256};
use wait_timeout::ChildExt;

use super::paths::{AppPaths, atomic_write, remove_file_if_exists as remove_if_exists};
use crate::{encoding::lower_hex, failure};

const MANAGER_TIMEOUT: Duration = Duration::from_secs(20);
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
const STOP_SETTLE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_MANAGER_OUTPUT: usize = 64 * 1024;

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceState {
    pub name: String,
    pub installed: bool,
    pub definition: Option<PathBuf>,
    pub definition_present: bool,
    pub registered: Option<bool>,
    pub automatic_start: Option<bool>,
    pub running: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manager_error: Option<String>,
    pub manager: &'static str,
}

pub fn ensure_current_user_context() -> Result<()> {
    #[cfg(unix)]
    if std::env::var_os("SUDO_USER").is_some() {
        bail!(
            "current-user services must be managed without sudo; leave the root shell and run hsalc as the logged-in user"
        );
    }
    #[cfg(target_os = "macos")]
    reject_macos_root()?;
    Ok(())
}

pub fn state(paths: &AppPaths) -> Result<ServiceState> {
    let definition = definition_path(paths)?;
    let managed_definition_present = definition.as_ref().is_some_and(|path| path.exists());
    #[cfg(target_os = "macos")]
    let automatic_definition_present = automatic_definition_path(paths)?.exists();
    #[cfg(not(target_os = "macos"))]
    let automatic_definition_present = managed_definition_present;
    let definition_present = managed_definition_present || automatic_definition_present;
    let inspection = inspect_manager(
        paths,
        managed_definition_present,
        automatic_definition_present,
    );
    #[cfg(target_os = "windows")]
    let installed = inspection.registered.unwrap_or(definition_present);
    #[cfg(not(target_os = "windows"))]
    let installed = definition_present || inspection.registered == Some(true);
    Ok(ServiceState {
        name: service_key(paths)?,
        installed,
        definition,
        definition_present,
        registered: inspection.registered,
        automatic_start: inspection.automatic_start,
        running: inspection.running,
        manager_error: inspection.error,
        manager: manager_name(),
    })
}

pub async fn state_async(paths: &AppPaths) -> Result<ServiceState> {
    let paths = paths.clone();
    tokio::task::spawn_blocking(move || state(&paths))
        .await
        .context("service-state inspection task failed")?
}

pub async fn is_installed_async(paths: &AppPaths) -> Result<bool> {
    Ok(state_async(paths).await?.installed)
}

pub async fn install(
    paths: &AppPaths,
    executable: &Path,
    start_now: bool,
    automatic_start: bool,
) -> Result<ServiceState> {
    ensure_current_user_context()?;
    paths.ensure()?;
    let executable = executable
        .canonicalize()
        .with_context(|| format!("failed to resolve {}", executable.display()))?;
    let home = paths
        .home()
        .canonicalize()
        .with_context(|| format!("failed to resolve {}", paths.home().display()))?;

    #[cfg(target_os = "macos")]
    {
        let label = service_label(paths)?;
        let definition =
            definition_path(paths)?.context("macOS service definition path is unavailable")?;
        let contents = render_launch_agent(
            &label,
            &executable,
            &home,
            &home.join("logs/supervisor.log"),
        );
        atomic_write(&definition, contents.as_bytes(), false).await?;
        run_async(
            "/usr/bin/plutil",
            &["-lint", definition.to_string_lossy().as_ref()],
        )
        .await
        .context("generated launchd definition is invalid")?;
        if start_now {
            let domain = launchd_domain()?;
            launchd_bootout_if_loaded_async(&domain, &label).await?;
            wait_for_launchd_unload_async(&domain, &label, STOP_SETTLE_TIMEOUT).await?;
            super::process::request_stop(paths, STOP_SETTLE_TIMEOUT).await?;
            run_async(
                "launchctl",
                &["bootstrap", &domain, definition.to_string_lossy().as_ref()],
            )
            .await?;
            run_async(
                "launchctl",
                &["kickstart", "-k", &format!("{domain}/{label}")],
            )
            .await?;
        }
        let automatic_definition = automatic_definition_path(paths)?;
        if automatic_start {
            atomic_write(&automatic_definition, contents.as_bytes(), false).await?;
        } else {
            remove_if_exists(&automatic_definition).await?;
        }
    }

    #[cfg(target_os = "linux")]
    {
        let unit = service_unit(paths)?;
        let definition =
            definition_path(paths)?.context("Linux service definition path is unavailable")?;
        let contents = render_systemd_unit(&executable, &home);
        atomic_write(&definition, contents.as_bytes(), false).await?;
        run_async("systemctl", &["--user", "daemon-reload"]).await?;
        if start_now {
            if !systemd_unit_running(&unit).unwrap_or(false) && super::process::is_running(paths)? {
                super::process::request_stop(paths, STOP_SETTLE_TIMEOUT).await?;
            }
            run_async("systemctl", &["--user", "restart", &unit]).await?;
        }
        if automatic_start {
            run_async("systemctl", &["--user", "enable", &unit]).await?;
        } else {
            run_allowing_async(
                "systemctl",
                &["--user", "disable", &unit],
                service_is_absent,
            )
            .await?;
        }
    }

    #[cfg(target_os = "windows")]
    {
        install_windows(paths, &executable, &home, start_now, automatic_start).await?;
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (executable, home, start_now, automatic_start);
        bail!("service installation is not supported on this operating system");
    }

    state_async(paths).await
}

pub async fn uninstall(paths: &AppPaths) -> Result<ServiceState> {
    #[cfg(target_os = "macos")]
    {
        reject_macos_root()?;
        let label = service_label(paths)?;
        let domain = launchd_domain()?;
        launchd_bootout_if_loaded_async(&domain, &label).await?;
        wait_for_launchd_unload_async(&domain, &label, STOP_SETTLE_TIMEOUT).await?;
        if let Some(definition) = definition_path(paths)? {
            remove_if_exists(&definition).await?;
        }
        remove_if_exists(&automatic_definition_path(paths)?).await?;
    }

    #[cfg(target_os = "linux")]
    {
        let current = state_async(paths).await?;
        if current.definition_present
            || current.registered == Some(true)
            || current.automatic_start == Some(true)
        {
            let unit = service_unit(paths)?;
            run_allowing_async(
                "systemctl",
                &["--user", "disable", "--now", &unit],
                service_is_absent,
            )
            .await?;
            let definition =
                definition_path(paths)?.context("Linux service definition path is unavailable")?;
            remove_if_exists(&definition).await?;
            run_async("systemctl", &["--user", "daemon-reload"]).await?;
        }
    }

    #[cfg(target_os = "windows")]
    {
        let task = service_key(paths)?;
        if windows_task_exists(&task)? {
            windows_end_task_async(&task, true).await?;
            run_allowing_async(
                "schtasks.exe",
                &["/Delete", "/F", "/TN", &task],
                service_is_absent,
            )
            .await?;
            if windows_task_exists(&task)? {
                bail!("scheduled task `{task}` still exists after deletion");
            }
        }
        remove_if_exists(&paths.home().join("service.json")).await?;
        remove_if_exists(&paths.home().join("service-task.xml")).await?;
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    bail!("service installation is not supported on this operating system");

    state_async(paths).await
}

pub async fn start(paths: &AppPaths) -> Result<()> {
    require_installed(paths).await?;
    #[cfg(target_os = "macos")]
    {
        reject_macos_root()?;
        let label = service_label(paths)?;
        let definition = ensure_macos_definition(paths).await?;
        let domain = launchd_domain()?;
        let target = format!("{domain}/{label}");
        if !launchd_is_loaded_async(&domain, &label).await? {
            run_async(
                "launchctl",
                &["bootstrap", &domain, definition.to_string_lossy().as_ref()],
            )
            .await?;
        }
        run_async("launchctl", &["kickstart", "-k", &target]).await?;
    }
    #[cfg(target_os = "linux")]
    run_async("systemctl", &["--user", "start", &service_unit(paths)?]).await?;
    #[cfg(target_os = "windows")]
    start_windows_task(paths).await?;
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    bail!("service control is not supported on this operating system");
    Ok(())
}

pub async fn stop(paths: &AppPaths) -> Result<()> {
    if !is_installed_async(paths).await? {
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    {
        reject_macos_root()?;
        let label = service_label(paths)?;
        let domain = launchd_domain()?;
        launchd_bootout_if_loaded_async(&domain, &label).await?;
        wait_for_launchd_unload_async(&domain, &label, STOP_SETTLE_TIMEOUT).await?;
    }
    #[cfg(target_os = "linux")]
    run_async("systemctl", &["--user", "stop", &service_unit(paths)?]).await?;
    #[cfg(target_os = "windows")]
    {
        let task = service_key(paths)?;
        if windows_task_exists(&task)? {
            windows_end_task_async(&task, false).await?;
            wait_for_windows_task_stop_async(&task, STOP_SETTLE_TIMEOUT).await?;
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    bail!("service control is not supported on this operating system");
    Ok(())
}

pub async fn restart(paths: &AppPaths) -> Result<()> {
    require_installed(paths).await?;
    #[cfg(target_os = "macos")]
    {
        stop(paths).await?;
        super::process::request_stop(paths, STOP_SETTLE_TIMEOUT).await?;
        start(paths).await?;
    }
    #[cfg(target_os = "linux")]
    run_async("systemctl", &["--user", "restart", &service_unit(paths)?]).await?;
    #[cfg(target_os = "windows")]
    {
        let task = service_key(paths)?;
        if !windows_task_exists(&task)? {
            bail!("installed scheduled task `{task}` is missing");
        }
        windows_end_task_async(&task, false).await?;
        super::process::request_stop(paths, STOP_SETTLE_TIMEOUT).await?;
        wait_for_windows_task_stop_async(&task, STOP_SETTLE_TIMEOUT).await?;
        start_windows_task(paths).await?;
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    bail!("service control is not supported on this operating system");
    Ok(())
}

pub async fn set_autostart(paths: &AppPaths, enabled: bool) -> Result<ServiceState> {
    require_installed(paths).await.with_context(|| {
        format!(
            "automatic startup cannot be {} until the service is installed; run `hsalc service install` first",
            if enabled { "enabled" } else { "disabled" }
        )
    })?;

    #[cfg(target_os = "macos")]
    {
        reject_macos_root()?;
        let definition = ensure_macos_definition(paths).await?;
        let automatic = automatic_definition_path(paths)?;
        if enabled {
            let contents = tokio::fs::read(&definition)
                .await
                .with_context(|| format!("failed to read {}", definition.display()))?;
            atomic_write(&automatic, &contents, false).await?;
        } else {
            remove_if_exists(&automatic).await?;
        }
    }

    #[cfg(target_os = "linux")]
    {
        let action = if enabled { "enable" } else { "disable" };
        run_async("systemctl", &["--user", action, &service_unit(paths)?]).await?;
    }

    #[cfg(target_os = "windows")]
    {
        let action = if enabled { "/ENABLE" } else { "/DISABLE" };
        run_async(
            "schtasks.exe",
            &["/Change", "/TN", &service_key(paths)?, action],
        )
        .await?;
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    bail!("automatic startup is not supported on this operating system");

    state_async(paths).await
}

async fn require_installed(paths: &AppPaths) -> Result<()> {
    if !is_installed_async(paths).await? {
        bail!("service is not installed; run `hsalc service install`");
    }
    Ok(())
}

#[allow(clippy::unnecessary_wraps)]
fn definition_path(paths: &AppPaths) -> Result<Option<PathBuf>> {
    #[cfg(target_os = "macos")]
    {
        return Ok(Some(paths.home().join("service.plist")));
    }
    #[cfg(target_os = "linux")]
    {
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
            .context("could not determine user configuration directory")?;
        return Ok(Some(config.join("systemd/user").join(service_unit(paths)?)));
    }
    #[cfg(target_os = "windows")]
    {
        return Ok(Some(paths.home().join("service.json")));
    }
    #[allow(unreachable_code)]
    {
        let _ = paths;
        Ok(None)
    }
}

#[cfg(target_os = "macos")]
fn automatic_definition_path(paths: &AppPaths) -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(home)
        .join("Library/LaunchAgents")
        .join(format!("{}.plist", service_label(paths)?)))
}

#[cfg(target_os = "macos")]
async fn ensure_macos_definition(paths: &AppPaths) -> Result<PathBuf> {
    let definition =
        definition_path(paths)?.context("macOS service definition path is unavailable")?;
    if definition.exists() {
        return Ok(definition);
    }
    let automatic = automatic_definition_path(paths)?;
    if !automatic.exists() {
        bail!("service definition is missing; run `hsalc service install`");
    }
    let contents = tokio::fs::read(&automatic)
        .await
        .with_context(|| format!("failed to read {}", automatic.display()))?;
    atomic_write(&definition, &contents, false).await?;
    Ok(definition)
}

fn service_key(paths: &AppPaths) -> Result<String> {
    Ok(format!("hsalc-{}", service_suffix(paths)?))
}

#[cfg(any(target_os = "macos", test))]
fn service_label(paths: &AppPaths) -> Result<String> {
    Ok(format!("io.github.hsalc.mihomo.{}", service_suffix(paths)?))
}

#[cfg(target_os = "linux")]
fn service_unit(paths: &AppPaths) -> Result<String> {
    Ok(format!("{}.service", service_key(paths)?))
}

pub(crate) fn service_suffix(paths: &AppPaths) -> Result<String> {
    let absolute = super::paths::canonicalize_with_existing_ancestor(paths.home())?;
    let identity = absolute
        .to_str()
        .context("service home path is not valid UTF-8")?;
    let digest = Sha256::digest(identity.as_bytes());
    Ok(lower_hex(&digest[..8]))
}

#[cfg(target_os = "macos")]
fn launchd_domain() -> Result<String> {
    let output = command_output("id", &["-u"])?;
    if !output.status.success() {
        bail!("id -u failed");
    }
    let uid = String::from_utf8(output.stdout)
        .context("id -u returned invalid UTF-8")?
        .trim()
        .to_owned();
    if uid.is_empty() || !uid.bytes().all(|byte| byte.is_ascii_digit()) {
        bail!("id -u returned an invalid user identifier");
    }
    if uid == "0" {
        bail!(
            "current-user launchd services cannot be managed as root; leave the root shell and run hsalc as the logged-in user, without sudo"
        );
    }
    Ok(format!("gui/{uid}"))
}

#[cfg(target_os = "macos")]
fn reject_macos_root() -> Result<()> {
    launchd_domain().map(|_| ())
}

#[cfg(target_os = "macos")]
async fn launchd_is_loaded_async(domain: &str, label: &str) -> Result<bool> {
    run_query_async(
        "launchctl",
        &["print", &format!("{domain}/{label}")],
        service_is_absent,
    )
    .await
}

#[cfg(target_os = "macos")]
async fn launchd_bootout_if_loaded_async(domain: &str, label: &str) -> Result<()> {
    if !launchd_is_loaded_async(domain, label).await? {
        return Ok(());
    }
    run_allowing_async(
        "launchctl",
        &["bootout", &format!("{domain}/{label}")],
        service_is_absent,
    )
    .await
}

#[cfg(target_os = "macos")]
async fn wait_for_launchd_unload_async(domain: &str, label: &str, timeout: Duration) -> Result<()> {
    let deadline = tokio::time::Instant::now() + timeout;
    while launchd_is_loaded_async(domain, label).await? {
        if tokio::time::Instant::now() >= deadline {
            bail!(
                "launchd job `{label}` did not finish unloading within {} seconds",
                timeout.as_secs()
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn windows_user_id() -> Result<String> {
    let username = std::env::var_os("USERNAME")
        .or_else(|| std::env::var_os("USER"))
        .context("could not determine the current Windows user")?;
    let username = username.to_string_lossy();
    let username = username.trim();
    if username.is_empty() || username.chars().any(char::is_control) {
        bail!("current Windows user name is invalid");
    }
    let domain = std::env::var_os("USERDOMAIN")
        .map(|domain| domain.to_string_lossy().trim().to_owned())
        .filter(|domain| !domain.is_empty());
    Ok(domain.map_or_else(
        || username.to_owned(),
        |domain| format!("{domain}\\{username}"),
    ))
}

#[cfg(target_os = "windows")]
fn windows_task_exists(task: &str) -> Result<bool> {
    run_query("schtasks.exe", &["/Query", "/TN", task], service_is_absent)
}

#[cfg(target_os = "windows")]
async fn windows_end_task_async(task: &str, absent_ok: bool) -> Result<()> {
    run_allowing_async("schtasks.exe", &["/End", "/TN", task], |detail| {
        service_is_not_running(detail) || (absent_ok && service_is_absent(detail))
    })
    .await
}

#[cfg(target_os = "windows")]
async fn wait_for_windows_task_stop_async(task: &str, timeout: Duration) -> Result<()> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let task_name = task.to_owned();
        let running = tokio::task::spawn_blocking(move || windows_task_running(&task_name))
            .await
            .context("scheduled-task status check failed")??;
        if running != Some(true) {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            bail!(
                "scheduled task `{task}` did not finish stopping within {} seconds",
                timeout.as_secs()
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[cfg(target_os = "windows")]
async fn install_windows(
    paths: &AppPaths,
    executable: &Path,
    home: &Path,
    start_now: bool,
    automatic_start: bool,
) -> Result<()> {
    let task = service_key(paths)?;
    let task_xml = paths.home().join("service-task.xml");
    let user = windows_user_id()?;
    let definition = render_task_xml(&task, executable, home, &user);
    atomic_write(&task_xml, definition.as_bytes(), false).await?;
    let task_preexisting = windows_task_exists(&task)?;
    if task_preexisting {
        windows_end_task_async(&task, false).await?;
        super::process::request_stop(paths, STOP_SETTLE_TIMEOUT).await?;
        wait_for_windows_task_stop_async(&task, STOP_SETTLE_TIMEOUT).await?;
    } else if start_now && super::process::is_running(paths)? {
        super::process::request_stop(paths, STOP_SETTLE_TIMEOUT).await?;
    }
    run_async(
        "schtasks.exe",
        &[
            "/Create",
            "/F",
            "/TN",
            &task,
            "/XML",
            task_xml.to_string_lossy().as_ref(),
        ],
    )
    .await?;
    if !windows_task_exists(&task)? {
        bail!("scheduled task `{task}` is missing after creation");
    }
    let receipt = serde_json::to_vec_pretty(&serde_json::json!({
        "manager": "task-scheduler",
        "name": &task,
        "home": home,
    }))
    .context("failed to pretty-print the scheduled task receipt")?;
    if let Err(error) = atomic_write(&paths.home().join("service.json"), &receipt, false).await {
        let mut cleanup_failures = Vec::new();
        if !task_preexisting {
            if let Err(cleanup) = windows_end_task_async(&task, true).await {
                cleanup_failures.push(cleanup);
            }
            if let Err(cleanup) = run_allowing_async(
                "schtasks.exe",
                &["/Delete", "/F", "/TN", &task],
                service_is_absent,
            )
            .await
            {
                cleanup_failures.push(cleanup);
            }
            if let Err(cleanup) = remove_if_exists(&task_xml).await {
                cleanup_failures.push(cleanup);
            }
        }
        return Err(with_additional_failures(
            error,
            "failed to record the scheduled task installation",
            cleanup_failures,
        ));
    }
    if !automatic_start {
        run_async("schtasks.exe", &["/Change", "/TN", &task, "/DISABLE"]).await?;
    }
    if start_now {
        start_windows_task(paths).await?;
    }
    Ok(())
}

#[cfg(target_os = "windows")]
async fn start_windows_task(paths: &AppPaths) -> Result<()> {
    let task = service_key(paths)?;
    let automatic_start = windows_task_enabled(&task)?;
    if !automatic_start {
        run_async("schtasks.exe", &["/Change", "/TN", &task, "/ENABLE"]).await?;
    }
    let start = run_async("schtasks.exe", &["/Run", "/TN", &task]).await;
    let restore = if automatic_start {
        Ok(())
    } else {
        run_async("schtasks.exe", &["/Change", "/TN", &task, "/DISABLE"]).await
    };
    match (start, restore) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) => Err(error),
        (Err(error), Err(restore_error)) => Err(failure::aggregate(
            "starting the scheduled task failed, and its automatic-start setting could not be restored",
            error,
            [("restoring the automatic-start setting", restore_error)],
        )),
        (Ok(()), Err(error)) => Err(error.context(
            "the scheduled task started, but its automatic-start setting could not be restored",
        )),
    }
}

#[cfg(target_os = "windows")]
fn windows_task_enabled(task: &str) -> Result<bool> {
    let output = command_output("schtasks.exe", &["/Query", "/TN", task, "/XML"])?;
    if !output.status.success() {
        let detail = output_detail(&output);
        if service_is_absent(&detail) {
            return Ok(false);
        }
        return Err(manager_failure("schtasks.exe", &["/Query"], &detail));
    }
    let xml = String::from_utf8_lossy(&output.stdout);
    let settings = xml
        .split_once("<Settings")
        .map_or(xml.as_ref(), |(_, settings)| settings);
    Ok(!settings.contains("<Enabled>false</Enabled>"))
}

#[derive(Default)]
struct ManagerInspection {
    registered: Option<bool>,
    automatic_start: Option<bool>,
    running: Option<bool>,
    error: Option<String>,
}

fn inspect_manager(
    paths: &AppPaths,
    definition_present: bool,
    automatic_definition_present: bool,
) -> ManagerInspection {
    let _ = (definition_present, automatic_definition_present);
    #[cfg(target_os = "macos")]
    {
        let mut errors = Vec::new();
        let job = inspected(
            service_label(paths)
                .and_then(|label| launchd_domain().map(|domain| (domain, label)))
                .and_then(|(domain, label)| launchd_job_running(&domain, &label)),
            &mut errors,
        )
        .flatten();
        return ManagerInspection {
            registered: if errors.is_empty() {
                Some(job.is_some())
            } else {
                None
            },
            automatic_start: Some(automatic_definition_present),
            running: if errors.is_empty() {
                Some(job == Some(true))
            } else {
                None
            },
            error: inspection_errors(&errors),
        };
    }

    #[cfg(target_os = "linux")]
    {
        let mut errors = Vec::new();
        let unit = match service_unit(paths) {
            Ok(unit) => unit,
            Err(error) => {
                return ManagerInspection {
                    error: Some(format!("{error:#}")),
                    ..ManagerInspection::default()
                };
            }
        };
        let registered = inspected(systemd_unit_registered(&unit), &mut errors);
        let automatic_start = inspected(systemd_unit_enabled(&unit), &mut errors);
        let running = inspected(systemd_unit_running(&unit), &mut errors);
        return ManagerInspection {
            registered,
            automatic_start,
            running,
            error: inspection_errors(&errors),
        };
    }

    #[cfg(target_os = "windows")]
    {
        let mut errors = Vec::new();
        let task = match service_key(paths) {
            Ok(task) => task,
            Err(error) => {
                return ManagerInspection {
                    error: Some(format!("{error:#}")),
                    ..ManagerInspection::default()
                };
            }
        };
        let registered = inspected(windows_task_exists(&task), &mut errors);
        let automatic_start = match registered {
            Some(true) => inspected(windows_task_enabled(&task), &mut errors),
            Some(false) => Some(false),
            None => None,
        };
        let running = match registered {
            Some(true) => inspected(windows_task_running(&task), &mut errors).flatten(),
            Some(false) => Some(false),
            None => None,
        };
        return ManagerInspection {
            registered,
            automatic_start,
            running,
            error: inspection_errors(&errors),
        };
    }

    #[allow(unreachable_code)]
    {
        let _ = paths;
        ManagerInspection::default()
    }
}

fn inspected<T>(result: Result<T>, errors: &mut Vec<String>) -> Option<T> {
    result.map_or_else(
        |error| {
            errors.push(format!("{error:#}"));
            None
        },
        Some,
    )
}

fn inspection_errors(errors: &[String]) -> Option<String> {
    if errors.is_empty() {
        return None;
    }
    Some(errors.join("; ").chars().take(4096).collect())
}

#[cfg(target_os = "macos")]
fn launchd_job_running(domain: &str, label: &str) -> Result<Option<bool>> {
    let output = command_output("launchctl", &["print", &format!("{domain}/{label}")])?;
    if !output.status.success() {
        let detail = output_detail(&output);
        if service_is_absent(&detail) {
            return Ok(None);
        }
        return Err(manager_failure("launchctl", &["print"], &detail));
    }
    let detail = String::from_utf8_lossy(&output.stdout);
    let running = detail.lines().any(|line| {
        let line = line.trim();
        line == "state = running" || line.starts_with("pid = ")
    });
    Ok(Some(running))
}

#[cfg(target_os = "linux")]
fn systemd_unit_registered(unit: &str) -> Result<bool> {
    let output = command_output(
        "systemctl",
        &["--user", "show", "--property=LoadState", "--value", unit],
    )?;
    if !output.status.success() {
        let detail = output_detail(&output);
        if service_is_absent(&detail) {
            return Ok(false);
        }
        return Err(manager_failure("systemctl", &["show"], &detail));
    }
    let state = String::from_utf8_lossy(&output.stdout);
    let state = state.trim();
    if state.is_empty() {
        bail!("systemctl returned an empty load state for `{unit}`");
    }
    Ok(state != "not-found")
}

#[cfg(target_os = "linux")]
fn systemd_unit_enabled(unit: &str) -> Result<bool> {
    let output = command_output("systemctl", &["--user", "is-enabled", unit])?;
    let state = String::from_utf8_lossy(&output.stdout);
    let state = state.trim();
    if output.status.success() {
        return Ok(matches!(state, "enabled" | "enabled-runtime"));
    }
    let detail = output_detail(&output);
    if service_is_absent(&detail)
        || matches!(
            state,
            "disabled" | "masked" | "masked-runtime" | "static" | "indirect" | "generated"
        )
    {
        return Ok(false);
    }
    Err(manager_failure("systemctl", &["is-enabled"], &detail))
}

#[cfg(target_os = "linux")]
fn systemd_unit_running(unit: &str) -> Result<bool> {
    let output = command_output("systemctl", &["--user", "is-active", unit])?;
    let state = String::from_utf8_lossy(&output.stdout);
    let state = state.trim();
    if output.status.success() {
        return Ok(state == "active");
    }
    let detail = output_detail(&output);
    if service_is_absent(&detail)
        || matches!(
            state,
            "inactive" | "failed" | "deactivating" | "activating" | "unknown"
        )
    {
        return Ok(false);
    }
    Err(manager_failure("systemctl", &["is-active"], &detail))
}

#[cfg(target_os = "windows")]
fn windows_task_running(task: &str) -> Result<Option<bool>> {
    if let Some(running) = windows_task_running_powershell(task) {
        return Ok(running);
    }
    let output = command_output(
        "schtasks.exe",
        &["/Query", "/TN", task, "/FO", "LIST", "/V"],
    )?;
    if !output.status.success() {
        let detail = output_detail(&output);
        if service_is_absent(&detail) {
            return Ok(Some(false));
        }
        return Err(manager_failure("schtasks.exe", &["/Query"], &detail));
    }
    let detail = String::from_utf8_lossy(&output.stdout);
    Ok(parse_schtasks_running(&detail))
}

#[cfg(target_os = "windows")]
fn windows_task_running_powershell(task: &str) -> Option<Option<bool>> {
    const SCRIPT: &str = "$ErrorActionPreference = 'Stop'; \
        $task = Get-ScheduledTask -TaskPath '\\' -TaskName $env:HSALC_TASK_NAME -ErrorAction SilentlyContinue; \
        if ($null -eq $task) { Write-Output 'Absent' } else { Write-Output $task.State.ToString() }";
    let mut command = Command::new("powershell.exe");
    command
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            SCRIPT,
        ])
        .env("HSALC_TASK_NAME", task);
    let output = run_command_with_timeout(
        &mut command,
        "powershell.exe",
        &["Get-ScheduledTask"],
        MANAGER_TIMEOUT,
    )
    .ok()?;
    if !output.status.success() {
        return None;
    }
    let state = String::from_utf8_lossy(&output.stdout);
    let state = state.trim();
    if state.eq_ignore_ascii_case("absent") {
        return Some(Some(false));
    }
    parse_windows_task_state(state).map(Some)
}

#[cfg(any(target_os = "windows", test))]
fn parse_windows_task_state(value: &str) -> Option<bool> {
    let value = value.trim();
    if value.eq_ignore_ascii_case("running") {
        Some(true)
    } else if ["ready", "disabled", "queued"]
        .iter()
        .any(|state| value.eq_ignore_ascii_case(state))
    {
        Some(false)
    } else {
        None
    }
}

#[cfg(any(target_os = "windows", test))]
fn parse_schtasks_running(detail: &str) -> Option<bool> {
    detail
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(name, value)| {
            if !name.trim().eq_ignore_ascii_case("status") {
                return None;
            }
            parse_windows_task_state(value)
        })
}

fn manager_name() -> &'static str {
    #[cfg(target_os = "macos")]
    return "launchd";
    #[cfg(target_os = "linux")]
    return "systemd-user";
    #[cfg(target_os = "windows")]
    return "task-scheduler";
    #[allow(unreachable_code)]
    "unsupported"
}

#[cfg(target_os = "macos")]
fn render_launch_agent(label: &str, executable: &Path, home: &Path, log: &Path) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n  <key>Label</key><string>{}</string>\n  <key>ProgramArguments</key>\n  <array>\n    <string>{}</string>\n    <string>--home</string>\n    <string>{}</string>\n    <string>core</string>\n    <string>run</string>\n  </array>\n  <key>RunAtLoad</key><true/>\n  <key>KeepAlive</key><true/>\n  <key>ProcessType</key><string>Background</string>\n  <key>StandardOutPath</key><string>{}</string>\n  <key>StandardErrorPath</key><string>{}</string>\n</dict>\n</plist>\n",
        xml_escape(label),
        xml_escape(&executable.to_string_lossy()),
        xml_escape(&home.to_string_lossy()),
        xml_escape(&log.to_string_lossy()),
        xml_escape(&log.to_string_lossy()),
    )
}

#[cfg(target_os = "linux")]
fn render_systemd_unit(executable: &Path, home: &Path) -> String {
    format!(
        "[Unit]\nDescription=hsalc Mihomo supervisor\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart={} --home {} core run\nRestart=always\nRestartSec=3\nTimeoutStopSec=15\nUMask=0077\nKillMode=mixed\n\n[Install]\nWantedBy=default.target\n",
        systemd_quote(&executable.to_string_lossy()),
        systemd_quote(&home.to_string_lossy()),
    )
}

#[cfg(any(target_os = "windows", test))]
fn render_task_xml(name: &str, executable: &Path, home: &Path, user: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Task version=\"1.4\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n  <RegistrationInfo><URI>\\{}</URI></RegistrationInfo>\n  <Triggers>\n    <LogonTrigger><Enabled>true</Enabled><UserId>{}</UserId></LogonTrigger>\n  </Triggers>\n  <Principals>\n    <Principal id=\"Author\"><UserId>{}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal>\n  </Principals>\n  <Settings>\n    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n    <StartWhenAvailable>true</StartWhenAvailable>\n    <AllowStartOnDemand>true</AllowStartOnDemand>\n    <Enabled>true</Enabled>\n    <Hidden>false</Hidden>\n    <WakeToRun>false</WakeToRun>\n    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n    <Priority>5</Priority>\n    <RestartOnFailure><Interval>PT1M</Interval><Count>255</Count></RestartOnFailure>\n  </Settings>\n  <Actions Context=\"Author\"><Exec><Command>{}</Command><Arguments>--home {} core run</Arguments></Exec></Actions>\n</Task>\n",
        xml_escape(name),
        xml_escape(user),
        xml_escape(user),
        xml_escape(&executable.to_string_lossy()),
        xml_escape(&windows_quote(&home.to_string_lossy())),
    )
}

#[cfg(any(target_os = "macos", target_os = "windows", test))]
fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(target_os = "linux")]
fn systemd_quote(value: &str) -> String {
    format!(
        "\"{}\"",
        value
            .replace('%', "%%")
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
            .replace('\r', "\\r")
    )
}

#[cfg(any(target_os = "windows", test))]
fn windows_quote(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    let mut backslashes = 0_usize;
    for character in value.chars() {
        match character {
            '\\' => backslashes = backslashes.saturating_add(1),
            '"' => {
                quoted.extend(std::iter::repeat_n('\\', backslashes.saturating_mul(2) + 1));
                quoted.push('"');
                backslashes = 0;
            }
            _ => {
                quoted.extend(std::iter::repeat_n('\\', backslashes));
                backslashes = 0;
                quoted.push(character);
            }
        }
    }
    quoted.extend(std::iter::repeat_n('\\', backslashes.saturating_mul(2)));
    quoted.push('"');
    quoted
}

async fn run_async(program: &str, args: &[&str]) -> Result<()> {
    let output = command_output_async(program, args).await?;
    if output.status.success() {
        return Ok(());
    }
    Err(manager_failure(program, args, &output_detail(&output)))
}

#[cfg(target_os = "windows")]
fn run_query(program: &str, args: &[&str], absent: impl FnOnce(&str) -> bool) -> Result<bool> {
    let output = command_output(program, args)?;
    if output.status.success() {
        return Ok(true);
    }
    let detail = output_detail(&output);
    if absent(&detail) {
        return Ok(false);
    }
    Err(manager_failure(program, args, &detail))
}

#[cfg(target_os = "macos")]
async fn run_query_async(
    program: &str,
    args: &[&str],
    absent: impl FnOnce(&str) -> bool,
) -> Result<bool> {
    let output = command_output_async(program, args).await?;
    if output.status.success() {
        return Ok(true);
    }
    let detail = output_detail(&output);
    if absent(&detail) {
        return Ok(false);
    }
    Err(manager_failure(program, args, &detail))
}

async fn run_allowing_async(
    program: &str,
    args: &[&str],
    allowed: impl FnOnce(&str) -> bool,
) -> Result<()> {
    let output = command_output_async(program, args).await?;
    if output.status.success() {
        return Ok(());
    }
    let detail = output_detail(&output);
    if allowed(&detail) {
        return Ok(());
    }
    Err(manager_failure(program, args, &detail))
}

fn command_output(program: &str, args: &[&str]) -> Result<Output> {
    command_output_with_timeout(program, args, MANAGER_TIMEOUT)
}

fn command_output_with_timeout(program: &str, args: &[&str], timeout: Duration) -> Result<Output> {
    let mut command = Command::new(program);
    command.args(args);
    run_command_with_timeout(&mut command, program, args, timeout)
}

fn run_command_with_timeout(
    command: &mut Command,
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<Output> {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to run {program}"))?;
    let stdout = child
        .stdout
        .take()
        .context("failed to capture command stdout")?;
    let stderr = child
        .stderr
        .take()
        .context("failed to capture command stderr")?;
    let stdout_reader = std::thread::spawn(move || read_manager_output(stdout));
    let stderr_reader = std::thread::spawn(move || read_manager_output(stderr));
    let Some(status) = child
        .wait_timeout(timeout)
        .with_context(|| format!("failed to wait for {program}"))?
    else {
        let mut cleanup_failures = Vec::new();
        if let Err(error) = child.kill() {
            cleanup_failures
                .push(anyhow::Error::new(error).context("failed to kill timed-out command"));
        }
        if let Err(error) = child.wait() {
            cleanup_failures
                .push(anyhow::Error::new(error).context("failed to reap timed-out command"));
        }
        collect_reader_failure(stdout_reader.join(), "stdout", &mut cleanup_failures);
        collect_reader_failure(stderr_reader.join(), "stderr", &mut cleanup_failures);
        return Err(with_additional_failures(
            manager_timeout(program, args, timeout),
            "service-manager command timed out",
            cleanup_failures,
        ));
    };
    let stdout = stdout_reader
        .join()
        .map_err(|_| anyhow!("{program} stdout reader panicked"))??;
    let stderr = stderr_reader
        .join()
        .map_err(|_| anyhow!("{program} stderr reader panicked"))??;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn collect_reader_failure(
    result: std::thread::Result<std::io::Result<Vec<u8>>>,
    stream: &str,
    failures: &mut Vec<anyhow::Error>,
) {
    match result {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => failures
            .push(anyhow::Error::new(error).context(format!("failed to drain command {stream}"))),
        Err(_) => failures.push(anyhow!("command {stream} reader panicked")),
    }
}

fn with_additional_failures(
    error: anyhow::Error,
    context: &str,
    failures: Vec<anyhow::Error>,
) -> anyhow::Error {
    if failures.is_empty() {
        return error.context(context.to_owned());
    }
    let related = failures
        .into_iter()
        .enumerate()
        .map(|(index, failure)| (format!("cleanup step {}", index + 1), failure));
    failure::aggregate(context, error, related)
}

async fn command_output_async(program: &str, args: &[&str]) -> Result<Output> {
    let mut command = tokio::process::Command::new(program);
    command.args(args).kill_on_drop(true);
    let output = tokio::time::timeout(MANAGER_TIMEOUT, command.output())
        .await
        .map_err(|_| manager_timeout(program, args, MANAGER_TIMEOUT))?
        .with_context(|| format!("failed to run {program}"))?;
    Ok(Output {
        status: output.status,
        stdout: capped(output.stdout),
        stderr: capped(output.stderr),
    })
}

fn read_manager_output(mut reader: impl Read) -> std::io::Result<Vec<u8>> {
    let mut captured = Vec::new();
    let mut buffer = [0_u8; 8192];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        let remaining = MAX_MANAGER_OUTPUT.saturating_sub(captured.len());
        captured.extend_from_slice(&buffer[..read.min(remaining)]);
    }
    Ok(captured)
}

fn capped(mut bytes: Vec<u8>) -> Vec<u8> {
    bytes.truncate(MAX_MANAGER_OUTPUT);
    bytes
}

fn manager_timeout(program: &str, args: &[&str], timeout: Duration) -> anyhow::Error {
    let action = command_action(args);
    anyhow!(
        "{program} did not finish within {} seconds while running `{action}`; it was terminated. Check with `hsalc service status` before retrying",
        timeout.as_secs_f64()
    )
}

fn manager_failure(program: &str, args: &[&str], detail: &str) -> anyhow::Error {
    let detail = strip_root_suggestion(detail);
    let normalized = detail.to_ascii_lowercase();
    if program.ends_with("launchctl") {
        if normalized.contains("bootstrap failed: 5") || normalized.contains("input/output error") {
            return anyhow!(
                "launchd rejected the background-service definition. Do not run hsalc with sudo. Run `hsalc service status`; if the service is stopped, run `hsalc service uninstall` and then `hsalc service install`. launchctl reported: {detail}"
            );
        }
        if normalized.contains("could not print domain: 125")
            || normalized.contains("domain does not support specified action")
        {
            return anyhow!(
                "the current-user launchd session is unavailable. Run hsalc from the logged-in desktop session, without sudo. launchctl reported: {detail}"
            );
        }
    }
    anyhow!(
        "{program} failed while running `{}`: {detail}",
        command_action(args)
    )
}

fn command_action(args: &[&str]) -> String {
    args.iter()
        .find(|argument| !argument.starts_with('-') && !argument.starts_with('/'))
        .copied()
        .or_else(|| args.first().copied())
        .unwrap_or("command")
        .to_owned()
}

fn strip_root_suggestion(detail: &str) -> String {
    let lower = detail.to_ascii_lowercase();
    let Some(index) = lower.find("try re-running the command as root") else {
        return detail.to_owned();
    };
    detail[..index].trim_end().to_owned()
}

fn output_detail(output: &Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let detail = if stderr.trim().is_empty() {
        stdout.trim()
    } else {
        stderr.trim()
    };
    let detail: String = detail
        .chars()
        .map(|character| {
            if matches!(character, '\n' | '\r' | '\t') {
                ' '
            } else {
                character
            }
        })
        .filter(|character| !character.is_control())
        .take(4096)
        .collect();
    let detail = detail.trim();
    if detail.is_empty() {
        format!("exited with {}", output.status)
    } else {
        detail.to_owned()
    }
}

fn service_is_absent(detail: &str) -> bool {
    let detail = detail.to_ascii_lowercase();
    [
        "could not find service",
        "cannot find the file",
        "system cannot find",
        "no such process",
        "does not exist",
        "not-found",
        "not found",
    ]
    .iter()
    .any(|message| detail.contains(message))
}

#[cfg(any(target_os = "windows", test))]
fn service_is_not_running(detail: &str) -> bool {
    let detail = detail.to_ascii_lowercase();
    [
        "not currently running",
        "is not running",
        "no running instance",
        "has not been started",
    ]
    .iter()
    .any(|message| detail.contains(message))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn launch_agent_uses_argument_array_and_escapes_paths() {
        let rendered = render_launch_agent(
            "io.github.hsalc.mihomo.test",
            Path::new("/Applications/a&b/hsalc"),
            Path::new("/Users/test/a<b"),
            Path::new("/tmp/hsalc.log"),
        );
        assert!(rendered.contains("/Applications/a&amp;b/hsalc"));
        assert!(rendered.contains("/Users/test/a&lt;b"));
        assert!(rendered.contains("<string>core</string>"));
        assert!(rendered.contains("<string>run</string>"));
        assert!(rendered.contains("<key>KeepAlive</key><true/>"));
    }

    #[test]
    fn service_identity_is_scoped_to_the_managed_home() {
        let directory = tempfile::tempdir().unwrap();
        let first = AppPaths::new(directory.path().join("first")).unwrap();
        let second = AppPaths::new(directory.path().join("second")).unwrap();
        first.ensure().unwrap();
        second.ensure().unwrap();
        assert_ne!(service_key(&first).unwrap(), service_key(&second).unwrap());
        assert_ne!(
            service_label(&first).unwrap(),
            service_label(&second).unwrap()
        );
    }

    #[test]
    fn task_definition_keeps_running_and_restarts_failures() {
        let rendered = render_task_xml(
            "hsalc-test",
            Path::new(r"C:\Program Files\a&b\hsalc.exe"),
            Path::new(r"C:\Users\Test User\hsalc"),
            r"DOMAIN\Test & User",
        );
        assert_eq!(rendered.matches("<Task ").count(), 1);
        assert_eq!(rendered.matches("</Task>").count(), 1);
        assert!(
            rendered.contains("xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"")
        );
        assert_eq!(
            rendered
                .matches("<UserId>DOMAIN\\Test &amp; User</UserId>")
                .count(),
            2
        );
        assert!(rendered.contains("<LogonTrigger>"));
        assert!(rendered.contains(r"C:\Program Files\a&amp;b\hsalc.exe"));
        assert!(rendered.contains("<MultipleInstancesPolicy>IgnoreNew"));
        assert!(rendered.contains("<ExecutionTimeLimit>PT0S"));
        assert!(rendered.contains(
            "<RestartOnFailure><Interval>PT1M</Interval><Count>255</Count></RestartOnFailure>"
        ));
        assert!(rendered.contains(r"--home &quot;C:\Users\Test User\hsalc&quot; core run"));
    }

    #[test]
    fn service_manager_exit_messages_are_classified_conservatively() {
        assert!(service_is_absent("Could not find service \"example\""));
        assert!(service_is_absent(
            "ERROR: The system cannot find the file specified."
        ));
        assert!(!service_is_absent(
            "Failed to connect to bus: Permission denied"
        ));
        assert!(service_is_not_running(
            "ERROR: The scheduled task is not currently running."
        ));
        assert!(!service_is_not_running("Access is denied."));
    }

    #[test]
    fn launchd_bootstrap_errors_reject_the_root_suggestion() {
        let error = manager_failure(
            "launchctl",
            &["bootstrap"],
            "Bootstrap failed: 5: Input/output error Try re-running the command as root for richer errors.",
        )
        .to_string();
        assert!(error.contains("Do not run hsalc with sudo"));
        assert!(error.contains("hsalc service status"));
        assert!(!error.contains("re-running the command as root"));
    }

    #[cfg(unix)]
    #[test]
    fn manager_commands_are_terminated_at_their_deadline() {
        let started = std::time::Instant::now();
        let error = command_output_with_timeout(
            "/bin/sh",
            &["-c", "while :; do :; done"],
            Duration::from_millis(50),
        )
        .unwrap_err();
        let error = format!("{error:#}");
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(error.contains("did not finish"));
        assert!(error.contains("terminated"));
    }

    #[cfg(unix)]
    #[test]
    fn service_suffix_is_stable_before_and_after_creation_through_symlinks() {
        let directory = tempfile::tempdir().unwrap();
        let real = directory.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let via_link = AppPaths::new(link.join("home")).unwrap();
        let via_real = AppPaths::new(real.join("home")).unwrap();
        let before = service_suffix(&via_link).unwrap();
        assert_eq!(before, service_suffix(&via_real).unwrap());
        via_link.ensure().unwrap();
        assert_eq!(before, service_suffix(&via_link).unwrap());
    }

    #[test]
    fn windows_task_state_parsers_recognize_running_and_stopped_states() {
        assert_eq!(parse_windows_task_state("Running"), Some(true));
        assert_eq!(parse_windows_task_state("Ready"), Some(false));
        assert_eq!(parse_windows_task_state("Disabled"), Some(false));
        assert_eq!(parse_windows_task_state("Queued"), Some(false));
        assert_eq!(parse_windows_task_state("Unknown"), None);

        assert_eq!(
            parse_schtasks_running("TaskName: \\hsalc-test\nStatus: Running\n"),
            Some(true)
        );
        assert_eq!(
            parse_schtasks_running("TaskName: \\hsalc-test\nStatus: Ready\n"),
            Some(false)
        );
    }
}
