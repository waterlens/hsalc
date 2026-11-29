use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use fs2::FileExt;
use serde::{Deserialize, Serialize};

use crate::failure;

use super::{
    paths::{
        AppPaths, atomic_write, lock_is_contended, open_private_append, open_private_read_write,
        remove_file_if_exists, secure_file,
    },
    runtime,
};

const VALIDATION_TIMEOUT: Duration = Duration::from_secs(15);
const CHILD_STOP_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(200);
const STABLE_RUN_TIME: Duration = Duration::from_mins(1);
const MAX_RESTART_BACKOFF: Duration = Duration::from_secs(30);
const MAX_LOG_BYTES: u64 = 8 * 1024 * 1024;
const LOG_READ_BUFFER: usize = 16 * 1024;
const MAX_STATE_ERROR_CHARS: usize = 2048;
const MAX_TAIL_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProcessExit {
    pub at: u64,
    pub code: Option<i32>,
    pub signal: Option<i32>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SupervisorState {
    pub running: bool,
    pub degraded: bool,
    pub supervisor_pid: Option<u32>,
    pub core_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub core_instance_id: Option<String>,
    pub restart_count: u64,
    pub started_at: Option<u64>,
    pub last_core_start_at: Option<u64>,
    pub stopped_at: Option<u64>,
    pub last_exit: Option<ProcessExit>,
    pub last_error: Option<String>,
    pub binary: Option<PathBuf>,
    pub config: Option<PathBuf>,
}

/// Read the last informational supervisor state. A missing state file is not an error.
pub fn read_state(paths: &AppPaths) -> Result<Option<SupervisorState>> {
    let bytes = match std::fs::read(paths.state()) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to read {}", paths.state().display()));
        }
    };
    let state = serde_json::from_slice(&bytes)
        .with_context(|| format!("{} is invalid JSON", paths.state().display()))?;
    Ok(Some(state))
}

/// Return state reconciled with the advisory single-instance lock.
pub fn status(paths: &AppPaths) -> Result<SupervisorState> {
    let locked = is_running(paths)?;
    let mut state = read_state(paths)?.unwrap_or_default();
    state.running = locked;
    if !locked {
        state.supervisor_pid = None;
        state.core_pid = None;
        state.core_instance_id = None;
    }
    Ok(state)
}

/// Check whether a supervisor currently owns this application's lifecycle lock.
pub fn is_running(paths: &AppPaths) -> Result<bool> {
    if !paths.daemon_lock().exists() {
        return Ok(false);
    }
    let file = open_lock_file(paths)?;
    match FileExt::try_lock_exclusive(&file) {
        Ok(()) => {
            FileExt::unlock(&file).context("failed to release supervisor status lock")?;
            Ok(false)
        }
        Err(error) if lock_is_contended(&error) => Ok(true),
        Err(error) => Err(error).context("failed to inspect supervisor lock"),
    }
}

/// Run the managed supervisor in the foreground until it receives a stop request.
pub async fn run_supervisor(paths: &AppPaths, binary: &Path) -> Result<()> {
    paths.ensure()?;
    #[cfg(target_os = "linux")]
    {
        let settings = runtime::read_settings(paths).await?;
        if settings.tun.as_ref().is_some_and(|tun| tun.enabled)
            && !crate::managed::tun::status(paths).await?.prepared
        {
            bail!(
                "managed TUN is enabled, but Mihomo lacks CAP_NET_ADMIN; run `hsalc network tun prepare`"
            );
        }
    }
    #[cfg(target_os = "macos")]
    {
        let settings = runtime::read_settings(paths).await?;
        if settings.tun.as_ref().is_some_and(|tun| tun.enabled)
            && !crate::managed::tun::status(paths).await?.prepared
        {
            bail!(
                "managed TUN is enabled, but its macOS privileged launcher is unavailable; run `hsalc network tun prepare`"
            );
        }
    }
    let stale_stop_request = stop_requested(paths);
    let _instance = InstanceLock::acquire(paths)?;
    if stale_stop_request {
        remove_file_if_exists(&paths.stop_request()).await?;
    }

    let binary = binary
        .canonicalize()
        .with_context(|| format!("failed to resolve {}", binary.display()))?;
    reconcile_orphan(paths, CHILD_STOP_TIMEOUT).await?;
    let started_at = epoch_seconds();
    let mut state = SupervisorState {
        running: true,
        supervisor_pid: Some(std::process::id()),
        started_at: Some(started_at),
        stopped_at: None,
        binary: Some(binary.clone()),
        ..SupervisorState::default()
    };
    write_state(paths, &state).await?;

    let result = run_locked(paths, &binary, &mut state).await;
    state.running = false;
    state.degraded = false;
    state.supervisor_pid = None;
    state.core_pid = None;
    state.core_instance_id = None;
    state.stopped_at = Some(epoch_seconds());
    if let Err(error) = &result {
        state.last_error = Some(sanitize_error(&format!("{error:#}")));
    }
    let state_result = write_state(paths, &state).await;
    let marker_result = remove_file_if_exists(&paths.stop_request()).await;

    match result {
        Ok(()) => {
            state_result?;
            marker_result
        }
        Err(error) => {
            let related = [
                ("writing the final supervisor state", state_result),
                ("removing the stop request", marker_result),
            ]
            .into_iter()
            .filter_map(|(label, result)| result.err().map(|error| (label, error)))
            .collect::<Vec<_>>();
            if related.is_empty() {
                return Err(error);
            }
            Err(failure::aggregate(
                "the supervisor failed, and final state cleanup also failed",
                error,
                related,
            ))
        }
    }
}

async fn reconcile_orphan(paths: &AppPaths, timeout: Duration) -> Result<bool> {
    let Some(previous) = read_state(paths)? else {
        return Ok(false);
    };
    let (Some(pid), Some(binary), Some(instance_id)) = (
        previous.core_pid,
        previous.binary,
        previous.core_instance_id,
    ) else {
        return Ok(false);
    };
    if !previous.running || pid <= 1 || pid == std::process::id() {
        return Ok(false);
    }
    #[cfg(target_os = "macos")]
    {
        let managed_group =
            match crate::managed::macos_privileged::managed_core_pgid(paths, Some(pid))? {
                Some(group_id) => Some(group_id),
                None => crate::managed::macos_privileged::managed_core_pgid(paths, None)?,
            };
        if let Some(group_id) = managed_group {
            append_supervisor_event(
                paths,
                &format!("reconciling orphaned privileged Mihomo process group {group_id}"),
            );
            terminate_privileged_macos_group(paths, group_id, timeout).await?;
            return Ok(true);
        }
    }
    let Ok(binary) = binary.canonicalize() else {
        return Ok(false);
    };
    let cores = paths
        .core_dir()
        .canonicalize()
        .unwrap_or_else(|_| paths.core_dir());
    if !binary.starts_with(&cores)
        || !process_matches_binary(pid, &binary)?
        || process_instance_id(pid)?.as_deref() != Some(instance_id.as_str())
        || !process_tree_is_managed(pid)?
    {
        return Ok(false);
    }
    append_supervisor_event(
        paths,
        &format!("reconciling orphaned Mihomo process group {pid}"),
    );
    terminate_process_tree(pid, timeout).await?;
    Ok(true)
}

#[cfg(target_os = "macos")]
async fn terminate_privileged_macos_group(
    paths: &AppPaths,
    pid: u32,
    timeout: Duration,
) -> Result<()> {
    crate::managed::macos_privileged::stop_process_group(paths, pid, "TERM")?;
    let started = Instant::now();
    while crate::managed::macos_privileged::managed_core_pgid(paths, Some(pid))?.is_some() {
        if started.elapsed() >= timeout {
            crate::managed::macos_privileged::stop_process_group(paths, pid, "KILL")?;
            let forced = Instant::now();
            while crate::managed::macos_privileged::managed_core_pgid(paths, Some(pid))?.is_some() {
                if forced.elapsed() >= Duration::from_secs(2) {
                    bail!("orphaned privileged Mihomo process group {pid} did not terminate");
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Ok(())
}

async fn run_locked(paths: &AppPaths, binary: &Path, state: &mut SupervisorState) -> Result<()> {
    let mut signals = ShutdownSignals::new()?;
    let proxy_paths = paths.clone();
    let proxy_resume = tokio::spawn(async move {
        if let Err(error) = crate::commands::network::resume_system_proxy_when_healthy(
            &proxy_paths,
            Duration::from_secs(30),
        )
        .await
        {
            append_supervisor_event(
                &proxy_paths,
                &format!("system proxy was not reapplied: {error:#}"),
            );
        }
    });
    let supervision = supervise_restarts(paths, binary, state, &mut signals).await;
    proxy_resume.abort();
    let proxy_restore = crate::commands::network::suspend_system_proxy(paths).await;
    match (supervision, proxy_restore) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Err(error), Err(restore_error)) => Err(failure::aggregate(
            "the supervisor stopped with an error, and the system proxy could not be restored",
            error,
            [("restoring the operating-system proxy", restore_error)],
        )),
    }
}

#[allow(clippy::too_many_lines)]
async fn supervise_restarts(
    paths: &AppPaths,
    binary: &Path,
    state: &mut SupervisorState,
    signals: &mut ShutdownSignals,
) -> Result<()> {
    let mut consecutive_failures = 0_u32;
    loop {
        if stop_requested(paths) {
            return Ok(());
        }

        let materialized = match runtime::materialize(paths).await {
            Ok(materialized) => materialized,
            Err(error) => {
                state.config = None;
                record_start_failure(
                    state,
                    &format!("failed to materialize configuration: {error:#}"),
                );
                if wait_before_restart(paths, state, signals, &mut consecutive_failures).await? {
                    return Ok(());
                }
                continue;
            }
        };
        state.config = Some(materialized.destination.clone());
        if let Err(error) = validate_config_with_timeout(
            binary,
            paths,
            &materialized.destination,
            VALIDATION_TIMEOUT,
        )
        .await
        {
            record_start_failure(
                state,
                &format!("failed to validate configuration: {error:#}"),
            );
            if wait_before_restart(paths, state, signals, &mut consecutive_failures).await? {
                return Ok(());
            }
            continue;
        }
        write_state(paths, state).await?;
        append_supervisor_event(paths, "configuration validated");

        match spawn_core(paths, binary, &materialized.destination) {
            Ok((mut child, instance_id, privileged)) => {
                let privileged_paths = privileged.then_some(paths);
                let child_started = Instant::now();
                state.core_pid = Some(child.id());
                state.core_instance_id = Some(instance_id);
                state.last_core_start_at = Some(epoch_seconds());
                state.last_error = None;
                if let Err(error) = write_state(paths, state).await {
                    let termination =
                        terminate_child(&mut child, CHILD_STOP_TIMEOUT, privileged_paths).await;
                    state.core_pid = None;
                    state.core_instance_id = None;
                    if let Err(termination) = termination {
                        return Err(failure::aggregate(
                            "failed to checkpoint the started Mihomo process; termination also failed",
                            error,
                            [("terminating the started Mihomo process", termination)],
                        ));
                    }
                    return Err(error.context("failed to checkpoint the started Mihomo process"));
                }
                append_supervisor_event(
                    paths,
                    &format!("Mihomo started with process ID {}", child.id()),
                );

                match monitor_child(
                    paths,
                    &mut child,
                    privileged_paths,
                    state,
                    signals,
                    child_started,
                )
                .await?
                {
                    MonitorOutcome::Stopped => return Ok(()),
                    MonitorOutcome::Exited(status) => {
                        let ran_for = child_started.elapsed();
                        state.core_pid = None;
                        state.core_instance_id = None;
                        state.last_exit = Some(exit_record(status));
                        state.restart_count = state.restart_count.saturating_add(1);
                        state.degraded = true;
                        state.last_error = Some(format!("Mihomo exited with {status}"));
                        if ran_for >= STABLE_RUN_TIME {
                            consecutive_failures = 0;
                        }
                    }
                    MonitorOutcome::WaitFailed(error) => {
                        let _ =
                            terminate_child(&mut child, CHILD_STOP_TIMEOUT, privileged_paths).await;
                        state.core_pid = None;
                        state.core_instance_id = None;
                        state.restart_count = state.restart_count.saturating_add(1);
                        state.degraded = true;
                        state.last_error = Some(sanitize_error(&error));
                    }
                }
            }
            Err(error) => {
                state.core_pid = None;
                state.core_instance_id = None;
                state.restart_count = state.restart_count.saturating_add(1);
                state.degraded = true;
                state.last_error = Some(sanitize_error(&format!("{error:#}")));
            }
        }

        if wait_before_restart(paths, state, signals, &mut consecutive_failures).await? {
            return Ok(());
        }
    }
}

fn record_start_failure(state: &mut SupervisorState, error: &str) {
    state.core_pid = None;
    state.core_instance_id = None;
    state.restart_count = state.restart_count.saturating_add(1);
    state.degraded = true;
    state.last_error = Some(sanitize_error(error));
}

async fn wait_before_restart(
    paths: &AppPaths,
    state: &SupervisorState,
    signals: &mut ShutdownSignals,
    consecutive_failures: &mut u32,
) -> Result<bool> {
    *consecutive_failures = (*consecutive_failures).saturating_add(1);
    persist_informational(paths, state).await;
    let delay = restart_backoff(*consecutive_failures);
    append_supervisor_event(
        paths,
        &format!(
            "Mihomo unavailable; retry {} in {} second(s)",
            state.restart_count,
            delay.as_secs()
        ),
    );
    signals.wait_or_stop_request(paths, delay).await
}

enum MonitorOutcome {
    Stopped,
    Exited(ExitStatus),
    WaitFailed(String),
}

async fn monitor_child(
    paths: &AppPaths,
    child: &mut Child,
    privileged_paths: Option<&AppPaths>,
    state: &mut SupervisorState,
    signals: &mut ShutdownSignals,
    started: Instant,
) -> Result<MonitorOutcome> {
    let mut stable_recorded = false;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(MonitorOutcome::Exited(status)),
            Ok(None) => {}
            Err(error) => return Ok(MonitorOutcome::WaitFailed(error.to_string())),
        }

        if !stable_recorded && started.elapsed() >= STABLE_RUN_TIME {
            stable_recorded = true;
            state.degraded = false;
            state.last_error = None;
            persist_informational(paths, state).await;
        }

        if signals.wait_or_stop_request(paths, POLL_INTERVAL).await? {
            append_supervisor_event(paths, "stop requested; terminating Mihomo");
            let status = terminate_child(child, CHILD_STOP_TIMEOUT, privileged_paths).await?;
            state.core_pid = None;
            state.core_instance_id = None;
            state.degraded = false;
            state.last_error = None;
            state.last_exit = Some(exit_record(status));
            persist_informational(paths, state).await;
            return Ok(MonitorOutcome::Stopped);
        }
    }
}

struct ValidationChild {
    child: Option<Child>,
}

impl ValidationChild {
    const fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn as_mut(&mut self) -> Option<&mut Child> {
        self.child.as_mut()
    }

    fn disarm(&mut self) {
        self.child = None;
    }
}

impl Drop for ValidationChild {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            send_forceful_termination(&mut child);
            let _ = child.wait();
        }
    }
}

/// Validate a materialized configuration with Mihomo's native checker.
pub async fn validate_config(binary: &Path, paths: &AppPaths, config: &Path) -> Result<()> {
    validate_config_with_timeout(binary, paths, config, VALIDATION_TIMEOUT).await
}

/// Validate a materialized configuration, terminating the checker after `timeout`.
pub async fn validate_config_with_timeout(
    binary: &Path,
    paths: &AppPaths,
    config: &Path,
    timeout: Duration,
) -> Result<()> {
    if timeout.is_zero() {
        bail!("configuration validation timeout must be greater than zero");
    }
    paths.ensure()?;
    let mut command = Command::new(binary);
    command
        .arg("-t")
        .arg("-d")
        .arg(paths.home())
        .arg("-f")
        .arg(config)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_child_group(&mut command);
    let mut child = ValidationChild::new(
        command
            .spawn()
            .with_context(|| format!("failed to start {} for validation", binary.display()))?,
    );
    let readers = match child.as_mut() {
        Some(process) => attach_log_readers(process, &paths.supervisor_log())?,
        None => bail!("validation process disappeared before log capture"),
    };

    let started = Instant::now();
    let result = loop {
        let Some(process) = child.as_mut() else {
            break Err(anyhow::anyhow!("validation process state was lost"));
        };
        match process.try_wait() {
            Ok(Some(status)) if status.success() => {
                child.disarm();
                break Ok(());
            }
            Ok(Some(status)) => {
                child.disarm();
                break Err(anyhow::anyhow!(
                    "configuration validation failed with {status}; inspect {}",
                    paths.supervisor_log().display()
                ));
            }
            Ok(None) if started.elapsed() < timeout => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Ok(None) => {
                let _ = terminate_child(process, Duration::from_secs(1), None).await;
                child.disarm();
                break Err(anyhow::anyhow!(
                    "configuration validation timed out after {timeout:?}"
                ));
            }
            Err(error) => {
                let _ = terminate_child(process, Duration::from_secs(1), None).await;
                child.disarm();
                break Err(error).context("failed to wait for configuration validation");
            }
        }
    };
    let _ = tokio::task::spawn_blocking(move || {
        for handle in readers {
            let _ = handle.join();
        }
    })
    .await;
    result
}

fn spawn_core(paths: &AppPaths, binary: &Path, config: &Path) -> Result<(Child, String, bool)> {
    prepare_controller_socket(paths)?;
    #[cfg(target_os = "macos")]
    let (mut command, privileged) = match crate::managed::macos_privileged::core_command(paths)? {
        Some(command) => (command, true),
        None => (Command::new(binary), false),
    };
    #[cfg(not(target_os = "macos"))]
    let mut command = Command::new(binary);
    #[cfg(not(target_os = "macos"))]
    let privileged = false;
    if !privileged {
        command.arg("-d").arg(paths.home()).arg("-f").arg(config);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_child_group(&mut command);
    let mut child = command
        .spawn()
        .with_context(|| format!("failed to start {}", binary.display()))?;
    if let Err(error) = attach_log_readers(&mut child, &paths.core_log()) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    match process_instance_id(child.id()) {
        Ok(Some(instance_id)) => Ok((child, instance_id, privileged)),
        Ok(None) => {
            send_forceful_termination(&mut child);
            let _ = child.wait();
            bail!("failed to identify the newly started Mihomo process")
        }
        Err(error) => {
            send_forceful_termination(&mut child);
            let _ = child.wait();
            Err(error).context("failed to identify the newly started Mihomo process")
        }
    }
}

#[cfg(unix)]
fn prepare_controller_socket(paths: &AppPaths) -> Result<()> {
    use std::os::unix::fs::FileTypeExt;
    let socket = paths.controller_socket();
    match std::fs::symlink_metadata(&socket) {
        Ok(metadata) if metadata.file_type().is_socket() => std::fs::remove_file(&socket)
            .with_context(|| format!("failed to remove stale {}", socket.display())),
        Ok(_) => bail!(
            "managed controller socket path is occupied by a non-socket: {}",
            socket.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("failed to inspect {}", socket.display())),
    }
}

#[cfg(not(unix))]
fn prepare_controller_socket(_paths: &AppPaths) -> Result<()> {
    Ok(())
}

fn attach_log_readers(child: &mut Child, path: &Path) -> Result<[std::thread::JoinHandle<()>; 2]> {
    let writer = Arc::new(Mutex::new(BoundedLog::open(path, MAX_LOG_BYTES)?));
    let stdout = child
        .stdout
        .take()
        .context("child stdout was not captured")?;
    let stderr = child
        .stderr
        .take()
        .context("child stderr was not captured")?;
    let stdout_handle = spawn_log_reader(stdout, Arc::clone(&writer));
    let stderr_handle = spawn_log_reader(stderr, writer);
    Ok([stdout_handle, stderr_handle])
}

fn spawn_log_reader<R>(mut reader: R, writer: Arc<Mutex<BoundedLog>>) -> std::thread::JoinHandle<()>
where
    R: Read + Send + 'static,
{
    std::thread::spawn(move || {
        let mut buffer = [0_u8; LOG_READ_BUFFER];
        loop {
            let read = match reader.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => read,
            };
            let mut log = writer
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = log.append(&buffer[..read]);
        }
    })
}

struct BoundedLog {
    file: File,
    length: u64,
    maximum: u64,
}

impl BoundedLog {
    fn open(path: &Path, maximum: u64) -> Result<Self> {
        if maximum == 0 {
            bail!("managed log size limit must be greater than zero");
        }
        let file = open_private_read_write(path)?;
        let mut length = file
            .metadata()
            .with_context(|| format!("failed to inspect {}", path.display()))?
            .len();
        if length > maximum {
            file.set_len(0)
                .with_context(|| format!("failed to truncate {}", path.display()))?;
            length = 0;
        }
        Ok(Self {
            file,
            length,
            maximum,
        })
    }

    fn append(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        let maximum = usize::try_from(self.maximum).unwrap_or(usize::MAX);
        let bytes = if bytes.len() > maximum {
            &bytes[bytes.len() - maximum..]
        } else {
            bytes
        };
        let byte_count = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if self.length.saturating_add(byte_count) > self.maximum {
            self.file.set_len(0)?;
            self.length = 0;
        }
        self.file.seek(SeekFrom::End(0))?;
        self.file.write_all(bytes)?;
        self.file.flush()?;
        self.length = self.length.saturating_add(byte_count);
        Ok(())
    }
}

/// Spawn the current hsalc executable as a detached foreground-supervisor command.
pub fn spawn_detached(paths: &AppPaths) -> Result<u32> {
    let executable = std::env::current_exe().context("failed to locate the hsalc executable")?;
    spawn_detached_executable(paths, &executable)
}

/// Detached-spawn implementation accepting an explicit executable for testing.
pub fn spawn_detached_executable(paths: &AppPaths, executable: &Path) -> Result<u32> {
    paths.ensure()?;
    if is_running(paths)? {
        bail!("managed Mihomo is already running");
    }
    let stdout = open_private_append(&paths.supervisor_log())?;
    let stderr = stdout
        .try_clone()
        .context("failed to clone supervisor log handle")?;

    #[cfg(unix)]
    let mut command = {
        let nohup = Path::new("/usr/bin/nohup");
        if nohup.exists() {
            let mut command = Command::new(nohup);
            command.arg(executable);
            command
        } else {
            Command::new(executable)
        }
    };
    #[cfg(not(unix))]
    let mut command = Command::new(executable);

    command
        .arg("--home")
        .arg(paths.home())
        .arg("core")
        .arg("run")
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr));
    configure_detached(&mut command);
    let child = command
        .spawn()
        .with_context(|| format!("failed to detach {}", executable.display()))?;
    Ok(child.id())
}

/// Ask the supervisor to stop and wait for it to release the lifecycle lock.
pub async fn request_stop(paths: &AppPaths, timeout: Duration) -> Result<()> {
    if timeout.is_zero() {
        bail!("stop timeout must be greater than zero");
    }
    paths.ensure()?;
    let started = Instant::now();
    let mut requested = false;
    loop {
        if let Some(_instance) = InstanceLock::try_acquire(paths)? {
            let elapsed = started.elapsed();
            if elapsed >= timeout {
                bail!("supervisor did not stop within {timeout:?}");
            }
            let remaining = timeout
                .checked_sub(elapsed)
                .context("stop timeout elapsed before orphan reconciliation")?;
            reconcile_orphan(paths, remaining).await?;
            if let Some(mut state) = read_state(paths)? {
                state.running = false;
                state.degraded = false;
                state.supervisor_pid = None;
                state.core_pid = None;
                state.core_instance_id = None;
                state.stopped_at = Some(epoch_seconds());
                write_state(paths, &state).await?;
            }
            remove_file_if_exists(&paths.stop_request()).await?;
            return Ok(());
        }
        if !requested {
            atomic_write(&paths.stop_request(), b"stop\n", false).await?;
            requested = true;
        }
        if started.elapsed() >= timeout {
            bail!("supervisor did not stop within {timeout:?}");
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

/// Read at most `max_bytes` from the end of a managed log.
pub async fn tail_log(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    if max_bytes == 0 {
        return Ok(Vec::new());
    }
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
        let mut file = match File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => {
                return Err(error).with_context(|| format!("failed to open {}", path.display()));
            }
        };
        let length = file
            .metadata()
            .with_context(|| format!("failed to inspect {}", path.display()))?
            .len();
        let requested = u64::try_from(max_bytes).unwrap_or(u64::MAX);
        let start = length.saturating_sub(requested);
        file.seek(SeekFrom::Start(start))
            .with_context(|| format!("failed to seek {}", path.display()))?;
        let mut bytes = Vec::with_capacity(usize::try_from(length - start).unwrap_or(max_bytes));
        file.take(requested)
            .read_to_end(&mut bytes)
            .with_context(|| format!("failed to read {}", path.display()))?;
        Ok(bytes)
    })
    .await
    .context("managed log reader task failed")?
}

/// Read trailing lines from the managed Mihomo log with a bounded scan.
pub async fn tail_core_log(paths: &AppPaths, lines: usize) -> Result<Vec<u8>> {
    if lines == 0 {
        return Ok(Vec::new());
    }
    let bytes = tail_log(&paths.core_log(), MAX_TAIL_BYTES).await?;
    Ok(last_lines(bytes, lines))
}

fn last_lines(mut bytes: Vec<u8>, lines: usize) -> Vec<u8> {
    if bytes.is_empty() || lines == 0 {
        return Vec::new();
    }
    let mut remaining = lines;
    let mut start = 0;
    for (position, byte) in bytes.iter().enumerate().rev() {
        if *byte == b'\n' && position + 1 < bytes.len() {
            remaining = remaining.saturating_sub(1);
            if remaining == 0 {
                start = position + 1;
                break;
            }
        }
    }
    bytes.drain(..start);
    bytes
}

async fn write_state(paths: &AppPaths, state: &SupervisorState) -> Result<()> {
    let mut bytes =
        serde_json::to_vec_pretty(state).context("failed to serialize supervisor state")?;
    bytes.push(b'\n');
    atomic_write(&paths.state(), &bytes, false).await
}

async fn persist_informational(paths: &AppPaths, state: &SupervisorState) {
    if let Err(error) = write_state(paths, state).await {
        append_supervisor_event(paths, &format!("failed to write runtime state: {error}"));
    }
}

fn open_lock_file(paths: &AppPaths) -> Result<File> {
    let path = paths.daemon_lock();
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .with_context(|| format!("failed to open {}", path.display()))?;
    secure_file(&path, false)?;
    Ok(file)
}

struct InstanceLock {
    file: File,
}

impl InstanceLock {
    fn acquire(paths: &AppPaths) -> Result<Self> {
        Self::try_acquire(paths)?.context("managed Mihomo is already running")
    }

    fn try_acquire(paths: &AppPaths) -> Result<Option<Self>> {
        let file = open_lock_file(paths)?;
        match FileExt::try_lock_exclusive(&file) {
            Ok(()) => Ok(Some(Self { file })),
            Err(error) if lock_is_contended(&error) => Ok(None),
            Err(error) => Err(error).context("failed to acquire supervisor lock"),
        }
    }
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.file);
    }
}

fn append_supervisor_event(paths: &AppPaths, message: &str) {
    let timestamp = epoch_seconds();
    let line = format!("[{timestamp}] {}\n", sanitize_error(message));
    if let Ok(mut log) = BoundedLog::open(&paths.supervisor_log(), MAX_LOG_BYTES) {
        let _ = log.append(line.as_bytes());
    }
}

fn restart_backoff(consecutive_failures: u32) -> Duration {
    let exponent = consecutive_failures.saturating_sub(1).min(5);
    let seconds = (1_u64 << exponent).min(MAX_RESTART_BACKOFF.as_secs());
    Duration::from_secs(seconds)
}

fn stop_requested(paths: &AppPaths) -> bool {
    paths.stop_request().is_file()
}

fn epoch_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn sanitize_error(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_control() && !matches!(character, '\n' | '\t') {
                '\u{fffd}'
            } else {
                character
            }
        })
        .take(MAX_STATE_ERROR_CHARS)
        .collect()
}

fn exit_record(status: ExitStatus) -> ProcessExit {
    ProcessExit {
        at: epoch_seconds(),
        code: status.code(),
        signal: exit_signal(status),
    }
}

#[cfg(unix)]
fn exit_signal(status: ExitStatus) -> Option<i32> {
    use std::os::unix::process::ExitStatusExt;
    status.signal()
}

#[cfg(not(unix))]
const fn exit_signal(_status: ExitStatus) -> Option<i32> {
    None
}

async fn terminate_child(
    child: &mut Child,
    timeout: Duration,
    privileged_paths: Option<&AppPaths>,
) -> Result<ExitStatus> {
    #[cfg(not(target_os = "macos"))]
    let _ = privileged_paths;
    if let Some(status) = child
        .try_wait()
        .context("failed to inspect Mihomo process")?
    {
        return Ok(status);
    }
    #[cfg(target_os = "macos")]
    if let Some(paths) = privileged_paths {
        let _ = crate::managed::macos_privileged::stop_process_group(paths, child.id(), "TERM");
    } else {
        send_graceful_termination(child);
    }
    #[cfg(not(target_os = "macos"))]
    send_graceful_termination(child);
    let started = Instant::now();
    while started.elapsed() < timeout {
        if let Some(status) = child
            .try_wait()
            .context("failed to wait for Mihomo process")?
        {
            return Ok(status);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    #[cfg(target_os = "macos")]
    if let Some(paths) = privileged_paths {
        let _ = crate::managed::macos_privileged::stop_process_group(paths, child.id(), "KILL");
    }
    send_forceful_termination(child);
    child.wait().context("failed to reap Mihomo process")
}

#[cfg(target_os = "linux")]
fn process_instance_id(pid: u32) -> Result<Option<String>> {
    let path = PathBuf::from(format!("/proc/{pid}/stat"));
    let stat = match std::fs::read_to_string(&path) {
        Ok(stat) => stat,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to inspect {}", path.display()));
        }
    };
    let fields = linux_stat_fields(&stat)?;
    let start_time = fields
        .get(19)
        .context("process status is missing its start time")?;
    Ok(Some((*start_time).to_owned()))
}

#[cfg(all(unix, not(target_os = "linux")))]
fn process_instance_id(pid: u32) -> Result<Option<String>> {
    let output = Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "lstart="])
        .output()
        .context("failed to inspect process start time")?;
    if !output.status.success() {
        return Ok(None);
    }
    let started = String::from_utf8(output.stdout).context("process start time is not UTF-8")?;
    let started = started.trim();
    Ok((!started.is_empty()).then(|| started.to_owned()))
}

#[cfg(windows)]
fn process_instance_id(pid: u32) -> Result<Option<String>> {
    let script = format!(
        "(Get-Process -Id {pid} -ErrorAction SilentlyContinue).StartTime.ToUniversalTime().Ticks"
    );
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .context("failed to inspect process start time")?;
    if !output.status.success() {
        return Ok(None);
    }
    let started = String::from_utf8(output.stdout).context("process start time is not UTF-8")?;
    let started = started.trim();
    Ok((!started.is_empty()).then(|| started.to_owned()))
}

#[cfg(not(any(unix, windows)))]
fn process_instance_id(_pid: u32) -> Result<Option<String>> {
    Ok(None)
}

#[cfg(target_os = "linux")]
fn linux_stat_fields(stat: &str) -> Result<Vec<&str>> {
    let end = stat
        .rfind(") ")
        .context("process status has an invalid command field")?;
    Ok(stat[end + 2..].split_whitespace().collect())
}

#[cfg(target_os = "linux")]
fn process_tree_is_managed(pid: u32) -> Result<bool> {
    let path = PathBuf::from(format!("/proc/{pid}/stat"));
    let stat = match std::fs::read_to_string(&path) {
        Ok(stat) => stat,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to inspect {}", path.display()));
        }
    };
    let fields = linux_stat_fields(&stat)?;
    let process_group = fields
        .get(2)
        .context("process status is missing its process group")?;
    let process_group = process_group
        .parse::<u32>()
        .context("process group is not numeric")?;
    Ok(process_group == pid)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn process_tree_is_managed(pid: u32) -> Result<bool> {
    let output = Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "pgid="])
        .output()
        .context("failed to inspect process group")?;
    if !output.status.success() {
        return Ok(false);
    }
    let process_group = String::from_utf8(output.stdout).context("process group is not UTF-8")?;
    let process_group = process_group
        .trim()
        .parse::<u32>()
        .context("process group is not numeric")?;
    Ok(process_group == pid)
}

#[cfg(windows)]
fn process_tree_is_managed(_pid: u32) -> Result<bool> {
    Ok(true)
}

#[cfg(not(any(unix, windows)))]
fn process_tree_is_managed(_pid: u32) -> Result<bool> {
    Ok(false)
}

#[cfg(target_os = "linux")]
fn process_matches_binary(pid: u32, binary: &Path) -> Result<bool> {
    let link = PathBuf::from(format!("/proc/{pid}/exe"));
    match std::fs::read_link(&link) {
        Ok(path) => Ok(path.canonicalize().unwrap_or(path) == binary),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("failed to inspect {}", link.display())),
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn process_matches_binary(pid: u32, binary: &Path) -> Result<bool> {
    let output = Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "command="])
        .output()
        .context("failed to inspect orphaned process")?;
    if !output.status.success() {
        return Ok(false);
    }
    let command = String::from_utf8(output.stdout).context("process command is not UTF-8")?;
    let command = command.trim();
    let binary = binary
        .to_str()
        .context("managed core path is not valid UTF-8")?;
    Ok(command == binary
        || command
            .strip_prefix(binary)
            .is_some_and(|suffix| suffix.starts_with(char::is_whitespace)))
}

#[cfg(windows)]
fn process_matches_binary(pid: u32, binary: &Path) -> Result<bool> {
    let script = format!("(Get-Process -Id {pid} -ErrorAction SilentlyContinue).Path");
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .context("failed to inspect orphaned process")?;
    if !output.status.success() {
        return Ok(false);
    }
    let path = String::from_utf8(output.stdout).context("process path is not UTF-8")?;
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Ok(false);
    }
    let process_path = Path::new(trimmed);
    let resolved = process_path
        .canonicalize()
        .unwrap_or_else(|_| process_path.to_path_buf());
    Ok(windows_paths_equivalent(&resolved, binary))
}

#[cfg(any(windows, test))]
fn windows_paths_equivalent(left: &Path, right: &Path) -> bool {
    let normalize = |path: &Path| {
        let text = path.to_string_lossy();
        let stripped = text.strip_prefix(r"\\?\UNC\").map_or_else(
            || text.strip_prefix(r"\\?\").unwrap_or(&text).to_owned(),
            |unc| format!(r"\\{unc}"),
        );
        stripped.replace('/', r"\").to_ascii_lowercase()
    };
    normalize(left) == normalize(right)
}

#[cfg(not(any(unix, windows)))]
fn process_matches_binary(_pid: u32, _binary: &Path) -> Result<bool> {
    Ok(false)
}

#[cfg(unix)]
async fn terminate_process_tree(pid: u32, timeout: Duration) -> Result<()> {
    let _ = signal_unix_group(pid, "TERM");
    let started = Instant::now();
    while unix_group_exists(pid)? {
        if started.elapsed() >= timeout {
            let _ = signal_unix_group(pid, "KILL");
            let forced = Instant::now();
            while unix_group_exists(pid)? {
                if forced.elapsed() >= Duration::from_secs(2) {
                    bail!("orphaned Mihomo process group {pid} did not terminate");
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Ok(())
}

#[cfg(windows)]
async fn terminate_process_tree(pid: u32, timeout: Duration) -> Result<()> {
    let _ = Command::new("taskkill.exe")
        .args(["/PID", &pid.to_string(), "/T"])
        .status();
    let started = Instant::now();
    while windows_process_exists(pid)? {
        if started.elapsed() >= timeout {
            let status = Command::new("taskkill.exe")
                .args(["/PID", &pid.to_string(), "/T", "/F"])
                .status()
                .context("failed to force-stop orphaned Mihomo")?;
            if !status.success() && windows_process_exists(pid)? {
                bail!("orphaned Mihomo process tree {pid} did not terminate");
            }
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
async fn terminate_process_tree(_pid: u32, _timeout: Duration) -> Result<()> {
    bail!("orphan reconciliation is not supported on this operating system")
}

#[cfg(unix)]
fn unix_group_exists(pid: u32) -> Result<bool> {
    let program = if Path::new("/bin/kill").exists() {
        "/bin/kill"
    } else {
        "kill"
    };
    Command::new(program)
        .arg("-0")
        .arg("--")
        .arg(format!("-{pid}"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("failed to inspect orphaned process group")
        .map(|status| status.success())
}

#[cfg(windows)]
fn windows_process_exists(pid: u32) -> Result<bool> {
    let script = format!("[bool](Get-Process -Id {pid} -ErrorAction SilentlyContinue)");
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .context("failed to inspect orphaned process")?;
    Ok(output.status.success()
        && String::from_utf8_lossy(&output.stdout)
            .trim()
            .eq_ignore_ascii_case("true"))
}

#[cfg(unix)]
fn send_graceful_termination(child: &mut Child) {
    if signal_unix_group(child.id(), "TERM").is_err() {
        let _ = child.kill();
    }
}

#[cfg(windows)]
fn send_graceful_termination(child: &mut Child) {
    let pid = child.id().to_string();
    let _ = Command::new("taskkill.exe")
        .args(["/PID", &pid, "/T"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(not(any(unix, windows)))]
fn send_graceful_termination(child: &mut Child) {
    let _ = child.kill();
}

#[cfg(unix)]
fn send_forceful_termination(child: &mut Child) {
    let _ = signal_unix_group(child.id(), "KILL");
    let _ = child.kill();
}

#[cfg(windows)]
fn send_forceful_termination(child: &mut Child) {
    let pid = child.id().to_string();
    let _ = Command::new("taskkill.exe")
        .args(["/PID", &pid, "/T", "/F"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.kill();
}

#[cfg(not(any(unix, windows)))]
fn send_forceful_termination(child: &mut Child) {
    let _ = child.kill();
}

#[cfg(unix)]
fn signal_unix_group(pid: u32, signal: &str) -> std::io::Result<()> {
    let program = if Path::new("/bin/kill").exists() {
        "/bin/kill"
    } else {
        "kill"
    };
    let status = Command::new(program)
        .arg(format!("-{signal}"))
        .arg("--")
        .arg(format!("-{pid}"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "failed to send SIG{signal} to process group {pid}"
        )))
    }
}

#[cfg(unix)]
fn configure_child_group(command: &mut Command) {
    use std::os::unix::process::CommandExt;
    command.process_group(0);
}

#[cfg(windows)]
fn configure_child_group(command: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    command.creation_flags(CREATE_NEW_PROCESS_GROUP);
}

#[cfg(not(any(unix, windows)))]
fn configure_child_group(_command: &mut Command) {}

#[cfg(unix)]
fn configure_detached(command: &mut Command) {
    configure_child_group(command);
}

#[cfg(windows)]
fn configure_detached(command: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    command.creation_flags(CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS | CREATE_NO_WINDOW);
}

#[cfg(not(any(unix, windows)))]
fn configure_detached(_command: &mut Command) {}

#[cfg(unix)]
struct ShutdownSignals {
    terminate: tokio::signal::unix::Signal,
    interrupt: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl ShutdownSignals {
    fn new() -> Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            terminate: signal(SignalKind::terminate())
                .context("failed to install SIGTERM handler")?,
            interrupt: signal(SignalKind::interrupt())
                .context("failed to install SIGINT handler")?,
        })
    }

    async fn wait_or_stop_request(&mut self, paths: &AppPaths, duration: Duration) -> Result<bool> {
        if stop_requested(paths) {
            return Ok(true);
        }
        let deadline = tokio::time::Instant::now() + duration;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Ok(stop_requested(paths));
            }
            let step = remaining.min(POLL_INTERVAL);
            let signaled = tokio::select! {
                () = tokio::time::sleep(step) => false,
                _ = self.terminate.recv() => true,
                _ = self.interrupt.recv() => true,
            };
            if signaled || stop_requested(paths) {
                return Ok(true);
            }
        }
    }
}

#[cfg(not(unix))]
struct ShutdownSignals;

#[cfg(not(unix))]
impl ShutdownSignals {
    #[allow(clippy::unnecessary_wraps)]
    const fn new() -> Result<Self> {
        Ok(Self)
    }

    async fn wait_or_stop_request(&mut self, paths: &AppPaths, duration: Duration) -> Result<bool> {
        if stop_requested(paths) {
            return Ok(true);
        }
        let deadline = tokio::time::Instant::now() + duration;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Ok(stop_requested(paths));
            }
            let step = remaining.min(POLL_INTERVAL);
            let signaled = tokio::select! {
                () = tokio::time::sleep(step) => false,
                result = tokio::signal::ctrl_c() => {
                    result.context("failed to listen for a termination signal")?;
                    true
                },
            };
            if signaled || stop_requested(paths) {
                return Ok(true);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    const ORPHAN_HELPER_ENV: &str = "HSALC_PROCESS_TEST_ORPHAN_HELPER";
    #[cfg(unix)]
    const ORPHAN_HELPER_COPY_TO_ENV: &str = "HSALC_PROCESS_TEST_ORPHAN_HELPER_COPY_TO";

    #[cfg(unix)]
    fn spawn_orphan_helper(paths: &AppPaths) -> (Child, PathBuf, String) {
        let binary = paths.core_dir().join("orphan-helper");
        // Keep the writable descriptor out of the multithreaded test process.
        // Otherwise, a concurrent fork can briefly inherit it and make Linux
        // reject an exec of this file with ETXTBSY.
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "managed::process::tests::orphan_helper_process"])
            .env(ORPHAN_HELPER_COPY_TO_ENV, &binary)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "orphan helper staging process failed: {stderr}"
        );
        crate::managed::paths::secure_file(&binary, true).unwrap();
        let binary = binary.canonicalize().unwrap();
        let mut command = Command::new(&binary);
        command
            .args(["--exact", "managed::process::tests::orphan_helper_process"])
            .env(ORPHAN_HELPER_ENV, "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        configure_child_group(&mut command);
        let child = command.spawn().unwrap();
        let started = Instant::now();
        let instance_id = loop {
            if let Some(instance_id) = process_instance_id(child.id()).unwrap() {
                break instance_id;
            }
            assert!(started.elapsed() < Duration::from_secs(2));
            std::thread::sleep(Duration::from_millis(10));
        };
        (child, binary, instance_id)
    }

    #[cfg(unix)]
    #[test]
    fn orphan_helper_process() {
        if let Some(destination) = std::env::var_os(ORPHAN_HELPER_COPY_TO_ENV) {
            std::fs::copy(std::env::current_exe().unwrap(), destination).unwrap();
            return;
        }
        if std::env::var_os(ORPHAN_HELPER_ENV).is_none() {
            return;
        }
        loop {
            std::thread::sleep(Duration::from_mins(1));
        }
    }

    #[test]
    fn restart_backoff_is_exponential_and_capped() {
        assert_eq!(restart_backoff(1), Duration::from_secs(1));
        assert_eq!(restart_backoff(2), Duration::from_secs(2));
        assert_eq!(restart_backoff(5), Duration::from_secs(16));
        assert_eq!(restart_backoff(6), MAX_RESTART_BACKOFF);
        assert_eq!(restart_backoff(100), MAX_RESTART_BACKOFF);
    }

    #[test]
    fn trailing_line_selection_handles_final_newline() {
        assert_eq!(
            last_lines(b"one\ntwo\nthree\n".to_vec(), 2),
            b"two\nthree\n"
        );
        assert_eq!(last_lines(b"one\ntwo\nthree".to_vec(), 1), b"three");
        assert_eq!(last_lines(b"one\n".to_vec(), 3), b"one\n");
    }

    #[test]
    fn bounded_log_never_exceeds_its_limit() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bounded.log");
        let mut log = BoundedLog::open(&path, 32).unwrap();
        log.append(&[b'a'; 24]).unwrap();
        log.append(&[b'b'; 24]).unwrap();
        assert!(std::fs::metadata(path).unwrap().len() <= 32);
    }

    #[test]
    fn lock_status_does_not_trust_a_stale_state_file() {
        let directory = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(directory.path().join("home")).unwrap();
        paths.ensure().unwrap();
        let _lock = InstanceLock::acquire(&paths).unwrap();
        assert!(is_running(&paths).unwrap());
    }

    #[tokio::test]
    async fn state_round_trip_and_log_tail_are_bounded() {
        let directory = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(directory.path().join("home")).unwrap();
        paths.ensure().unwrap();
        let state = SupervisorState {
            running: true,
            supervisor_pid: Some(42),
            restart_count: 7,
            ..SupervisorState::default()
        };
        write_state(&paths, &state).await.unwrap();
        assert_eq!(read_state(&paths).unwrap(), Some(state));

        std::fs::write(paths.core_log(), b"0123456789").unwrap();
        assert_eq!(tail_log(&paths.core_log(), 4).await.unwrap(), b"6789");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stale_state_reconciles_a_matching_orphaned_process_group() {
        let directory = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(directory.path().join("home")).unwrap();
        paths.ensure().unwrap();
        let (mut child, binary, instance_id) = spawn_orphan_helper(&paths);
        let pid = child.id();
        let reaper = std::thread::spawn(move || child.wait().unwrap());
        let state = SupervisorState {
            running: true,
            core_pid: Some(pid),
            core_instance_id: Some(instance_id),
            binary: Some(binary),
            ..SupervisorState::default()
        };
        write_state(&paths, &state).await.unwrap();

        assert!(
            reconcile_orphan(&paths, Duration::from_secs(2))
                .await
                .unwrap()
        );
        let status = reaper.join().unwrap();
        assert!(!status.success());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stop_reconciles_a_verified_orphan_without_a_supervisor() {
        let directory = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(directory.path().join("home")).unwrap();
        paths.ensure().unwrap();
        let (mut child, binary, instance_id) = spawn_orphan_helper(&paths);
        let pid = child.id();
        let reaper = std::thread::spawn(move || child.wait().unwrap());
        write_state(
            &paths,
            &SupervisorState {
                running: true,
                core_pid: Some(pid),
                core_instance_id: Some(instance_id),
                binary: Some(binary),
                ..SupervisorState::default()
            },
        )
        .await
        .unwrap();

        request_stop(&paths, Duration::from_secs(2)).await.unwrap();
        assert!(!reaper.join().unwrap().success());
        let state = read_state(&paths).unwrap().unwrap();
        assert!(!state.running);
        assert!(state.core_pid.is_none());
        assert!(state.core_instance_id.is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn orphan_reconciliation_rejects_a_different_process_instance() {
        let directory = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(directory.path().join("home")).unwrap();
        paths.ensure().unwrap();
        let (mut child, binary, _) = spawn_orphan_helper(&paths);
        let pid = child.id();
        write_state(
            &paths,
            &SupervisorState {
                running: true,
                core_pid: Some(pid),
                core_instance_id: Some("different-instance".to_owned()),
                binary: Some(binary),
                ..SupervisorState::default()
            },
        )
        .await
        .unwrap();

        assert!(
            !reconcile_orphan(&paths, Duration::from_millis(100))
                .await
                .unwrap()
        );
        assert!(child.try_wait().unwrap().is_none());
        terminate_child(&mut child, Duration::from_secs(2), None)
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn invalid_materialization_is_retried_and_remains_stoppable() {
        let directory = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(directory.path().join("home")).unwrap();
        runtime::ensure_initialized(&paths).await.unwrap();
        atomic_write(&paths.config(), b"", false).await.unwrap();
        assert!(runtime::materialize(&paths).await.is_err());

        let supervisor_paths = paths.clone();
        let supervisor = tokio::spawn(async move {
            run_supervisor(&supervisor_paths, Path::new("/usr/bin/true")).await
        });
        let started = Instant::now();
        loop {
            if supervisor.is_finished() {
                let result = supervisor.await.unwrap();
                panic!("supervisor exited instead of retrying: {result:?}");
            }
            let state = read_state(&paths).unwrap().unwrap_or_default();
            if state.degraded && state.restart_count > 0 {
                assert!(
                    state
                        .last_error
                        .as_deref()
                        .is_some_and(|error| error.contains("materialize"))
                );
                break;
            }
            assert!(started.elapsed() < Duration::from_secs(2));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(is_running(&paths).unwrap());

        request_stop(&paths, Duration::from_secs(3)).await.unwrap();
        supervisor.await.unwrap().unwrap();
        assert!(!is_running(&paths).unwrap());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn invalid_native_validation_is_retried_and_remains_stoppable() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(directory.path().join("home")).unwrap();
        runtime::ensure_initialized(&paths).await.unwrap();
        let core = directory.path().join("rejecting-core.sh");
        std::fs::write(
            &core,
            "#!/bin/sh\nif [ \"$1\" = -t ]; then exit 7; fi\nexit 0\n",
        )
        .unwrap();
        std::fs::set_permissions(&core, std::fs::Permissions::from_mode(0o700)).unwrap();

        let supervisor_paths = paths.clone();
        let supervisor_core = core.clone();
        let supervisor =
            tokio::spawn(async move { run_supervisor(&supervisor_paths, &supervisor_core).await });
        let started = Instant::now();
        loop {
            let state = read_state(&paths).unwrap().unwrap_or_default();
            if state.degraded && state.restart_count > 0 {
                assert!(
                    state
                        .last_error
                        .as_deref()
                        .is_some_and(|error| error.contains("validate"))
                );
                break;
            }
            assert!(started.elapsed() < Duration::from_secs(2));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(is_running(&paths).unwrap());

        request_stop(&paths, Duration::from_secs(3)).await.unwrap();
        supervisor.await.unwrap().unwrap();
        assert!(!is_running(&paths).unwrap());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn validation_helper_runs_checker_with_managed_paths() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(directory.path().join("home")).unwrap();
        paths.ensure().unwrap();
        let checker = directory.path().join("checker.sh");
        std::fs::write(
            &checker,
            "#!/bin/sh\n[ \"$1\" = -t ] && [ \"$2\" = -d ] && [ \"$4\" = -f ]\n",
        )
        .unwrap();
        std::fs::set_permissions(&checker, std::fs::Permissions::from_mode(0o700)).unwrap();
        let config = directory.path().join("config.yaml");
        std::fs::write(&config, b"mode: rule\n").unwrap();

        validate_config_with_timeout(&checker, &paths, &config, Duration::from_secs(2))
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn foreground_supervisor_stops_through_its_private_marker() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(directory.path().join("home")).unwrap();
        paths.ensure().unwrap();
        let core = directory.path().join("core.sh");
        std::fs::write(
            &core,
            "#!/bin/sh\nif [ \"$1\" = -t ]; then exit 0; fi\ntrap 'exit 0' TERM INT\nwhile :; do sleep 1; done\n",
        )
        .unwrap();
        std::fs::set_permissions(&core, std::fs::Permissions::from_mode(0o700)).unwrap();

        let supervisor_paths = paths.clone();
        let supervisor_core = core.clone();
        let supervisor =
            tokio::spawn(async move { run_supervisor(&supervisor_paths, &supervisor_core).await });
        let started = Instant::now();
        while !is_running(&paths).unwrap() {
            assert!(started.elapsed() < Duration::from_secs(2));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        request_stop(&paths, Duration::from_secs(3)).await.unwrap();
        supervisor.await.unwrap().unwrap();
        let stopped = status(&paths).unwrap();
        assert!(!stopped.running);
        assert!(stopped.core_pid.is_none());
    }

    #[tokio::test]
    async fn wait_or_stop_request_wakes_promptly_during_long_backoff() {
        let directory = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(directory.path().join("home")).unwrap();
        paths.ensure().unwrap();
        let mut signals = ShutdownSignals::new().unwrap();

        let writer_paths = paths.clone();
        let writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            atomic_write(&writer_paths.stop_request(), b"stop\n", false)
                .await
                .unwrap();
        });

        let started = Instant::now();
        let stopped = signals
            .wait_or_stop_request(&paths, Duration::from_secs(30))
            .await
            .unwrap();
        writer.await.unwrap();
        assert!(stopped);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn windows_paths_equivalent_handles_verbatim_and_unc_prefixes() {
        assert!(windows_paths_equivalent(
            Path::new(r"\\?\C:\Users\Alice\hsalc\cores\mihomo.exe"),
            Path::new(r"C:\Users\Alice\hsalc\cores\mihomo.exe"),
        ));
        assert!(windows_paths_equivalent(
            Path::new(r"\\?\c:/users/alice/mihomo.exe"),
            Path::new(r"C:\Users\Alice\mihomo.exe"),
        ));
        assert!(windows_paths_equivalent(
            Path::new(r"\\?\UNC\server\share\mihomo.exe"),
            Path::new(r"\\server\share\mihomo.exe"),
        ));
        assert!(!windows_paths_equivalent(
            Path::new(r"\\?\C:\Users\Alice\mihomo.exe"),
            Path::new(r"C:\Users\Bob\mihomo.exe"),
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn validation_cancels_child_on_drop_and_flushes_failure_logs() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(directory.path().join("home")).unwrap();
        paths.ensure().unwrap();
        let config = directory.path().join("config.yaml");
        std::fs::write(&config, b"mode: rule\n").unwrap();

        let failing_checker = directory.path().join("failing-checker.sh");
        std::fs::write(
            &failing_checker,
            "#!/bin/sh\necho 'invalid proxy syntax' >&2\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&failing_checker, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            validate_config_with_timeout(&failing_checker, &paths, &config, Duration::from_secs(2))
                .await
                .is_err()
        );
        let log = std::fs::read_to_string(paths.supervisor_log()).unwrap();
        assert!(log.contains("invalid proxy syntax"));

        let pid_file = directory.path().join("slow.pid");
        let slow_checker = directory.path().join("slow-checker.sh");
        std::fs::write(
            &slow_checker,
            format!("#!/bin/sh\necho $$ > {}\nsleep 30\n", pid_file.display()),
        )
        .unwrap();
        std::fs::set_permissions(&slow_checker, std::fs::Permissions::from_mode(0o700)).unwrap();
        let validation = tokio::spawn({
            let slow_checker = slow_checker.clone();
            let paths = paths.clone();
            let config = config.clone();
            async move {
                let _ = validate_config_with_timeout(
                    &slow_checker,
                    &paths,
                    &config,
                    Duration::from_secs(30),
                )
                .await;
            }
        });
        let started = Instant::now();
        let child_pid: u32 = loop {
            if let Ok(text) = std::fs::read_to_string(&pid_file)
                && let Ok(pid) = text.trim().parse::<u32>()
            {
                break pid;
            }
            assert!(started.elapsed() < Duration::from_secs(2));
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        validation.abort();
        let _ = validation.await;
        let stopped = Instant::now();
        while unix_group_exists(child_pid).unwrap_or(false) {
            assert!(stopped.elapsed() < Duration::from_secs(2));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}
