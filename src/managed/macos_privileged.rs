use anyhow::{Result, bail};

use super::paths::AppPaths;

#[cfg(target_os = "macos")]
use std::{
    fs,
    io::Read as _,
    os::unix::{fs::PermissionsExt as _, process::CommandExt as _},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

#[cfg(target_os = "macos")]
use anyhow::Context as _;
#[cfg(target_os = "macos")]
use serde::{Deserialize, Serialize};
#[cfg(target_os = "macos")]
use sha2::{Digest as _, Sha256};

#[cfg(target_os = "macos")]
use super::{core::InstalledCore, tun::TunPrivilegeState};

#[cfg(target_os = "macos")]
const RECEIPT_VERSION: u8 = 1;
#[cfg(target_os = "macos")]
const MAX_RUNTIME_CONFIG_BYTES: u64 = 32 * 1024 * 1024;

#[cfg(target_os = "macos")]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct PrivilegedReceipt {
    version: u8,
    identity: String,
    uid: u32,
    username: String,
    home: PathBuf,
    launcher: PathBuf,
    launcher_sha256: String,
    core: PathBuf,
    core_sha256: String,
    runtime: PathBuf,
}

#[cfg(target_os = "macos")]
pub async fn prepare(paths: &AppPaths, core: &InstalledCore) -> Result<TunPrivilegeState> {
    let receipt = expected_receipt(paths, core)?;
    if installation_matches(&receipt)? {
        return Ok(state(&receipt, false));
    }
    let executable = std::env::current_exe()
        .context("failed to locate the hsalc executable")?
        .canonicalize()
        .context("failed to resolve the hsalc executable")?;
    let script = install_script(&receipt, &executable, &core.path)?;
    run_administrator_script(
        &script,
        "hsalc needs administrator access to prepare managed TUN networking",
    )
    .await?;
    if !installation_matches(&receipt)? {
        bail!("macOS TUN preparation completed, but the privileged launcher is incomplete");
    }
    Ok(state(&receipt, true))
}

#[cfg(target_os = "macos")]
pub fn status(paths: &AppPaths, core: &InstalledCore) -> Result<TunPrivilegeState> {
    let receipt = expected_receipt(paths, core)?;
    Ok(state(&receipt, false).with_prepared(installation_matches(&receipt)?))
}

#[cfg(target_os = "macos")]
pub async fn cleanup(paths: &AppPaths) -> Result<bool> {
    let identity = identity(paths)?;
    let artifacts = ArtifactPaths::new(&identity);
    if !artifacts.any_exists() && !artifacts.directory.exists() {
        return Ok(false);
    }
    let script = format!(
        "/bin/rm -f -- {} {} {} {} {} {} {} {} {} {}; /bin/rmdir -- {} 2>/dev/null || true; /bin/rmdir -- {} 2>/dev/null || true",
        shell_quote(&artifacts.sudoers),
        shell_quote(&artifacts.launcher),
        shell_quote(&artifacts.core),
        shell_quote(&artifacts.receipt),
        shell_quote(&artifacts.runtime),
        shell_quote(&installing_path(&artifacts.sudoers)),
        shell_quote(&installing_path(&artifacts.launcher)),
        shell_quote(&installing_path(&artifacts.core)),
        shell_quote(&installing_path(&artifacts.receipt)),
        shell_quote(&installing_path(&artifacts.runtime)),
        shell_quote(&artifacts.directory),
        shell_quote(Path::new("/Library/Application Support/hsalc")),
    );
    run_administrator_script(
        &script,
        "hsalc needs administrator access to remove managed TUN networking",
    )
    .await?;
    if artifacts.any_exists() || artifacts.directory.exists() {
        bail!("macOS privileged TUN files remain after cleanup");
    }
    Ok(true)
}

#[cfg(not(target_os = "macos"))]
pub async fn cleanup(_paths: &AppPaths) -> Result<bool> {
    Ok(false)
}

#[cfg(target_os = "macos")]
pub fn core_command(paths: &AppPaths) -> Result<Option<Command>> {
    let settings_bytes = fs::read(paths.settings())
        .with_context(|| format!("failed to read {}", paths.settings().display()))?;
    let settings: super::runtime::Settings =
        serde_json::from_slice(&settings_bytes).context("managed settings are invalid JSON")?;
    if !settings.tun.as_ref().is_some_and(|tun| tun.enabled) {
        return Ok(None);
    }
    let identity = identity(paths)?;
    let artifacts = ArtifactPaths::new(&identity);
    if !artifacts.launcher.is_file() || !artifacts.receipt.is_file() {
        bail!(
            "managed TUN is enabled, but its macOS privileged launcher is missing; run `hsalc network tun prepare`"
        );
    }
    let mut command = Command::new("/usr/bin/sudo");
    command
        .arg("-n")
        .arg("--")
        .arg(&artifacts.launcher)
        .arg("privileged-run")
        .arg(identity);
    Ok(Some(command))
}

#[cfg(target_os = "macos")]
pub fn stop_process_group(paths: &AppPaths, pid: u32, signal: &str) -> Result<()> {
    if !matches!(signal, "TERM" | "KILL") {
        bail!("invalid privileged process signal");
    }
    let identity = identity(paths)?;
    let launcher = ArtifactPaths::new(&identity).launcher;
    let output = Command::new("/usr/bin/sudo")
        .arg("-n")
        .arg("--")
        .arg(launcher)
        .arg("privileged-stop")
        .arg(identity)
        .arg(pid.to_string())
        .arg(signal)
        .stdin(Stdio::null())
        .output()
        .context("failed to invoke the macOS privileged TUN stopper")?;
    if output.status.success() {
        return Ok(());
    }
    let detail = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    if detail.is_empty() {
        bail!("macOS privileged TUN stopper failed with {}", output.status);
    }
    bail!("macOS privileged TUN stopper failed: {detail}")
}

#[cfg(target_os = "macos")]
pub fn process_group_is_managed(paths: &AppPaths, pid: u32) -> Result<bool> {
    if pid <= 1 {
        return Ok(false);
    }
    let identity = identity(paths)?;
    if !ArtifactPaths::new(&identity).receipt.is_file() {
        return Ok(false);
    }
    let receipt = read_privileged_receipt(&identity)?;
    process_group_contains_core(&receipt, pid)
}

#[cfg(target_os = "macos")]
pub fn privileged_run(requested_identity: &str) -> Result<()> {
    require_root()?;
    let receipt = read_privileged_receipt(requested_identity)?;
    require_invoking_user(&receipt)?;
    let executable = std::env::current_exe()
        .context("failed to locate the privileged launcher")?
        .canonicalize()
        .context("failed to resolve the privileged launcher")?;
    if executable != receipt.launcher || hash_file(&executable)? != receipt.launcher_sha256 {
        bail!("privileged launcher integrity verification failed");
    }
    if hash_file(&receipt.core)? != receipt.core_sha256 {
        bail!("privileged Mihomo integrity verification failed");
    }
    let source_runtime = receipt.home.join("runtime.yaml");
    let metadata = fs::symlink_metadata(&source_runtime)
        .with_context(|| format!("failed to inspect {}", source_runtime.display()))?;
    if !metadata.file_type().is_file() || metadata.len() > MAX_RUNTIME_CONFIG_BYTES {
        bail!("managed runtime configuration is not a bounded regular file");
    }
    let runtime = fs::read(&source_runtime)
        .with_context(|| format!("failed to read {}", source_runtime.display()))?;
    let temporary = installing_path(&receipt.runtime);
    fs::write(&temporary, runtime)
        .with_context(|| format!("failed to write {}", temporary.display()))?;
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("failed to protect {}", temporary.display()))?;
    fs::rename(&temporary, &receipt.runtime)
        .with_context(|| format!("failed to replace {}", receipt.runtime.display()))?;

    let error = Command::new(&receipt.core)
        .arg("-d")
        .arg(&receipt.home)
        .arg("-f")
        .arg(&receipt.runtime)
        .current_dir(&receipt.home)
        .exec();
    Err(error).context("failed to execute privileged Mihomo")
}

#[cfg(not(target_os = "macos"))]
pub fn privileged_run(_identity: &str) -> Result<()> {
    bail!("the privileged launcher is only available on macOS")
}

#[cfg(target_os = "macos")]
pub fn privileged_stop(requested_identity: &str, pid: u32, signal: &str) -> Result<()> {
    require_root()?;
    let receipt = read_privileged_receipt(requested_identity)?;
    require_invoking_user(&receipt)?;
    if pid <= 1 || !matches!(signal, "TERM" | "KILL") {
        bail!("invalid privileged stop request");
    }
    if !process_group_contains_core(&receipt, pid)? {
        bail!("refusing to signal a process group not owned by managed Mihomo");
    }
    let status = Command::new("/bin/kill")
        .arg(format!("-{signal}"))
        .arg("--")
        .arg(format!("-{pid}"))
        .status()
        .context("failed to signal privileged Mihomo")?;
    if !status.success() {
        bail!("failed to signal privileged Mihomo process group {pid}");
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn process_group_contains_core(receipt: &PrivilegedReceipt, pid: u32) -> Result<bool> {
    let output = Command::new("/bin/ps")
        .args(["-axo", "pgid=,command="])
        .output()
        .context("failed to inspect the privileged process group")?;
    if !output.status.success() {
        bail!("failed to inspect the privileged process group");
    }
    let processes = String::from_utf8(output.stdout)
        .context("privileged process inspection returned non-UTF-8 output")?;
    let core = receipt
        .core
        .to_str()
        .context("privileged core path is not valid UTF-8")?;
    let owns_group = processes.lines().any(|line| {
        let line = line.trim();
        let Some((group, command)) = line.split_once(char::is_whitespace) else {
            return false;
        };
        group == pid.to_string()
            && command
                .trim_start()
                .strip_prefix(core)
                .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with(char::is_whitespace))
    });
    Ok(owns_group)
}

#[cfg(not(target_os = "macos"))]
pub fn privileged_stop(_identity: &str, _pid: u32, _signal: &str) -> Result<()> {
    bail!("the privileged stopper is only available on macOS")
}

#[cfg(target_os = "macos")]
impl TunPrivilegeState {
    fn with_prepared(mut self, prepared: bool) -> Self {
        self.prepared = prepared;
        self
    }
}

#[cfg(target_os = "macos")]
fn state(receipt: &PrivilegedReceipt, changed: bool) -> TunPrivilegeState {
    TunPrivilegeState {
        platform: "macos",
        binary: receipt.core.clone(),
        prepared: true,
        changed,
        mechanism: "restricted-sudo-launcher",
    }
}

#[cfg(target_os = "macos")]
#[derive(Debug)]
struct ArtifactPaths {
    directory: PathBuf,
    launcher: PathBuf,
    core: PathBuf,
    receipt: PathBuf,
    runtime: PathBuf,
    sudoers: PathBuf,
}

#[cfg(target_os = "macos")]
impl ArtifactPaths {
    fn new(identity: &str) -> Self {
        let directory = PathBuf::from("/Library/Application Support/hsalc").join(identity);
        Self {
            launcher: PathBuf::from(format!(
                "/Library/PrivilegedHelperTools/io.github.hsalc.mihomo.{identity}"
            )),
            core: directory.join("mihomo"),
            receipt: directory.join("launcher.json"),
            runtime: directory.join("runtime.yaml"),
            sudoers: PathBuf::from(format!("/etc/sudoers.d/hsalc-{identity}")),
            directory,
        }
    }

    fn any_exists(&self) -> bool {
        [
            &self.launcher,
            &self.core,
            &self.receipt,
            &self.runtime,
            &self.sudoers,
        ]
        .into_iter()
        .any(|path| path.exists() || installing_path(path).exists())
    }
}

#[cfg(target_os = "macos")]
fn expected_receipt(paths: &AppPaths, core: &InstalledCore) -> Result<PrivilegedReceipt> {
    let identity = identity(paths)?;
    let artifacts = ArtifactPaths::new(&identity);
    let executable = std::env::current_exe()
        .context("failed to locate the hsalc executable")?
        .canonicalize()
        .context("failed to resolve the hsalc executable")?;
    let home = paths
        .home()
        .canonicalize()
        .with_context(|| format!("failed to resolve {}", paths.home().display()))?;
    let uid = numeric_id("-u")?;
    let username = command_text("/usr/bin/id", &["-un"], "user name")?;
    validate_username(&username)?;
    Ok(PrivilegedReceipt {
        version: RECEIPT_VERSION,
        identity,
        uid,
        username,
        home,
        launcher: artifacts.launcher,
        launcher_sha256: hash_file(&executable)?,
        core: artifacts.core,
        core_sha256: core.metadata.binary_sha256.clone(),
        runtime: artifacts.runtime,
    })
}

#[cfg(target_os = "macos")]
fn installation_matches(expected: &PrivilegedReceipt) -> Result<bool> {
    let artifacts = ArtifactPaths::new(&expected.identity);
    if !artifacts.launcher.is_file()
        || !artifacts.core.is_file()
        || !artifacts.receipt.is_file()
        || !artifacts.sudoers.is_file()
    {
        return Ok(false);
    }
    let bytes = fs::read(&artifacts.receipt)
        .with_context(|| format!("failed to read {}", artifacts.receipt.display()))?;
    let actual: PrivilegedReceipt =
        serde_json::from_slice(&bytes).context("macOS privileged TUN receipt is invalid JSON")?;
    Ok(actual == *expected
        && hash_file(&artifacts.launcher)? == expected.launcher_sha256
        && hash_file(&artifacts.core)? == expected.core_sha256)
}

#[cfg(target_os = "macos")]
fn install_script(
    receipt: &PrivilegedReceipt,
    executable: &Path,
    source_core: &Path,
) -> Result<String> {
    let artifacts = ArtifactPaths::new(&receipt.identity);
    let receipt_json = serde_json::to_string_pretty(receipt)
        .context("failed to serialize the macOS privileged TUN receipt")?;
    let sudoers = format!(
        "{} ALL=(root) NOPASSWD: {} privileged-run {}, {} privileged-stop {} *\n",
        receipt.username,
        artifacts.launcher.display(),
        receipt.identity,
        artifacts.launcher.display(),
        receipt.identity,
    );
    let launcher_temp = installing_path(&artifacts.launcher);
    let core_temp = installing_path(&artifacts.core);
    let receipt_temp = installing_path(&artifacts.receipt);
    let sudoers_temp = installing_path(&artifacts.sudoers);
    Ok(format!(
        "set -eu; \
         /bin/mkdir -p -- {directory}; \
         /usr/sbin/chown root:wheel {directory}; /bin/chmod 755 {directory}; \
         /bin/cp -f -- {executable} {launcher_temp}; \
         /bin/cp -f -- {source_core} {core_temp}; \
         launcher_hash=$(/usr/bin/shasum -a 256 {launcher_temp} | /usr/bin/cut -d ' ' -f 1); \
         core_hash=$(/usr/bin/shasum -a 256 {core_temp} | /usr/bin/cut -d ' ' -f 1); \
         [ \"$launcher_hash\" = {launcher_hash} ]; [ \"$core_hash\" = {core_hash} ]; \
         /usr/bin/printf '%s' {receipt_json} > {receipt_temp}; \
         /usr/bin/printf '%s' {sudoers_text} > {sudoers_temp}; \
         /usr/sbin/chown root:wheel {launcher_temp} {core_temp} {receipt_temp} {sudoers_temp}; \
         /bin/chmod 755 {launcher_temp} {core_temp}; /bin/chmod 444 {receipt_temp}; /bin/chmod 440 {sudoers_temp}; \
         /usr/sbin/visudo -cf {sudoers_temp}; \
         /bin/mv -f -- {launcher_temp} {launcher}; /bin/mv -f -- {core_temp} {core}; \
         /bin/mv -f -- {receipt_temp} {receipt}; /bin/mv -f -- {sudoers_temp} {sudoers_path}",
        directory = shell_quote(&artifacts.directory),
        executable = shell_quote(executable),
        launcher_temp = shell_quote(&launcher_temp),
        source_core = shell_quote(source_core),
        core_temp = shell_quote(&core_temp),
        launcher_hash = shell_quote_text(&receipt.launcher_sha256),
        core_hash = shell_quote_text(&receipt.core_sha256),
        receipt_json = shell_quote_text(&receipt_json),
        sudoers_text = shell_quote_text(&sudoers),
        receipt_temp = shell_quote(&receipt_temp),
        sudoers_temp = shell_quote(&sudoers_temp),
        launcher = shell_quote(&artifacts.launcher),
        core = shell_quote(&artifacts.core),
        receipt = shell_quote(&artifacts.receipt),
        sudoers_path = shell_quote(&artifacts.sudoers),
    ))
}

#[cfg(target_os = "macos")]
async fn run_administrator_script(script: &str, prompt: &str) -> Result<()> {
    let script = apple_script_string(script);
    let prompt = apple_script_string(prompt);
    let expression = format!(
        "do shell script \"{script}\" with administrator privileges with prompt \"{prompt}\""
    );
    let output = tokio::process::Command::new("/usr/bin/osascript")
        .args(["-e", &expression])
        .kill_on_drop(true)
        .output()
        .await
        .context("failed to request macOS administrator authorization")?;
    if output.status.success() {
        return Ok(());
    }
    let detail = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    if detail.is_empty() {
        bail!(
            "macOS administrator operation failed with {}",
            output.status
        );
    }
    bail!("macOS administrator operation failed: {detail}")
}

#[cfg(target_os = "macos")]
fn read_privileged_receipt(requested_identity: &str) -> Result<PrivilegedReceipt> {
    validate_identity(requested_identity)?;
    let path = ArtifactPaths::new(requested_identity).receipt;
    let bytes = fs::read(&path).with_context(|| format!("failed to read {}", path.display()))?;
    let receipt: PrivilegedReceipt =
        serde_json::from_slice(&bytes).context("privileged launcher receipt is invalid JSON")?;
    if receipt.version != RECEIPT_VERSION || receipt.identity != requested_identity {
        bail!("privileged launcher receipt identity is invalid");
    }
    Ok(receipt)
}

#[cfg(target_os = "macos")]
fn require_root() -> Result<()> {
    if numeric_id("-u")? != 0 {
        bail!("the privileged launcher must run as root through its restricted sudo rule");
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn require_invoking_user(receipt: &PrivilegedReceipt) -> Result<()> {
    let sudo_uid = std::env::var("SUDO_UID").context("privileged launcher is missing SUDO_UID")?;
    if sudo_uid.parse::<u32>().ok() != Some(receipt.uid) {
        bail!("privileged launcher was invoked by an unexpected user");
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn identity(paths: &AppPaths) -> Result<String> {
    super::service::service_suffix(paths)
}

#[cfg(target_os = "macos")]
fn validate_identity(identity: &str) -> Result<()> {
    if identity.len() != 16 || !identity.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("privileged launcher identity is invalid");
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn validate_username(username: &str) -> Result<()> {
    if username.is_empty()
        || !username
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("current user name cannot be represented safely in sudoers");
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn numeric_id(flag: &str) -> Result<u32> {
    command_text("/usr/bin/id", &[flag], "numeric user identifier")?
        .parse()
        .context("id returned an invalid numeric user identifier")
}

#[cfg(target_os = "macos")]
fn command_text(program: &str, args: &[&str], label: &str) -> Result<String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("failed to read {label}"))?;
    if !output.status.success() {
        bail!("failed to read {label}: {}", output.status);
    }
    let value =
        String::from_utf8(output.stdout).with_context(|| format!("{label} is not valid UTF-8"))?;
    let value = value.trim().to_owned();
    if value.is_empty() || value.chars().any(char::is_control) {
        bail!("{label} is invalid");
    }
    Ok(value)
}

#[cfg(target_os = "macos")]
fn hash_file(path: &Path) -> Result<String> {
    let mut file =
        fs::File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .with_context(|| format!("failed to read {}", path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(crate::encoding::lower_hex(&hasher.finalize()))
}

#[cfg(target_os = "macos")]
fn shell_quote(path: &Path) -> String {
    shell_quote_text(&path.to_string_lossy())
}

#[cfg(target_os = "macos")]
fn installing_path(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.installing", path.to_string_lossy()))
}

#[cfg(target_os = "macos")]
fn shell_quote_text(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

#[cfg(target_os = "macos")]
fn apple_script_string(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "macos")]
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn shell_and_apple_script_escaping_preserve_metacharacters() {
        assert_eq!(shell_quote_text("a'b"), "'a'\\''b'");
        assert_eq!(apple_script_string("a\\b\"c"), "a\\\\b\\\"c");
    }
}
