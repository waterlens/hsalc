use std::{fs::OpenOptions, net::SocketAddr, path::PathBuf};

use anyhow::{Context, Result, bail};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use serde_yaml::Value;
use sha2::{Digest, Sha256};

use super::paths::{AppPaths, atomic_write, secure_file};
use crate::encoding::lower_hex;

const MAX_CONFIG_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_CONFIG: &str = r"mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
ipv6: false
dns:
  enable: true
  listen: 127.0.0.1:1053
  nameserver:
    - https://1.1.1.1/dns-query
proxies: []
proxy-groups: []
rules:
  - MATCH,DIRECT
";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    #[serde(default = "default_controller_listen")]
    pub controller_listen: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tun: Option<TunSettings>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TunSettings {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            controller_listen: default_controller_listen(),
            tun: None,
        }
    }
}

fn default_controller_listen() -> String {
    "127.0.0.1:9090".to_owned()
}

#[derive(Debug)]
pub struct MaterializedConfig {
    pub bytes: Vec<u8>,
    pub source: PathBuf,
    pub destination: PathBuf,
    pub current: PathBuf,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProfileIndex {
    active: Option<String>,
    #[serde(default)]
    profiles: Vec<ProfileEntry>,
}

#[derive(Deserialize)]
struct ProfileEntry {
    id: String,
    file: String,
}

pub async fn ensure_initialized(paths: &AppPaths) -> Result<()> {
    paths.ensure()?;
    let _initialization = lock_initialization(paths).await?;
    if !paths.settings().exists() {
        write_settings(paths, &Settings::default()).await?;
    }
    if !paths.secret().exists() {
        let mut random = [0_u8; 32];
        getrandom::fill(&mut random).context("failed to generate controller secret")?;
        let mut secret = lower_hex(&random);
        secret.push('\n');
        atomic_write(&paths.secret(), secret.as_bytes(), false).await?;
    }
    if !paths.config().exists() {
        atomic_write(&paths.config(), DEFAULT_CONFIG.as_bytes(), false).await?;
    }
    Ok(())
}

pub async fn read_settings(paths: &AppPaths) -> Result<Settings> {
    match tokio::fs::read(paths.settings()).await {
        Ok(bytes) => {
            let settings: Settings =
                serde_json::from_slice(&bytes).context("managed settings are invalid JSON")?;
            validate_settings(&settings)?;
            Ok(settings)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
        Err(error) => {
            Err(error).with_context(|| format!("failed to read {}", paths.settings().display()))
        }
    }
}

pub async fn write_settings(paths: &AppPaths, settings: &Settings) -> Result<()> {
    validate_settings(settings)?;
    let bytes = serde_json::to_vec_pretty(settings).context("failed to serialize settings")?;
    atomic_write(&paths.settings(), &bytes, false).await
}

pub async fn read_secret(paths: &AppPaths) -> Result<String> {
    let secret = tokio::fs::read_to_string(paths.secret())
        .await
        .with_context(|| format!("failed to read {}", paths.secret().display()))?;
    let secret = secret.trim_end_matches(['\r', '\n']);
    if secret.is_empty() {
        bail!("managed controller secret is empty");
    }
    Ok(secret.to_owned())
}

pub async fn materialize(paths: &AppPaths) -> Result<MaterializedConfig> {
    let _snapshot = lock_profile_snapshot(paths).await?;
    let materialized = prepare(paths).await?;
    commit(&materialized).await?;
    cleanup_snapshots(paths, &materialized.destination).await?;
    Ok(materialized)
}

pub async fn prepare(paths: &AppPaths) -> Result<MaterializedConfig> {
    ensure_initialized(paths).await?;
    let source = selected_source(paths)
        .await?
        .unwrap_or_else(|| paths.config());
    let bytes = tokio::fs::read(&source)
        .await
        .with_context(|| format!("failed to read {}", source.display()))?;
    enforce_config_size(&bytes)?;
    let settings = read_settings(paths).await?;
    let secret = read_secret(paths).await?;
    #[cfg(unix)]
    let controller_socket = {
        use std::os::unix::ffi::OsStrExt;
        let socket = paths.controller_socket();
        if socket.as_os_str().as_bytes().len() > 100 {
            bail!("managed home is too long for a Unix controller socket; choose a shorter --home");
        }
        Some(
            socket
                .to_str()
                .context("managed controller socket path is not valid UTF-8")?
                .to_owned(),
        )
    };
    #[cfg(not(unix))]
    let controller_socket: Option<String> = None;
    let bytes = compile(
        &bytes,
        &settings.controller_listen,
        &secret,
        controller_socket.as_deref(),
        settings.tun.as_ref(),
    )?;
    let digest = Sha256::digest(&bytes);
    let mut name = lower_hex(&digest);
    name.push_str(".yaml");
    let destination = paths.runtime_dir().join(name);
    Ok(MaterializedConfig {
        bytes,
        source,
        destination,
        current: paths.runtime_config(),
    })
}

pub async fn commit(materialized: &MaterializedConfig) -> Result<()> {
    atomic_write(&materialized.destination, &materialized.bytes, false).await?;
    atomic_write(&materialized.current, &materialized.bytes, false).await
}

pub(crate) async fn cleanup_snapshots(paths: &AppPaths, keep: &std::path::Path) -> Result<()> {
    let mut entries = match tokio::fs::read_dir(paths.runtime_dir()).await {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("failed to inspect runtime snapshots"),
    };
    while let Some(entry) = entries
        .next_entry()
        .await
        .context("failed to inspect runtime snapshot")?
    {
        let path = entry.path();
        if path == keep {
            continue;
        }
        let file_type = entry
            .file_type()
            .await
            .context("failed to inspect runtime snapshot type")?;
        if file_type.is_file()
            && path
                .extension()
                .is_some_and(|extension| extension == "yaml")
        {
            tokio::fs::remove_file(&path)
                .await
                .with_context(|| format!("failed to remove {}", path.display()))?;
        }
    }
    Ok(())
}

pub async fn selected_source(paths: &AppPaths) -> Result<Option<PathBuf>> {
    if let Some(profile) = active_profile_path(paths).await? {
        return Ok(Some(profile));
    }
    Ok(paths.config().exists().then(|| paths.config()))
}

pub fn compile(
    source: &[u8],
    controller_listen: &str,
    secret: &str,
    controller_socket: Option<&str>,
    tun: Option<&TunSettings>,
) -> Result<Vec<u8>> {
    enforce_config_size(source)?;
    validate_controller_listen(controller_listen)?;
    if secret.is_empty() || secret.chars().any(char::is_control) {
        bail!("controller secret is invalid");
    }
    let mut document: Value =
        serde_yaml::from_slice(source).context("configuration is not valid YAML")?;
    let mapping = document
        .as_mapping_mut()
        .context("configuration must be a YAML mapping")?;
    if let Some(socket) = controller_socket {
        if socket.is_empty() || socket.chars().any(char::is_control) {
            bail!("managed controller socket path is invalid");
        }
        mapping.remove(Value::String("external-controller".into()));
        mapping.insert(
            Value::String("external-controller-unix".into()),
            Value::String(socket.to_owned()),
        );
    } else {
        mapping.insert(
            Value::String("external-controller".into()),
            Value::String(controller_listen.to_owned()),
        );
        mapping.remove(Value::String("external-controller-unix".into()));
    }
    mapping.insert(
        Value::String("secret".into()),
        Value::String(secret.to_owned()),
    );
    for key in ["external-controller-pipe", "external-controller-tls"] {
        mapping.remove(Value::String(key.to_owned()));
    }
    if let Some(tun) = tun {
        apply_tun_settings(mapping, tun)?;
    }
    serde_yaml::to_string(&document)
        .context("failed to serialize runtime configuration")
        .map(String::into_bytes)
}

fn apply_tun_settings(mapping: &mut serde_yaml::Mapping, settings: &TunSettings) -> Result<()> {
    if let Some(stack) = settings.stack.as_deref()
        && !matches!(stack, "mixed" | "gvisor" | "system")
    {
        bail!("managed TUN stack must be mixed, gvisor, or system");
    }
    let key = Value::String("tun".to_owned());
    if mapping.get(&key).is_none_or(Value::is_null) {
        mapping.insert(key.clone(), Value::Mapping(serde_yaml::Mapping::new()));
    }
    let tun = mapping
        .get_mut(&key)
        .and_then(Value::as_mapping_mut)
        .context("configuration `tun` setting must be a mapping")?;
    tun.insert(
        Value::String("enable".to_owned()),
        Value::Bool(settings.enabled),
    );
    if let Some(stack) = &settings.stack {
        tun.insert(
            Value::String("stack".to_owned()),
            Value::String(stack.clone()),
        );
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    apply_unix_tun_defaults(tun);
    #[cfg(target_os = "macos")]
    apply_macos_tun_defaults(tun);
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn apply_unix_tun_defaults(tun: &mut serde_yaml::Mapping) {
    let defaults = [
        ("auto-route", Value::Bool(true)),
        ("auto-detect-interface", Value::Bool(true)),
        ("strict-route", Value::Bool(true)),
        (
            "dns-hijack",
            Value::Sequence(vec![
                Value::String("any:53".to_owned()),
                Value::String("tcp://any:53".to_owned()),
            ]),
        ),
    ];
    for (name, value) in defaults {
        let key = Value::String(name.to_owned());
        if !tun.contains_key(&key) {
            tun.insert(key, value);
        }
    }
}

#[cfg(target_os = "macos")]
fn apply_macos_tun_defaults(tun: &mut serde_yaml::Mapping) {
    let defaults = [
        ("stack", Value::String("mixed".to_owned())),
        ("mtu", Value::Number(1500.into())),
    ];
    for (name, value) in defaults {
        let key = Value::String(name.to_owned());
        if !tun.contains_key(&key) {
            tun.insert(key, value);
        }
    }
}

async fn active_profile_path(paths: &AppPaths) -> Result<Option<PathBuf>> {
    let index_path = paths.home().join("profiles.json");
    let bytes = match tokio::fs::read(&index_path).await {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to read {}", index_path.display()));
        }
    };
    let index: ProfileIndex =
        serde_json::from_slice(&bytes).context("profile index is invalid JSON")?;
    let Some(active) = index.active else {
        return Ok(None);
    };
    if active.is_empty()
        || !active
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
    {
        bail!("profile index contains an invalid active identifier");
    }
    let entry = index
        .profiles
        .iter()
        .find(|entry| entry.id == active)
        .context("profile index refers to a missing active profile")?;
    let expected = format!("profiles/{active}.yaml");
    if entry.file != expected {
        bail!("profile index contains an invalid active document path");
    }
    Ok(Some(paths.home().join(expected)))
}

fn enforce_config_size(bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() {
        bail!("configuration is empty");
    }
    if bytes.len() > MAX_CONFIG_BYTES {
        bail!("configuration exceeds the {MAX_CONFIG_BYTES} byte limit");
    }
    Ok(())
}

fn validate_controller_listen(value: &str) -> Result<()> {
    if value.is_empty() || value.trim() != value || value.chars().any(char::is_control) {
        bail!("controller listen address is invalid");
    }
    let address: SocketAddr = value
        .parse()
        .context("controller listen address must be an IP address and port")?;
    if !address.ip().is_loopback() {
        bail!("managed controller must listen on a loopback address");
    }
    if address.port() == 0 {
        bail!("controller listen port must be greater than zero");
    }
    Ok(())
}

fn validate_settings(settings: &Settings) -> Result<()> {
    validate_controller_listen(&settings.controller_listen)?;
    if let Some(stack) = settings.tun.as_ref().and_then(|tun| tun.stack.as_deref())
        && !matches!(stack, "mixed" | "gvisor" | "system")
    {
        bail!("managed TUN stack must be mixed, gvisor, or system");
    }
    Ok(())
}

pub(crate) struct ProfileSnapshotLock(std::fs::File);

struct InitializationLock(std::fs::File);

impl Drop for InitializationLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.0);
    }
}

async fn lock_initialization(paths: &AppPaths) -> Result<InitializationLock> {
    let lock_path = paths.home().join("initialize.lock");
    tokio::task::spawn_blocking(move || {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .with_context(|| format!("failed to open {}", lock_path.display()))?;
        secure_file(&lock_path, false)?;
        file.lock_exclusive()
            .with_context(|| format!("failed to lock {}", lock_path.display()))?;
        Ok(InitializationLock(file))
    })
    .await
    .context("managed initialization lock task failed")?
}

impl Drop for ProfileSnapshotLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.0);
    }
}

pub(crate) async fn lock_profile_snapshot(paths: &AppPaths) -> Result<ProfileSnapshotLock> {
    paths.ensure()?;
    let lock_path = paths.home().join("profiles.lock");
    tokio::task::spawn_blocking(move || {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .with_context(|| format!("failed to open {}", lock_path.display()))?;
        crate::managed::paths::secure_file(&lock_path, false)?;
        file.lock_exclusive()
            .with_context(|| format!("failed to lock {}", lock_path.display()))?;
        Ok(ProfileSnapshotLock(file))
    })
    .await
    .context("profile snapshot lock task failed")?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compilation_injects_private_control_settings() {
        let compiled = compile(
            b"mode: rule\nexternal-controller-unix: /tmp/core.sock\nexternal-controller-pipe: core-pipe\nexternal-controller-tls: 0.0.0.0:9443\n",
            "127.0.0.1:9090",
            "secret-value",
            Some("/tmp/hsalc-test.sock"),
            None,
        )
        .unwrap();
        let value: Value = serde_yaml::from_slice(&compiled).unwrap();
        assert!(value.get("external-controller").is_none());
        assert_eq!(value["external-controller-unix"], "/tmp/hsalc-test.sock");
        assert_eq!(value["secret"], "secret-value");
        assert!(value.get("external-controller-pipe").is_none());
        assert!(value.get("external-controller-tls").is_none());
    }

    #[test]
    fn compilation_persists_managed_tun_state_without_discarding_profile_options() {
        let settings = TunSettings {
            enabled: true,
            stack: Some("system".to_owned()),
        };
        let compiled = compile(
            br"tun:
  enable: false
  auto-route: false
  auto-detect-interface: false
  strict-route: false
  dns-hijack:
    - 127.0.0.1:5353
",
            "127.0.0.1:9090",
            "secret-value",
            None,
            Some(&settings),
        )
        .unwrap();
        let value: Value = serde_yaml::from_slice(&compiled).unwrap();

        assert_eq!(value["tun"]["enable"], true);
        assert_eq!(value["tun"]["stack"], "system");
        assert_eq!(value["tun"]["auto-route"], false);
        assert_eq!(value["tun"]["auto-detect-interface"], false);
        assert_eq!(value["tun"]["strict-route"], false);
        assert_eq!(value["tun"]["dns-hijack"][0], "127.0.0.1:5353");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn compilation_injects_unix_tun_routing_defaults() {
        let settings = TunSettings {
            enabled: true,
            stack: None,
        };
        let compiled = compile(
            br"mode: rule
",
            "127.0.0.1:9090",
            "secret-value",
            None,
            Some(&settings),
        )
        .unwrap();
        let value: Value = serde_yaml::from_slice(&compiled).unwrap();

        assert_eq!(value["tun"]["enable"], true);
        assert_eq!(value["tun"]["auto-route"], true);
        assert_eq!(value["tun"]["auto-detect-interface"], true);
        assert_eq!(value["tun"]["strict-route"], true);
        assert_eq!(value["tun"]["dns-hijack"][0], "any:53");
        assert_eq!(value["tun"]["dns-hijack"][1], "tcp://any:53");
        #[cfg(target_os = "macos")]
        {
            assert_eq!(value["tun"]["stack"], "mixed");
            assert_eq!(value["tun"]["mtu"], 1500);
        }
    }

    #[test]
    fn compilation_rejects_non_loopback_control_address() {
        assert!(compile(b"mode: rule\n", "0.0.0.0:9090", "secret", None, None).is_err());
    }

    #[test]
    fn controller_listen_requires_a_nonzero_loopback_socket_address() {
        assert!(validate_controller_listen("127.0.0.1:9090").is_ok());
        assert!(validate_controller_listen("[::1]:9090").is_ok());
        for invalid in [
            "127.0.0.1:0",
            "[::1]:0",
            "localhost:9090",
            "127.0.0.1:9090?query",
            "127.0.0.1:9090/path",
            "192.0.2.1:9090",
            " ::1:9090",
        ] {
            assert!(
                validate_controller_listen(invalid).is_err(),
                "accepted invalid controller address {invalid}"
            );
        }
    }

    #[test]
    fn compilation_rejects_non_mapping_documents() {
        assert!(compile(b"- direct\n", "127.0.0.1:9090", "secret", None, None).is_err());
    }

    #[test]
    fn compilation_handles_null_tun_section() {
        let compiled = compile(
            b"mode: rule\ntun:\n",
            "127.0.0.1:9090",
            "secret",
            None,
            Some(&TunSettings {
                enabled: true,
                stack: Some("mixed".to_owned()),
            }),
        )
        .unwrap();
        let value: Value = serde_yaml::from_slice(&compiled).unwrap();
        assert_eq!(value["tun"]["enable"], true);
        assert_eq!(value["tun"]["stack"], "mixed");
    }

    #[tokio::test]
    async fn materialization_uses_immutable_content_addressed_snapshots() {
        let directory = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(directory.path().join("home")).unwrap();
        ensure_initialized(&paths).await.unwrap();
        atomic_write(&paths.config(), b"mode: rule\n", false)
            .await
            .unwrap();
        let first = materialize(&paths).await.unwrap();
        assert!(first.destination.is_file());
        assert_eq!(std::fs::read(&first.current).unwrap(), first.bytes);

        atomic_write(&paths.config(), b"mode: direct\n", false)
            .await
            .unwrap();
        let second = materialize(&paths).await.unwrap();
        assert_ne!(first.destination, second.destination);
        assert!(!first.destination.exists());
        assert!(second.destination.is_file());
        assert_eq!(std::fs::read(&second.current).unwrap(), second.bytes);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn initialization_rechecks_defaults_after_waiting_for_the_lock() {
        let directory = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(directory.path().join("home")).unwrap();
        paths.ensure().unwrap();
        let initialization = lock_initialization(&paths).await.unwrap();
        let waiting_paths = paths.clone();
        let mut waiting = tokio::spawn(async move { ensure_initialized(&waiting_paths).await });

        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), &mut waiting)
                .await
                .is_err()
        );
        atomic_write(
            &paths.settings(),
            br#"{"controllerListen":"[::1]:9090"}"#,
            false,
        )
        .await
        .unwrap();
        atomic_write(&paths.secret(), b"preserved-secret\n", false)
            .await
            .unwrap();
        atomic_write(&paths.config(), b"mode: direct\n", false)
            .await
            .unwrap();
        drop(initialization);

        waiting.await.unwrap().unwrap();
        assert_eq!(read_secret(&paths).await.unwrap(), "preserved-secret");
        assert_eq!(
            read_settings(&paths).await.unwrap().controller_listen,
            "[::1]:9090"
        );
        assert_eq!(
            tokio::fs::read_to_string(paths.config()).await.unwrap(),
            "mode: direct\n"
        );
    }
}
