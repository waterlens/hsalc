use std::{
    env,
    ffi::OsStr,
    fs::OpenOptions,
    io::{self, Write as _},
    net::IpAddr,
    path::Path,
    process::{Command, Output as ProcessOutput},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use fs2::FileExt;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    cli::{
        NetworkArgs, NetworkCommand, ProxyEnvArgs, ProxyEnvShell, SystemProxyCommand, TunCommand,
        TunStack,
    },
    client::ApiClient,
    failure,
    managed::{
        paths::{
            AppPaths, atomic_write_blocking, lock_is_contended, remove_file_if_exists_blocking,
            secure_file,
        },
        process, runtime as managed_runtime, tun as managed_tun,
    },
    output::{Output, ResourceKind},
};

const SYSTEM_PROXY_STATE_VERSION: u8 = 1;
const SYSTEM_PROXY_LOCK_TIMEOUT: Duration = Duration::from_secs(30);
const SYSTEM_PROXY_ALTERNATIVE: &str =
    "use `hsalc network proxy-env` and evaluate or save the printed shell commands";
const DEFAULT_PROXY_BYPASS: [&str; 7] = [
    "localhost",
    "127.0.0.1",
    "::1",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "*.local",
];

pub async fn network(
    client: &ApiClient,
    output: &Output,
    paths: &AppPaths,
    args: NetworkArgs,
) -> Result<()> {
    match args.command {
        NetworkCommand::Tun(args) => tun(client, output, paths, args.command).await,
        NetworkCommand::SystemProxy(args) => match args.command {
            SystemProxyCommand::Status => system_proxy_status(output, paths).await,
            SystemProxyCommand::Enable {
                host,
                port,
                bypass,
                force,
            } => {
                client
                    .json(Method::GET, "/version", &[], None)
                    .await
                    .context("Mihomo must be healthy before enabling the system proxy")?;
                let port = match port {
                    Some(port) => port,
                    None => discover_ports(client, paths).await?.mixed.context(
                        "system proxy requires a Mihomo mixed-port; configure mixed-port or pass --port",
                    )?,
                };
                let target = ProxyTarget::new(host, port, system_bypass(bypass)?)?;
                let result = enable_target(paths, target, force).await?;
                output.success("network.system-proxy.enable", Some(&result))
            }
            SystemProxyCommand::Disable { force } => {
                let result = disable_target(paths, force).await?;
                output.success("network.system-proxy.disable", Some(&result))
            }
        },
        NetworkCommand::ProxyEnv(args) => proxy_env(client, paths, args).await,
    }
}

async fn tun(
    client: &ApiClient,
    output: &Output,
    paths: &AppPaths,
    command: TunCommand,
) -> Result<()> {
    if matches!(&command, TunCommand::Prepare) {
        let state = prepare_managed_tun(output, paths).await?;
        return output.success("network.tun.prepare", Some(&serde_json::to_value(state)?));
    }

    let managed = targets_managed_controller(client, paths).await?;
    match command {
        TunCommand::Status => {
            let config = client.json(Method::GET, "/configs", &[], None).await?;
            let managed_state = if managed {
                let settings = managed_runtime::read_settings(paths).await?;
                Some(json!({
                    "desired": settings.tun,
                    "privileges": managed_tun::status(paths).await?,
                }))
            } else {
                None
            };
            let value = json!({
                "tun": config.get("tun").cloned().unwrap_or(Value::Null),
                "managed": managed_state,
            });
            output.print(ResourceKind::Generic, &value)
        }
        TunCommand::Enable { stack } => {
            if managed {
                #[cfg(not(target_os = "macos"))]
                client
                    .json(Method::GET, "/version", &[], None)
                    .await
                    .context("Mihomo must be reachable before enabling TUN")?;
                prepare_managed_tun(output, paths).await?;
            }
            let verified = change_tun(client, output, paths, managed, true, stack).await?;
            output.success("network.tun.enable", Some(&json!({"tun": verified})))
        }
        TunCommand::Disable => {
            let verified = change_tun(client, output, paths, managed, false, None).await?;
            output.success("network.tun.disable", Some(&json!({"tun": verified})))
        }
        TunCommand::Prepare => bail!("TUN preparation did not complete"),
    }
}

async fn prepare_managed_tun(
    output: &Output,
    paths: &AppPaths,
) -> Result<managed_tun::TunPrivilegeState> {
    let state = output
        // Linux preparation may run sudo with inherited terminal streams. Keep
        // its password prompt visible instead of redrawing a spinner over it.
        .track_interactive(
            "Preparing the managed core for TUN operation",
            "hsalc network tun prepare",
            managed_tun::prepare(paths),
        )
        .await?;
    #[cfg(target_os = "linux")]
    let restart_required = state.changed && process::is_running(paths)?;
    #[cfg(not(target_os = "linux"))]
    let restart_required = false;
    if restart_required {
        output
            .track(
                "Restarting Mihomo with TUN privileges",
                "hsalc core restart",
                super::managed::restart_after_tun_prepare(paths),
            )
            .await?;
    }
    Ok(state)
}

async fn targets_managed_controller(client: &ApiClient, paths: &AppPaths) -> Result<bool> {
    if !paths.core_metadata().exists() {
        return Ok(false);
    }
    let settings = managed_runtime::read_settings(paths).await?;
    Ok(client.matches_managed(&format!("http://{}", settings.controller_listen), paths))
}

async fn change_tun(
    client: &ApiClient,
    output: &Output,
    paths: &AppPaths,
    managed: bool,
    enabled: bool,
    stack: Option<TunStack>,
) -> Result<Value> {
    #[cfg(target_os = "macos")]
    if managed {
        return change_managed_macos_tun(client, output, paths, enabled, stack).await;
    }
    #[cfg(not(target_os = "macos"))]
    let _ = output;
    let tun_log_offset = if managed {
        match tokio::fs::metadata(paths.core_log()).await {
            Ok(metadata) => Some(metadata.len()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Some(0),
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("failed to inspect {}", paths.core_log().display()));
            }
        }
    } else {
        None
    };
    let previous_runtime = client.json(Method::GET, "/configs", &[], None).await?;
    let previous_tun = previous_runtime.get("tun").cloned().unwrap_or(Value::Null);
    let (previous_settings, materialized_tun) = if managed {
        let (previous, tun) = persist_managed_tun(paths, enabled, stack).await?;
        (Some(previous), tun)
    } else {
        (None, None)
    };

    let body = if enabled && let Some(tun) = materialized_tun {
        json!({"tun": tun})
    } else {
        let mut tun = serde_json::Map::from_iter([("enable".into(), Value::Bool(enabled))]);
        if let Some(stack) = stack {
            tun.insert("stack".into(), Value::String(stack.as_str().into()));
        }
        json!({"tun": tun})
    };
    let mutation = client
        .mutate(Method::PATCH, "/configs", &[], Some(&body))
        .await;
    if let Err(error) = mutation {
        return Err(
            rollback_tun_change(client, paths, previous_settings, &previous_tun, error).await,
        );
    }
    match wait_for_tun_state(client, paths, enabled, tun_log_offset).await {
        Ok(tun) => Ok(tun),
        Err(error) => {
            Err(rollback_tun_change(client, paths, previous_settings, &previous_tun, error).await)
        }
    }
}

#[cfg(target_os = "macos")]
async fn change_managed_macos_tun(
    client: &ApiClient,
    output: &Output,
    paths: &AppPaths,
    enabled: bool,
    stack: Option<TunStack>,
) -> Result<Value> {
    let log_offset = match tokio::fs::metadata(paths.core_log()).await {
        Ok(metadata) => metadata.len(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to inspect {}", paths.core_log().display()));
        }
    };
    let (previous, _) = persist_managed_tun(paths, enabled, stack).await?;
    let operation = output
        .track(
            "Restarting Mihomo with the managed TUN configuration",
            "hsalc core restart",
            super::managed::restart_after_tun_prepare(paths),
        )
        .await;
    let result = match operation {
        Ok(()) => wait_for_tun_state(client, paths, enabled, Some(log_offset)).await,
        Err(error) => Err(error),
    };
    match result {
        Ok(tun) => Ok(tun),
        Err(error) => {
            let settings_restore = restore_managed_tun_settings(paths, &previous).await;
            let process_restore = super::managed::restart_after_tun_prepare(paths).await;
            let related = [
                (
                    "restoring the previous managed TUN settings",
                    settings_restore,
                ),
                (
                    "restarting Mihomo with its previous TUN settings",
                    process_restore,
                ),
            ]
            .into_iter()
            .filter_map(|(label, result)| result.err().map(|error| (label, error)))
            .collect::<Vec<_>>();
            if related.is_empty() {
                Err(error)
            } else {
                Err(failure::aggregate(
                    "macOS TUN configuration failed and rollback was incomplete",
                    error,
                    related,
                ))
            }
        }
    }
}

async fn persist_managed_tun(
    paths: &AppPaths,
    enabled: bool,
    stack: Option<TunStack>,
) -> Result<(managed_runtime::Settings, Option<Value>)> {
    let previous = managed_runtime::read_settings(paths).await?;
    let mut updated = previous.clone();
    let stack = stack
        .map(|stack| stack.as_str().to_owned())
        .or_else(|| previous.tun.as_ref().and_then(|tun| tun.stack.clone()));
    updated.tun = Some(managed_runtime::TunSettings { enabled, stack });
    managed_runtime::write_settings(paths, &updated).await?;
    let materialized = match managed_runtime::materialize(paths).await {
        Ok(materialized) => materialized,
        Err(error) => {
            let restore = restore_managed_tun_settings(paths, &previous).await;
            return match restore {
                Ok(()) => Err(error.context("failed to persist the managed TUN configuration")),
                Err(restore_error) => Err(failure::aggregate(
                    "managed TUN configuration could not be persisted or rolled back",
                    error,
                    [("restoring the previous managed settings", restore_error)],
                )),
            };
        }
    };
    let materialized_tun = serde_yaml::from_slice::<Value>(&materialized.bytes)
        .ok()
        .and_then(|config| config.get("tun").cloned())
        .filter(Value::is_object);
    Ok((previous, materialized_tun))
}

async fn restore_managed_tun_settings(
    paths: &AppPaths,
    settings: &managed_runtime::Settings,
) -> Result<()> {
    managed_runtime::write_settings(paths, settings).await?;
    managed_runtime::materialize(paths).await.map(|_| ())
}

async fn rollback_tun_change(
    client: &ApiClient,
    paths: &AppPaths,
    previous_settings: Option<managed_runtime::Settings>,
    previous_tun: &Value,
    primary: anyhow::Error,
) -> anyhow::Error {
    let mut related = Vec::new();
    if let Some(settings) = previous_settings
        && let Err(error) = restore_managed_tun_settings(paths, &settings).await
    {
        related.push(("restoring the previous managed TUN settings", error));
    }
    if previous_tun.is_object() {
        let body = json!({"tun": previous_tun});
        if let Err(error) = client
            .mutate(Method::PATCH, "/configs", &[], Some(&body))
            .await
        {
            related.push(("restoring the previous running TUN settings", error));
        }
    }
    if related.is_empty() {
        primary
    } else {
        failure::aggregate(
            "TUN configuration failed and rollback was incomplete",
            primary,
            related,
        )
    }
}

async fn wait_for_tun_state(
    client: &ApiClient,
    paths: &AppPaths,
    enabled: bool,
    tun_log_offset: Option<u64>,
) -> Result<Value> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let config = client.json(Method::GET, "/configs", &[], None).await?;
        let tun = config.get("tun").cloned().unwrap_or(Value::Null);
        if tun.get("enable").and_then(Value::as_bool) == Some(enabled) {
            return Ok(tun);
        }
        if tokio::time::Instant::now() >= deadline {
            let expected = if enabled { "enabled" } else { "disabled" };
            let detail = match tun_log_offset {
                Some(offset) => latest_tun_log(paths, offset).await,
                None => None,
            };
            if let Some(detail) = detail {
                bail!("Mihomo did not keep TUN {expected}: {detail}");
            }
            bail!("Mihomo did not report TUN as {expected} after the configuration change");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn latest_tun_log(paths: &AppPaths, offset: u64) -> Option<String> {
    let bytes = tokio::fs::read(paths.core_log()).await.ok()?;
    let offset = usize::try_from(offset).ok()?;
    let new_bytes = if offset <= bytes.len() {
        &bytes[offset..]
    } else {
        &bytes[..]
    };
    String::from_utf8_lossy(new_bytes)
        .lines()
        .rev()
        .find(|line| {
            let line = line.to_ascii_lowercase();
            line.contains("tun") && (line.contains("error") || line.contains("failed"))
        })
        .map(str::to_owned)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct ListenerPorts {
    mixed: Option<u16>,
    http: Option<u16>,
    socks: Option<u16>,
}

async fn discover_ports(client: &ApiClient, paths: &AppPaths) -> Result<ListenerPorts> {
    match client.json(Method::GET, "/configs", &[], None).await {
        Ok(config) => listener_ports(&config),
        Err(live_error) => {
            let use_managed_runtime =
                if paths.runtime_config().exists() && paths.core_metadata().exists() {
                    let settings = managed_runtime::read_settings(paths).await?;
                    client.matches_managed(&format!("http://{}", settings.controller_listen), paths)
                } else {
                    false
                };
            if !use_managed_runtime {
                return Err(live_error);
            }
            let bytes = tokio::fs::read(paths.runtime_config())
                .await
                .with_context(|| format!("failed to read {}", paths.runtime_config().display()))?;
            let config: Value = serde_yaml::from_slice(&bytes)
                .context("managed runtime configuration is invalid YAML")?;
            listener_ports(&config)
        }
    }
}

fn listener_ports(config: &Value) -> Result<ListenerPorts> {
    let mixed = config_port(config, "mixed-port")?;
    let http = mixed.or(config_port(config, "port")?);
    let socks = mixed.or(config_port(config, "socks-port")?);
    if http.is_none() && socks.is_none() {
        bail!("Mihomo has no mixed-port, port, or socks-port listener configured");
    }
    Ok(ListenerPorts { mixed, http, socks })
}

fn config_port(config: &Value, key: &str) -> Result<Option<u16>> {
    let Some(value) = config.get(key) else {
        return Ok(None);
    };
    if value.is_null() || value.as_u64() == Some(0) {
        return Ok(None);
    }
    let port = value
        .as_u64()
        .with_context(|| format!("Mihomo {key} is not an integer"))?;
    u16::try_from(port)
        .ok()
        .filter(|port| *port > 0)
        .map(Some)
        .with_context(|| format!("Mihomo {key} is outside the valid port range"))
}

async fn proxy_env(client: &ApiClient, paths: &AppPaths, args: ProxyEnvArgs) -> Result<()> {
    let shell = args.shell.unwrap_or_else(detect_proxy_env_shell);
    let script = if args.unset {
        render_proxy_env_unset(shell)
    } else {
        validate_proxy_host(&args.host)?;
        let discovered = if args.http_port.is_some() && args.socks_port.is_some() {
            ListenerPorts::default()
        } else {
            discover_ports(client, paths).await?
        };
        let http_port = args.http_port.or(discovered.http);
        let socks_port = args.socks_port.or(discovered.socks);
        if http_port.is_none() && socks_port.is_none() {
            bail!("no proxy listener is available; pass --http-port or --socks-port");
        }
        let bypass = environment_bypass(args.bypass)?;
        render_proxy_env(shell, &args.host, http_port, socks_port, &bypass)
    };
    let mut stdout = io::stdout().lock();
    stdout.write_all(script.as_bytes())?;
    if !script.ends_with('\n') {
        stdout.write_all(b"\n")?;
    }
    stdout
        .flush()
        .context("failed to write proxy environment commands")
}

fn detect_proxy_env_shell() -> ProxyEnvShell {
    let shell = env::var_os("SHELL")
        .as_deref()
        .and_then(|shell| Path::new(shell).file_name())
        .and_then(OsStr::to_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    match shell.as_str() {
        "fish" => ProxyEnvShell::Fish,
        "zsh" => ProxyEnvShell::Zsh,
        "nu" | "nushell" => ProxyEnvShell::Nushell,
        "pwsh" | "powershell" | "powershell.exe" => ProxyEnvShell::Powershell,
        "cmd" | "cmd.exe" => ProxyEnvShell::Cmd,
        _ => ProxyEnvShell::Bash,
    }
}

fn render_proxy_env(
    shell: ProxyEnvShell,
    host: &str,
    http_port: Option<u16>,
    socks_port: Option<u16>,
    bypass: &[String],
) -> String {
    let host = url_host(host);
    let http = http_port.map(|port| format!("http://{host}:{port}"));
    let socks = socks_port.map(|port| format!("socks5://{host}:{port}"));
    let bypass = environment_no_proxy(bypass).join(",");
    let mut values = Vec::new();
    if let Some(http) = http {
        values.extend([
            ("http_proxy", http.clone()),
            ("https_proxy", http.clone()),
            ("HTTP_PROXY", http.clone()),
            ("HTTPS_PROXY", http),
        ]);
    }
    if let Some(socks) = socks {
        values.extend([("all_proxy", socks.clone()), ("ALL_PROXY", socks)]);
    }
    values.extend([("no_proxy", bypass.clone()), ("NO_PROXY", bypass)]);
    render_shell_assignments(shell, &values)
}

fn render_proxy_env_unset(shell: ProxyEnvShell) -> String {
    const NAMES: [&str; 8] = [
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
    ];
    match shell {
        ProxyEnvShell::Bash | ProxyEnvShell::Zsh => format!("unset {}", NAMES.join(" ")),
        ProxyEnvShell::Fish => format!("set -e {}", NAMES.join("; set -e ")),
        ProxyEnvShell::Powershell => NAMES
            .iter()
            .map(|name| format!("Remove-Item Env:{name} -ErrorAction SilentlyContinue"))
            .collect::<Vec<_>>()
            .join("\n"),
        ProxyEnvShell::Cmd => NAMES
            .iter()
            .map(|name| format!("set \"{name}=\""))
            .collect::<Vec<_>>()
            .join("\r\n"),
        ProxyEnvShell::Nushell => NAMES
            .iter()
            .map(|name| format!("hide-env {name}"))
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

fn render_shell_assignments(shell: ProxyEnvShell, values: &[(&str, String)]) -> String {
    match shell {
        ProxyEnvShell::Bash | ProxyEnvShell::Zsh => values
            .iter()
            .map(|(name, value)| format!("export {name}={}", shell_single_quote(value)))
            .collect::<Vec<_>>()
            .join("\n"),
        ProxyEnvShell::Fish => values
            .iter()
            .map(|(name, value)| format!("set -gx {name} {}", shell_single_quote(value)))
            .collect::<Vec<_>>()
            .join("\n"),
        ProxyEnvShell::Powershell => values
            .iter()
            .map(|(name, value)| format!("$env:{name} = '{}'", value.replace('\'', "''")))
            .collect::<Vec<_>>()
            .join("\n"),
        ProxyEnvShell::Cmd => values
            .iter()
            .map(|(name, value)| format!("set \"{name}={value}\""))
            .collect::<Vec<_>>()
            .join("\r\n"),
        ProxyEnvShell::Nushell => values
            .iter()
            .map(|(name, value)| {
                let value = serde_json::to_string(value).unwrap_or_else(|_| "\"\"".into());
                format!("$env.{name} = {value}")
            })
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn url_host(host: &str) -> String {
    if host
        .parse::<IpAddr>()
        .is_ok_and(|address| address.is_ipv6())
    {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

fn validate_proxy_host(host: &str) -> Result<()> {
    if host.is_empty()
        || host.trim() != host
        || host
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
        || host.contains(['/', '@', '\'', '"', '\\', '%'])
    {
        bail!("proxy host is invalid");
    }
    Ok(())
}

fn environment_bypass(values: Vec<String>) -> Result<Vec<String>> {
    validated_bypass(values)
}

fn system_bypass(values: Vec<String>) -> Result<Vec<String>> {
    validated_bypass(values)
}

fn validated_bypass(values: Vec<String>) -> Result<Vec<String>> {
    let values = if values.is_empty() {
        DEFAULT_PROXY_BYPASS
            .into_iter()
            .map(str::to_owned)
            .collect()
    } else {
        values
    };
    for value in &values {
        if value.is_empty()
            || value.trim() != value
            || value
                .chars()
                .any(|character| character.is_control() || character.is_whitespace())
            || value.contains(['\'', '"', '\\', '%'])
        {
            bail!("proxy bypass entry is invalid: {value:?}");
        }
    }
    Ok(values)
}

fn environment_no_proxy(values: &[String]) -> Vec<String> {
    values
        .iter()
        .map(|value| {
            value
                .strip_prefix("*.")
                .map_or_else(|| value.clone(), |suffix| format!(".{suffix}"))
        })
        .collect()
}

fn windows_proxy_bypass(values: &[String]) -> Vec<String> {
    let mut bypass = Vec::new();
    for value in values {
        match value.as_str() {
            "10.0.0.0/8" => bypass.push("10.*".to_owned()),
            "172.16.0.0/12" => {
                bypass.extend((16..=31).map(|octet| format!("172.{octet}.*")));
            }
            "192.168.0.0/16" => bypass.push("192.168.*".to_owned()),
            _ => bypass.push(value.clone()),
        }
    }
    if !bypass
        .iter()
        .any(|value| value.eq_ignore_ascii_case("<local>"))
    {
        bypass.push("<local>".to_owned());
    }
    bypass
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProxyTarget {
    host: String,
    port: u16,
    bypass: Vec<String>,
}

impl ProxyTarget {
    fn new(host: String, port: u16, bypass: Vec<String>) -> Result<Self> {
        validate_proxy_host(&host)?;
        if host.contains(':') {
            bail!("system proxy host must be an IPv4 address or hostname");
        }
        Ok(Self { host, port, bypass })
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct SystemProxyState {
    version: u8,
    target: ProxyTarget,
    previous: PlatformSnapshot,
    applied: Option<PlatformSnapshot>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "backend", rename_all = "kebab-case")]
enum PlatformSnapshot {
    Macos(MacosSnapshot),
    Gsettings(GsettingsSnapshot),
    Windows(WindowsSnapshot),
}

impl PlatformSnapshot {
    const fn backend_name(&self) -> &'static str {
        match self {
            Self::Macos(_) => "networksetup",
            Self::Gsettings(_) => "gsettings",
            Self::Windows(_) => "wininet",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProtocolProxy {
    enabled: bool,
    host: String,
    port: u16,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct AutoProxy {
    enabled: bool,
    url: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct MacosSnapshot {
    service: String,
    http: ProtocolProxy,
    https: ProtocolProxy,
    socks: ProtocolProxy,
    bypass: Vec<String>,
    auto_proxy: AutoProxy,
    auto_discovery: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct GsettingValue {
    schema: String,
    key: String,
    value: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct GsettingsSnapshot {
    values: Vec<GsettingValue>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct WindowsSnapshot {
    proxy_enable: Option<u32>,
    proxy_server: Option<String>,
    proxy_override: Option<String>,
    auto_config_url: Option<String>,
    auto_detect: Option<u32>,
}

struct SystemProxyLock(std::fs::File);

impl SystemProxyLock {
    fn acquire(paths: &AppPaths) -> Result<Self> {
        paths.ensure()?;
        let path = paths.system_proxy_lock();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .with_context(|| format!("failed to open {}", path.display()))?;
        secure_file(&path, false)?;
        let deadline = Instant::now() + SYSTEM_PROXY_LOCK_TIMEOUT;
        loop {
            match file.try_lock_exclusive() {
                Ok(()) => return Ok(Self(file)),
                Err(error) if lock_is_contended(&error) && Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(50));
                }
                Err(error) if lock_is_contended(&error) => {
                    bail!(
                        "another system proxy operation did not finish within {} seconds",
                        SYSTEM_PROXY_LOCK_TIMEOUT.as_secs()
                    );
                }
                Err(error) => {
                    return Err(error).context("failed to acquire the system proxy operation lock");
                }
            }
        }
    }
}

impl Drop for SystemProxyLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.0);
    }
}

async fn run_system_proxy_transaction<T, F>(paths: &AppPaths, operation: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce(&AppPaths) -> Result<T> + Send + 'static,
{
    let paths = paths.clone();
    tokio::task::spawn_blocking(move || {
        let _lock = SystemProxyLock::acquire(&paths)?;
        operation(&paths)
    })
    .await
    .context("system proxy transaction task failed")?
}

async fn run_existing_system_proxy_transaction<T, F>(paths: &AppPaths, operation: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce(&AppPaths) -> Result<T> + Send + 'static,
{
    let paths = paths.clone();
    tokio::task::spawn_blocking(move || {
        let _lock = paths
            .managed_home_exists()?
            .then(|| SystemProxyLock::acquire(&paths))
            .transpose()?;
        operation(&paths)
    })
    .await
    .context("system proxy transaction task failed")?
}

async fn system_proxy_status(output: &Output, paths: &AppPaths) -> Result<()> {
    let value = run_existing_system_proxy_transaction(paths, system_proxy_status_blocking).await?;
    output.print(ResourceKind::Generic, &value)
}

fn system_proxy_status_blocking(paths: &AppPaths) -> Result<Value> {
    let state = read_system_proxy_state(paths)?;
    let baseline = state.as_ref().map(|state| &state.previous);
    let current = read_platform_snapshot_blocking(baseline);
    let value = match current {
        Ok(current) => {
            let applied = state.as_ref().is_some_and(|state| {
                state.applied.as_ref() == Some(&current)
                    || (state.applied.is_none() && snapshot_matches_target(&current, &state.target))
            });
            json!({
                "available": true,
                "backend": current.backend_name(),
                "managed": state.is_some(),
                "applied": applied,
                "current": current,
                "target": state.as_ref().map(|state| &state.target),
                "previous": state.as_ref().map(|state| &state.previous),
            })
        }
        Err(error) => json!({
            "available": false,
            "backend": platform_backend_name(),
            "managed": state.is_some(),
            "applied": false,
            "reason": format!("{error:#}"),
            "alternative": "hsalc network proxy-env",
            "guidance": SYSTEM_PROXY_ALTERNATIVE,
        }),
    };
    Ok(value)
}

async fn enable_target(paths: &AppPaths, target: ProxyTarget, force: bool) -> Result<Value> {
    run_system_proxy_transaction(paths, move |paths| {
        enable_target_blocking(paths, target, force)
    })
    .await
}

fn enable_target_blocking(paths: &AppPaths, target: ProxyTarget, force: bool) -> Result<Value> {
    let previous_state = read_system_proxy_state(paths)?;
    let baseline = previous_state.as_ref().map(|state| &state.previous);
    let current = read_platform_snapshot_blocking(baseline)?;
    if let Some(state) = &previous_state {
        let owned = state.applied.as_ref() == Some(&current)
            || current == state.previous
            || snapshot_matches_target(&current, &state.target);
        if !owned && !force {
            bail!(
                "system proxy settings changed outside hsalc; inspect `hsalc network system-proxy status`, then retry with --force"
            );
        }
    }
    let previous = previous_state
        .as_ref()
        .map_or_else(|| current.clone(), |state| state.previous.clone());
    let mut state = SystemProxyState {
        version: SYSTEM_PROXY_STATE_VERSION,
        target,
        previous,
        applied: None,
    };
    write_system_proxy_state(paths, &state)?;

    let applied = match apply_proxy_target_blocking(&state.previous, &state.target) {
        Ok(applied) => applied,
        Err(error) => {
            return Err(rollback_failed_enable(
                paths,
                previous_state.as_ref(),
                &current,
                error,
            ));
        }
    };
    state.applied = Some(applied.clone());
    write_system_proxy_state(paths, &state)
        .context("system proxy was applied, but its recovery state could not be finalized")?;
    Ok(json!({
        "applied": true,
        "backend": applied.backend_name(),
        "host": state.target.host,
        "port": state.target.port,
        "bypass": state.target.bypass,
    }))
}

fn rollback_failed_enable(
    paths: &AppPaths,
    previous_state: Option<&SystemProxyState>,
    previous_snapshot: &PlatformSnapshot,
    primary: anyhow::Error,
) -> anyhow::Error {
    let mut related = Vec::new();
    if let Err(error) = apply_platform_snapshot_blocking(previous_snapshot) {
        related.push(("restoring the previous operating-system proxy", error));
    }
    let state_restore = match previous_state {
        Some(state) => write_system_proxy_state(paths, state),
        None => remove_file_if_exists_blocking(&paths.system_proxy_state()),
    };
    if let Err(error) = state_restore {
        related.push(("restoring the previous proxy recovery state", error));
    }
    if related.is_empty() {
        primary
    } else {
        failure::aggregate(
            "system proxy could not be enabled and rollback was incomplete",
            primary,
            related,
        )
    }
}

async fn disable_target(paths: &AppPaths, force: bool) -> Result<Value> {
    run_existing_system_proxy_transaction(paths, move |paths| disable_target_blocking(paths, force))
        .await
}

fn disable_target_blocking(paths: &AppPaths, force: bool) -> Result<Value> {
    let Some(state) = read_system_proxy_state(paths)? else {
        return Ok(json!({"restored": false, "managed": false, "unchanged": true}));
    };
    restore_owned_snapshot(&state, force)?;
    remove_file_if_exists_blocking(&paths.system_proxy_state())?;
    Ok(json!({
        "restored": true,
        "managed": false,
        "backend": state.previous.backend_name(),
    }))
}

fn restore_owned_snapshot(state: &SystemProxyState, force: bool) -> Result<()> {
    let current = read_platform_snapshot_blocking(Some(&state.previous))?;
    let owned = state.applied.as_ref() == Some(&current)
        || current == state.previous
        || (state.applied.is_none() && snapshot_matches_target(&current, &state.target));
    if !owned && !force {
        bail!(
            "system proxy settings changed outside hsalc; refusing to overwrite them without --force"
        );
    }
    if current != state.previous {
        apply_platform_snapshot_blocking(&state.previous)?;
    }
    Ok(())
}

pub async fn enable_system_proxy_after_setup(paths: &AppPaths) -> Result<()> {
    let bytes = tokio::fs::read(paths.runtime_config())
        .await
        .with_context(|| format!("failed to read {}", paths.runtime_config().display()))?;
    let config: Value =
        serde_yaml::from_slice(&bytes).context("managed runtime configuration is invalid YAML")?;
    let port = listener_ports(&config)?
        .mixed
        .context("system proxy requires a Mihomo mixed-port; configure mixed-port before setup")?;
    let target = ProxyTarget::new("127.0.0.1".into(), port, system_bypass(Vec::new())?)?;
    enable_target(paths, target, false).await.map(|_| ())
}

pub async fn resume_system_proxy(paths: &AppPaths) -> Result<()> {
    run_existing_system_proxy_transaction(paths, |paths| {
        let Some(state) = read_system_proxy_state(paths)? else {
            return Ok(());
        };
        if !process::is_running(paths)? {
            bail!("managed Mihomo is not running; the system proxy was not reapplied");
        }
        let bytes = std::fs::read(paths.runtime_config())
            .with_context(|| format!("failed to read {}", paths.runtime_config().display()))?;
        let config: Value = serde_yaml::from_slice(&bytes)
            .context("managed runtime configuration is invalid YAML")?;
        let mut target = state.target;
        target.port = listener_ports(&config)?.mixed.context(
            "system proxy requires a Mihomo mixed-port; configure mixed-port before starting",
        )?;
        enable_target_blocking(paths, target, false).map(|_| ())
    })
    .await
}

pub async fn resume_system_proxy_when_healthy(paths: &AppPaths, timeout: Duration) -> Result<()> {
    if !paths.system_proxy_state().exists() {
        return Ok(());
    }
    let settings = managed_runtime::read_settings(paths).await?;
    let secret = managed_runtime::read_secret(paths).await?;
    let endpoint = format!("http://{}/version", settings.controller_listen);
    let builder = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(1))
        .timeout(Duration::from_secs(1))
        .user_agent(concat!("hsalc/", env!("CARGO_PKG_VERSION")));
    #[cfg(unix)]
    let builder = builder.unix_socket(paths.controller_socket());
    let client = builder
        .build()
        .context("failed to create the system proxy health client")?;
    let started = tokio::time::Instant::now();
    loop {
        if process::is_running(paths)?
            && let Ok(response) = client.get(&endpoint).bearer_auth(&secret).send().await
            && response.status().is_success()
        {
            return resume_system_proxy(paths).await;
        }
        if started.elapsed() >= timeout {
            bail!("Mihomo did not become healthy before the system proxy reapply deadline");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

pub async fn suspend_system_proxy(paths: &AppPaths) -> Result<()> {
    run_existing_system_proxy_transaction(paths, |paths| {
        let Some(mut state) = read_system_proxy_state(paths)? else {
            return Ok(());
        };
        restore_owned_snapshot(&state, false)?;
        state.applied = None;
        write_system_proxy_state(paths, &state)
    })
    .await
}

pub async fn restore_system_proxy_for_deinit(paths: &AppPaths) -> Result<()> {
    disable_target(paths, false).await.map(|_| ())
}

fn read_system_proxy_state(paths: &AppPaths) -> Result<Option<SystemProxyState>> {
    let bytes = match std::fs::read(paths.system_proxy_state()) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| {
                format!("failed to read {}", paths.system_proxy_state().display())
            });
        }
    };
    let state: SystemProxyState =
        serde_json::from_slice(&bytes).context("system proxy state is invalid JSON")?;
    if state.version != SYSTEM_PROXY_STATE_VERSION {
        bail!("system proxy state has an unsupported version");
    }
    Ok(Some(state))
}

fn write_system_proxy_state(paths: &AppPaths, state: &SystemProxyState) -> Result<()> {
    paths.ensure()?;
    let bytes =
        serde_json::to_vec_pretty(state).context("failed to serialize system proxy state")?;
    atomic_write_blocking(&paths.system_proxy_state(), &bytes, false)
}

fn apply_proxy_target_blocking(
    baseline: &PlatformSnapshot,
    target: &ProxyTarget,
) -> Result<PlatformSnapshot> {
    let expected = target_snapshot(baseline, target)?;
    apply_platform_snapshot_blocking(&expected)?;
    let observed = read_platform_snapshot_blocking(Some(baseline))?;
    if !snapshot_matches_target(&observed, target) {
        bail!(
            "operating-system proxy did not retain the requested {}:{} settings",
            target.host,
            target.port
        );
    }
    Ok(observed)
}

fn platform_backend_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "networksetup"
    } else if cfg!(target_os = "linux") {
        "gsettings"
    } else if cfg!(target_os = "windows") {
        "wininet"
    } else {
        "unsupported"
    }
}

#[cfg(target_os = "macos")]
fn read_platform_snapshot_blocking(
    baseline: Option<&PlatformSnapshot>,
) -> Result<PlatformSnapshot> {
    let service = match baseline {
        Some(PlatformSnapshot::Macos(snapshot)) => snapshot.service.clone(),
        _ => macos_active_service()?,
    };
    read_macos_snapshot(service).map(PlatformSnapshot::Macos)
}

#[cfg(target_os = "linux")]
fn read_platform_snapshot_blocking(
    _baseline: Option<&PlatformSnapshot>,
) -> Result<PlatformSnapshot> {
    read_gsettings_snapshot().map(PlatformSnapshot::Gsettings)
}

#[cfg(target_os = "windows")]
fn read_platform_snapshot_blocking(
    _baseline: Option<&PlatformSnapshot>,
) -> Result<PlatformSnapshot> {
    read_windows_snapshot().map(PlatformSnapshot::Windows)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn read_platform_snapshot_blocking(
    _baseline: Option<&PlatformSnapshot>,
) -> Result<PlatformSnapshot> {
    bail!("system proxy is not supported on this operating system; {SYSTEM_PROXY_ALTERNATIVE}")
}

fn apply_platform_snapshot_blocking(snapshot: &PlatformSnapshot) -> Result<()> {
    match snapshot {
        PlatformSnapshot::Macos(snapshot) => apply_macos_snapshot(snapshot),
        PlatformSnapshot::Gsettings(snapshot) => apply_gsettings_snapshot(snapshot),
        PlatformSnapshot::Windows(snapshot) => apply_windows_snapshot(snapshot),
    }
}

fn target_snapshot(baseline: &PlatformSnapshot, target: &ProxyTarget) -> Result<PlatformSnapshot> {
    match baseline {
        PlatformSnapshot::Macos(snapshot) => {
            let proxy = ProtocolProxy {
                enabled: true,
                host: target.host.clone(),
                port: target.port,
            };
            Ok(PlatformSnapshot::Macos(MacosSnapshot {
                service: snapshot.service.clone(),
                http: proxy.clone(),
                https: proxy.clone(),
                socks: proxy,
                bypass: target.bypass.clone(),
                auto_proxy: AutoProxy {
                    enabled: false,
                    url: snapshot.auto_proxy.url.clone(),
                },
                auto_discovery: false,
            }))
        }
        PlatformSnapshot::Gsettings(snapshot) => {
            target_gsettings_snapshot(snapshot, target).map(PlatformSnapshot::Gsettings)
        }
        PlatformSnapshot::Windows(_snapshot) => Ok(PlatformSnapshot::Windows(WindowsSnapshot {
            proxy_enable: Some(1),
            proxy_server: Some(format!("{}:{}", target.host, target.port)),
            proxy_override: Some(windows_proxy_bypass(&target.bypass).join(";")),
            auto_config_url: None,
            auto_detect: Some(0),
        })),
    }
}

fn snapshot_matches_target(snapshot: &PlatformSnapshot, target: &ProxyTarget) -> bool {
    match snapshot {
        PlatformSnapshot::Macos(snapshot) => {
            [&snapshot.http, &snapshot.https, &snapshot.socks]
                .into_iter()
                .all(|proxy| {
                    proxy.enabled
                        && proxy.host.eq_ignore_ascii_case(&target.host)
                        && proxy.port == target.port
                })
                && bypass_equal(&snapshot.bypass, &target.bypass)
                && !snapshot.auto_proxy.enabled
                && !snapshot.auto_discovery
        }
        PlatformSnapshot::Gsettings(snapshot) => gsettings_matches_target(snapshot, target),
        PlatformSnapshot::Windows(snapshot) => {
            snapshot.proxy_enable == Some(1)
                && snapshot.proxy_server.as_deref()
                    == Some(format!("{}:{}", target.host, target.port).as_str())
                && snapshot
                    .proxy_override
                    .as_deref()
                    .map(split_bypass)
                    .is_some_and(|bypass| {
                        bypass_equal(&bypass, &windows_proxy_bypass(&target.bypass))
                    })
                && snapshot.auto_config_url.is_none()
        }
    }
}

fn bypass_equal(left: &[String], right: &[String]) -> bool {
    let mut left = left
        .iter()
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>();
    let mut right = right
        .iter()
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>();
    left.sort_unstable();
    right.sort_unstable();
    left == right
}

fn split_bypass(value: &str) -> Vec<String> {
    value
        .split([',', ';'])
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect()
}

#[cfg(target_os = "macos")]
fn macos_active_service() -> Result<String> {
    let route = checked_output(
        Command::new("/sbin/route").args(["-n", "get", "default"]),
        "determine the default network interface",
    )?;
    let interface = parse_colon_value(&route, "interface:")
        .context("default route did not identify a network interface")?;
    let order = checked_output(
        Command::new("/usr/sbin/networksetup").arg("-listnetworkserviceorder"),
        "list macOS network services",
    )?;
    parse_macos_service_order(&order, interface)
        .with_context(|| format!("no macOS network service uses interface {interface}"))
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_service_order(output: &str, interface: &str) -> Option<String> {
    let mut service: Option<String> = None;
    for line in output.lines().map(str::trim) {
        if line.is_empty() {
            service = None;
            continue;
        }
        if let Some(rest) = line.strip_prefix('(')
            && !line.contains("Device:")
            && let Some((prefix, name)) = rest.split_once(") ")
        {
            if prefix == "*" {
                service = None;
            } else if !prefix.is_empty() && prefix.bytes().all(|byte| byte.is_ascii_digit()) {
                service = Some(name.trim().to_owned());
            }
            continue;
        }
        if let Some((_, after_device)) = line.split_once("Device:") {
            let device = after_device
                .trim()
                .trim_end_matches(')')
                .split([',', ')', ' ', '\t'])
                .next()
                .unwrap_or_default();
            if device == interface
                && let Some(service_name) = service.take()
            {
                return Some(service_name);
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn read_macos_snapshot(service: String) -> Result<MacosSnapshot> {
    Ok(MacosSnapshot {
        http: read_macos_protocol(&service, "webproxy")?,
        https: read_macos_protocol(&service, "securewebproxy")?,
        socks: read_macos_protocol(&service, "socksfirewallproxy")?,
        bypass: read_macos_bypass(&service)?,
        auto_proxy: read_macos_auto_proxy(&service)?,
        auto_discovery: read_macos_auto_discovery(&service)?,
        service,
    })
}

#[cfg(target_os = "macos")]
fn read_macos_protocol(service: &str, kind: &str) -> Result<ProtocolProxy> {
    let output = checked_output(
        Command::new("/usr/sbin/networksetup").args([format!("-get{kind}"), service.into()]),
        &format!("read macOS {kind} settings"),
    )?;
    let enabled = parse_colon_value(&output, "Enabled:") == Some("Yes");
    let host = parse_colon_value(&output, "Server:").unwrap_or_default();
    let port = parse_colon_value(&output, "Port:")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    Ok(ProtocolProxy {
        enabled,
        host: host.to_owned(),
        port,
    })
}

#[cfg(target_os = "macos")]
fn read_macos_bypass(service: &str) -> Result<Vec<String>> {
    let output = checked_output(
        Command::new("/usr/sbin/networksetup").args(["-getproxybypassdomains", service]),
        "read macOS proxy bypass domains",
    )?;
    if output.contains("There aren't any bypass domains") {
        return Ok(Vec::new());
    }
    Ok(output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect())
}

#[cfg(target_os = "macos")]
fn read_macos_auto_proxy(service: &str) -> Result<AutoProxy> {
    let output = checked_output(
        Command::new("/usr/sbin/networksetup").args(["-getautoproxyurl", service]),
        "read macOS automatic proxy settings",
    )?;
    Ok(AutoProxy {
        enabled: parse_colon_value(&output, "Enabled:") == Some("Yes"),
        url: parse_colon_value(&output, "URL:")
            .unwrap_or_default()
            .to_owned(),
    })
}

#[cfg(target_os = "macos")]
fn read_macos_auto_discovery(service: &str) -> Result<bool> {
    let output = checked_output(
        Command::new("/usr/sbin/networksetup").args(["-getproxyautodiscovery", service]),
        "read macOS proxy auto-discovery settings",
    )?;
    Ok(parse_colon_value(&output, "Auto Proxy Discovery:") == Some("On"))
}

#[cfg(target_os = "macos")]
fn parse_colon_value<'a>(output: &'a str, key: &str) -> Option<&'a str> {
    output
        .lines()
        .map(str::trim)
        .find_map(|line| line.strip_prefix(key).map(str::trim))
}

#[cfg(target_os = "macos")]
fn apply_macos_snapshot(snapshot: &MacosSnapshot) -> Result<()> {
    apply_macos_protocol(&snapshot.service, "webproxy", &snapshot.http)?;
    apply_macos_protocol(&snapshot.service, "securewebproxy", &snapshot.https)?;
    apply_macos_protocol(&snapshot.service, "socksfirewallproxy", &snapshot.socks)?;

    let mut bypass = vec!["-setproxybypassdomains", snapshot.service.as_str()];
    if snapshot.bypass.is_empty() {
        bypass.push("Empty");
    } else {
        bypass.extend(snapshot.bypass.iter().map(String::as_str));
    }
    checked_status(
        Command::new("/usr/sbin/networksetup").args(bypass),
        "write macOS proxy bypass domains",
    )?;

    if !snapshot.auto_proxy.url.is_empty() {
        checked_status(
            Command::new("/usr/sbin/networksetup").args([
                "-setautoproxyurl",
                &snapshot.service,
                &snapshot.auto_proxy.url,
            ]),
            "write macOS automatic proxy URL",
        )?;
    }
    checked_status(
        Command::new("/usr/sbin/networksetup").args([
            "-setautoproxystate",
            &snapshot.service,
            on_off(snapshot.auto_proxy.enabled),
        ]),
        "write macOS automatic proxy state",
    )?;
    checked_status(
        Command::new("/usr/sbin/networksetup").args([
            "-setproxyautodiscovery",
            &snapshot.service,
            on_off(snapshot.auto_discovery),
        ]),
        "write macOS proxy auto-discovery state",
    )
}

#[cfg(not(target_os = "macos"))]
fn apply_macos_snapshot(_snapshot: &MacosSnapshot) -> Result<()> {
    bail!("macOS proxy state cannot be applied on this operating system")
}

#[cfg(target_os = "macos")]
fn apply_macos_protocol(service: &str, kind: &str, proxy: &ProtocolProxy) -> Result<()> {
    if !proxy.host.is_empty() && proxy.port > 0 {
        checked_status(
            Command::new("/usr/sbin/networksetup").args([
                format!("-set{kind}"),
                service.into(),
                proxy.host.clone(),
                proxy.port.to_string(),
            ]),
            &format!("write macOS {kind} server"),
        )?;
    }
    checked_status(
        Command::new("/usr/sbin/networksetup").args([
            format!("-set{kind}state"),
            service.into(),
            on_off(proxy.enabled).into(),
        ]),
        &format!("write macOS {kind} state"),
    )
}

#[cfg(target_os = "macos")]
const fn on_off(enabled: bool) -> &'static str {
    if enabled { "on" } else { "off" }
}

#[cfg(target_os = "linux")]
fn read_gsettings_snapshot() -> Result<GsettingsSnapshot> {
    const REQUIRED: [(&str, &str); 3] = [
        ("org.gnome.system.proxy", "mode"),
        ("org.gnome.system.proxy", "autoconfig-url"),
        ("org.gnome.system.proxy", "ignore-hosts"),
    ];
    const OPTIONAL: [(&str, &str); 8] = [
        ("org.gnome.system.proxy", "use-same-proxy"),
        ("org.gnome.system.proxy.http", "enabled"),
        ("org.gnome.system.proxy.http", "host"),
        ("org.gnome.system.proxy.http", "port"),
        ("org.gnome.system.proxy.https", "host"),
        ("org.gnome.system.proxy.https", "port"),
        ("org.gnome.system.proxy.socks", "host"),
        ("org.gnome.system.proxy.socks", "port"),
    ];
    let mut values = Vec::new();
    for (schema, key) in REQUIRED {
        values.push(read_gsetting(schema, key)?);
    }
    for (schema, key) in OPTIONAL {
        if let Ok(value) = read_gsetting(schema, key) {
            values.push(value);
        }
    }
    Ok(GsettingsSnapshot { values })
}

#[cfg(target_os = "linux")]
fn read_gsetting(schema: &str, key: &str) -> Result<GsettingValue> {
    let value = checked_output(
        Command::new("gsettings").args(["get", schema, key]),
        &format!("read GNOME proxy setting {schema} {key}"),
    )?;
    Ok(GsettingValue {
        schema: schema.to_owned(),
        key: key.to_owned(),
        value: value.trim().to_owned(),
    })
}

#[cfg(target_os = "linux")]
fn apply_gsettings_snapshot(snapshot: &GsettingsSnapshot) -> Result<()> {
    let mut mode = None;
    for value in &snapshot.values {
        if value.schema == "org.gnome.system.proxy" && value.key == "mode" {
            mode = Some(value);
        } else {
            write_gsetting(value)?;
        }
    }
    let mode = mode.context("GNOME proxy snapshot is missing its mode")?;
    write_gsetting(mode)
}

#[cfg(not(target_os = "linux"))]
fn apply_gsettings_snapshot(_snapshot: &GsettingsSnapshot) -> Result<()> {
    bail!("GNOME proxy state cannot be applied on this operating system")
}

#[cfg(target_os = "linux")]
fn write_gsetting(value: &GsettingValue) -> Result<()> {
    checked_status(
        Command::new("gsettings").args(["set", &value.schema, &value.key, &value.value]),
        &format!("write GNOME proxy setting {} {}", value.schema, value.key),
    )
}

fn target_gsettings_snapshot(
    baseline: &GsettingsSnapshot,
    target: &ProxyTarget,
) -> Result<GsettingsSnapshot> {
    let mut snapshot = baseline.clone();
    set_gsetting(&mut snapshot, "org.gnome.system.proxy", "mode", "'manual'")?;
    set_gsetting(
        &mut snapshot,
        "org.gnome.system.proxy",
        "autoconfig-url",
        "''",
    )?;
    set_gsetting(
        &mut snapshot,
        "org.gnome.system.proxy",
        "ignore-hosts",
        &gvariant_string_array(&target.bypass),
    )?;
    set_optional_gsetting(
        &mut snapshot,
        "org.gnome.system.proxy",
        "use-same-proxy",
        "true",
    );
    set_optional_gsetting(
        &mut snapshot,
        "org.gnome.system.proxy.http",
        "enabled",
        "true",
    );
    for schema in [
        "org.gnome.system.proxy.http",
        "org.gnome.system.proxy.https",
        "org.gnome.system.proxy.socks",
    ] {
        set_gsetting(&mut snapshot, schema, "host", &format!("'{}'", target.host))?;
        set_gsetting(&mut snapshot, schema, "port", &target.port.to_string())?;
    }
    Ok(snapshot)
}

fn set_gsetting(
    snapshot: &mut GsettingsSnapshot,
    schema: &str,
    key: &str,
    value: &str,
) -> Result<()> {
    let setting = snapshot
        .values
        .iter_mut()
        .find(|setting| setting.schema == schema && setting.key == key)
        .with_context(|| format!("GNOME proxy schema does not provide {schema} {key}"))?;
    value.clone_into(&mut setting.value);
    Ok(())
}

fn set_optional_gsetting(snapshot: &mut GsettingsSnapshot, schema: &str, key: &str, value: &str) {
    if let Some(setting) = snapshot
        .values
        .iter_mut()
        .find(|setting| setting.schema == schema && setting.key == key)
    {
        value.clone_into(&mut setting.value);
    }
}

fn gsettings_matches_target(snapshot: &GsettingsSnapshot, target: &ProxyTarget) -> bool {
    gsetting(snapshot, "org.gnome.system.proxy", "mode") == Some("'manual'")
        && [
            "org.gnome.system.proxy.http",
            "org.gnome.system.proxy.https",
            "org.gnome.system.proxy.socks",
        ]
        .into_iter()
        .all(|schema| {
            gsetting(snapshot, schema, "host") == Some(format!("'{}'", target.host).as_str())
                && gsetting(snapshot, schema, "port") == Some(target.port.to_string().as_str())
        })
        && gsetting(snapshot, "org.gnome.system.proxy", "ignore-hosts")
            .map(parse_gvariant_string_array)
            .is_some_and(|bypass| bypass_equal(&bypass, &target.bypass))
}

fn gsetting<'a>(snapshot: &'a GsettingsSnapshot, schema: &str, key: &str) -> Option<&'a str> {
    snapshot
        .values
        .iter()
        .find(|setting| setting.schema == schema && setting.key == key)
        .map(|setting| setting.value.as_str())
}

fn gvariant_string_array(values: &[String]) -> String {
    let values = values
        .iter()
        .map(|value| format!("'{value}'"))
        .collect::<Vec<_>>()
        .join(", ");
    format!("[{values}]")
}

fn parse_gvariant_string_array(value: &str) -> Vec<String> {
    value
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .split(',')
        .map(str::trim)
        .map(|value| value.trim_matches(['\'', '"']))
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect()
}

#[cfg(target_os = "windows")]
fn read_windows_snapshot() -> Result<WindowsSnapshot> {
    const SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$item = Get-ItemProperty -Path $path
function Read-Optional([string]$name) {
    $property = $item.PSObject.Properties[$name]
    if ($null -eq $property) { return $null }
    return $property.Value
}
[ordered]@{
    proxyEnable = Read-Optional 'ProxyEnable'
    proxyServer = Read-Optional 'ProxyServer'
    proxyOverride = Read-Optional 'ProxyOverride'
    autoConfigUrl = Read-Optional 'AutoConfigURL'
    autoDetect = Read-Optional 'AutoDetect'
} | ConvertTo-Json -Compress
"#;
    let output = checked_output(
        powershell().args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            SCRIPT,
        ]),
        "read Windows Internet Settings",
    )?;
    serde_json::from_str(&output).context("Windows Internet Settings returned invalid JSON")
}

#[cfg(target_os = "windows")]
fn apply_windows_snapshot(snapshot: &WindowsSnapshot) -> Result<()> {
    const SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
function Set-Optional([string]$name, [string]$kind, [string]$present, [string]$value) {
    if ($present -eq '1') {
        if ($kind -eq 'DWord') { $value = [int]$value }
        New-ItemProperty -Path $path -Name $name -PropertyType $kind -Value $value -Force | Out-Null
    } else {
        Remove-ItemProperty -Path $path -Name $name -ErrorAction SilentlyContinue
    }
}
Set-Optional 'ProxyEnable' 'DWord' $env:HSALC_PROXY_ENABLE_PRESENT $env:HSALC_PROXY_ENABLE
Set-Optional 'ProxyServer' 'String' $env:HSALC_PROXY_SERVER_PRESENT $env:HSALC_PROXY_SERVER
Set-Optional 'ProxyOverride' 'String' $env:HSALC_PROXY_OVERRIDE_PRESENT $env:HSALC_PROXY_OVERRIDE
Set-Optional 'AutoConfigURL' 'String' $env:HSALC_AUTO_CONFIG_URL_PRESENT $env:HSALC_AUTO_CONFIG_URL
Set-Optional 'AutoDetect' 'DWord' $env:HSALC_AUTO_DETECT_PRESENT $env:HSALC_AUTO_DETECT
$signature = @'
using System;
using System.Runtime.InteropServices;
public static class HsalcWinInet {
    [DllImport("wininet.dll", SetLastError = true)]
    public static extern bool InternetSetOption(IntPtr handle, int option, IntPtr buffer, int length);
}
'@
Add-Type -TypeDefinition $signature
if (-not [HsalcWinInet]::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0)) {
    throw "InternetSetOption(INTERNET_OPTION_SETTINGS_CHANGED) failed"
}
if (-not [HsalcWinInet]::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0)) {
    throw "InternetSetOption(INTERNET_OPTION_REFRESH) failed"
}
"#;
    let mut command = powershell();
    command.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        SCRIPT,
    ]);
    set_optional_env(&mut command, "HSALC_PROXY_ENABLE", snapshot.proxy_enable);
    set_optional_env(
        &mut command,
        "HSALC_PROXY_SERVER",
        snapshot.proxy_server.as_deref(),
    );
    set_optional_env(
        &mut command,
        "HSALC_PROXY_OVERRIDE",
        snapshot.proxy_override.as_deref(),
    );
    set_optional_env(
        &mut command,
        "HSALC_AUTO_CONFIG_URL",
        snapshot.auto_config_url.as_deref(),
    );
    set_optional_env(&mut command, "HSALC_AUTO_DETECT", snapshot.auto_detect);
    checked_status(&mut command, "write Windows Internet Settings")
}

#[cfg(not(target_os = "windows"))]
fn apply_windows_snapshot(_snapshot: &WindowsSnapshot) -> Result<()> {
    bail!("Windows proxy state cannot be applied on this operating system")
}

#[cfg(target_os = "windows")]
fn powershell() -> Command {
    Command::new("powershell.exe")
}

#[cfg(target_os = "windows")]
trait OptionalEnvironment {
    fn presence(&self) -> &'static str;
    fn value(&self) -> String;
}

#[cfg(target_os = "windows")]
impl OptionalEnvironment for Option<u32> {
    fn presence(&self) -> &'static str {
        if self.is_some() { "1" } else { "0" }
    }

    fn value(&self) -> String {
        self.map_or_else(String::new, |value| value.to_string())
    }
}

#[cfg(target_os = "windows")]
impl OptionalEnvironment for Option<&str> {
    fn presence(&self) -> &'static str {
        if self.is_some() { "1" } else { "0" }
    }

    fn value(&self) -> String {
        self.unwrap_or_default().to_owned()
    }
}

#[cfg(target_os = "windows")]
fn set_optional_env<T: OptionalEnvironment>(command: &mut Command, name: &str, value: T) {
    command.env(format!("{name}_PRESENT"), value.presence());
    command.env(name, value.value());
}

fn checked_output(command: &mut Command, action: &str) -> Result<String> {
    let output = command
        .output()
        .with_context(|| format!("failed to {action}"))?;
    checked_process_output(output, action)
}

fn checked_status(command: &mut Command, action: &str) -> Result<()> {
    let output = command
        .output()
        .with_context(|| format!("failed to {action}"))?;
    checked_process_output(output, action).map(|_| ())
}

fn checked_process_output(output: ProcessOutput, action: &str) -> Result<String> {
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        if detail.is_empty() {
            bail!("failed to {action}: command exited with {}", output.status);
        }
        bail!("failed to {action}: {detail}");
    }
    String::from_utf8(output.stdout).with_context(|| format!("{action} returned non-UTF-8 output"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn system_proxy_transactions_are_serialized() {
        let directory = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(directory.path().join("home")).unwrap();
        let (first_entered_tx, first_entered_rx) = std::sync::mpsc::channel();
        let (release_first_tx, release_first_rx) = std::sync::mpsc::channel();
        let first_paths = paths.clone();
        let first = tokio::spawn(async move {
            run_system_proxy_transaction(&first_paths, move |_| {
                first_entered_tx.send(()).unwrap();
                release_first_rx.recv().unwrap();
                Ok(())
            })
            .await
            .unwrap();
        });
        first_entered_rx
            .recv_timeout(Duration::from_secs(1))
            .unwrap();

        let (second_entered_tx, second_entered_rx) = std::sync::mpsc::channel();
        let second = tokio::spawn(async move {
            run_system_proxy_transaction(&paths, move |_| {
                second_entered_tx.send(()).unwrap();
                Ok(())
            })
            .await
            .unwrap();
        });
        assert!(
            second_entered_rx
                .recv_timeout(Duration::from_millis(150))
                .is_err()
        );
        release_first_tx.send(()).unwrap();
        first.await.unwrap();
        second_entered_rx
            .recv_timeout(Duration::from_secs(1))
            .unwrap();
        second.await.unwrap();
    }

    #[test]
    fn listener_port_selection_prefers_mixed_port() {
        let ports = listener_ports(&json!({
            "mixed-port": 7890,
            "port": 8080,
            "socks-port": 1080,
        }))
        .unwrap();
        assert_eq!(ports.mixed, Some(7890));
        assert_eq!(ports.http, Some(7890));
        assert_eq!(ports.socks, Some(7890));
    }

    #[test]
    fn bash_proxy_environment_is_sourceable_and_complete() {
        let script = render_proxy_env(
            ProxyEnvShell::Bash,
            "127.0.0.1",
            Some(7890),
            Some(7891),
            &["localhost".into()],
        );
        assert!(script.contains("export http_proxy='http://127.0.0.1:7890'"));
        assert!(script.contains("export all_proxy='socks5://127.0.0.1:7891'"));
        assert!(script.contains("export NO_PROXY='localhost'"));
    }

    #[test]
    fn proxy_commands_share_one_default_bypass_policy() {
        let environment = environment_bypass(Vec::new()).unwrap();
        let system = system_bypass(Vec::new()).unwrap();

        assert_eq!(environment, system);
        assert_eq!(
            system,
            [
                "localhost",
                "127.0.0.1",
                "::1",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "*.local",
            ]
        );
    }

    #[test]
    fn proxy_bypass_is_rendered_for_each_consumer() {
        let logical = system_bypass(Vec::new()).unwrap();

        assert_eq!(
            environment_no_proxy(&logical),
            [
                "localhost",
                "127.0.0.1",
                "::1",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                ".local",
            ]
        );

        let windows = windows_proxy_bypass(&logical);
        assert!(windows.iter().any(|value| value == "10.*"));
        assert!(windows.iter().any(|value| value == "172.16.*"));
        assert!(windows.iter().any(|value| value == "172.31.*"));
        assert!(windows.iter().any(|value| value == "192.168.*"));
        assert!(windows.iter().any(|value| value == "<local>"));
        assert!(!windows.iter().any(|value| value.contains('/')));
    }

    #[test]
    fn fish_unset_removes_every_proxy_variable() {
        let script = render_proxy_env_unset(ProxyEnvShell::Fish);
        assert_eq!(script.matches("set -e ").count(), 8);
        assert!(script.contains("set -e HTTPS_PROXY"));
    }

    #[test]
    fn recovery_state_round_trips_with_backend_tag() {
        let snapshot = PlatformSnapshot::Windows(WindowsSnapshot {
            proxy_enable: Some(0),
            proxy_server: Some("old.example:8080".into()),
            proxy_override: Some("localhost;<local>".into()),
            auto_config_url: None,
            auto_detect: Some(1),
        });
        let state = SystemProxyState {
            version: SYSTEM_PROXY_STATE_VERSION,
            target: ProxyTarget::new("127.0.0.1".into(), 7890, vec!["localhost".into()]).unwrap(),
            previous: snapshot.clone(),
            applied: Some(snapshot),
        };
        let encoded = serde_json::to_vec_pretty(&state).unwrap();
        let decoded: SystemProxyState = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, state);
        assert!(
            String::from_utf8(encoded)
                .unwrap()
                .contains("\"backend\": \"windows\"")
        );
    }

    #[test]
    fn gsettings_target_preserves_unrelated_values() {
        let baseline = GsettingsSnapshot {
            values: vec![
                GsettingValue {
                    schema: "org.gnome.system.proxy".into(),
                    key: "mode".into(),
                    value: "'none'".into(),
                },
                GsettingValue {
                    schema: "org.gnome.system.proxy".into(),
                    key: "autoconfig-url".into(),
                    value: "'https://example.test/proxy.pac'".into(),
                },
                GsettingValue {
                    schema: "org.gnome.system.proxy".into(),
                    key: "ignore-hosts".into(),
                    value: "['old.test']".into(),
                },
                GsettingValue {
                    schema: "org.gnome.system.proxy.http".into(),
                    key: "host".into(),
                    value: "''".into(),
                },
                GsettingValue {
                    schema: "org.gnome.system.proxy.http".into(),
                    key: "port".into(),
                    value: "0".into(),
                },
                GsettingValue {
                    schema: "org.gnome.system.proxy.https".into(),
                    key: "host".into(),
                    value: "''".into(),
                },
                GsettingValue {
                    schema: "org.gnome.system.proxy.https".into(),
                    key: "port".into(),
                    value: "0".into(),
                },
                GsettingValue {
                    schema: "org.gnome.system.proxy.socks".into(),
                    key: "host".into(),
                    value: "''".into(),
                },
                GsettingValue {
                    schema: "org.gnome.system.proxy.socks".into(),
                    key: "port".into(),
                    value: "0".into(),
                },
            ],
        };
        let target = ProxyTarget::new("127.0.0.1".into(), 7890, vec!["localhost".into()]).unwrap();
        let applied = target_gsettings_snapshot(&baseline, &target).unwrap();
        assert!(gsettings_matches_target(&applied, &target));
        assert_eq!(
            gsetting(&baseline, "org.gnome.system.proxy", "autoconfig-url"),
            Some("'https://example.test/proxy.pac'")
        );
    }

    #[test]
    fn macos_service_order_maps_exact_device_and_skips_disabled_services() {
        let output = "An asterisk (*) denotes that a network service is disabled.\n\
(*) Disabled Wi-Fi\n\
(Hardware Port: Wi-Fi, Device: en0)\n\
(1) Thunderbolt 10\n\
(Hardware Port: Thunderbolt 10, Device: en10)\n\
(2) USB 10/100/1000 LAN\n\
(Hardware Port: USB 10/100/1000 LAN, Device: en1)\n\
(3) Wi-Fi\n\
(Hardware Port: Wi-Fi, Device: en0)\n";
        assert_eq!(
            parse_macos_service_order(output, "en0").as_deref(),
            Some("Wi-Fi")
        );
        assert_eq!(
            parse_macos_service_order(output, "en1").as_deref(),
            Some("USB 10/100/1000 LAN")
        );
        assert_eq!(
            parse_macos_service_order(output, "en10").as_deref(),
            Some("Thunderbolt 10")
        );
        assert_eq!(parse_macos_service_order(output, "en2"), None);
    }

    #[test]
    fn proxy_host_and_bypass_reject_shell_and_gsettings_metacharacters() {
        for bad_host in [
            "127.0.0.1\" & calc",
            "127.0.0.1'",
            "127.0.0.1\\foo",
            "%COMSPEC%",
            "127.0.0.1 8080",
        ] {
            assert!(
                validate_proxy_host(bad_host).is_err(),
                "accepted bad proxy host {bad_host:?}"
            );
        }
        assert!(validate_proxy_host("127.0.0.1").is_ok());
        assert!(validate_proxy_host("::1").is_ok());

        for bad_bypass in ["%PATH%", "a b", "foo'bar", "foo\"bar", "foo\\bar"] {
            assert!(
                validated_bypass(vec![bad_bypass.to_owned()]).is_err(),
                "accepted bad bypass {bad_bypass:?}"
            );
        }
    }
}
