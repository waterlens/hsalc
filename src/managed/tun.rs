#[cfg(not(target_os = "macos"))]
use std::path::Path;
use std::path::PathBuf;

#[cfg(target_os = "linux")]
use std::{
    io::{self, IsTerminal},
    process::Stdio,
};

#[cfg(not(target_os = "macos"))]
use anyhow::bail;
use anyhow::{Context, Result};
use serde::Serialize;
#[cfg(target_os = "linux")]
use tokio::process::Command;

use super::{core::CoreStore, paths::AppPaths};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TunPrivilegeState {
    pub platform: &'static str,
    pub binary: PathBuf,
    pub prepared: bool,
    pub changed: bool,
    pub mechanism: &'static str,
}

pub async fn prepare(paths: &AppPaths) -> Result<TunPrivilegeState> {
    let core = CoreStore::new(paths.home().to_owned())?
        .verify_current()
        .await?
        .context("no managed core is installed; run `hsalc core install` first")?;
    #[cfg(target_os = "linux")]
    {
        prepare_binary(&core.path).await
    }
    #[cfg(target_os = "macos")]
    {
        super::macos_privileged::prepare(paths, &core).await
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        prepare_binary(&core.path)
    }
}

pub async fn status(paths: &AppPaths) -> Result<TunPrivilegeState> {
    let core = CoreStore::new(paths.home().to_owned())?
        .verify_current()
        .await?
        .context("no managed core is installed; run `hsalc core install` first")?;
    #[cfg(target_os = "linux")]
    {
        inspect_binary(&core.path).await
    }
    #[cfg(target_os = "macos")]
    {
        super::macos_privileged::status(paths, &core)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Ok(inspect_binary(&core.path))
    }
}

#[cfg(target_os = "macos")]
pub fn cleanup(paths: &AppPaths) -> impl std::future::Future<Output = Result<bool>> + '_ {
    super::macos_privileged::cleanup(paths)
}

#[cfg(not(target_os = "macos"))]
pub fn cleanup(_paths: &AppPaths) -> std::future::Ready<Result<bool>> {
    std::future::ready(Ok(false))
}

#[cfg(target_os = "linux")]
async fn inspect_binary(binary: &Path) -> Result<TunPrivilegeState> {
    Ok(linux_state(
        binary,
        linux_has_net_admin(binary).await?,
        false,
    ))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn inspect_binary(binary: &Path) -> TunPrivilegeState {
    TunPrivilegeState {
        platform: std::env::consts::OS,
        binary: binary.to_owned(),
        prepared: false,
        changed: false,
        mechanism: "automatic-preparation-unavailable",
    }
}

#[cfg(target_os = "linux")]
async fn prepare_binary(binary: &Path) -> Result<TunPrivilegeState> {
    if linux_has_net_admin(binary).await? {
        return Ok(linux_state(binary, true, false));
    }

    let setcap = find_tool(&["/usr/sbin/setcap", "/sbin/setcap"])
        .context("Linux TUN setup requires `setcap`; install the libcap utilities")?;
    let sudo = find_tool(&["/usr/bin/sudo", "/bin/sudo"])
        .context("Linux TUN setup requires `sudo` to grant CAP_NET_ADMIN")?;
    let interactive = io::stdin().is_terminal() && io::stderr().is_terminal();
    let mut command = Command::new(sudo);
    command.kill_on_drop(true);
    if !interactive {
        command.arg("-n");
    }
    command
        .arg("--")
        .arg(setcap)
        .arg("cap_net_admin=ep")
        .arg(binary);

    let status = if interactive {
        command
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .await
            .context("failed to run sudo for Linux TUN setup")?
    } else {
        let output = command
            .output()
            .await
            .context("failed to run sudo for Linux TUN setup")?;
        if !output.status.success() {
            let detail = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            if detail.is_empty() {
                bail!(
                    "Linux TUN setup needs elevation; run `hsalc network tun prepare` from an interactive terminal"
                );
            }
            bail!(
                "Linux TUN setup needs elevation; run `hsalc network tun prepare` from an interactive terminal: {detail}"
            );
        }
        output.status
    };
    if !status.success() {
        bail!("sudo could not grant CAP_NET_ADMIN to the managed Mihomo binary: {status}");
    }
    if !linux_has_net_admin(binary).await? {
        bail!("setcap completed, but the managed Mihomo binary still lacks CAP_NET_ADMIN");
    }
    Ok(linux_state(binary, true, true))
}

#[cfg(target_os = "linux")]
fn linux_state(binary: &Path, prepared: bool, changed: bool) -> TunPrivilegeState {
    TunPrivilegeState {
        platform: "linux",
        binary: binary.to_owned(),
        prepared,
        changed,
        mechanism: "file-capability",
    }
}

#[cfg(target_os = "linux")]
async fn linux_has_net_admin(binary: &Path) -> Result<bool> {
    let getcap = find_tool(&[
        "/usr/sbin/getcap",
        "/sbin/getcap",
        "/usr/bin/getcap",
        "/bin/getcap",
    ])
    .context("Linux TUN setup requires `getcap`; install the libcap utilities")?;
    let output = Command::new(getcap)
        .arg(binary)
        .output()
        .await
        .context("failed to inspect Mihomo Linux capabilities")?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        if detail.is_empty() {
            bail!("getcap failed with {}", output.status);
        }
        bail!("getcap failed: {detail}");
    }
    let output = String::from_utf8(output.stdout).context("getcap returned non-UTF-8 output")?;
    Ok(output.lines().any(capability_line_has_net_admin))
}

#[cfg(target_os = "linux")]
fn capability_line_has_net_admin(line: &str) -> bool {
    let Some(capabilities) = line.split_ascii_whitespace().last() else {
        return false;
    };
    let Some((names, flags)) = capabilities.rsplit_once('=') else {
        return false;
    };
    names.split(',').any(|name| name == "cap_net_admin")
        && flags.contains('e')
        && flags.contains('p')
}

#[cfg(target_os = "linux")]
fn find_tool(candidates: &[&str]) -> Option<PathBuf> {
    candidates
        .iter()
        .map(PathBuf::from)
        .find(|candidate| candidate.is_file())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn prepare_binary(binary: &Path) -> Result<TunPrivilegeState> {
    bail!(
        "automatic TUN privilege preparation is not available on {}; managed Mihomo binary: {}",
        std::env::consts::OS,
        binary.display()
    )
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    use super::capability_line_has_net_admin;

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_capability_parser_requires_effective_and_permitted_net_admin() {
        assert!(capability_line_has_net_admin(
            "/tmp/mihomo cap_net_admin=ep"
        ));
        assert!(capability_line_has_net_admin(
            "/tmp/mihomo cap_net_admin,cap_net_raw=eip"
        ));
        assert!(!capability_line_has_net_admin("/tmp/mihomo cap_net_raw=ep"));
        assert!(!capability_line_has_net_admin(
            "/tmp/mihomo cap_net_admin=p"
        ));
    }
}
