use std::fmt;

use anyhow::{Context, Result};

use crate::managed::{paths::AppPaths, process};

#[derive(Debug)]
pub struct Interrupted {
    report: String,
}

impl fmt::Display for Interrupted {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.report)
    }
}

impl std::error::Error for Interrupted {}

pub fn report(paths: &AppPaths, command: &str) -> Interrupted {
    let supervisor =
        process::status(paths).map_or(
            "unknown",
            |state| if state.running { "running" } else { "stopped" },
        );
    let core = presence(paths.core_metadata().exists());
    let configuration = presence(paths.runtime_config().exists());
    Interrupted {
        report: format!(
            "Interrupted: {command}\n\n  Supervisor     {supervisor}\n  Core record    {core}\n  Configuration  {configuration}\n  Lifecycle lock released\n\nCompleted atomic writes were kept; unfinished replacements were not exposed. An operating-system service command may have completed immediately before cancellation.\n\nCheck the resulting state with:\n  hsalc service status\n  hsalc core doctor"
        ),
    }
}

const fn presence(present: bool) -> &'static str {
    if present { "present" } else { "absent" }
}

#[cfg(unix)]
pub async fn wait() -> Result<()> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut interrupt =
        signal(SignalKind::interrupt()).context("failed to listen for an interrupt signal")?;
    let mut terminate =
        signal(SignalKind::terminate()).context("failed to listen for a termination signal")?;
    tokio::select! {
        _ = interrupt.recv() => {}
        _ = terminate.recv() => {}
    }
    Ok(())
}

#[cfg(not(unix))]
pub async fn wait() -> Result<()> {
    tokio::signal::ctrl_c()
        .await
        .context("failed to listen for an interrupt signal")
}
