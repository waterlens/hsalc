#![cfg_attr(not(test), deny(clippy::expect_used, clippy::unwrap_used))]

mod cli;
mod client;
mod commands;
mod encoding;
mod failure;
mod input;
mod interrupt;
mod managed;
mod output;
mod progress;

use std::time::Duration;

use anstyle::{AnsiColor, Style};
use anyhow::{Context, Result};
use clap::Parser;

use crate::{
    cli::{
        AutostartCommand, Cli, Command, CoreCommand, NetworkCommand, ProfileCommand,
        ServiceCommand, SetupCommand, SystemProxyCommand,
    },
    client::ApiClient,
    managed::{paths::AppPaths, process, runtime},
    output::Output,
};

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        if is_broken_pipe(&error) {
            return;
        }
        if let Some(interrupted) = error.downcast_ref::<interrupt::Interrupted>() {
            print_interrupted(interrupted);
            std::process::exit(130);
        }
        print_error(&error);
        std::process::exit(1);
    }
}

fn is_broken_pipe(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|error| error.kind() == std::io::ErrorKind::BrokenPipe)
    })
}

async fn run() -> Result<()> {
    let args = Cli::parse();
    args.color.choice().write_global();
    match &args.command {
        Command::PrivilegedRun { identity } => {
            return managed::macos_privileged::privileged_run(identity);
        }
        Command::PrivilegedStop {
            identity,
            pid,
            signal,
        } => {
            return managed::macos_privileged::privileged_stop(identity, *pid, signal);
        }
        _ => {}
    }
    let home_override = match &args.command {
        Command::Profile(profile) if profile.data_dir.is_some() => profile.data_dir.clone(),
        _ => args.home.clone(),
    };
    let paths = AppPaths::resolve(home_override)?;
    let controller_independent = matches!(
        &args.command,
        Command::Core(_) | Command::Service(_) | Command::Autostart(_) | Command::Completions(_)
    ) || matches!(
        &args.command,
        Command::Network(network) if network_controller_independent(&network.command)
    ) || matches!(
        &args.command,
        Command::Setup(setup) if matches!(&setup.command, Some(SetupCommand::Deinit(_)))
    ) || matches!(&args.command, Command::Setup(_))
        && !process::is_running(&paths)?;
    let managed_controller = if controller_independent {
        false
    } else {
        is_managed_controller(
            &paths,
            &args.controller,
            #[cfg(unix)]
            args.unix_socket.as_deref(),
        )
        .await?
    };
    let secret = if controller_independent {
        None
    } else {
        match (args.secret, args.secret_file) {
            (Some(secret), None) => Some(secret),
            (None, Some(path)) => {
                let secret = tokio::fs::read_to_string(&path)
                    .await
                    .with_context(|| format!("failed to read secret from {}", path.display()))?;
                Some(secret.trim_end_matches(['\r', '\n']).to_owned())
            }
            (None, None) if managed_controller => runtime::read_secret(&paths).await.map(Some)?,
            (None, None) => None,
            (Some(_), Some(_)) => {
                anyhow::bail!("--secret and --secret-file cannot be used together")
            }
        }
    };
    let controller = if controller_independent {
        "http://127.0.0.1:9090"
    } else {
        &args.controller
    };

    let client = ApiClient::new(
        controller,
        secret,
        Duration::from_secs(args.request_timeout),
        Duration::from_secs(args.connect_timeout),
        args.insecure,
        #[cfg(unix)]
        if controller_independent {
            None
        } else {
            args.unix_socket
                .or_else(|| managed_controller.then(|| paths.controller_socket()))
        },
    )?;
    let output = Output::new(args.output, args.quiet).with_color(args.color);
    let interrupted_command = interruption_command(&args.command);
    let operation = commands::run(&client, &output, &paths, args.command);
    let Some(command) = interrupted_command else {
        return operation.await;
    };
    let mut operation = Box::pin(operation);
    tokio::select! {
        result = &mut operation => result,
        signal = interrupt::wait() => {
            signal?;
            drop(operation);
            Err(anyhow::Error::new(interrupt::report(&paths, command)))
        }
    }
}

fn network_controller_independent(command: &NetworkCommand) -> bool {
    match command {
        NetworkCommand::SystemProxy(system) => matches!(
            &system.command,
            SystemProxyCommand::Status | SystemProxyCommand::Disable { .. }
        ),
        NetworkCommand::ProxyEnv(args) => {
            args.unset || (args.http_port.is_some() && args.socks_port.is_some())
        }
        NetworkCommand::Tun(tun) => matches!(&tun.command, crate::cli::TunCommand::Prepare),
    }
}

fn interruption_command(command: &Command) -> Option<&'static str> {
    match command {
        Command::Setup(args) => {
            if matches!(&args.command, Some(SetupCommand::Deinit(_))) {
                Some("hsalc setup deinit")
            } else {
                Some("hsalc setup")
            }
        }
        Command::Core(args) => match &args.command {
            CoreCommand::Install(_) => Some("hsalc core install"),
            CoreCommand::Update(_) => Some("hsalc core update"),
            CoreCommand::Remove { .. } => Some("hsalc core remove"),
            CoreCommand::Start(start) if !start.foreground => Some("hsalc core start"),
            CoreCommand::Stop(_) => Some("hsalc core stop"),
            CoreCommand::Restart(_) => Some("hsalc core restart"),
            CoreCommand::Doctor => Some("hsalc core doctor"),
            _ => None,
        },
        Command::Service(args) => match &args.command {
            ServiceCommand::Status => None,
            ServiceCommand::Install { .. } => Some("hsalc service install"),
            ServiceCommand::Uninstall => Some("hsalc service uninstall"),
            ServiceCommand::Start => Some("hsalc service start"),
            ServiceCommand::Stop => Some("hsalc service stop"),
            ServiceCommand::Restart => Some("hsalc service restart"),
        },
        Command::Autostart(args) => match &args.command {
            AutostartCommand::Status => None,
            AutostartCommand::Enable => Some("hsalc autostart enable"),
            AutostartCommand::Disable => Some("hsalc autostart disable"),
        },
        Command::Network(args) => match &args.command {
            NetworkCommand::SystemProxy(system) => match &system.command {
                SystemProxyCommand::Status => None,
                SystemProxyCommand::Enable { .. } => Some("hsalc network system-proxy enable"),
                SystemProxyCommand::Disable { .. } => Some("hsalc network system-proxy disable"),
            },
            NetworkCommand::Tun(tun) => match &tun.command {
                crate::cli::TunCommand::Prepare => Some("hsalc network tun prepare"),
                crate::cli::TunCommand::Enable { .. } => Some("hsalc network tun enable"),
                crate::cli::TunCommand::Disable => Some("hsalc network tun disable"),
                crate::cli::TunCommand::Status => None,
            },
            NetworkCommand::ProxyEnv(_) => None,
        },
        Command::Profile(args)
            if matches!(
                &args.command,
                ProfileCommand::Add { .. }
                    | ProfileCommand::Activate { .. }
                    | ProfileCommand::Update { .. }
                    | ProfileCommand::UpdateAll { .. }
                    | ProfileCommand::Remove { .. }
            ) =>
        {
            Some("hsalc profile")
        }
        _ => None,
    }
}

fn print_interrupted(error: &interrupt::Interrupted) {
    use std::io::Write as _;

    let style = Style::new().fg_color(Some(AnsiColor::Yellow.into())).bold();
    let mut stderr = anstream::stderr();
    let _ = writeln!(stderr, "{style}{error}{style:#}");
}

fn print_error(error: &anyhow::Error) {
    use std::io::Write as _;

    let heading = Style::new().fg_color(Some(AnsiColor::Red.into())).bold();
    let cause_style = Style::new().dimmed();
    let mut messages = Vec::new();
    for cause in error.chain() {
        let message = cause.to_string();
        if messages.last() != Some(&message) {
            messages.push(message);
        }
    }
    let mut stderr = anstream::stderr();
    if let Some(message) = messages.first() {
        let _ = writeln!(stderr, "{heading}Error:{heading:#} {message}");
    }
    for message in messages.iter().skip(1) {
        let _ = writeln!(stderr, "  {cause_style}Caused by:{cause_style:#} {message}");
    }
    let related_heading = Style::new().fg_color(Some(AnsiColor::Yellow.into())).bold();
    for operation in error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<failure::OperationFailure>())
    {
        for related in operation.related() {
            let _ = writeln!(
                stderr,
                "  {related_heading}Also failed:{related_heading:#} {}",
                related.label()
            );
            let mut previous = None;
            for (index, cause) in related.error().chain().enumerate() {
                let message = cause.to_string();
                if previous.as_ref() == Some(&message) {
                    continue;
                }
                if index == 0 {
                    let _ = writeln!(stderr, "    {message}");
                } else {
                    let _ = writeln!(
                        stderr,
                        "    {cause_style}Caused by:{cause_style:#} {message}"
                    );
                }
                previous = Some(message);
            }
        }
    }
    if let Some(hint) = recovery_hint(&messages.join(" ")) {
        let hint_style = Style::new().fg_color(Some(AnsiColor::Yellow.into())).bold();
        let _ = writeln!(stderr, "\n{hint_style}Next:{hint_style:#} {hint}");
    }
}

fn recovery_hint(message: &str) -> Option<&'static str> {
    let message = message.to_ascii_lowercase();
    if message.contains("gsettings") || message.contains("gnome proxy") {
        return Some(
            "this session has no writable desktop proxy backend; use `hsalc network proxy-env`",
        );
    }
    if message.contains("system proxy")
        || message.contains("networksetup")
        || message.contains("internet settings")
    {
        return Some("run `hsalc network system-proxy status`; do not run all of hsalc with sudo");
    }
    if message.contains("launchctl") || message.contains("launchd") {
        return Some(
            "run hsalc as the logged-in user, without sudo; then run `hsalc service status`",
        );
    }
    if message.contains("permission denied") || message.contains("access is denied") {
        return Some("check ownership of the managed home and run hsalc without sudo");
    }
    if message.contains("failed to resolve") || message.contains("core selection") {
        return Some("run `hsalc core verify`, then `hsalc core doctor`");
    }
    None
}

async fn is_managed_controller(
    paths: &AppPaths,
    controller: &str,
    #[cfg(unix)] unix_socket: Option<&std::path::Path>,
) -> Result<bool> {
    if !paths.core_metadata().exists() || !paths.secret().exists() {
        return Ok(false);
    }
    #[cfg(unix)]
    if let Some(socket) = unix_socket
        && !crate::managed::paths::paths_equivalent(socket, &paths.controller_socket())
    {
        return Ok(false);
    }
    let settings = runtime::read_settings(paths).await?;
    let Ok(url) = url::Url::parse(controller) else {
        return Ok(false);
    };
    let expected = url::Url::parse(&format!("http://{}", settings.controller_listen))
        .context("managed controller setting is invalid")?;
    Ok(url.scheme() == expected.scheme()
        && url.host_str() == expected.host_str()
        && url.port_or_known_default() == expected.port_or_known_default()
        && matches!(url.path(), "" | "/")
        && url.query().is_none()
        && url.fragment().is_none())
}
