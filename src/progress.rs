use std::{
    future::Future,
    io::{self, IsTerminal, Write},
    time::{Duration, Instant},
};

use anstyle::{AnsiColor, Style};
use anyhow::Result;

use crate::output::{ColorMode, Output, OutputFormat};

pub async fn track<T, F>(output: &Output, label: &str, command: &str, future: F) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    if !should_render(output) {
        return future.await;
    }

    let mut activity = Activity::animated(label, command, output.color);
    activity.start();
    let mut future = Box::pin(future);
    let mut ticker = tokio::time::interval(Duration::from_millis(120));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            result = &mut future => {
                match &result {
                    Ok(_) => activity.finish(true),
                    Err(_) => activity.finish(false),
                }
                return result;
            }
            _ = ticker.tick() => activity.draw(),
        }
    }
}

pub async fn track_interactive<T, F>(
    output: &Output,
    label: &str,
    command: &str,
    future: F,
) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    if !should_render(output) {
        return future.await;
    }

    let mut activity = Activity::terminal_passthrough(label, command, output.color);
    activity.start();
    let result = future.await;
    match &result {
        Ok(_) => activity.finish(true),
        Err(_) => activity.finish(false),
    }
    result
}

fn should_render(output: &Output) -> bool {
    !output.quiet && output.format == OutputFormat::Table && io::stderr().is_terminal()
}

#[derive(Clone, Copy)]
enum ActivityMode {
    Animated,
    TerminalPassthrough,
}

struct Activity<'a> {
    label: &'a str,
    command: &'a str,
    color: ColorMode,
    started: Instant,
    frame: usize,
    active: bool,
    mode: ActivityMode,
}

impl<'a> Activity<'a> {
    const FRAMES: [&'static str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

    fn animated(label: &'a str, command: &'a str, color: ColorMode) -> Self {
        Self {
            label,
            command,
            color,
            started: Instant::now(),
            frame: 0,
            active: true,
            mode: ActivityMode::Animated,
        }
    }

    fn terminal_passthrough(label: &'a str, command: &'a str, color: ColorMode) -> Self {
        Self {
            label,
            command,
            color,
            started: Instant::now(),
            frame: 0,
            active: true,
            mode: ActivityMode::TerminalPassthrough,
        }
    }

    fn start(&mut self) {
        let rendered = self.start_line();
        self.write(&rendered);
    }

    fn start_line(&mut self) -> String {
        let spinner = Style::new().fg_color(Some(AnsiColor::Cyan.into())).bold();
        let command = Style::new().dimmed();
        match self.mode {
            ActivityMode::Animated => {
                let frame = Self::FRAMES[self.frame % Self::FRAMES.len()];
                self.frame = self.frame.wrapping_add(1);
                format!(
                    "\r\x1b[2K{spinner}{frame}{spinner:#} {} {command}({}){command:#}",
                    self.label, self.command
                )
            }
            ActivityMode::TerminalPassthrough => {
                format!(
                    "{spinner}…{spinner:#} {} {command}({}){command:#}\n",
                    self.label, self.command
                )
            }
        }
    }

    fn draw(&mut self) {
        let rendered = self.start_line();
        self.write(&rendered);
    }

    fn finish(&mut self, succeeded: bool) {
        if !self.active {
            return;
        }
        self.active = false;
        let elapsed = elapsed(self.started.elapsed());
        let (symbol, color) = if succeeded {
            ("✓", AnsiColor::Green)
        } else {
            ("✗", AnsiColor::Red)
        };
        let style = Style::new().fg_color(Some(color.into())).bold();
        let command = Style::new().dimmed();
        let prefix = match self.mode {
            ActivityMode::Animated => "\r\x1b[2K",
            ActivityMode::TerminalPassthrough => "",
        };
        self.write(&format!(
            "{prefix}{style}{symbol}{style:#} {} {command}({}; {elapsed}){command:#}\n",
            self.label, self.command
        ));
    }

    fn write(&self, rendered: &str) {
        let mut stderr = anstream::AutoStream::new(io::stderr(), self.color.choice());
        let _ = stderr.write_all(rendered.as_bytes());
        let _ = stderr.flush();
    }
}

impl Drop for Activity<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let style = Style::new().fg_color(Some(AnsiColor::Yellow.into())).bold();
        let command = Style::new().dimmed();
        let prefix = match self.mode {
            ActivityMode::Animated => "\r\x1b[2K",
            ActivityMode::TerminalPassthrough => "",
        };
        self.write(&format!(
            "{prefix}{style}!{style:#} {} interrupted {command}({}){command:#}\n",
            self.label, self.command
        ));
    }
}

fn elapsed(duration: Duration) -> String {
    if duration.as_secs() >= 60 {
        format!("{}m {}s", duration.as_secs() / 60, duration.as_secs() % 60)
    } else if duration.as_secs() > 0 {
        format!(
            "{}.{:01}s",
            duration.as_secs(),
            duration.subsec_millis() / 100
        )
    } else {
        format!("{}ms", duration.as_millis())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_passthrough_start_is_a_stable_complete_line() {
        let mut activity = Activity::terminal_passthrough(
            "Preparing TUN",
            "hsalc network tun prepare",
            ColorMode::Never,
        );
        let rendered = activity.start_line();
        activity.active = false;

        assert!(rendered.ends_with('\n'));
        assert!(!rendered.contains('\r'));
        assert!(!rendered.contains("\x1b[2K"));
        assert!(rendered.contains("Preparing TUN"));
        assert!(rendered.contains("hsalc network tun prepare"));
    }
}
