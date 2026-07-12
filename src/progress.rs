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
    if output.quiet || output.format != OutputFormat::Table || !io::stderr().is_terminal() {
        return future.await;
    }

    let mut activity = Activity::new(label, command, output.color);
    activity.draw();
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

struct Activity<'a> {
    label: &'a str,
    command: &'a str,
    color: ColorMode,
    started: Instant,
    frame: usize,
    active: bool,
}

impl<'a> Activity<'a> {
    const FRAMES: [&'static str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

    fn new(label: &'a str, command: &'a str, color: ColorMode) -> Self {
        Self {
            label,
            command,
            color,
            started: Instant::now(),
            frame: 0,
            active: true,
        }
    }

    fn draw(&mut self) {
        let spinner = Style::new().fg_color(Some(AnsiColor::Cyan.into())).bold();
        let command = Style::new().dimmed();
        let frame = Self::FRAMES[self.frame % Self::FRAMES.len()];
        self.frame = self.frame.wrapping_add(1);
        self.write(&format!(
            "\r\x1b[2K{spinner}{frame}{spinner:#} {} {command}({}){command:#}",
            self.label, self.command
        ));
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
        self.write(&format!(
            "\r\x1b[2K{style}{symbol}{style:#} {} {command}({}; {elapsed}){command:#}\n",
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
        self.write(&format!(
            "\r\x1b[2K{style}!{style:#} {} interrupted {command}({}){command:#}\n",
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
