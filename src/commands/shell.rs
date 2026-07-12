use std::io;

use clap::CommandFactory;

use crate::cli::{Cli, CompletionShell, CompletionsArgs};

pub fn completions(args: CompletionsArgs) {
    let shell = match args.shell {
        CompletionShell::Bash => clap_complete::Shell::Bash,
        CompletionShell::Zsh => clap_complete::Shell::Zsh,
        CompletionShell::Fish => clap_complete::Shell::Fish,
    };
    let mut command = Cli::command();
    clap_complete::aot::generate(shell, &mut command, "hsalc", &mut io::stdout());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supported_shells_generate_nonempty_scripts() {
        for shell in [
            clap_complete::Shell::Bash,
            clap_complete::Shell::Zsh,
            clap_complete::Shell::Fish,
        ] {
            let mut command = Cli::command();
            let mut script = Vec::new();
            clap_complete::aot::generate(shell, &mut command, "hsalc", &mut script);
            assert!(!script.is_empty());
            assert!(String::from_utf8(script).unwrap().contains("hsalc"));
        }
    }
}
