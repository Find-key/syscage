use clap::{Parser, Subcommand, ValueEnum};

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum ColorMode {
    Auto,
    Always,
    Never,
}

#[derive(Parser)]
#[command(name = "syscage")]
#[command(version)]
#[command(about = "A Linux binary and seccomp analysis tool written in Rust")]
pub struct Syscage {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Execute a program and dump its seccomp filter
    Checkbox {
        /// Continue tracing until all tracees exit instead of stopping after the first loaded filter
        #[arg(long, alias = "no-stop-after-filter")]
        keep_running: bool,

        /// Stop tracing and terminate tracees immediately after the first filter loads (default)
        #[arg(long, hide = true, conflicts_with = "keep_running")]
        stop_after_filter: bool,

        /// Abort tracing and kill tracees if execution exceeds this many seconds
        #[arg(long, value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..))]
        timeout: Option<u64>,

        /// Output captured seccomp events in JSON format
        #[arg(long)]
        json: bool,

        /// Control ANSI color output
        #[arg(long, value_enum, default_value_t = ColorMode::Auto)]
        color: ColorMode,

        /// Disable ANSI color output
        #[arg(long, conflicts_with = "color")]
        no_color: bool,

        /// Target executable
        binary: String,

        /// Arguments passed to the program
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// Inspect one or more ELF files (or directories with -r) and report enabled hardening
    Checksec {
        /// Output report in JSON format
        #[arg(long)]
        json: bool,

        /// Recursively scan directories for ELF files
        #[arg(short, long)]
        recursive: bool,

        /// Control ANSI color output
        #[arg(long, value_enum, default_value_t = ColorMode::Auto)]
        color: ColorMode,

        /// Disable ANSI color output
        #[arg(long, conflicts_with = "color")]
        no_color: bool,

        /// Target ELF file(s) or directories (with -r/--recursive)
        #[arg(required = true)]
        targets: Vec<String>,
    },
}

impl Syscage {
    pub fn run(self) -> anyhow::Result<()> {
        match self.command {
            Commands::Checkbox {
                keep_running,
                stop_after_filter: _,
                timeout,
                json,
                color,
                no_color,
                binary,
                args,
            } => {
                let effective_color = if no_color { ColorMode::Never } else { color };
                crate::seccomp::check(
                    binary,
                    args,
                    crate::seccomp::TraceOptions {
                        stop_after_filter: !keep_running,
                        timeout_secs: timeout,
                        json,
                        color: effective_color,
                    },
                )
            }
            Commands::Checksec {
                json,
                recursive,
                color,
                no_color,
                targets,
            } => {
                let effective_color = if no_color { ColorMode::Never } else { color };
                crate::checksec::check(targets, recursive, json, effective_color)
            }
        }
    }
}
