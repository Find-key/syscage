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

        /// Target executable
        binary: String,

        /// Arguments passed to the program
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// Inspect an ELF file and report its architecture and enabled hardening
    Checksec {
        /// Output report in JSON format
        #[arg(long)]
        json: bool,

        /// Control ANSI color output
        #[arg(long, value_enum, default_value_t = ColorMode::Auto)]
        color: ColorMode,

        /// Disable ANSI color output
        #[arg(long)]
        no_color: bool,

        /// Target ELF file
        elf: String,
    },
}

impl Syscage {
    pub fn run(self) -> anyhow::Result<()> {
        match self.command {
            Commands::Checkbox {
                keep_running,
                stop_after_filter: _,
                binary,
                args,
            } => crate::seccomp::check(binary, args, !keep_running),
            Commands::Checksec {
                json,
                color,
                no_color,
                elf,
            } => {
                let effective_color = if no_color { ColorMode::Never } else { color };
                crate::checksec::check(elf, json, effective_color)
            }
        }
    }
}
