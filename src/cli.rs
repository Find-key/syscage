use crate::output::{Format, color::should_use_color};
use clap::{CommandFactory, Parser, Subcommand, ValueEnum, error::ErrorKind};

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum ColorMode {
    Auto,
    Always,
    Never,
}

#[derive(Parser)]
#[command(
    name = "syscage",
    version,
    about = "Inspect Linux ELF hardening and seccomp policies"
)]
pub struct Syscage {
    #[command(subcommand)]
    command: Commands,

    /// Emit the complete JSON report, without ANSI colors
    #[arg(short, long, global = true)]
    json: bool,

    /// Show all ELF features or append the full filter disassembly
    #[arg(short, long, global = true)]
    verbose: bool,

    /// Control ANSI colors (default: auto)
    #[arg(long, global = true, value_enum)]
    color: Option<ColorMode>,

    /// Disable ANSI colors
    #[arg(long, global = true, conflicts_with = "color")]
    no_color: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Inspect ELF files without executing them
    #[command(
        after_help = "Examples:\n  syscage check ./pwn ./libc.so.6\n  syscage check -rj ./bin"
    )]
    Check {
        /// Recursively scan directories for ELF files
        #[arg(short, long)]
        recursive: bool,
        /// ELF files or directories with --recursive
        #[arg(required = true, value_name = "FILE")]
        targets: Vec<String>,
    },
    /// Execute a program and summarize its seccomp filters
    #[command(
        after_help = "By default, tracing stops after the first successful installation.\nWith --json, target stdout goes to stderr. Timeouts preserve captured filters.\n\nExamples:\n  syscage trace ./pwn -- arg1 arg2\n  syscage trace -kj -t 30 ./pwn"
    )]
    Trace {
        /// Continue after the first successful install (timeout still applies)
        #[arg(short, long)]
        keep_running: bool,

        /// Terminate tracked tasks after this many seconds (0 disables the timer)
        #[arg(short, long, default_value_t = 10, value_name = "SECONDS")]
        timeout: u64,

        /// Show a compact policy summary, keeping program output visible
        #[arg(short = 'q', long, conflicts_with = "verbose")]
        compact: bool,

        /// Target executable (runs with your privileges)
        binary: String,
        /// Arguments passed to the program after --
        #[arg(last = true)]
        args: Vec<String>,
    },
}

impl Syscage {
    pub fn run(self) -> anyhow::Result<()> {
        // Clap checks conflicts locally, but global flags may straddle a subcommand.
        if self.no_color && self.color.is_some() {
            return Err(Self::command()
                .error(
                    ErrorKind::ArgumentConflict,
                    "--no-color cannot be used with --color",
                )
                .into());
        }
        if self.verbose && matches!(self.command, Commands::Trace { compact: true, .. }) {
            return Err(Self::command()
                .error(
                    ErrorKind::ArgumentConflict,
                    "--verbose cannot be used with --compact",
                )
                .into());
        }
        let format = if self.json {
            Format::Json
        } else {
            Format::Text {
                use_color: !self.no_color
                    && should_use_color(self.color.unwrap_or(ColorMode::Auto)),
                verbose: self.verbose,
            }
        };
        match self.command {
            Commands::Trace {
                keep_running,
                timeout,
                compact,
                binary,
                args,
            } => {
                let mut output = crate::output::trace::TraceOutput::new(
                    &binary,
                    &args,
                    format,
                    compact,
                    keep_running,
                )?;
                let summary = crate::tracer::trace(
                    &binary,
                    &args,
                    crate::tracer::TraceOptions {
                        stop_after_filter: !keep_running,
                        timeout_secs: (timeout != 0).then_some(timeout),
                        redirect_stdout: self.json,
                    },
                    |event| output.emit(event).map_err(Into::into),
                )?;
                output.finish(&binary, &args, &summary)?;
                if summary.timed_out {
                    anyhow::bail!("tracing timed out after {timeout}s");
                }
                if !summary.errors.is_empty() {
                    anyhow::bail!(
                        "tracing completed with errors:\n{}",
                        summary.errors.join("\n")
                    );
                }
            }
            Commands::Check { recursive, targets } => {
                let result = crate::elf::check(targets, recursive)?;
                crate::output::check::render(&result.reports, format)?;
                if !result.errors.is_empty() {
                    anyhow::bail!(
                        "check completed with {} error(s):\n{}",
                        result.errors.len(),
                        result.errors.join("\n")
                    );
                }
            }
        }
        Ok(())
    }
}
