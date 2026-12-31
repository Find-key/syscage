use clap::Parser;
use std::io::Write;
use std::process::ExitCode;
use syscage::cli::Syscage;

fn main() -> ExitCode {
    match Syscage::parse().run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if let Some(usage) = err.downcast_ref::<clap::Error>() {
                usage.exit();
            }
            let _ = writeln!(std::io::stderr(), "error: {err:#}");
            ExitCode::FAILURE
        }
    }
}
