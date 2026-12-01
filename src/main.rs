mod checksec;
mod cli;
mod seccomp;

use anyhow::Result;
use clap::Parser;
use cli::Syscage;

fn main() -> Result<()> {
    let cage = Syscage::parse();
    cage.run()?;

    Ok(())
}
