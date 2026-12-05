use anyhow::Result;
use clap::Parser;
use syscage::cli::Syscage;

fn main() -> Result<()> {
    let cage = Syscage::parse();
    cage.run()?;

    Ok(())
}
