mod format;
mod model;
mod parser;

use anyhow::Result;
use std::io::IsTerminal;

use crate::cli::ColorMode;

use self::format::{format_report, format_report_json};
use self::parser::analyze;

fn should_use_color(mode: ColorMode) -> bool {
    match mode {
        ColorMode::Always => true,
        ColorMode::Never => false,
        ColorMode::Auto => {
            std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
        }
    }
}

pub fn check(elf: String, json: bool, color: ColorMode) -> Result<()> {
    let report = analyze(&elf)?;
    if json {
        println!("{}", format_report_json(&report));
    } else {
        print!("{}", format_report(&report, should_use_color(color)));
    }
    Ok(())
}
