use crate::elf::model::{ElfReport, FeatureMarkerStatus, PieStatus, RelroStatus};
use serde::{Serialize, Serializer, ser::SerializeStruct};

pub(crate) fn print_json(value: &impl Serialize) -> anyhow::Result<()> {
    use std::io::{self, Write};

    let mut out = io::BufWriter::new(io::stdout().lock());
    serde_json::to_writer_pretty(&mut out, value)?;
    writeln!(out)?;
    out.flush()?;
    Ok(())
}

#[derive(Serialize)]
struct Hardening<'a> {
    canary: Option<bool>,
    fortify: Option<bool>,
    nx: Option<bool>,
    pie: &'a PieStatus,
    pie_base: Option<String>,
    relro: &'a RelroStatus,
}

#[derive(Serialize)]
struct Features {
    bti: FeatureMarkerStatus,
    ibt: FeatureMarkerStatus,
    pac: FeatureMarkerStatus,
    shstk: FeatureMarkerStatus,
}

#[derive(Serialize)]
struct Risk {
    rpath: Option<bool>,
    runpath: Option<bool>,
    rwx: Option<bool>,
}

impl Serialize for ElfReport {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut report = serializer.serialize_struct("ElfReport", 6)?;
        report.serialize_field("file", &self.path.to_string_lossy())?;
        report.serialize_field("arch", &self.arch)?;
        report.serialize_field(
            "hardening",
            &Hardening {
                canary: self.canary.flag(),
                fortify: self.fortify.flag(),
                nx: self.nx.flag(),
                pie: &self.pie,
                pie_base: self.pie_base.map(|addr| format!("{addr:#x}")),
                relro: &self.relro,
            },
        )?;
        report.serialize_field(
            "features",
            &Features {
                bti: self.bti,
                ibt: self.ibt,
                pac: self.pac,
                shstk: self.shstk,
            },
        )?;
        report.serialize_field(
            "risk",
            &Risk {
                rpath: self.rpath.flag(),
                runpath: self.runpath.flag(),
                rwx: self.rwx.flag(),
            },
        )?;
        report.serialize_field("stripped", &self.stripped.flag())?;
        report.end()
    }
}
