use serde::Serialize;
use std::path::PathBuf;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RelroStatus {
    None,
    Partial,
    Full,
}

impl RelroStatus {
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            Self::None => "No RELRO",
            Self::Partial => "Partial RELRO",
            Self::Full => "Full RELRO",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Status {
    Enabled,
    Disabled,
    Unknown,
}

impl Status {
    pub(crate) fn flag(&self) -> Option<bool> {
        match self {
            Self::Enabled => Some(true),
            Self::Disabled => Some(false),
            Self::Unknown => None,
        }
    }

    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            Self::Enabled => "Enabled",
            Self::Disabled => "Disabled",
            Self::Unknown => "Unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FeatureMarkerStatus {
    Marked,
    Cleared,
    NotDeclared,
    NotApplicable,
    Invalid,
}

impl FeatureMarkerStatus {
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            Self::Marked => "Marked",
            Self::Cleared => "Cleared",
            Self::NotDeclared => "Not Declared",
            Self::NotApplicable => "N/A",
            Self::Invalid => "Invalid",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PieStatus {
    Enabled,
    Dso,
    Disabled,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct Architecture {
    pub machine: &'static str,
    pub bits: u8,
    pub endian: &'static str,
}

impl std::fmt::Display for Architecture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = if self.machine == "x86_64" {
            "amd64"
        } else {
            self.machine
        };
        write!(f, "{name}-{}-{}", self.bits, self.endian)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ElfReport {
    pub(crate) path: PathBuf,
    pub(crate) arch: Architecture,
    pub(crate) relro: RelroStatus,
    pub(crate) shstk: FeatureMarkerStatus,
    pub(crate) ibt: FeatureMarkerStatus,
    pub(crate) pac: FeatureMarkerStatus,
    pub(crate) bti: FeatureMarkerStatus,
    pub(crate) canary: Status,
    pub(crate) nx: Status,
    pub(crate) pie: PieStatus,
    pub(crate) pie_base: Option<u64>,
    pub(crate) fortify: Status,
    pub(crate) rpath: Status,
    pub(crate) runpath: Status,
    pub(crate) stripped: Status,
    pub(crate) rwx: Status,
}
