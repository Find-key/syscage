use std::path::PathBuf;

#[derive(Clone, Debug, Eq, PartialEq)]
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
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            Self::Enabled => "Enabled",
            Self::Disabled => "Disabled",
            Self::Unknown => "Unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum PieStatus {
    Enabled,
    Dso,
    Disabled,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ChecksecReport {
    pub(crate) path: PathBuf,
    pub(crate) arch: String,
    pub(crate) relro: RelroStatus,
    pub(crate) shstk: FeatureMarkerStatus,
    pub(crate) ibt: FeatureMarkerStatus,
    pub(crate) pac: FeatureMarkerStatus,
    pub(crate) bti: FeatureMarkerStatus,
    pub(crate) canary: Status,
    pub(crate) nx: Status,
    pub(crate) pie: PieStatus,
    pub(crate) fortify: Status,
    pub(crate) rpath: Status,
    pub(crate) runpath: Status,
    pub(crate) stripped: Status,
    pub(crate) rwx: Status,
    pub(crate) pie_base: Option<u64>,
}
