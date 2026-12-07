//! Only deserialize the report fields displayed by the companion. No vault payload model.
use serde::Deserialize;
use std::path::PathBuf;

#[derive(Debug, Deserialize)]
pub struct Init {
    pub files_scanned: usize,
    pub stems_mapped: usize,
}
#[derive(Debug, Deserialize)]
pub struct Status {
    pub mapped_stems: usize,
    pub shadows: Vec<Shadow>,
}
#[derive(Debug, Deserialize)]
pub struct Shadow {
    pub shadow_path: PathBuf,
    pub original_drift: usize,
}
#[derive(Debug, Deserialize)]
pub struct Vault {
    pub state: String,
    pub locked: bool,
    pub format_version: Option<u32>,
}
impl Vault {
    pub fn label(&self) -> &'static str {
        match (self.state.as_str(), self.locked, self.format_version) {
            ("plaintext", false, None) => "Plaintext",
            ("locked", true, Some(1)) => "Locked (RustCrypto v1)",
            ("locked", true, Some(2)) => "Locked (External v2)",
            _ => "Unknown format",
        }
    }
}
#[derive(Debug, Deserialize)]
pub struct Export {
    pub shadow_dir: PathBuf,
    pub files_exported: usize,
    pub binary_files_copied: usize,
    pub level: String,
    pub baseline_commit: String,
}
#[derive(Debug, Deserialize)]
pub struct Audit {
    pub passed: bool,
    pub files_scanned: usize,
    pub risk_score: u32,
    pub findings: Vec<Finding>,
}
#[derive(Debug, Deserialize)]
pub struct Finding {
    pub severity: String,
    pub category: String,
    pub file: String,
    pub line: usize,
    pub snippet: String,
    pub message: String,
}
#[derive(Debug, Deserialize)]
pub struct Handoff {
    pub published: bool,
    #[serde(flatten)]
    pub report: Audit,
}
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Plan {
    pub applied: bool,
    pub plan_digest: String,
    pub baseline_commit: String,
    pub operations: Vec<Operation>,
    pub conflicts: Vec<Conflict>,
}
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Operation {
    pub kind: Change,
    pub original_rel_path: String,
    pub shadow_rel_path: String,
    pub unified_diff: String,
}
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Added,
    Deleted,
    Modified,
    Renamed {
        from_shadow: String,
        from_original: String,
    },
}
impl Change {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Added => "Added",
            Self::Deleted => "Deleted",
            Self::Modified => "Modified",
            Self::Renamed { .. } => "Renamed",
        }
    }
}
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Conflict {
    pub original_rel_path: String,
    pub shadow_rel_path: String,
    pub reason: String,
}

pub enum Reply {
    Init(Init),
    Vault(Vault),
    Status(Status),
    Export(Export),
    Audit(Audit),
    Handoff(Handoff),
    Text(String),
    Changes(Plan),
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn storage_and_report_contracts() {
        for (raw, label) in [
            (
                r#"{"state":"plaintext","locked":false,"schema_version":1}"#,
                "Plaintext",
            ),
            (
                r#"{"state":"locked","locked":true,"format_version":1}"#,
                "Locked (RustCrypto v1)",
            ),
            (
                r#"{"state":"locked","locked":true,"format_version":2,"provider":"external"}"#,
                "Locked (External v2)",
            ),
        ] {
            assert_eq!(serde_json::from_str::<Vault>(raw).unwrap().label(), label);
        }
        let p: Plan = serde_json::from_str(r#"{"applied":false,"plan_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","baseline_commit":"abc","operations":[{"kind":{"renamed":{"from_shadow":"a","from_original":"b"}},"original_rel_path":"c","shadow_rel_path":"d","unified_diff":""}],"conflicts":[{"original_rel_path":"b","shadow_rel_path":"a","reason":"drift"}]}"#).unwrap();
        assert_eq!(p.operations[0].kind.label(), "Renamed");
        assert_eq!(p.conflicts[0].reason, "drift");
        assert!(serde_json::from_str::<Audit>(r#"{"passed":true}"#).is_err());
        assert!(serde_json::from_str::<Handoff>(
            r#"{"passed":true,"files_scanned":2,"risk_score":0,"findings":[]}"#
        )
        .is_err());
    }
}
