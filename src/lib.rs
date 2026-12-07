//! CoSVeil (CodeSyncVeil) — Offline reversible codebase anonymizer for AI coding tools.
//!
//! Core library root exposing frozen module boundaries for parallel development:
//! - Foundation (`architect`): [`types`], [`config`], [`vault`]
//! - Engine (`engine`): [`stemmer`], [`l1`], [`mapper`], [`restore`]
//! - Language & Wordlists (`lang`): [`lang`]
//! - CLI & Workflows (`audit-cli`): [`init`], [`export`], [`audit`], [`cli`]

pub mod audit;
mod audit_html;
mod output;
mod prompt;
pub mod cli;
mod gui_launch;
mod native_tool;
mod os_path;
#[cfg(any(unix, test))]
mod direct_exec;
pub mod discovery;
mod classify;
mod handoff;
mod ingest;
mod status;
mod pinyin;
pub mod config;
mod crypto;
pub mod export;
pub mod init;
pub mod l1;
mod l3;
pub mod lang;
pub mod mapper;
pub mod restore;
mod slice;
pub mod stemmer;
pub mod types;
pub mod vault;
#[cfg(windows)]
mod win_file_info;

pub use config::{Config, ShadowExportState, ShadowFileRecord, ShadowStateStore};
pub use types::{
    AnonymizationLevel, AuditFinding, AuditReport, CommentPolicy, CosveilError,
    EffectiveCommentPolicy, ExportReport, FileAnalysis, FindingCategory, InitReport, L1Category,
    LanguageKind, RestorePlan, Result, Severity, StemEntry,
};
pub use vault::{BijectiveMap, Vault};

/// Single version source for the CLI, release archive check, and audit certificate.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
