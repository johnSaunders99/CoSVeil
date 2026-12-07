//! Typed CLI requests. Private payloads are stdin only; summaries use an allowlist.
use crate::models::Plan;
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

#[derive(Default, Clone)]
pub struct AuditOptions {
    pub opaque: String,
    pub snippets: bool,
}
#[derive(Clone)]
pub enum WriteMode {
    Preview,
    Reviewed(Box<Plan>),
}
#[derive(Clone)]
pub enum Request {
    Init,
    Vault,
    Status,
    Export {
        out: PathBuf,
        level: String,
        only: Vec<String>,
        deps: String,
        force: bool,
    },
    Audit {
        shadow: PathBuf,
        options: AuditOptions,
        html: Option<PathBuf>,
    },
    Handoff {
        shadow: PathBuf,
        options: AuditOptions,
        out: PathBuf,
        force: bool,
    },
    Prompt {
        mask: bool,
        level: Option<String>,
        update_vault: bool,
        text: String,
    },
    Changes {
        shadow: PathBuf,
        patch: Option<String>,
        mode: WriteMode,
        force: bool,
    },
}
impl Request {
    /// Allow-list, not string replacement. Even paths and prompt/patch text stay out of banners.
    pub fn summary(&self) -> &'static str {
        match self {
            Self::Init => "cosveil init",
            Self::Vault => "cosveil vault status",
            Self::Status => "cosveil status",
            Self::Export { .. } => "cosveil export",
            Self::Audit { .. } => "cosveil audit",
            Self::Handoff { .. } => "cosveil handoff",
            Self::Prompt { mask: true, .. } => "cosveil prompt --mask",
            Self::Prompt { .. } => "cosveil prompt --unmask",
            Self::Changes {
                patch: Some(_),
                mode: WriteMode::Preview,
                ..
            } => "cosveil ingest --dry-run",
            Self::Changes {
                patch: None,
                mode: WriteMode::Preview,
                ..
            } => "cosveil restore --dry-run",
            Self::Changes { patch: Some(_), .. } => "cosveil ingest --apply",
            Self::Changes { .. } => "cosveil restore --apply",
        }
    }
    pub(crate) fn input(&self) -> &[u8] {
        match self {
            Self::Prompt { text, .. } => text.as_bytes(),
            Self::Changes { patch: Some(p), .. } => p.as_bytes(),
            _ => &[],
        }
    }
    pub fn writes(&self) -> bool {
        matches!(
            self,
            Self::Init
                | Self::Export { .. }
                | Self::Handoff { .. }
                | Self::Audit { html: Some(_), .. }
                | Self::Prompt {
                    mask: true,
                    update_vault: true,
                    ..
                }
                | Self::Changes {
                    mode: WriteMode::Reviewed(_),
                    ..
                }
        )
    }
    pub(crate) fn argv(&self, repo: &Path) -> Vec<OsString> {
        let mut a = Vec::<OsString>::new();
        let r = repo.as_os_str().to_owned();
        let path = |p: &Path| repo.join(p).into_os_string();
        let opts = |a: &mut Vec<OsString>, o: &AuditOptions| {
            let exts = o
                .opaque
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(",");
            if !exts.is_empty() {
                a.push(format!("--allow-opaque-ext={exts}").into());
            }
            if o.snippets {
                a.push("--show-snippets".into());
            }
        };
        match self {
            Self::Init => a.extend(["init".into(), r]),
            Self::Status => a.extend(["status".into(), r]),
            Self::Vault => a.extend(["vault".into(), "status".into(), "--repo".into(), r]),
            Self::Export {
                out,
                level,
                only,
                deps,
                force,
            } => {
                a.extend([
                    "export".into(),
                    r,
                    "--out".into(),
                    path(out),
                    format!("--level={level}").into(),
                ]);
                for f in only {
                    a.push(format!("--only={f}").into());
                }
                if !only.is_empty() {
                    a.push(format!("--deps={deps}").into());
                }
                if *force {
                    a.push("--force".into());
                }
            }
            Self::Audit {
                shadow,
                options,
                html,
            } => {
                a.extend([
                    "audit".into(),
                    path(shadow),
                    "--vault".into(),
                    path(Path::new(".cosveil/vault.json")),
                    "--config".into(),
                    path(Path::new(".cosveil/config.toml")),
                ]);
                opts(&mut a, options);
                if let Some(p) = html {
                    a.extend(["--html".into(), path(p)]);
                }
            }
            Self::Handoff {
                shadow,
                options,
                out,
                force,
            } => {
                a.extend([
                    "handoff".into(),
                    "--repo".into(),
                    r,
                    "--from".into(),
                    path(shadow),
                    "--out".into(),
                    path(out),
                ]);
                opts(&mut a, options);
                if *force {
                    a.push("--force".into());
                }
            }
            Self::Prompt {
                mask,
                level,
                update_vault,
                ..
            } => {
                a.extend([
                    "prompt".into(),
                    if *mask { "--mask" } else { "--unmask" }.into(),
                    "--repo".into(),
                    r,
                ]);
                if let Some(l) = level {
                    a.push(format!("--level={l}").into());
                }
                if *mask && *update_vault {
                    a.push("--update-vault".into());
                }
                return a;
            }
            Self::Changes {
                shadow,
                patch,
                force,
                mode,
            } => {
                a.extend([
                    if patch.is_some() { "ingest" } else { "restore" }.into(),
                    "--repo".into(),
                    r,
                    "--from".into(),
                    path(shadow),
                ]);
                if patch.is_some() {
                    a.extend(["--patch".into(), "-".into()]);
                }
                match mode {
                    WriteMode::Preview => a.push("--dry-run".into()),
                    WriteMode::Reviewed(plan) => a.extend([
                        "--apply".into(),
                        "--expect-plan".into(),
                        plan.plan_digest.clone().into(),
                    ]),
                }
                if *force {
                    a.push("--force".into());
                }
            }
        }
        a.push("--json".into());
        a
    }
}
