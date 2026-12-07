//! Clap CLI definition and command dispatch for `cosveil`.
//!
//! Subcommands:
//! - `cosveil init [path] [--force] [--json]`
//! - `cosveil classify [path] --export-prompt [--out FILE] | --apply FILE_OR_DASH [--dry-run]`
//! - `cosveil handoff --from SHADOW --out CLEAN [--repo REPO] [audit options] [--force] [--json]`
//! - `cosveil status [path] [--json]`
//! - `cosveil vault status|lock|unlock [--repo DIR]`
//! - `cosveil prompt (--mask | --unmask) [--repo DIR] [--level LEVEL] [--text STR | --file FILE] [--out FILE] [--update-vault]`
//! - `cosveil export [path] --out <shadow-dir> [--level l1|l2|l3] [--only PATH]... [--deps full|skeleton|none] [--force] [--json]`
//! - `cosveil audit <shadow-dir> [--vault <path>] [--config <path>] [--format text|json] [--json] [--html FILE] [--allow-opaque-ext <ext>...] [--show-snippets]`
//! - `cosveil gui [path] [--repo DIR] [--bin EXEC]`
//! - `cosveil restore [path] --from <shadow-dir> [--repo <orig-dir>] [--dry-run] [--apply] [--force] [--json]`
//!
//! Exit code contract:
//! - `0`: success (and `audit` passed with 0 findings)
//! - `2`: `audit` completed with privacy findings (`!report.passed`)
//! - `1`: errors (invalid config, glossary collision, restore conflict, IO/git error)
//!
//! Owned by the `audit-cli` worker.

use crate::audit::{audit_inspection, format_audit_report, AuditExtraOptions, AuditOptions};
use crate::export::{run_export_with_selection, DependencyMode, ExportOptions};
use crate::init::{run_init_with_force, InitOptions};
use crate::restore::{format_restore_plan, restore_with_patch, RestoreOptions};
use crate::types::{AnonymizationLevel, CosveilError};
use clap::{Parser, Subcommand, ValueEnum};
use std::collections::BTreeSet;
use std::path::PathBuf;

/// Output format for `cosveil audit --format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AuditFormat {
    Text,
    Json,
}

#[derive(Debug, Parser)]
#[command(
    name = "cosveil",
    version = crate::VERSION,
    about = "CoSVeil (CodeSyncVeil) — offline reversible codebase anonymizer for AI coding tools"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Open the optional native, offline desktop companion.
    Gui {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long, value_name = "DIR")]
        repo: Option<PathBuf>,
        /// Trusted companion: absolute executable or bare name on PATH.
        #[arg(long, value_name = "EXEC")]
        bin: Option<PathBuf>,
    },
    /// Inspect the private mapping file, or change its encryption at rest.
    Vault {
        #[command(subcommand)]
        action: VaultCommand,
    },
    /// Translate a local chat prompt or reply using the shadow workspace's vocabulary.
    Prompt(PromptArgs),

    /// Scan repository, discover secrets & domain stems, and initialize `.cosveil/`.
    Init {
        /// Repository root path (defaults to current working directory).
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Overwrite existing `.cosveil/config.toml`, `vault.json`, and `shadow-state.json`.
        #[arg(long = "force")]
        force: bool,

        /// Output initialization summary as JSON.
        #[arg(long = "json")]
        json: bool,
    },

    /// Exchange a candidate-only prompt or validated decisions with a separately run local model.
    Classify {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long, required_unless_present = "apply", conflicts_with = "apply")]
        export_prompt: bool,
        #[arg(long, requires = "export_prompt", value_name = "NEW_FILE")]
        out: Option<PathBuf>,
        #[arg(long, value_name = "FILE_OR_DASH")]
        apply: Option<PathBuf>,
        #[arg(long, requires = "apply")]
        dry_run: bool,
    },
    /// Audit a Git-free staged copy; publish it only when the privacy gate passes.
    Handoff {
        #[arg(long, value_name = "SHADOW_DIR")]
        from: PathBuf,
        #[arg(long, value_name = "CLEAN_DIR")]
        out: PathBuf,
        #[arg(long, default_value = ".", value_name = "REPO_DIR")]
        repo: PathBuf,
        #[arg(long, value_name = "VAULT_JSON")]
        vault: Option<PathBuf>,
        #[arg(long, value_name = "CONFIG_TOML")]
        config: Option<PathBuf>,
        #[arg(long, value_delimiter = ',', value_name = "EXT")]
        allow_opaque_ext: Vec<String>,
        #[arg(long)]
        show_snippets: bool,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        json: bool,
    },
    /// Inspect recorded exports, working changes and potential original-side restore conflicts.
    Status {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },

    /// Export an offline anonymized shadow workspace with a clean git baseline commit.
    Export {
        /// Repository root path (defaults to current working directory).
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Destination directory for the shadow workspace.
        #[arg(long = "out", value_name = "SHADOW_DIR")]
        out: PathBuf,

        /// Anonymization level override (`l1`, `l2`, `l3`). Defaults to config (`l2`).
        #[arg(long = "level", value_name = "LEVEL")]
        level: Option<AnonymizationLevel>,

        /// Export these repository-relative files or directories (repeatable or comma-separated).
        #[arg(long, value_name = "REL_PATH", value_delimiter = ',')]
        only: Vec<String>,

        /// Internal dependencies to include with --only (default: full).
        #[arg(long, value_enum, requires = "only")]
        deps: Option<DependencyMode>,

        /// Overwrite an existing CoSVeil shadow directory even if it contains pending or committed edits.
        #[arg(long = "force")]
        force: bool,

        /// Output export summary as JSON.
        #[arg(long = "json")]
        json: bool,
    },

    /// Run offline pre-flight privacy & unknown-vocabulary gate on a shadow workspace.
    Audit {
        /// Shadow workspace directory to audit.
        shadow_dir: PathBuf,

        /// Optional path to vault.json for recognizing custom-pinned fake stems.
        #[arg(long = "vault", value_name = "VAULT_JSON")]
        vault: Option<PathBuf>,

        /// Optional path to config.toml for audit threshold overrides.
        #[arg(long = "config", value_name = "CONFIG_TOML")]
        config: Option<PathBuf>,

        /// Report output format (`text` or `json`).
        #[arg(long = "format", value_enum, value_name = "FORMAT")]
        format: Option<AuditFormat>,

        /// Also write a standalone, offline HTML certificate (redacted by default).
        #[arg(long, value_name = "FILE")]
        html: Option<PathBuf>,

        /// Output audit report as JSON (shorthand for `--format json`).
        #[arg(long = "json")]
        json: bool,

        /// Explicitly approve opaque binary file extensions (repeatable or comma-separated, e.g. `--allow-opaque-ext png,jpg`).
        #[arg(long = "allow-opaque-ext", value_name = "EXT", value_delimiter = ',')]
        allow_opaque_ext: Vec<String>,

        /// Include raw source line snippets in audit findings for local inspection (redacted by default).
        #[arg(long = "show-snippets")]
        show_snippets: bool,
    },

    /// Preview or apply a web AI's unified text patch to shadow paths and reverse-map its edits.
    Ingest {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long, value_name = "REPO_DIR")]
        repo: Option<PathBuf>,
        #[arg(long, value_name = "SHADOW_DIR")]
        from: PathBuf,
        /// UTF-8 unified diff file, or - for stdin. No code from the patch is executed.
        #[arg(long, value_name = "FILE_OR_DASH")]
        patch: PathBuf,
        /// Preview the original-side diff; leave both trees unchanged (default).
        #[arg(long, conflicts_with = "apply")]
        dry_run: bool,
        /// Update the shadow and original after every file has been validated.
        #[arg(long)]
        apply: bool,
        /// Apply only the exact plan_digest returned by a previous JSON preview.
        #[arg(long, requires = "apply", conflicts_with = "dry_run", value_name = "HEX_SHA256", value_parser = parse_plan_digest)]
        expect_plan: Option<String>,
        /// Allow drift in existing originals; never override path, hunk or skeleton checks.
        #[arg(long)]
        force: bool,
        #[arg(long)]
        json: bool,
    },
    /// Reverse-map AI edits from a shadow workspace back into the original repository.
    Restore {
        /// Original repository root path (defaults to current working directory).
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Explicit original repository root path (alternative to positional `[path]`).
        #[arg(long = "repo", value_name = "REPO_DIR")]
        repo: Option<PathBuf>,

        /// Shadow workspace directory containing AI edits.
        #[arg(long = "from", value_name = "SHADOW_DIR")]
        from: PathBuf,

        /// Preview reverse-mapped changes without writing to the original repository (default).
        #[arg(long = "dry-run", conflicts_with = "apply")]
        dry_run: bool,

        /// Apply reverse-mapped changes cleanly to the original repository.
        #[arg(long = "apply", conflicts_with = "dry_run")]
        apply: bool,

        /// Apply only the exact plan_digest returned by a previous JSON preview.
        #[arg(long, requires = "apply", conflicts_with = "dry_run", value_name = "HEX_SHA256", value_parser = parse_plan_digest)]
        expect_plan: Option<String>,

        /// Output the same original-side diff and conflict schema as ingest.
        #[arg(long)]
        json: bool,

        /// Proceed with restore even if local original files changed since export.
        #[arg(long = "force")]
        force: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum VaultCommand {
    /// Report plaintext/locked and format metadata; no passphrase or decryption.
    Status {
        #[arg(long, default_value = ".", value_name = "DIR")]
        repo: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Encrypt the vault atomically; ordinary commands then unlock only in memory.
    Lock(VaultLockArgs),
    /// Authenticate and restore the exact plaintext file on disk.
    Unlock(VaultUnlockArgs),
}

#[derive(Debug, clap::Args)]
pub struct VaultPassphraseArgs {
    #[arg(long, default_value = ".", value_name = "DIR")]
    repo: PathBuf,
    /// Read the passphrase from this environment variable (default: COSVEIL_PASSPHRASE).
    #[arg(long, value_name = "VAR", conflicts_with = "passphrase_file")]
    passphrase_env: Option<String>,
    /// Read passphrase bytes from a private file; one final LF or CRLF is ignored.
    #[arg(long, value_name = "FILE")]
    passphrase_file: Option<PathBuf>,
}

#[derive(Debug, clap::Args)]
#[command(group(clap::ArgGroup::new("external_provider").args(["external", "seal_cmd"]).multiple(true)))]
pub struct VaultLockArgs {
    #[command(flatten)]
    pass: VaultPassphraseArgs,
    /// Use COSVEIL_VAULT_SEAL_CMD unless --seal-cmd is supplied.
    #[arg(long, conflicts_with_all = ["passphrase_env", "passphrase_file"])]
    external: bool,
    /// Trusted executable to seal stdin to stdout (no shell).
    #[arg(long, value_name = "EXEC", conflicts_with_all = ["passphrase_env", "passphrase_file"])]
    seal_cmd: Option<String>,
    /// One literal provider argument; repeat for additional arguments.
    #[arg(long, value_name = "ARG", requires = "seal_cmd", allow_hyphen_values = true)]
    seal_arg: Vec<String>,
    /// Public display label, not a command or key selector.
    #[arg(long, value_name = "LABEL", requires = "external_provider")]
    provider_label: Option<String>,
}

#[derive(Debug, clap::Args)]
pub struct VaultUnlockArgs {
    #[command(flatten)]
    pass: VaultPassphraseArgs,
    /// Trusted executable to open an external vault (default: COSVEIL_VAULT_OPEN_CMD).
    #[arg(long, value_name = "EXEC", conflicts_with_all = ["passphrase_env", "passphrase_file"])]
    open_cmd: Option<String>,
    /// One literal provider argument; repeat for additional arguments.
    #[arg(long, value_name = "ARG", requires = "open_cmd", allow_hyphen_values = true)]
    open_arg: Vec<String>,
}

#[derive(Debug, clap::Args)]
#[command(group(clap::ArgGroup::new("direction").required(true).args(["mask", "unmask"])))]
pub struct PromptArgs {
    /// Translate original vocabulary into shadow vocabulary.
    #[arg(long)]
    pub mask: bool,
    /// Translate a shadow reply back to original vocabulary.
    #[arg(long)]
    pub unmask: bool,
    /// Original repository containing .cosveil/.
    #[arg(long, default_value = ".", value_name = "DIR")]
    pub repo: PathBuf,
    /// Default: latest export's level, then config.default_level.
    #[arg(long, value_name = "LEVEL")]
    pub level: Option<AnonymizationLevel>,
    /// Literal input. Prefer stdin or --file for sensitive text to avoid shell history.
    #[arg(long, value_name = "STR", conflicts_with = "file")]
    pub text: Option<String>,
    /// Read UTF-8 input from a file instead of stdin.
    #[arg(long, value_name = "FILE")]
    pub file: Option<PathBuf>,
    /// Atomically write the translation to a local file instead of stdout.
    #[arg(long, value_name = "FILE")]
    pub out: Option<PathBuf>,
    /// Remember newly masked L1 values in the private vault for later reversal.
    #[arg(long, requires = "mask", conflicts_with = "unmask")]
    pub update_vault: bool,
}

/// Entrypoint called by `main.rs`; returns standard process exit code (`0`, `1`, or `2`).
pub fn run() -> i32 {
    let cli = Cli::parse();
    run_with_cli(cli)
}

/// Dispatch an already-parsed [`Cli`] command and return the process exit code (`0`, `1`, or `2`).
pub fn run_with_cli(cli: Cli) -> i32 {
    use crate::vault::LockAction;
    match cli.command {
        Commands::Gui { path, repo, bin } => result_code(crate::gui_launch::launch(
            &repo.unwrap_or(path),
            bin.as_deref(),
        )),
        Commands::Vault { action } => result_code(match action {
            VaultCommand::Status { repo, json } => crate::vault::storage_status(&repo, json),
            VaultCommand::Lock(args) => crate::vault::change_lock(
                &args.pass.repo,
                if args.external || args.seal_cmd.is_some() {
                    LockAction::External {
                        cmd: args.seal_cmd.as_deref(),
                        args: &args.seal_arg,
                        label: args.provider_label.as_deref(),
                    }
                } else {
                    LockAction::Builtin
                },
                args.pass.passphrase_env.as_deref(),
                args.pass.passphrase_file.as_deref(),
            ),
            VaultCommand::Unlock(args) => crate::vault::change_lock(
                &args.pass.repo,
                LockAction::Unlock {
                    cmd: args.open_cmd.as_deref(),
                    args: &args.open_arg,
                },
                args.pass.passphrase_env.as_deref(),
                args.pass.passphrase_file.as_deref(),
            ),
        }),
        Commands::Prompt(args) => result_code(crate::prompt::run(args)),
        Commands::Init { path, force, json } => {
            match run_init_with_force(&InitOptions { repo_root: path }, force) {
                Ok(report) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report)
                                .unwrap_or_else(|_| "{}".to_string())
                        );
                    } else {
                        println!(
                            "Initialized CoSVeil in {} (files={}, l1_tokens={}, stems={}, gitignore_updated={})",
                            report.repo_root.display(),
                            report.files_scanned,
                            report.l1_tokens_discovered,
                            report.stems_mapped,
                            report.gitignore_updated
                        );
                        println!(
                            "Manifest-protected dependency words: {}",
                            report
                                .auto_protected_dependencies
                                .iter()
                                .cloned()
                                .collect::<Vec<_>>()
                                .join(", ")
                        );
                        for f in &report.findings {
                            println!(
                                "  {}: {:?} ({:?}, {} occurrences): {}",
                                f.term,
                                f.category,
                                f.confidence,
                                f.frequency,
                                f.signals.iter().cloned().collect::<Vec<_>>().join(", ")
                            );
                        }
                    }
                    0
                }
                Err(err) => {
                    print_error(&err);
                    1
                }
            }
        }
        Commands::Classify {
            path,
            export_prompt: _,
            out,
            apply,
            dry_run,
        } => result_code(match apply {
            Some(file) => crate::classify::apply(&path, &file, dry_run),
            None => crate::classify::prompt(&path, out.as_deref()),
        }),
        Commands::Status { path, json } => result_code(crate::status::show(&path, json)),
        Commands::Handoff {
            from,
            out,
            repo,
            vault,
            config,
            allow_opaque_ext,
            show_snippets,
            force,
            json,
        } => {
            let extra = AuditExtraOptions {
                allow_opaque_exts: allow_opaque_ext.into_iter().collect(),
                show_snippets,
            };
            match crate::handoff::publish(&repo, &from, &out, vault, config, force, &extra) {
                Ok(report) => {
                    if json {
                        let mut payload = serde_json::json!(&report);
                        payload["published"] = report.passed.into();
                        payload["audited_artifact"] = "staged_handoff".into();
                        println!("{}", payload);
                    } else {
                        println!(
                            "{} {}",
                            if report.passed {
                                "Published audited copy:"
                            } else {
                                "Rejected staged copy for:"
                            },
                            out.display()
                        );
                        println!("{}", format_audit_report(&report, false));
                    }
                    if !report.passed {
                        eprintln!("Audit failed: candidate discarded; destination not published or replaced.");
                    }
                    report.exit_code()
                }
                Err(e) => result_code(Err(e)),
            }
        }
        Commands::Export {
            path,
            out,
            level,
            only,
            deps,
            force,
            json,
        } => match run_export_with_selection(
            &ExportOptions {
                repo_root: path,
                out_dir: out,
                level,
            },
            force,
            &only,
            deps,
        ) {
            Ok(report) => {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
                    );
                } else {
                    println!(
                        "Exported shadow workspace to {} (level={}, files={}, binary={}, baseline={})",
                        report.shadow_dir.display(),
                        report.level,
                        report.files_exported,
                        report.binary_files_copied,
                        report.baseline_commit
                    );
                }
                0
            }
            Err(err) => {
                print_error(&err);
                1
            }
        },
        Commands::Audit {
            shadow_dir,
            vault,
            config,
            format,
            html,
            json,
            allow_opaque_ext,
            show_snippets,
        } => {
            let json_output = json || matches!(format, Some(AuditFormat::Json));
            let allow_opaque_exts: BTreeSet<String> = allow_opaque_ext
                .into_iter()
                .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
                .filter(|e| !e.is_empty())
                .collect();
            let opts = AuditOptions { shadow_dir, vault_path: vault, config_path: config, json_output };
            let inputs = [opts.vault_path.as_deref(), opts.config_path.as_deref()];
            if let Some(path) = &html {
                if let Err(err) = crate::output::check_destination(path, &inputs, &[&opts.shadow_dir]) {
                    return result_code(Err(err));
                }
            }
            match audit_inspection(
                &opts,
                &AuditExtraOptions {
                    allow_opaque_exts,
                    show_snippets,
                },
                html.is_some() && !show_snippets,
                None,
            ) {
                Ok((report, coverage)) => {
                    if let Some(path) = html {
                        if let Err(err) = crate::audit_html::write(&path, &report, &coverage, show_snippets, &inputs) {
                            return result_code(Err(err));
                        }
                    }
                    println!("{}", format_audit_report(&report, json_output));
                    report.exit_code()
                }
                Err(err) => {
                    print_error(&err);
                    1
                }
            }
        }
        Commands::Ingest { path, repo, from, patch, dry_run: _, apply, force, json, expect_plan } => result_code(crate::ingest::run(
            RestoreOptions { repo_root: repo.unwrap_or(path), shadow_dir: from, apply }, patch, force, json, expect_plan.as_deref()
        )),
        Commands::Restore {
            path,
            repo,
            from,
            dry_run: _,
            apply,
            force,
            json,
            expect_plan,
        } => {
            let repo_root = repo.unwrap_or(path);
            let opts = RestoreOptions {
                repo_root,
                shadow_dir: from,
                apply,
            };
            match restore_with_patch(&opts, force, None, expect_plan.as_deref()) {
                Ok(plan) => {
                    if json {
                        println!("{}", crate::restore::plan_json(&plan));
                    } else {
                        println!("{}", format_restore_plan(&plan));
                    }
                    0
                }
                Err(err) => {
                    print_error(&err);
                    1
                }
            }
        }
    }
}

fn result_code(result: crate::types::Result<()>) -> i32 {
    match result {
        Ok(()) => 0,
        Err(e) => {
            print_error(&e);
            1
        }
    }
}

fn parse_plan_digest(s: &str) -> std::result::Result<String, String> {
    if s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()) {
        Ok(s.to_ascii_lowercase())
    } else {
        Err("expected a 64-digit hexadecimal SHA-256 review token".into())
    }
}

fn print_error(err: &CosveilError) {
    eprintln!("error: {}", err);
    if let CosveilError::Conflict(items) = err {
        for item in items {
            eprintln!(
                "  conflict: {} (shadow: {}) — {}",
                item.original_rel_path, item.shadow_rel_path, item.reason
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn cli_parses_all_subcommands_and_flags() {
        let c1 = Cli::try_parse_from(["cosveil", "init", "/repo", "--force", "--json"]).unwrap();
        match c1.command {
            Commands::Init { path, force, json } => {
                assert_eq!(path, PathBuf::from("/repo"));
                assert!(force);
                assert!(json);
            }
            _ => panic!("expected init"),
        }

        let c2 = Cli::try_parse_from([
            "cosveil", "export", "/repo", "--out", "/shadow", "--level", "l3", "--force", "--json",
        ])
        .unwrap();
        match c2.command {
            Commands::Export {
                path,
                out,
                level,
                force,
                json,
                ..
            } => {
                assert_eq!(path, PathBuf::from("/repo"));
                assert_eq!(out, PathBuf::from("/shadow"));
                assert_eq!(level, Some(AnonymizationLevel::L3));
                assert!(force);
                assert!(json);
            }
            _ => panic!("expected export"),
        }

        let c3 = Cli::try_parse_from([
            "cosveil",
            "audit",
            "/shadow",
            "--vault",
            "/repo/.cosveil/vault.json",
            "--format",
            "json",
            "--allow-opaque-ext",
            "png,jpg",
            "--allow-opaque-ext",
            "ico",
            "--show-snippets",
        ])
        .unwrap();
        match c3.command {
            Commands::Audit {
                shadow_dir,
                vault,
                format,
                json,
                allow_opaque_ext,
                show_snippets,
                ..
            } => {
                assert_eq!(shadow_dir, PathBuf::from("/shadow"));
                assert_eq!(vault, Some(PathBuf::from("/repo/.cosveil/vault.json")));
                assert_eq!(format, Some(AuditFormat::Json));
                assert!(!json);
                assert_eq!(allow_opaque_ext, vec!["png", "jpg", "ico"]);
                assert!(show_snippets);
            }
            _ => panic!("expected audit"),
        }

        let c4 = Cli::try_parse_from([
            "cosveil", "restore", "--repo", "/orig", "--from", "/shadow", "--apply", "--force",
        ])
        .unwrap();
        match c4.command {
            Commands::Restore {
                repo,
                from,
                dry_run,
                apply,
                force,
                ..
            } => {
                assert_eq!(repo, Some(PathBuf::from("/orig")));
                assert_eq!(from, PathBuf::from("/shadow"));
                assert!(!dry_run);
                assert!(apply);
                assert!(force);
            }
            _ => panic!("expected restore"),
        }

        assert!(Cli::try_parse_from([
            "cosveil",
            "restore",
            "--from",
            "/shadow",
            "--dry-run",
            "--apply"
        ])
        .is_err());
    }

    #[test]
    fn cli_exit_codes_match_contract() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("clean.txt"), "service status ok\n").unwrap();

        let clean_cli =
            Cli::try_parse_from(["cosveil", "audit", dir.path().to_str().unwrap(), "--json"])
                .unwrap();
        assert_eq!(run_with_cli(clean_cli), 0);

        // Opaque PNG blocks by default (exit 2), passes with `--allow-opaque-ext png` (exit 0).
        fs::write(
            dir.path().join("logo.png"),
            &[0x89, 0x50, 0x4E, 0x47, 0x00, 0x0A],
        )
        .unwrap();
        let opaque_cli =
            Cli::try_parse_from(["cosveil", "audit", dir.path().to_str().unwrap()]).unwrap();
        assert_eq!(run_with_cli(opaque_cli), 2);

        let allow_cli = Cli::try_parse_from([
            "cosveil",
            "audit",
            dir.path().to_str().unwrap(),
            "--allow-opaque-ext",
            "png",
        ])
        .unwrap();
        assert_eq!(run_with_cli(allow_cli), 0);

        // Secret leak -> exit 2
        fs::write(dir.path().join("leak.txt"), "AKIAIOSFODNN7EXAMPLE\n").unwrap();
        let leak_cli = Cli::try_parse_from([
            "cosveil",
            "audit",
            dir.path().to_str().unwrap(),
            "--allow-opaque-ext",
            "png",
        ])
        .unwrap();
        assert_eq!(run_with_cli(leak_cli), 2);

        // Non-existent target -> exit 1
        let bad_cli = Cli::try_parse_from([
            "cosveil",
            "audit",
            dir.path().join("does_not_exist").to_str().unwrap(),
        ])
        .unwrap();
        assert_eq!(run_with_cli(bad_cli), 1);
    }
}
