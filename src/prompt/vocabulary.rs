use crate::config::{Config, ShadowExportState};
use crate::types::{AnonymizationLevel, CosveilError, LanguageKind, Result};
use crate::{discovery, l3, lang, mapper, stemmer, Vault};
use crate::vault::EmittedAliases;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Before a first L3 export (and for legacy vaults), use the export engine in
/// memory. Do not build a second, approximate Java/Go definition analyzer.
pub(super) fn preview_l3(repo: &Path, cfg: &Config, vault: &mut Vault) -> Result<()> {
    let files = discovery::read_inputs(repo, cfg)?;
    let cfg = discovery::discover(&files, cfg).effective_config(cfg);
    vault.paths = Default::default();
    vault.packages = Default::default();
    for (_, text) in &files {
        vault.register_repo_text_l1_guards(text);
    }
    crate::init::sync_pinned_glossary(
        vault,
        &cfg,
        &lang::wordlists::reserved_words_set(&cfg.protected_words),
    )?;
    mapper::discover_repo_vocabulary(&files, &cfg, vault)?;
    let plans = l3::build(&files, &cfg, vault)?;
    let level = AnonymizationLevel::L3;
    let mut emitted = EmittedAliases::default();
    for (path, text) in &files {
        let kind = LanguageKind::from_path(path);
        let analysis = lang::analyze_file(text, path, &cfg);
        let plan = plans.get(path);
        mapper::map_indexed_path(
            &crate::types::normalize_rel_path(path),
            kind,
            &analysis,
            level,
            vault,
            plan,
        )?;
        if matches!(
            kind,
            LanguageKind::Java | LanguageKind::Go | LanguageKind::Python | LanguageKind::Xml
        ) {
            let mapped = mapper::anonymize_indexed(
                text,
                path,
                kind,
                level,
                cfg.comment_policy.resolve(level),
                vault,
                &cfg,
                plan,
            )?;
            emitted.observe(kind, &mapped);
        }
    }
    vault.prompt_l3 = Some(emitted);
    Ok(())
}

pub(super) fn forward_word(
    text: &str,
    start: usize,
    end: usize,
    kind: LanguageKind,
    hint: Option<&str>,
    level: AnonymizationLevel,
    vault: &Vault,
) -> Result<String> {
    let word = &text[start..end];
    if level == AnonymizationLevel::L3 && kind != LanguageKind::Sql {
        let bare = if kind == LanguageKind::Python {
            word.trim_start_matches('_')
        } else {
            word
        };
        let prefix = &word[..word.len() - bare.len()];
        let active = vault.prompt_l3.as_ref();
        let mut choices = vault
            .l3_definitions
            .values()
            .chain(std::iter::once(&vault.l3_symbols))
            .filter_map(|m| m.get_forward(bare))
            .filter(|fake| active.map_or(true, |a| a.contains(kind, fake)));
        if let Some(one) = choices.next() {
            if let Some(two) = choices.next() {
                // One spelling can denote a type in Java, a function in Go,
                // or a local shadowing a field. Never pick a role by map order.
                let before = text[..start].trim_end();
                let after = text[end..].trim_start();
                let prior = before
                    .rsplit(|c: char| !c.is_ascii_alphanumeric())
                    .next()
                    .unwrap_or("");
                let role = if let Some(role) = hint {
                    role
                } else if matches!(
                    prior,
                    "new" | "class" | "interface" | "type" | "struct" | "record"
                ) || after.starts_with(".java")
                {
                    "Type"
                } else if prior == "func" || after.starts_with('(') {
                    "Fn"
                } else if before.ends_with('.') {
                    "Fld"
                } else {
                    ""
                };
                let mut matched = [one, two].into_iter().chain(choices).filter(|name| {
                    !role.is_empty() && name.get(2..).map_or(false, |s| s.starts_with(role))
                });
                if let (Some(alias), None) = (matched.next(), matched.next()) {
                    return Ok(format!("{}{}", prefix, alias));
                }
                return Err(CosveilError::Config(format!(
                    "ambiguous L3 name '{}'; use a java/go/python fence or a qualified field, call or type declaration", word)));
            }
            return Ok(format!("{}{}", prefix, one));
        }
    }
    Ok(stemmer::forward_map_identifier(word, vault, false))
}

/// Exact export paths take precedence over code tokens (e.g. cache.go is not
/// the Go variable named cache). Unique basenames also work in a short prompt.
#[derive(Default)]
pub(super) struct Paths<'a> {
    names: BTreeMap<&'a str, Option<&'a str>>,
    lengths: BTreeSet<usize>,
}
impl<'a> Paths<'a> {
    pub(super) fn new(
        state: Option<&'a ShadowExportState>,
        preview: Option<&'a Vault>,
        mask: bool,
    ) -> Self {
        let mut paths = Self::default();
        let mut add = |original: &'a str, fake: &'a str| {
            let (a, b) = if mask {
                (original, fake)
            } else {
                (fake, original)
            };
            let name = a.rsplit('/').next().unwrap_or(a);
            let mapped = b.rsplit('/').next().unwrap_or(b);
            paths.lengths.insert(a.len());
            paths.names.insert(a, Some(b));
            if a != name && name.contains('.') {
                paths.lengths.insert(name.len());
                paths
                    .names
                    .entry(name)
                    .and_modify(|old| {
                        if *old != Some(mapped) {
                            *old = None;
                        }
                    })
                    .or_insert(Some(mapped));
            }
        };
        if let Some(s) = state {
            for rec in s.files_by_original.values() {
                add(&rec.original_path, &rec.shadow_path);
            }
        } else if let Some(v) = preview {
            for (a, b) in &v.paths.forward {
                add(a, b);
            }
        }
        paths
    }

    pub(super) fn occurrences(&self, text: &str) -> BTreeMap<usize, (usize, String)> {
        let normalized = text.replace('\\', "/");
        let bytes = normalized.as_bytes();
        let word = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-');
        let mut spans = BTreeMap::new();
        // Probe the short input, not every file in a large repository for each
        // Markdown passage. Exact paths (even with spaces or CJK) beat basenames.
        let mut covered = 0;
        for (start, _) in normalized.char_indices() {
            if start < covered || (start > 0 && word(bytes[start - 1])) {
                continue;
            }
            for &len in self.lengths.range(1..=normalized.len() - start).rev() {
                let end = start + len;
                if end < bytes.len() && word(bytes[end]) {
                    continue;
                }
                if let Some(Some(to)) = normalized
                    .get(start..end)
                    .and_then(|name| self.names.get(name))
                {
                    let mut separators =
                        text[start..end].chars().filter(|&c| c == '/' || c == '\\');
                    spans.insert(
                        start,
                        (
                            end,
                            to.chars()
                                .map(|c| {
                                    if c == '/' {
                                        separators.next().unwrap_or('/')
                                    } else {
                                        c
                                    }
                                })
                                .collect(),
                        ),
                    );
                    covered = end;
                    break;
                }
            }
        }
        spans
    }
}
