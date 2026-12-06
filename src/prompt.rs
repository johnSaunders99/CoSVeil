//! Translate chat without modifying the workspace. The only opt-in metadata
//! write publishes new L1 pairs, never symbols invented for a pasted snippet.
mod vocabulary;
use vocabulary::{forward_word, Paths};

use crate::cli::PromptArgs;
use crate::config::{self, Config, ShadowStateStore};
use crate::init::verify_cosveil_dir_not_symlinked;
use crate::types::{
    AnonymizationLevel as Level, CosveilError, FileAnalysis, LanguageKind as Kind, Result, Span,
};
use crate::{l1, lang, mapper, output, Vault};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Read, Write},
    path::Path,
};

pub(crate) fn run(args: PromptArgs) -> Result<()> {
    let repo = &args.repo;
    // Merely reading a selected repository does not require permission to
    // inspect directories above it. Check the full destination path on writes.
    if crate::init::is_symlink_or_reparse(repo)? {
        return Err(CosveilError::Config(
            "refusing a linked repository root".into(),
        ));
    }
    verify_cosveil_dir_not_symlinked(repo)?;
    if let Some(path) = args.file.as_deref() {
        output::check_prompt_input(path, repo)?;
    }
    let mut cfg = Config::load(repo)?;
    cfg.validate(&lang::wordlists::reserved_words_set(&cfg.protected_words))?;
    let original = Vault::load(repo)?;
    let store = ShadowStateStore::load_or_default(repo)?;
    let inputs = [args.file.as_deref()];
    if let Some(path) = &args.out {
        let roots = if args.mask {
            Vec::new()
        } else {
            sharing_dirs(&store)
        };
        output::check_destination(path, &inputs, &roots)?;
    }
    let latest = store
        .latest_shadow
        .as_ref()
        .and_then(|key| store.exports.get(key))
        .or_else(|| store.exports.values().max_by_key(|s| s.exported_at_unix));
    let level = args
        .level
        .or_else(|| latest.map(|s| s.level))
        .unwrap_or(cfg.default_level);
    let state = latest
        .filter(|s| s.level == level)
        .or_else(|| {
            original
                .prompt_l3
                .as_ref()
                .and_then(|a| store.exports.get(&a.shadow))
                .filter(|s| s.level == level && level == Level::L3)
        })
        .or_else(|| {
            store
                .exports
                .values()
                .filter(|s| s.level == level)
                .max_by_key(|s| s.exported_at_unix)
        });

    let mut text = match (args.text, args.file.as_deref()) {
        (Some(text), None) => text,
        (None, Some(path)) => fs::read_to_string(path).map_err(|e| CosveilError::io(path, e))?,
        (None, None) => {
            let mut s = String::new();
            io::stdin().lock().read_to_string(&mut s)?;
            s
        }
        _ => return Err(CosveilError::Config("choose only one prompt input".into())),
    };
    if crate::vault::contains_private_metadata(&text) {
        return Err(CosveilError::Config(
            "private CoSVeil metadata cannot be translated".into(),
        ));
    }
    let mut working = original.clone();
    if args.mask {
        // Gather original byte spans first. A secret introduced in a fence can
        // also occur bare in earlier prose; mask the whole input in one pass.
        let mut fields = l1::Fields::new(&text);
        for (span, kind) in markdown_parts(&text) {
            if let Some(kind) = kind {
                fields.add_passage(&text[span.start..span.end], kind, span.start);
            }
        }
        text = l1::mask_chat(&text, &mut working, &cfg, fields)?;
    }
    // Take the optional persistent snapshot *before* any transient L3 preview.
    let save = if args.update_vault && working != original {
        Some(working.clone())
    } else {
        None
    };
    cfg.internal_go_modules = original.go_internal_prefixes.clone();
    working.forward_protected = cfg
        .protected_words
        .iter()
        .chain(&original.dependency_words)
        .filter(|w| !cfg.stem_glossary.contains_key(*w) && !cfg.force_anonymize_stems.contains(*w))
        .cloned()
        .collect();
    let preview =
        level == Level::L3 && working.prompt_l3.is_none() && (args.mask || state.is_none());
    if preview {
        vocabulary::preview_l3(repo, &cfg, &mut working)?;
    }
    let result = if level == Level::L1 {
        if args.mask {
            text
        } else {
            l1::unmask_l1(&text, &working)
        }
    } else {
        let paths = Paths::new(
            state,
            if preview { Some(&working) } else { None },
            args.mask,
        );
        translate_markdown(
            &text,
            &Translator {
                level,
                mask: args.mask,
                vault: &working,
                cfg: &cfg,
                paths,
            },
        )?
    };

    let publish = || match args.out {
        Some(path) => {
            // Stdin can remain open while another process publishes a shadow or
            // handoff. Use the current ownership record for the final guard.
            let latest;
            let roots = if args.mask {
                Vec::new()
            } else {
                latest = ShadowStateStore::load_or_default(repo)?;
                sharing_dirs(&latest)
            };
            output::write(&path, result.as_bytes(), &inputs, &roots)
        }
        None => io::stdout()
            .lock()
            .write_all(result.as_bytes())
            .map_err(Into::into),
    };
    if let Some(updated) = save {
        output::reject_links(&config::vault_path(repo))?;
        verify_cosveil_dir_not_symlinked(repo)?;
        updated.save_and_publish(repo, true, publish)
    } else {
        publish()
    }
}

fn sharing_dirs(store: &ShadowStateStore) -> Vec<&Path> {
    store
        .exports
        .values()
        .map(|s| Path::new(&s.shadow_dir))
        .chain(store.handoffs.keys().map(Path::new))
        .collect()
}

struct Translator<'a> {
    level: Level,
    mask: bool,
    vault: &'a Vault,
    cfg: &'a Config,
    paths: Paths<'a>,
}

impl Translator<'_> {
    fn passage(&self, text: &str, kind: Kind, out: &mut String) -> Result<()> {
        if text.is_empty() {
            return Ok(());
        }
        let analysis = match kind {
            Kind::Sql => lang::analyze_file(text, Path::new("prompt.sql"), self.cfg),
            Kind::Java => lang::analyze_file(text, Path::new("Prompt.java"), self.cfg),
            Kind::Go => lang::analyze_file(text, Path::new("prompt.go"), self.cfg),
            Kind::Python => lang::analyze_file(text, Path::new("prompt.py"), self.cfg),
            _ => FileAnalysis::default(),
        };
        let mut roles = BTreeMap::new();
        let mut locals = BTreeSet::new();
        if self.mask && self.level == Level::L3 && kind.is_source_code() {
            use crate::types::{SymbolKind::*, Visibility};
            for t in &analysis.tokens {
                let role = match t.kind {
                    ClassDecl | TypeDecl | StructDecl | InterfaceDecl | EnumDecl
                    | ConstructorDecl => "Type",
                    FieldDecl => "Fld",
                    FunctionDecl | MethodDecl => "Fn",
                    VariableDecl if t.visibility == Visibility::Private => "Sym",
                    VariableDecl | ConstantDecl => "Var",
                    ParameterDecl => "Sym",
                    _ => continue,
                };
                roles.insert(t.span, role);
            }
            locals.extend(analysis.local_symbols.iter().map(|t| t.text.as_str()));
            if kind == Kind::Go && !locals.is_empty() {
                for s in lang::go::go_key_bindings(text).0 {
                    if text[s.end..].trim_start().starts_with(':') {
                        roles.insert(s, "Fld");
                    }
                }
            }
        }
        let l1 = l1::find_l1_placeholder_spans(text, self.vault);
        let mut spans = self.paths.occurrences(text);
        spans.retain(|&s, (e, _)| !l1.iter().any(|(p, _)| s < p.end && p.start < *e));
        for (p, real) in l1 {
            let value = if self.mask {
                text[p.start..p.end].to_owned()
            } else {
                real
            };
            spans.insert(p.start, (p.end, value));
        }
        let bytes = text.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if let Some((end, value)) = spans.get(&i) {
                out.push_str(value);
                i = *end;
            } else if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
                let start = i;
                i += 1;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_')
                    && !spans.contains_key(&i)
                {
                    i += 1;
                }
                let token = &text[start..i];
                let protected = (kind == Kind::Python && lang::python::reserved(token))
                    || analysis.sql_keywords.contains(&Span::new(start, i))
                    || analysis.imports.iter().any(|p| {
                        p.is_external_protected && p.span.start <= start && i <= p.span.end
                    })
                    || analysis.protected_identifiers.contains(token)
                    || (kind == Kind::Python
                        && analysis
                            .tokens
                            .iter()
                            .any(|t| t.protected && t.span == Span::new(start, i)));
                if protected {
                    out.push_str(token);
                } else if self.mask {
                    let hint = roles.get(&Span::new(start, i)).copied().or_else(|| {
                        if locals.contains(token)
                            && !text[..start].trim_end().ends_with('.')
                            && !text[i..].trim_start().starts_with(':')
                        {
                            Some("Sym")
                        } else {
                            None
                        }
                    });
                    out.push_str(&forward_word(
                        text, start, i, kind, hint, self.level, self.vault,
                    )?);
                } else {
                    out.push_str(&mapper::reverse_identifier(
                        token,
                        self.level == Level::L3,
                        self.vault,
                        false,
                    ));
                }
            } else {
                let c = text[i..].chars().next().unwrap();
                out.push(c);
                i += c.len_utf8();
            }
        }
        Ok(())
    }
}

/// Keep delimiter lines, indentation, CRLFs and partial fences byte-for-byte.
/// Body passages (including inline backticks) share the same translation rules.
fn translate_markdown(text: &str, tr: &Translator<'_>) -> Result<String> {
    let mut out = String::with_capacity(text.len());
    for (span, kind) in markdown_parts(text) {
        let part = &text[span.start..span.end];
        match kind {
            Some(kind) => tr.passage(part, kind, &mut out)?,
            None => out.push_str(part),
        }
    }
    Ok(out)
}

fn markdown_parts(text: &str) -> Vec<(Span, Option<Kind>)> {
    let mut parts = Vec::new();
    let mut fence: Option<(u8, usize)> = None;
    let mut kind = Kind::Markdown;
    let (mut start, mut pos) = (0, 0);
    for line in text.split_inclusive('\n') {
        let body = line
            .trim_end_matches(&['\r', '\n'][..])
            .trim_start_matches(' ');
        let marker = body.as_bytes().first().copied().unwrap_or(0);
        let n = body.bytes().take_while(|&b| b == marker).count();
        if matches!(marker, b'`' | b'~')
            && n >= 3
            && line.len() - line.trim_start_matches(' ').len() <= 3
        {
            let label = body[n..].trim();
            let close = fence.map_or(false, |(m, width)| {
                m == marker && n >= width && label.is_empty()
            });
            if close || fence.is_none() {
                parts.push((Span::new(start, pos), Some(kind)));
                parts.push((Span::new(pos, pos + line.len()), None));
                start = pos + line.len();
                fence = if close { None } else { Some((marker, n)) };
                kind = match label
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "java" => Kind::Java,
                    "python" | "py" | "pyi" => Kind::Python,
                    "go" | "golang" => Kind::Go,
                    "sql" => Kind::Sql,
                    "properties" | "props" => Kind::Properties,
                    "json" => Kind::Json,
                    "xml" => Kind::Xml,
                    "yml" | "yaml" => Kind::Yaml,
                    "toml" => Kind::Toml,
                    "env" | "dotenv" | ".env" => Kind::Env,
                    "go.mod" => Kind::GoMod,
                    _ => Kind::Markdown,
                };
            }
        }
        pos += line.len();
    }
    parts.push((Span::new(start, text.len()), Some(kind)));
    parts
}
