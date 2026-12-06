//! Closed-world L3 planning. Only declarations in the export input confer ownership;
//! an import prefix, a familiar English word, or a matching selector never does.
//! Plans contain byte offsets in the *L1-masked* text consumed by the mapper. Only
//! the bijections, not this snapshot of what is currently safe, go into the vault.
mod go;
mod java;
mod proto;
mod python;

pub(crate) fn python_plan(
    files: &[(PathBuf, String)],
    cfg: &Config,
    vault: &mut Vault,
    l3: bool,
) -> Result<Plans> {
    let contracts = proto::Contracts::new(files, cfg, vault)?;
    python::plan(files, cfg, vault, l3, &contracts)
}

use crate::config::Config;
use crate::types::{CosveilError, LanguageKind, Result, Span};
use crate::vault::{is_cosveil_l1_placeholder, is_cosveil_l3_symbol, l3_occurrences, Vault};
use crate::{l1, lang, stemmer};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use tree_sitter::{Node, Parser, Tree};

#[derive(Default)]
pub(crate) struct FilePlan {
    pub tokens: BTreeMap<Span, String>,
    pub filename: Option<String>,
    pub java_package: Option<String>,
    pub no_locals: BTreeSet<String>,
}

pub(crate) type Plans = BTreeMap<PathBuf, FilePlan>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Type,
    Function,
    Field,
    Variable,
}

impl Role {
    fn prefix(self, upper: bool) -> &'static str {
        match (self, upper) {
            (Role::Type, true) => "CvType",
            (Role::Type, false) => "cvType",
            (Role::Function, true) => "CvFn",
            (Role::Function, false) => "cvFn",
            (Role::Field, true) => "CvFld",
            (Role::Field, false) => "cvFld",
            (Role::Variable, true) => "CvVar",
            (Role::Variable, false) => "cvVar",
        }
    }
}

struct Unit<'a> {
    path: &'a Path,
    src: String,
    tree: Tree,
    ns: String,
    // Java: simple type -> FQCN. Go: qualifier -> actual module import path.
    imports: BTreeMap<String, String>,
    wildcards: Vec<String>,
    static_imports: BTreeSet<String>,
}

impl<'a> Unit<'a> {
    fn text(&self, n: Node) -> &str {
        &self.src[n.start_byte()..n.end_byte()]
    }
    fn field<'s>(&'s self, n: Node, field: &str) -> Option<&'s str> {
        n.child_by_field_name(field).map(|v| self.text(v))
    }
}

fn visit<'a>(root: Node<'a>, mut f: impl FnMut(Node<'a>)) {
    let mut c = root.walk();
    loop {
        f(c.node());
        if c.goto_first_child() {
            continue;
        }
        while !c.goto_next_sibling() {
            if !c.goto_parent() {
                return;
            }
        }
    }
}

fn ancestor<'a>(mut n: Node<'a>, test: impl Fn(Node) -> bool) -> Option<Node<'a>> {
    while let Some(p) = n.parent() {
        if test(p) {
            return Some(p);
        }
        n = p;
    }
    None
}

fn qualified(owner: &str, name: &str) -> String {
    if owner.is_empty() {
        name.into()
    } else {
        format!("{}.{}", owner, name)
    }
}

fn span(n: Node) -> Span {
    Span::new(n.start_byte(), n.end_byte())
}
fn ident(n: Node) -> bool {
    matches!(
        n.kind(),
        "identifier" | "type_identifier" | "field_identifier" | "package_identifier"
    )
}
fn words(text: &str) -> impl Iterator<Item = &str> {
    WORD.find_iter(text).map(|m| m.as_str())
}
static WORD: once_cell::sync::Lazy<regex::Regex> = once_cell::sync::Lazy::new(|| {
    regex::Regex::new(r"[A-Za-z_][A-Za-z0-9_]*").expect("ASCII identifier")
});

impl FilePlan {
    fn pin_words(&mut self, src: &str, range: Span, mut keep: impl FnMut(&str) -> bool) {
        for m in WORD
            .find_iter(&src[range.start..range.end])
            .filter(|m| keep(m.as_str()))
        {
            self.tokens.insert(
                Span::new(range.start + m.start(), range.start + m.end()),
                m.as_str().into(),
            );
        }
    }
}

#[derive(Default)]
struct Catalog {
    // Fully qualified types, packages and member ownership are used to *prove* selectors.
    types: BTreeSet<String>,
    packages: BTreeMap<String, String>,
    protected_packages: BTreeSet<String>,
    schema_methods: BTreeSet<String>,
    schema_accessors: BTreeMap<String, String>,
    members: BTreeMap<String, Option<String>>,
    parents: BTreeMap<String, BTreeSet<String>>,
    external_parents: BTreeSet<String>,
    names: BTreeMap<String, Role>,
    // keep = external spelling; l2 = synchronized stem spelling, never a new whole-name alias.
    keep: BTreeSet<String>,
    l2: BTreeSet<String>,
    no_locals: BTreeSet<String>,
    literals: BTreeSet<String>,
    beans: BTreeMap<String, BTreeSet<String>>,
    shadow_types: BTreeSet<String>,
    map_keys: BTreeSet<String>,
    methods: BTreeMap<String, BTreeSet<String>>,
}

impl Catalog {
    fn declare(&mut self, name: &str, role: Role) {
        if matches!(role, Role::Field | Role::Variable) && l1::is_credential_name(name) {
            self.l2.insert(name.into());
            self.no_locals.insert(name.into());
        }
        if let Some(prior) = self.names.insert(name.to_owned(), role) {
            if prior != role {
                self.l2.insert(name.to_owned());
            }
        }
    }
    fn member(&mut self, owner: &str, name: &str, ty: Option<String>) {
        self.members
            .entry(qualified(owner, name))
            .and_modify(|v| {
                if *v != ty {
                    *v = None
                }
            })
            .or_insert(ty);
    }
    fn lookup(&self, owner: &str, name: &str) -> Option<&Option<String>> {
        self.members.get(&qualified(owner, name))
    }
    /// At an external contract boundary we do not have the external method set.
    /// Conservatively keep methods actually supplied by the owned type and its
    /// ancestors (Java inheritance / Go embedding and aliases), not a similarly
    /// named method chosen by guessing the external API.
    fn protect_method_sets(&mut self, mut owners: Vec<String>) {
        let mut seen = BTreeSet::new();
        while let Some(owner) = owners.pop() {
            if !seen.insert(owner.clone()) {
                continue;
            }
            if let Some(methods) = self.methods.get(&owner) {
                self.keep.extend(methods.iter().cloned());
            }
            if let Some(parents) = self.parents.get(&owner) {
                owners.extend(parents.iter().cloned());
            }
        }
    }
    fn overrides_schema_method(&self, owner: &str, name: &str) -> bool {
        let mut pending = vec![owner];
        let mut seen = BTreeSet::new();
        while let Some(ty) = pending.pop() {
            if !seen.insert(ty) {
                continue;
            }
            if self.schema_methods.contains(&qualified(ty, name)) {
                return true;
            }
            if let Some(parents) = self.parents.get(ty) {
                pending.extend(parents.iter().map(String::as_str));
            }
        }
        false
    }
    fn has_member(&self, owner: &str, name: &str) -> bool {
        let mut todo = vec![owner];
        let mut seen = BTreeSet::new();
        while let Some(ty) = todo.pop() {
            if !seen.insert(ty) {
                continue;
            }
            if self.lookup(ty, name).is_some() {
                return true;
            }
            if let Some(p) = self.parents.get(ty) {
                todo.extend(p.iter().map(String::as_str));
            }
        }
        false
    }
    fn allocate(
        &self,
        java: bool,
        cfg: &Config,
        vault: &mut Vault,
    ) -> Result<BTreeMap<String, String>> {
        let mut map = BTreeMap::new();
        for (name, &role) in &self.names {
            if name == "_"
                || !name.is_ascii()
                || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                || self.keep.contains(name)
                || self.l2.contains(name)
                || self.literals.contains(name)
                || is_cosveil_l3_symbol(name)
                || is_cosveil_l1_placeholder(name)
                || cfg.protected_words.contains(&name.to_ascii_lowercase())
                || stemmer::split_identifier(name)
                    .iter()
                    .any(|s| cfg.stem_glossary.contains_key(&s.normalized))
            {
                continue;
            }
            let upper = (java && role == Role::Type) || name.as_bytes()[0].is_ascii_uppercase();
            map.insert(
                name.to_owned(),
                vault.definition_name(name, role.prefix(upper))?,
            );
        }
        Ok(map)
    }
}

// A type/expression binding is meaningful only inside its lexical scope. An
// unknown, shadowing binding must veto a proof, not fall through to an import.
#[derive(Clone, Copy)]
enum Bound<'a> {
    Type(Node<'a>),
    Expr(Node<'a>),
    Unknown,
}
#[derive(Default)]
struct Bindings<'a>(BTreeMap<String, Vec<(Span, usize, Bound<'a>)>>);
impl<'a> Bindings<'a> {
    fn add(&mut self, name: &str, start: usize, scope: Node, value: Bound<'a>) {
        self.0.entry(name.into()).or_default().push((
            Span::new(start, scope.end_byte()),
            scope.id(),
            value,
        ));
    }
    fn get(&self, name: &str, pos: usize) -> Option<Bound<'a>> {
        self.0
            .get(name)?
            .iter()
            .filter(|(s, _, _)| s.start <= pos && pos < s.end)
            .min_by_key(|(s, _, _)| s.len())
            .map(|(_, _, b)| *b)
    }
    fn declared_in(&self, name: &str, pos: usize, scope: Node) -> bool {
        self.0.get(name).map_or(false, |list| {
            list.iter()
                .any(|(s, id, _)| s.start <= pos && *id == scope.id())
        })
    }
}

fn parse<'a>(path: &'a Path, src: String, grammar: tree_sitter::Language) -> Result<Unit<'a>> {
    let mut parser = Parser::new();
    parser
        .set_language(grammar)
        .map_err(|e| CosveilError::Other(e.to_string()))?;
    let tree = parser
        .parse(&src, None)
        .ok_or_else(|| CosveilError::Parse {
            path: path.to_owned(),
            message: "no syntax tree for L3 planning".into(),
        })?;
    Ok(Unit {
        path,
        src,
        tree,
        ns: String::new(),
        imports: BTreeMap::new(),
        wildcards: Vec::new(),
        static_imports: BTreeSet::new(),
    })
}

pub(crate) fn build(files: &[(PathBuf, String)], cfg: &Config, vault: &mut Vault) -> Result<Plans> {
    let mut plans = Plans::new();
    let (mut j, mut g) = (Catalog::default(), Catalog::default());
    let (mut java_units, mut go_units) = (Vec::new(), Vec::new());
    let modules = go::modules(files, cfg, vault)?;
    let mut xml = Vec::new();
    for (path, text) in files {
        let kind = LanguageKind::from_path(path);
        // A literal introduced after an earlier export must not silently acquire that
        // shadow token's historical meaning on restore (including in a new filename).
        let path_text = path.to_string_lossy();
        for m in l3_occurrences(text).chain(l3_occurrences(&path_text)) {
            if vault.reverse_l3(m.as_str()).is_some() {
                return Err(CosveilError::Vault(format!(
                    "existing L3 token {} occurs literally in {}; refusing ambiguous restore",
                    m.as_str(),
                    path.display()
                )));
            }
            vault.register_repo_tokens([m.as_str()]);
        }
        match kind {
            LanguageKind::Java | LanguageKind::Go | LanguageKind::Xml => (),
            _ => continue,
        }
        let src = l1::mask_for_kind(text, vault, cfg, kind)?;
        match kind {
            LanguageKind::Java => {
                let mut u = parse(path, src, tree_sitter_java::language())?;
                java::inventory(&mut u, &mut j, cfg);
                java_units.push(u);
            }
            LanguageKind::Go => {
                let mut u = parse(path, src, tree_sitter_go::language())?;
                go::inventory(&mut u, &modules, &mut g);
                go_units.push(u);
            }
            _ => {
                let a = lang::analyze_file(&src, path, cfg);
                if !a.java_type_values.is_empty() || !a.java_binding_values.is_empty() {
                    for sp in &a.java_binding_values {
                        j.literals
                            .extend(words(&src[sp.start..sp.end]).map(str::to_owned));
                    }
                    xml.push((path, src, a.java_type_values, a.java_binding_values));
                }
            }
        }
    }
    let schemas = proto::Contracts::new(files, cfg, vault)?;
    schemas.catalog(&mut j, &mut g, vault)?;
    for u in &java_units {
        java::declarations(u, &mut j, cfg);
    }
    java::inherit_contracts(&mut j);
    for u in &mut go_units {
        go::imports(u, &g.packages);
        go::declarations(u, &mut g, vault);
    }
    // Every use gets a vote before any name is allocated, regardless of file order.
    let mut schema_uses: BTreeMap<_, _> = java_units
        .iter()
        .map(|u| (u.path, java::uses(u, &mut j, cfg, vault)))
        .collect();
    for (prop, accessors) in &j.beans {
        if j.keep.contains(prop) || accessors.iter().any(|s| j.keep.contains(s)) {
            j.keep.insert(prop.clone());
            j.keep.extend(accessors.iter().cloned());
        }
    }
    let contracts = go::Contracts::new(&go_units, &mut g);
    for u in &go_units {
        go::uses(u, &mut g, &contracts);
    }
    let jm = j.allocate(true, cfg, vault)?;
    let gm = g.allocate(false, cfg, vault)?;
    for (units, db, map, java) in [(&java_units, &j, &jm, true), (&go_units, &g, &gm, false)] {
        for u in units {
            let mut p = FilePlan::default();
            if u.tree.root_node().has_error() {
                p.no_locals.extend(words(&u.src).map(str::to_owned));
            }
            visit(u.tree.root_node(), |n| {
                if java && matches!(n.kind(), "string_literal" | "text_block") {
                    p.pin_words(&u.src, span(n), |w| {
                        db.keep.contains(w) && db.names.contains_key(w)
                    });
                    if let Some((display, fake)) =
                        java::displayed_type(n, u).and_then(|d| map.get(d).map(|f| (d, f)))
                    {
                        for m in WORD.find_iter(u.text(n)).filter(|m| m.as_str() == display) {
                            p.tokens.insert(
                                Span::new(n.start_byte() + m.start(), n.start_byte() + m.end()),
                                fake.clone(),
                            );
                        }
                    }
                }
                if !ident(n) {
                    return;
                }
                let name = u.text(n);
                let go_field = !java && db.names.get(name) == Some(&Role::Field);
                if db.no_locals.contains(name)
                    || db.literals.contains(name)
                    || db.keep.contains(name)
                    || (!go_field && map.contains_key(name))
                {
                    p.no_locals.insert(name.to_owned());
                }
                let token = if db.keep.contains(name) {
                    Some(name)
                } else if go_field && !go::field_position(n, u, db) {
                    None
                } else {
                    map.get(name).map(String::as_str)
                };
                if let Some(token) = token {
                    p.tokens.insert(span(n), token.to_owned());
                    if java && java::primary(n, u) {
                        p.filename = Some(token.to_owned());
                    }
                }
            });
            if java {
                java::qualifiers(u, db, &mut p, cfg, vault);
                if let Some(owned) = schema_uses.remove(u.path) {
                    p.tokens.extend(owned);
                }
            }
            plans.insert(u.path.to_owned(), p);
        }
    }
    for (path, src, values, bindings) in xml {
        let mut p = FilePlan::default();
        for sp in values {
            java::xml_type(
                &src[sp.start..sp.end],
                sp.start,
                &j,
                &jm,
                &mut p,
                cfg,
                vault,
            );
        }
        for sp in bindings {
            p.pin_words(&src, sp, |w| j.keep.contains(w));
        }
        plans.insert(path.clone(), p);
    }
    plans.extend(python::plan(files, cfg, vault, true, &schemas)?);
    Ok(plans)
}
