//! Closed-world Python renaming. An unproven selector or dynamic call is never evidence
//! for renaming an external method. All uses vote before aliases are allocated.
use super::{parse, qualified, FilePlan, Plans, Unit, WORD};
use crate::config::Config;
use crate::lang::python::{self as py, enclosing, field_is, modules::Modules, name_path, span};
use crate::types::{LanguageKind, Result, SymbolKind};
use crate::vault::{is_cosveil_l1_placeholder, is_cosveil_l3_symbol, Vault};
use crate::{l1, stemmer};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use tree_sitter::Node;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Local,
    Variable,
    Field,
    Function,
    Type,
}
impl Kind {
    fn prefix(self) -> &'static str {
        match self {
            Self::Type => "CvType",
            Self::Function => "CvFn",
            Self::Field => "CvFld",
            Self::Variable => "CvVar",
            Self::Local => "CvSym",
        }
    }
}
fn declaration(n: Node, src: &str) -> Option<Kind> {
    use SymbolKind::*;
    Some(match py::token_kind(n, src) {
        ClassDecl => Kind::Type,
        FunctionDecl | MethodDecl => Kind::Function,
        FieldDecl => Kind::Field,
        ConstantDecl => Kind::Variable,
        ParameterDecl => Kind::Local,
        VariableDecl => {
            if enclosing(n, &["function_definition", "lambda"]).is_some() {
                Kind::Local
            } else {
                Kind::Variable
            }
        }
        _ => return None,
    })
}
const SCOPES: &[&str] = &["function_definition", "class_definition", "lambda"];
fn scope(n: Node, u: &Unit) -> String {
    let mut names = Vec::new();
    let mut at = Some(n);
    while let Some(v) = at {
        if SCOPES.contains(&v.kind()) {
            names.push(
                u.field(v, "name")
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("@{}", v.start_byte())),
            );
        }
        at = v.parent();
    }
    let mut owner = u.ns.clone();
    for v in names.iter().rev() {
        owner = qualified(&owner, v);
    }
    owner
}
fn owner(n: Node, u: &Unit, k: Kind) -> String {
    match k {
        Kind::Type | Kind::Function => scope(n.parent().and_then(|p| p.parent()).unwrap_or(n), u),
        Kind::Field => {
            enclosing(n, &["class_definition"]).map_or_else(|| scope(n, u), |c| scope(c, u))
        }
        _ => scope(n, u),
    }
}

#[derive(Clone, PartialEq, Eq)]
enum Link {
    To(String, bool),
    External(String),
    Conflict,
} // bool: explicit local alias (keeps its spelling at L3)
#[derive(Default)]
struct Index {
    defs: BTreeMap<String, Kind>,
    names: BTreeMap<String, Kind>,
    modules: BTreeSet<String>,
    imports: BTreeMap<String, Link>,
    stars: BTreeMap<String, BTreeSet<String>>,
    // Relative to lexical scope, not guessed from a globally unique simple class name.
    hints: BTreeMap<String, BTreeSet<(String, String)>>,
    parents: BTreeMap<String, BTreeSet<String>>,
    children: BTreeMap<String, BTreeSet<String>>,
    foreign_bases: BTreeSet<String>,
    callback_params: BTreeMap<String, BTreeSet<String>>,
    dataclasses: BTreeMap<String, BTreeSet<String>>,
    dynamic_field_keys: BTreeSet<String>,
    pin: BTreeSet<String>,
    stem: BTreeSet<String>,
}

#[derive(Clone)]
enum Ref {
    Owned(String),
    External(String),
    Unknown,
}
impl Index {
    fn add(&mut self, id: String, name: &str, kind: Kind) {
        if let Some(old) = self.defs.insert(id, kind) {
            if old != kind {
                self.stem.insert(name.into());
            }
        }
        self.names
            .entry(name.into())
            .and_modify(|v| *v = (*v).max(kind))
            .or_insert(kind);
    }
    fn link(&mut self, key: String, to: Link) {
        self.imports
            .entry(key)
            .and_modify(|prior| {
                if *prior != to {
                    *prior = Link::Conflict
                }
            })
            .or_insert(to);
    }
    fn entity(&self, key: &str, depth: usize) -> Ref {
        if depth > 16 {
            return Ref::Unknown;
        }
        if let Some(l) = self.imports.get(key) {
            match l {
                Link::External(path) => return Ref::External(path.clone()),
                Link::Conflict => return Ref::Unknown,
                Link::To(t, _) if t != key => return self.entity(t, depth + 1),
                _ => (),
            }
        }
        if self.defs.contains_key(key) || self.modules.contains(key) {
            Ref::Owned(key.into())
        } else {
            Ref::Unknown
        }
    }
    fn lookup(&self, mut ctx: &str, name: &str, depth: usize) -> (Ref, bool) {
        if depth > 16 {
            return (Ref::Unknown, false);
        }
        let mut in_func = false;
        loop {
            if !(in_func && self.defs.get(ctx) == Some(&Kind::Type)) {
                let key = qualified(ctx, name);
                if self.defs.contains_key(&key)
                    || self.imports.contains_key(&key)
                    || self.modules.contains(&key)
                {
                    return (
                        self.entity(&key, depth + 1),
                        matches!(self.imports.get(&key), Some(Link::To(_, true))),
                    );
                }
                if let Some(stars) = self.stars.get(ctx) {
                    let mut hits = stars.iter().filter_map(|m| {
                        match self.entity(&qualified(m, name), depth + 1) {
                            Ref::Owned(s) => Some(s),
                            _ => None,
                        }
                    });
                    if let (Some(id), None) = (hits.next(), hits.next()) {
                        return (Ref::Owned(id), false);
                    }
                }
            }
            if self.modules.contains(ctx) {
                break;
            }
            if self.defs.get(ctx) == Some(&Kind::Function) {
                in_func = true;
            }
            match ctx.rsplit_once('.') {
                Some((p, _)) => ctx = p,
                None => break,
            }
        }
        (Ref::Unknown, false)
    }
    fn class(&self, mut ctx: &str) -> Ref {
        while !self.modules.contains(ctx) {
            if self.defs.get(ctx) == Some(&Kind::Type) {
                return Ref::Owned(ctx.into());
            }
            match ctx.rsplit_once('.') {
                Some((p, _)) => ctx = p,
                None => break,
            }
        }
        Ref::Unknown
    }
    fn value(&self, r: Ref, depth: usize) -> Ref {
        if depth > 16 {
            return Ref::Unknown;
        }
        let id = match r {
            Ref::Owned(id) => id,
            _ => return r,
        };
        if self.modules.contains(&id) || self.defs.get(&id) == Some(&Kind::Type) {
            return Ref::Owned(id);
        }
        if let Some(h) = self.hints.get(&id) {
            if h.len() == 1 {
                let (ctx, name) = h.iter().next().unwrap();
                return self.value(self.dotted(ctx, name, depth + 1), depth + 1);
            }
        }
        Ref::Unknown
    }
    fn member(&self, object: Ref, name: &str, depth: usize) -> Ref {
        if depth > 16 {
            return Ref::Unknown;
        }
        let id = match self.value(object, depth + 1) {
            Ref::Owned(s) => s,
            Ref::External(p) => return Ref::External(qualified(&p, name)),
            other => return other,
        };
        let key = qualified(&id, name);
        let r = self.entity(&key, depth + 1);
        if !matches!(r, Ref::Unknown) {
            return r;
        }
        if let Some(bases) = self.parents.get(&id) {
            for base in bases {
                let r = self.member(Ref::Owned(base.clone()), name, depth + 1);
                if !matches!(r, Ref::Unknown) {
                    return r;
                }
            }
        }
        Ref::Unknown
    }
    fn dotted(&self, ctx: &str, path: &str, depth: usize) -> Ref {
        if depth > 16 {
            return Ref::Unknown;
        }
        let mut parts = path.split('.');
        let first = parts.next().unwrap_or("");
        let mut r = if matches!(first, "self" | "cls") {
            self.class(ctx)
        } else {
            self.lookup(ctx, first, depth + 1).0
        };
        for p in parts {
            r = self.member(r, p, depth + 1);
        }
        r
    }
    fn expr(&self, n: Node, u: &Unit, ctx: &str, depth: usize) -> Ref {
        if depth > 16 {
            return Ref::Unknown;
        }
        match n.kind() {
            "identifier" => self.dotted(ctx, u.text(n), depth + 1),
            "attribute" => match (n.child_by_field_name("object"), u.field(n, "attribute")) {
                (Some(o), Some(a)) => self.member(self.expr(o, u, ctx, depth + 1), a, depth + 1),
                _ => Ref::Unknown,
            },
            "call" => {
                let callee = n
                    .child_by_field_name("function")
                    .map_or(Ref::Unknown, |f| self.expr(f, u, ctx, depth + 1));
                if matches!(&callee, Ref::External(p) if p == "dataclasses.replace") {
                    // replace(obj, **changes) returns the same dataclass type as obj.
                    return self.replace_object(n, u, ctx, depth + 1);
                }
                self.value(callee, depth + 1)
            }
            "parenthesized_expression" | "type" => n
                .named_child(0)
                .map_or(Ref::Unknown, |x| self.expr(x, u, ctx, depth + 1)),
            _ => Ref::Unknown,
        }
    }
    fn replace_object(&self, call: Node, u: &Unit, ctx: &str, depth: usize) -> Ref {
        first_argument(call).map_or(Ref::Unknown, |v| self.expr(v, u, ctx, depth + 1))
    }
}
fn first_argument(call: Node) -> Option<Node> {
    let args = call.child_by_field_name("arguments")?;
    let mut c = args.walk();
    let first = args.named_children(&mut c).find(|n| n.kind() != "comment");
    first
}
fn simple_path(n: Node, u: &Unit) -> Option<String> {
    let n = if n.kind() == "call" {
        n.child_by_field_name("function")?
    } else {
        n
    };
    let raw = u.text(n).trim_matches(&['\'', '"'][..]);
    if raw
        .split('.')
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
    {
        Some(raw.into())
    } else {
        None
    }
}
// A missing/ignored child of a private package must not make its already-owned
// prefix public. Use stems for the path; only an indexed declaration can get L3.
fn internal_path(
    u: &Unit,
    mods: &Modules,
    db: &Index,
    cfg: &Config,
    source: &str,
    fq: &str,
) -> bool {
    let root = fq.split('.').next().unwrap_or("");
    mods.internal(u.path, root)
        || (!py::protected_import(source, cfg)
            && (source.starts_with('.')
                || db.modules.contains(&mods.id(u.path, fq))
                || stemmer::split_identifier(root).iter().any(|s| {
                    cfg.force_anonymize_stems.contains(&s.normalized)
                        || cfg.stem_glossary.contains_key(&s.normalized)
                })))
}
fn add_import(n: Node, u: &Unit, mods: &Modules, db: &mut Index, cfg: &Config) {
    for i in py::imports(n) {
        let from = name_path(&u.src, i.from.unwrap_or(i.name));
        let fq = mods.absolute(u.path, &from).unwrap_or_default();
        let name = name_path(&u.src, i.name);
        let mut internal = internal_path(u, mods, db, cfg, &from, &fq);
        if n.kind() == "future_import_statement" {
            internal = false;
        }
        let (bound, target) = if i.from.is_some() {
            (name.as_str(), qualified(&fq, &name))
        } else if i.alias.is_some() {
            (name.as_str(), name.clone())
        } else {
            let root = name.split('.').next().unwrap_or("");
            (root, root.into())
        };
        let ctx = scope(n, u);
        if bound == "*" {
            if internal {
                db.stars
                    .entry(ctx)
                    .or_default()
                    .insert(mods.id(u.path, &fq));
            }
            continue;
        }
        let local = i.alias.map(|a| u.text(a)).unwrap_or(bound);
        db.link(
            qualified(&ctx, local),
            if internal {
                Link::To(mods.id(u.path, &target), i.alias.is_some())
            } else {
                Link::External(target)
            },
        );
    }
}
fn inventory(u: &Unit, mods: &Modules, db: &mut Index, cfg: &Config) {
    let root = u.tree.root_node();
    if root.has_error() {
        db.pin
            .extend(WORD.find_iter(&u.src).map(|m| m.as_str().into()));
    }
    py::visit(root, |n| {
        if n.kind().contains("import_statement") || n.kind() == "import_from_statement" {
            add_import(n, u, mods, db, cfg);
        }
        if n.kind() != "identifier" {
            return;
        }
        let name = u.text(n);
        if let Some(k) = declaration(n, &u.src) {
            let ctx = owner(n, u, k);
            db.add(qualified(&ctx, name), name, k);
            if py::token_kind(n, &u.src) == SymbolKind::ParameterDecl {
                db.callback_params
                    .entry(ctx.clone())
                    .or_default()
                    .insert(name.into());
            }
            let p = n.parent().unwrap();
            if k == Kind::Function
                && p.parent()
                    .map_or(false, |d| d.kind() == "decorated_definition")
            {
                let d = p.parent().unwrap();
                let mut c = d.walk();
                if d.named_children(&mut c)
                    .filter(|v| v.kind() == "decorator")
                    .any(|v| {
                        u.text(v)
                            .split(|c: char| !c.is_alphanumeric() && c != '_')
                            .any(|w| {
                                matches!(
                                    w,
                                    "property"
                                        | "setter"
                                        | "getter"
                                        | "deleter"
                                        | "abstractmethod"
                                        | "fixture"
                                        | "cached_property"
                                        | "override"
                                        | "validator"
                                        | "field_validator"
                                        | "model_validator"
                                )
                            })
                    })
                {
                    db.pin.insert(name.into());
                }
            }
            if py::reserved(name) {
                db.pin.insert(name.into());
            }
            if l1::is_credential_name(name) {
                db.stem.insert(name.into());
            }
        }
        if n.parent().map_or(false, |p| {
            matches!(p.kind(), "global_statement" | "nonlocal_statement")
        }) {
            db.stem.insert(name.into());
        }
    });
}
/// Resolve value hints after the import inventory is complete: the spelling
/// `replace` alone says nothing about the type of a call's return value.
fn type_hints(u: &Unit, db: &mut Index) {
    py::visit(u.tree.root_node(), |n| {
        if n.kind() != "identifier" {
            return;
        }
        let p = n.parent().unwrap();
        let (k, mut value) = match declaration(n, &u.src) {
            Some(k @ Kind::Function) => (k, p.child_by_field_name("return_type")),
            Some(k @ (Kind::Variable | Kind::Field | Kind::Local)) => {
                let parent = if p.kind() == "attribute" {
                    p.parent().unwrap_or(p)
                } else {
                    p
                };
                (
                    k,
                    parent
                        .child_by_field_name("type")
                        .or_else(|| parent.child_by_field_name("right")),
                )
            }
            _ => return,
        };
        if value.is_none() {
            return;
        }
        let ctx = owner(n, u, k);
        while let Some(v) = value {
            let replacement = v.kind() == "call" && v.child_by_field_name("function")
                .map_or(false, |f| matches!(db.expr(f, u, &ctx, 0), Ref::External(p) if p == "dataclasses.replace"));
            if !replacement {
                break;
            }
            value = first_argument(v);
        }
        let hint = value.and_then(|v| simple_path(v, u)).unwrap_or_default();
        db.hints
            .entry(qualified(&ctx, u.text(n)))
            .or_default()
            .insert((ctx, hint));
    });
}
fn inheritance(u: &Unit, db: &mut Index) {
    py::visit(u.tree.root_node(), |n| {
        if n.kind() != "class_definition" {
            return;
        }
        let class = scope(n, u);
        let outer = scope(n.parent().unwrap(), u);
        if let Some(d) = n.parent().filter(|p| p.kind() == "decorated_definition") {
            let mut cursor = d.walk();
            let dataclass = d.named_children(&mut cursor)
                .filter(|n| n.kind() == "decorator")
                .filter_map(|d| d.named_child(0))
                .filter_map(|e| simple_path(e, u))
                .any(|path| matches!(db.dotted(&outer, &path, 0), Ref::External(p) if p == "dataclasses.dataclass"));
            if dataclass {
                let prefix = format!("{}.", class);
                let fields = db.dataclasses.entry(class.clone()).or_default();
                for (id, k) in db
                    .defs
                    .range(prefix.clone()..)
                    .take_while(|(id, _)| id.starts_with(&prefix))
                {
                    let name = &id[prefix.len()..];
                    if *k == Kind::Field && !name.contains('.') {
                        fields.insert(name.into());
                    }
                }
            }
        }
        let bases = match n.child_by_field_name("superclasses") {
            Some(b) => b,
            None => return,
        };
        let mut c = bases.walk();
        for b in bases.named_children(&mut c) {
            if b.kind() == "comment" || u.text(b) == "object" {
                continue;
            }
            match db.expr(b, u, &outer, 0) {
                Ref::Owned(parent) if db.defs.get(&parent) == Some(&Kind::Type) => {
                    db.children
                        .entry(parent.clone())
                        .or_default()
                        .insert(class.clone());
                    db.parents.entry(class.clone()).or_default().insert(parent);
                }
                _ => {
                    db.foreign_bases.insert(class.clone());
                }
            }
        }
    });
}

#[derive(Clone, Copy)]
enum Edit {
    Pin,
    Stem,
    Own,
}
type Edits = BTreeMap<crate::types::Span, Edit>;
fn pin_tree(n: Node, ed: &mut Edits, e: Edit) {
    py::visit(n, |p| {
        if p.kind() == "identifier" {
            ed.insert(span(p), e);
        }
    });
}
fn import_edits(n: Node, u: &Unit, mods: &Modules, db: &Index, cfg: &Config, ed: &mut Edits) {
    for i in py::imports(n) {
        let base = name_path(&u.src, i.from.unwrap_or(i.name));
        let fq = mods.absolute(u.path, &base).unwrap_or_default();
        let internal =
            n.kind() != "future_import_statement" && internal_path(u, mods, db, cfg, &base, &fq);
        let mut e = if internal { Edit::Stem } else { Edit::Pin };
        if let Some(f) = i.from {
            pin_tree(f, ed, e);
            if internal {
                let id = mods.id(u.path, &qualified(&fq, &name_path(&u.src, i.name)));
                e = match db.entity(&id, 0) {
                    Ref::Owned(id) if db.defs.contains_key(&id) => Edit::Own,
                    Ref::External(_) => Edit::Pin,
                    _ => Edit::Stem,
                };
            }
        }
        pin_tree(i.name, ed, e);
        if let Some(a) = i.alias {
            pin_tree(a, ed, if internal { Edit::Stem } else { Edit::Pin });
        }
    }
}
/// A **mapping may come from outside the export. Renaming even a key that
/// never appears as a keyword or string in this repository would break it.
fn dynamic_dataclass_keys(u: &Unit, db: &Index, keys: &mut BTreeSet<String>) {
    if db.dataclasses.is_empty() {
        return;
    }
    py::visit(u.tree.root_node(), |n| {
        if n.kind() != "dictionary_splat" {
            return;
        }
        let call = match n
            .parent()
            .filter(|a| a.kind() == "argument_list")
            .and_then(|a| a.parent())
            .filter(|c| c.kind() == "call")
        {
            Some(call) => call,
            None => return,
        };
        let ctx = scope(call, u);
        let callee = match call.child_by_field_name("function") {
            Some(f) => db.expr(f, u, &ctx, 0),
            None => return,
        };
        let (target, replace) = match callee {
            Ref::External(p) if p == "dataclasses.replace" => {
                (db.value(db.replace_object(call, u, &ctx, 0), 0), true)
            }
            Ref::Owned(id) if db.defs.get(&id) == Some(&Kind::Type) => (Ref::Owned(id), false),
            _ => return,
        };
        let mut found = false;
        if let Ref::Owned(id) = target {
            // replace preserves the runtime type, which can be a subclass of
            // the annotation. Include each possible class's inherited fields
            // without reaching siblings through a common base.
            let mut todo = vec![(&id, replace)];
            let mut seen = BTreeSet::new();
            while let Some((class, descend)) = todo.pop() {
                if !seen.insert((class, descend)) {
                    continue;
                }
                if let Some(fields) = db.dataclasses.get(class) {
                    keys.extend(fields.iter().cloned());
                    found = true;
                }
                if let Some(parents) = db.parents.get(class) {
                    todo.extend(parents.iter().map(|p| (p, false)));
                }
                if descend {
                    if let Some(children) = db.children.get(class) {
                        todo.extend(children.iter().map(|c| (c, true)));
                    }
                }
            }
        }
        if replace && !found {
            keys.extend(db.dataclasses.values().flatten().cloned());
        }
    });
}

fn strings(
    n: Node,
    u: &Unit,
    mods: &Modules,
    db: &Index,
    cfg: &Config,
    ed: &mut Edits,
    fallback: &mut BTreeSet<String>,
) {
    let body = match py::string_body(n) {
        Some(s) => s,
        None => return,
    };
    let raw = &u.src[body.start..body.end];
    // A mapping can be constructed far from the call that expands it. Exact
    // field-valued strings must agree with the now-pinned runtime keyword ABI.
    if db.dynamic_field_keys.contains(raw) {
        ed.insert(body, Edit::Pin);
        return;
    }
    let exports = enclosing(n, &["assignment"])
        .and_then(|p| p.child_by_field_name("left"))
        .map_or(false, |l| u.text(l) == "__all__");
    let annotation = enclosing(n, &["type"]).is_some();
    let code_name =
        |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if raw.split('.').all(code_name) {
        // Module strings (patch/import_module), quoted type annotations and __all__.
        // Resolve a dotted string from its module before touching same-spelled identifiers.
        let mut parts = raw.split('.');
        let first = parts.next().unwrap_or("");
        if !mods.internal(u.path, first) && py::protected_import(first, cfg) && raw.contains('.') {
            for m in WORD.find_iter(raw) {
                ed.insert(
                    crate::types::Span::new(body.start + m.start(), body.start + m.end()),
                    Edit::Pin,
                );
            }
            return;
        }
        let mut obj = if mods.internal(u.path, first) && raw.contains('.') {
            db.entity(&mods.id(u.path, first), 0)
        } else if annotation || exports {
            db.lookup(&scope(n, u), first, 0).0
        } else {
            Ref::Unknown
        };
        if !matches!(obj, Ref::Unknown) {
            let mut at = body.start;
            for (i, p) in raw.split('.').enumerate() {
                if i > 0 {
                    obj = db.member(obj, p, 0);
                }
                let e = match &obj {
                    Ref::Owned(id) if db.defs.contains_key(id) => Edit::Own,
                    Ref::External(_) => Edit::Pin,
                    _ => Edit::Stem,
                };
                ed.insert(crate::types::Span::new(at, at + p.len()), e);
                at += p.len() + 1;
            }
            return;
        }
    }
    // A literal may be an argument to getattr, a format string, a serialization key or a
    // forward annotation. L2 keeps data/code synchronized; never guess a whole-name alias.
    for p in py::literal_parts(n) {
        for m in WORD.find_iter(&u.src[p.start..p.end]) {
            if db.names.contains_key(m.as_str()) {
                fallback.insert(m.as_str().into());
            }
        }
    }
}
fn uses(
    u: &Unit,
    mods: &Modules,
    db: &Index,
    cfg: &Config,
    pin: &mut BTreeSet<String>,
    fallback: &mut BTreeSet<String>,
) -> Edits {
    let mut ed = Edits::new();
    py::visit(u.tree.root_node(), |n| {
        if n.kind().contains("import_statement") || n.kind() == "import_from_statement" {
            import_edits(n, u, mods, db, cfg, &mut ed);
        }
        if n.kind() == "string" {
            strings(n, u, mods, db, cfg, &mut ed, fallback);
        }
        if n.kind() != "identifier" || ed.contains_key(&span(n)) {
            return;
        }
        let name = u.text(n);
        let ctx = scope(n, u);
        let p = n.parent().unwrap();
        let edit = if py::reserved(name) {
            Edit::Pin
        } else if declaration(n, &u.src).is_some() {
            Edit::Own
        } else if p.kind() == "attribute" && field_is(n, "attribute") {
            let o = p.child_by_field_name("object").unwrap();
            let receiver = db.expr(o, u, &ctx, 0);
            match db.member(receiver, name, 0) {
                Ref::Owned(id) if db.defs.contains_key(&id) => Edit::Own,
                Ref::Owned(_) => Edit::Stem,
                Ref::External(_) => Edit::Pin,
                Ref::Unknown => {
                    pin.insert(name.into());
                    Edit::Pin
                }
            }
        } else if p.kind() == "keyword_argument" && field_is(n, "name") {
            let call = p.parent().and_then(|a| a.parent());
            let callee = call
                .and_then(|c| c.child_by_field_name("function"))
                .map(|f| db.expr(f, u, &ctx, 0))
                .unwrap_or(Ref::Unknown);
            match callee {
                Ref::Owned(ref id)
                    if db.defs.contains_key(&qualified(id, name))
                        || db
                            .defs
                            .contains_key(&qualified(&qualified(id, "__init__"), name)) =>
                {
                    Edit::Own
                }
                Ref::External(ref path)
                    if path == "dataclasses.replace"
                        && call.map_or(false, |c| {
                            matches!(
                                db.member(db.replace_object(c, u, &ctx, 0), name, 0),
                                Ref::Owned(id) if db.defs.get(&id) == Some(&Kind::Field)
                            )
                        }) =>
                {
                    Edit::Own
                }
                Ref::External(_) => {
                    // An external helper may forward **kwargs to the constructor.
                    // Its ABI is not ours: keep the field as well as the keyword.
                    if db.dataclasses.values().any(|fields| fields.contains(name)) {
                        pin.insert(name.into());
                    }
                    Edit::Pin
                }
                _ => {
                    pin.insert(name.into());
                    Edit::Pin
                }
            }
        } else {
            match db.lookup(&ctx, name, 0) {
                (Ref::External(_), _) => Edit::Pin,
                (Ref::Owned(_), true) => Edit::Stem,
                (Ref::Owned(id), false) if db.defs.contains_key(&id) => Edit::Own,
                (Ref::Owned(_), _) => Edit::Stem,
                _ => {
                    if db.names.contains_key(name) {
                        fallback.insert(name.into());
                    }
                    Edit::Stem
                }
            }
        };
        ed.insert(span(n), edit);
    });
    ed
}

fn record_generated_imports(
    u: &Unit,
    mods: &Modules,
    db: &mut Index,
    cfg: &Config,
    contracts: &super::proto::Contracts,
) {
    if contracts.is_empty() {
        return;
    }
    // Generated _pb2 modules often exist only at build time. Supply proven
    // declarations to the same resolver as Python source, scoped to this project.
    py::visit(u.tree.root_node(), |n| {
        for imp in py::imports(n) {
            let base = name_path(&u.src, imp.from.unwrap_or(imp.name));
            let fq = mods.absolute(u.path, &base).unwrap_or_default();
            let child = qualified(&fq, &name_path(&u.src, imp.name));
            for module in [&fq, &child] {
                if py::protected_import(module, cfg) {
                    continue;
                }
                let s = match contracts.python(module) {
                    Some(s) => s,
                    None => continue,
                };
                let key = mods.id(u.path, module);
                let mut parent = module.as_str();
                loop {
                    db.modules.insert(mods.id(u.path, parent));
                    match parent.rsplit_once('.') {
                        Some((p, _)) => parent = p,
                        None => break,
                    }
                }
                let grpc = module.ends_with("_pb2_grpc");
                for d in &s.declarations {
                    let (owner, k, name) = (&d.owner, &d.kind, &d.name);
                    if grpc != matches!(k, SymbolKind::InterfaceDecl | SymbolKind::MethodDecl) {
                        continue;
                    }
                    let add = |db: &mut Index, owner: &str, name: &str, k| {
                        db.add(qualified(owner, name), name, k);
                        db.stem.insert(name.into());
                    };
                    let parent = if owner.is_empty() {
                        key.clone()
                    } else {
                        qualified(&key, owner)
                    };
                    match k {
                        SymbolKind::StructDecl | SymbolKind::EnumDecl => {
                            add(db, &parent, name, Kind::Type)
                        }
                        SymbolKind::FieldDecl => add(db, &parent, name, Kind::Field),
                        SymbolKind::ConstantDecl => {
                            add(db, &parent, name, Kind::Field);
                            let enclosing = owner
                                .rsplit_once('.')
                                .map_or(key.clone(), |(o, _)| qualified(&key, o));
                            add(db, &enclosing, name, Kind::Field);
                        }
                        SymbolKind::InterfaceDecl => {
                            for suffix in ["Servicer", "Stub"] {
                                add(db, &key, &format!("{}{}", name, suffix), Kind::Type);
                            }
                            add(
                                db,
                                &key,
                                &format!("add_{}Servicer_to_server", name),
                                Kind::Function,
                            );
                        }
                        SymbolKind::MethodDecl => {
                            for suffix in ["Servicer", "Stub"] {
                                add(
                                    db,
                                    &qualified(&key, &format!("{}{}", owner, suffix)),
                                    name,
                                    Kind::Function,
                                );
                            }
                        }
                        _ => (),
                    }
                }
            }
        }
    });
}

pub(super) fn plan(
    files: &[(PathBuf, String)],
    cfg: &Config,
    vault: &mut Vault,
    l3: bool,
    contracts: &super::proto::Contracts,
) -> Result<Plans> {
    let mods = Modules::new(files);
    let mut db = Index::default();
    let mut units = Vec::new();
    for (path, source) in files
        .iter()
        .filter(|(p, _)| LanguageKind::from_path(p) == LanguageKind::Python)
    {
        let mut u = parse(
            path,
            l1::mask_for_kind(source, vault, cfg, LanguageKind::Python)?,
            tree_sitter_python::language(),
        )?;
        let mut fq = mods.module(path);
        u.ns = mods.id(path, fq);
        loop {
            db.modules.insert(mods.id(path, fq));
            match fq.rsplit_once('.') {
                Some((parent, _)) => fq = parent,
                None => break,
            }
        }
        record_generated_imports(&u, &mods, &mut db, cfg, contracts);
        inventory(&u, &mods, &mut db, cfg);
        units.push(u);
    }
    for (id, link) in &db.imports {
        if db.defs.contains_key(id) || matches!(link, Link::Conflict) {
            if let Some((_, name)) = id.rsplit_once('.') {
                db.pin.insert(name.into());
            }
        }
    }
    // Packaging entrypoints are an ABI too. Keep the synchronized stem spelling for
    // "package.module:callable" (including nested members); no build backend is loaded.
    static ENTRY: once_cell::sync::Lazy<regex::Regex> = once_cell::sync::Lazy::new(|| {
        regex::Regex::new(
            r"\b[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*\s*:\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)",
        )
        .unwrap()
    });
    for (_, source) in files.iter().filter(|(p, _)| py::manifest::filename(p)) {
        for c in ENTRY.captures_iter(source) {
            db.stem.extend(c[1].split('.').map(str::to_owned));
        }
    }
    for u in &units {
        type_hints(u, &mut db);
    }
    for u in &units {
        inheritance(u, &mut db);
    }
    let mut dynamic_keys = BTreeSet::new();
    for u in &units {
        dynamic_dataclass_keys(u, &db, &mut dynamic_keys);
    }
    db.pin.extend(dynamic_keys.iter().cloned());
    db.dynamic_field_keys = dynamic_keys;
    // External callers can see inherited methods as well as directly defined ones.
    let mut todo: Vec<_> = db.foreign_bases.iter().cloned().collect();
    let mut seen = BTreeSet::new();
    while let Some(class) = todo.pop() {
        if !seen.insert(class.clone()) {
            continue;
        }
        let prefix = format!("{}.", class);
        for (id, kind) in db.defs.range(prefix.clone()..) {
            if !id.starts_with(&prefix) {
                break;
            }
            let name = &id[prefix.len()..];
            if *kind == Kind::Function && !name.contains('.') {
                db.pin.insert(name.into());
            }
        }
        if let Some(parents) = db.parents.get(&class) {
            todo.extend(parents.iter().cloned());
        }
    }
    // pytest fixture injection and callback keyword arguments are spelling-based.
    for (function, params) in &db.callback_params {
        let name = function.rsplit('.').next().unwrap_or("");
        if name != "__init__" && db.pin.contains(name) {
            db.pin.extend(params.iter().cloned());
        }
    }
    let (mut pin, mut fallback) = (BTreeSet::new(), BTreeSet::new());
    let edits: Vec<_> = units
        .iter()
        .map(|u| uses(u, &mods, &db, cfg, &mut pin, &mut fallback))
        .collect();
    db.pin.extend(pin);
    db.stem.extend(fallback);
    let mut aliases: BTreeMap<&str, String> = BTreeMap::new();
    if l3 {
        let forbidden = BTreeSet::new();
        for (name, k) in &db.names {
            let bare = name.trim_start_matches('_');
            if bare.is_empty()
                || !bare.is_ascii()
                || py::reserved(name)
                || is_cosveil_l1_placeholder(bare)
                || is_cosveil_l3_symbol(bare)
                || db.pin.contains(name)
                || db.stem.contains(name)
                || cfg.protected_words.contains(&name.to_ascii_lowercase())
                || stemmer::split_identifier(name)
                    .iter()
                    .any(|s| cfg.stem_glossary.contains_key(&s.normalized))
            {
                continue;
            }
            let alias = if *k == Kind::Local {
                vault.get_or_create_l3_symbol(bare, true, &forbidden)?
            } else {
                vault.definition_name(bare, k.prefix())?
            };
            aliases.insert(
                name,
                format!("{}{}", &name[..name.len() - bare.len()], alias),
            );
        }
    }
    let mut plans = Plans::new();
    for (u, ed) in units.iter().zip(edits) {
        let mut plan = FilePlan::default();
        for (sp, e) in ed {
            let name = &u.src[sp.start..sp.end];
            let value = match e {
                Edit::Pin => name.into(),
                Edit::Own if db.pin.contains(name) => name.into(),
                Edit::Own => aliases
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| stemmer::forward_map_identifier(name, vault, false)),
                Edit::Stem => stemmer::forward_map_identifier(name, vault, false),
            };
            plan.tokens.insert(sp, value);
        }
        plans.insert(u.path.into(), plan);
    }
    Ok(plans)
}
