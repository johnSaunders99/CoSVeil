//! Private export plan. All graph edges terminate in the already ignore-filtered
//! source inventory: an import or XML attribute is a lookup key, never a disk path.
mod java;
mod skeleton;
pub(crate) use skeleton::skeletonize;

use crate::config::Config;
use crate::init::{is_symlink_or_reparse, WalkedFile};
use crate::lang;
use crate::types::{CosveilError, LanguageKind, Result};
use clap::ValueEnum;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Component, Path, PathBuf};
use tree_sitter::Parser;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DependencyMode {
    Full,
    Skeleton,
    None,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    Full,
    Skeleton,
}
pub(crate) type Plan = BTreeMap<PathBuf, Form>;

pub(crate) struct Targets {
    pub files: BTreeSet<PathBuf>,
    manifests: Vec<PathBuf>,
}

pub(crate) fn forbidden_component(name: &str) -> bool {
    name.eq_ignore_ascii_case(".git")
        || name.eq_ignore_ascii_case(".cosveil")
        || name.contains(':')
        || name.ends_with('.')
        || name.ends_with(' ')
}

/// Validate the user's original spelling before canonicalization could erase a
/// traversal or a link. Intersect with the walk so --only cannot override ignores.
pub(crate) fn targets(root: &Path, paths: &[String], walked: &[WalkedFile]) -> Result<Targets> {
    if is_symlink_or_reparse(root)? {
        return Err(CosveilError::Config(
            "--only refuses a linked repository root".into(),
        ));
    }
    let base = fs::canonicalize(root).map_err(|e| CosveilError::io(root, e))?;
    let mut selected = BTreeSet::new();
    for raw in paths {
        let invalid = |why: &str| CosveilError::Config(format!("--only '{}': {}", raw, why));
        let portable = raw.replace('\\', "/");
        if portable.is_empty() || portable.starts_with('/') || portable.contains(':') {
            return Err(invalid("expected a nonempty repository-relative path"));
        }
        let mut path = root.to_owned();
        for part in Path::new(&portable).components() {
            let name = match part {
                Component::CurDir => continue,
                Component::Normal(n) => n.to_str().unwrap(),
                _ => {
                    return Err(invalid(
                        "absolute paths and parent traversal are not allowed",
                    ))
                }
            };
            if forbidden_component(name) {
                return Err(invalid(
                    "metadata and ambiguous path components are not allowed",
                ));
            }
            path.push(name);
            if is_symlink_or_reparse(&path)? {
                return Err(invalid("symlink or reparse point in target path"));
            }
        }
        let actual = fs::canonicalize(&path).map_err(|e| invalid(&e.to_string()))?;
        let rel = actual
            .strip_prefix(&base)
            .map_err(|_| invalid("target is outside the repository"))?;
        let mut found = false;
        for f in walked.iter().filter(|f| f.rel_path.starts_with(rel)) {
            selected.insert(f.rel_path.clone());
            found = true;
        }
        if !found {
            return Err(invalid(
                "target has no exportable files (empty, ignored or excluded)",
            ));
        }
    }
    let manifests = walked
        .iter()
        .map(|f| &f.rel_path)
        .filter(|p| {
            p.file_name().and_then(|n| n.to_str()) == Some("pom.xml")
                || lang::python::manifest::filename(p)
                || LanguageKind::from_path(p) == LanguageKind::GoMod
        })
        .cloned()
        .collect();
    Ok(Targets {
        files: selected,
        manifests,
    })
}

/// Group nodes make sibling expansion linear, even in a package with thousands of files.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    File(PathBuf),
    JavaPackage(String),
    JavaUnnamed(PathBuf),
    JavaType(String),
    MapperNamespace(String),
    GoSiblings(PathBuf, String),
    GoImport(String),
}
#[derive(Default)]
struct Graph(BTreeMap<Key, Vec<Key>>);
impl Graph {
    fn edge(&mut self, from: &Key, to: Key) {
        self.0.entry(from.clone()).or_default().push(to);
    }
    fn pair(&mut self, a: &Key, b: Key) {
        self.edge(&b, a.clone());
        self.edge(a, b);
    }
}

/// Resolve nested types and static members to their owning top-level source unit.
fn java_owner<'a>(mut name: &'a str, types: &BTreeSet<String>) -> Option<&'a str> {
    loop {
        if types.contains(name) {
            return Some(name);
        }
        name = name.rsplit_once('.')?.0;
    }
}

pub(crate) fn plan(
    targets: Targets,
    mode: DependencyMode,
    files: &[(PathBuf, String)],
    cfg: &Config,
) -> Result<Plan> {
    let mut output: Plan = targets.files.into_iter().map(|p| (p, Form::Full)).collect();
    if mode == DependencyMode::None {
        return Ok(output);
    }
    let mut graph = Graph::default();
    // A protoc include root is supplied by the build, not by the import. Resolve
    // against inventory only; never open a path taken from an untrusted contract.
    let mut proto_suffixes = BTreeMap::<PathBuf, Vec<&PathBuf>>::new();
    for (p, _) in files
        .iter()
        .filter(|(p, _)| LanguageKind::from_path(p) == LanguageKind::Proto)
    {
        for dir in p.parent().unwrap().ancestors() {
            proto_suffixes
                .entry(p.strip_prefix(dir).unwrap().into())
                .or_default()
                .push(p);
        }
    }
    let mut ambiguous = BTreeSet::new();
    let mut poms = BTreeSet::new();
    let mut python_manifests: BTreeMap<&Path, Vec<&PathBuf>> = BTreeMap::new();
    let py = lang::python::modules::Modules::new(files);
    let mut modules = BTreeMap::new();
    // Even an undecodable manifest is a module boundary. Never claim its package
    // files for an enclosing module; ship the manifest whole and let audit gate it.
    for path in &targets.manifests {
        if LanguageKind::from_path(path) == LanguageKind::GoMod {
            modules.insert(path.parent().unwrap(), (path, None));
        } else if lang::python::manifest::filename(path) {
            python_manifests
                .entry(path.parent().unwrap())
                .or_default()
                .push(path);
        } else {
            poms.insert(path.as_path());
        }
    }
    for (path, source) in files {
        if LanguageKind::from_path(path) == LanguageKind::GoMod {
            modules.insert(
                path.parent().unwrap(),
                (path, lang::go::module_names(source).last()),
            );
        }
    }
    let mut java_types = BTreeSet::new();
    let mut java_values = java::FieldIndex::default();
    let mut unnamed_types = BTreeMap::new();
    let mut imports = Vec::new();
    let mut mapper_refs = Vec::new();
    let mut parser = Parser::new();
    parser
        .set_language(tree_sitter_java::language())
        .map_err(|e| CosveilError::Other(e.to_string()))?;
    for (path, source) in files {
        let file = Key::File(path.clone());
        let dir = path.parent().unwrap();
        match LanguageKind::from_path(path) {
            LanguageKind::Proto => {
                for imp in lang::proto::parse(source).analysis.imports {
                    if imp.is_external_protected
                        || imp.raw_path.contains('\\')
                        || imp.raw_path.split('/').any(|c| {
                            c.is_empty() || c == "." || c == ".." || forbidden_component(c)
                        })
                    {
                        continue;
                    }
                    if let Some(paths) = proto_suffixes.get(Path::new(&imp.raw_path)) {
                        let near = dir
                            .ancestors()
                            .map(|d| d.join(&imp.raw_path))
                            .find(|p| paths.contains(&p));
                        if let Some(p) = near.as_ref().or_else(|| {
                            if paths.len() == 1 {
                                Some(paths[0])
                            } else {
                                None
                            }
                        }) {
                            graph.edge(&file, Key::File(p.clone()));
                        } else {
                            ambiguous.insert(path.clone());
                        }
                    }
                }
                continue;
            }
            LanguageKind::Java => {
                let tree = parser
                    .parse(source, None)
                    .ok_or_else(|| CosveilError::Parse {
                        path: path.clone(),
                        message: "cannot read Java dependency header".into(),
                    })?;
                let h = lang::java::header(tree.root_node(), source);
                imports.extend(
                    java_values
                        .record(&file, dir, tree.root_node(), source, &h)
                        .into_iter()
                        .map(|name| (file.clone(), name, false)),
                );
                if let Some(pkg) = h.package {
                    graph.pair(&file, Key::JavaPackage(pkg.clone()));
                    for name in h.types {
                        let fq = format!("{}.{}", pkg, name);
                        java_types.insert(fq.clone());
                        graph.pair(&file, Key::JavaType(fq));
                    }
                } else {
                    // Unnamed packages in unrelated directories must not pull each other in.
                    graph.pair(&file, Key::JavaUnnamed(dir.to_owned()));
                    for name in h.types {
                        unnamed_types
                            .entry(name)
                            .and_modify(|owner| *owner = None)
                            .or_insert_with(|| Some(file.clone()));
                    }
                }
                imports.extend(
                    h.imports
                        .into_iter()
                        .map(|(name, is_static)| (file.clone(), name, is_static)),
                );
            }
            LanguageKind::Xml if !poms.contains(path.as_path()) => {
                let a = lang::analyze_file(source, path, cfg);
                if let Some(m) = a.mybatis {
                    if let Some(span) = m.namespace {
                        graph.edge(
                            &Key::MapperNamespace(source[span.start..span.end].trim().into()),
                            file.clone(),
                        );
                    }
                    for span in m.types {
                        mapper_refs.push((
                            file.clone(),
                            &source[span.start..span.end],
                            Some(span) == m.namespace,
                        ));
                    }
                    for span in m.statement_refs {
                        for reference in source[span.start..span.end].split(',') {
                            if let Some((namespace, _)) = reference.trim().rsplit_once('.') {
                                graph.edge(&file, Key::MapperNamespace(namespace.into()));
                            }
                        }
                    }
                } else {
                    continue;
                }
            }
            LanguageKind::Python => {
                for dir in dir.ancestors() {
                    if let Some(manifests) = python_manifests.get(dir) {
                        for p in manifests {
                            graph.edge(&file, Key::File((*p).clone()));
                        }
                        if manifests.iter().any(|p| {
                            matches!(
                                p.file_name().and_then(|n| n.to_str()),
                                Some("pyproject.toml" | "setup.py" | "setup.cfg")
                            )
                        }) {
                            break;
                        }
                    }
                }
                let mut link = |mut name: &str| {
                    while !name.is_empty() {
                        for dep in py.paths(path, name) {
                            graph.edge(&file, Key::File(dep.clone()));
                        }
                        match name.rsplit_once('.') {
                            Some((parent, _)) => name = parent,
                            None => break,
                        }
                    }
                };
                // Importing a module executes each ancestor package's __init__.py.
                link(py.module(path));
                let tree = lang::python::tree(source).ok_or_else(|| CosveilError::Parse {
                    path: path.clone(),
                    message: "cannot read Python import graph".into(),
                })?;
                lang::python::visit(tree.root_node(), |n| {
                    for i in lang::python::imports(n) {
                        let base = lang::python::name_path(source, i.from.unwrap_or(i.name));
                        if let Some(fq) = py.absolute(path, &base) {
                            // link() only queries this project's filtered inventory:
                            // a local mailbox.py is a dependency; stdlib files never are.
                            link(&fq);
                            if i.from.is_some() {
                                let child =
                                    format!("{}.{}", fq, lang::python::name_path(source, i.name));
                                if py.internal(path, &child) {
                                    link(&child);
                                }
                            }
                        }
                    }
                });
                continue;
            }
            LanguageKind::Go => {
                let a = lang::analyze_file(source, path, cfg);
                let owner = dir.ancestors().find_map(|d| modules.get(d).map(|m| (d, m)));
                if let Some((_, (manifest, _))) = owner {
                    graph.edge(&file, Key::File((*manifest).clone()));
                }
                if let Some(pkg) = a.package_name {
                    graph.pair(&file, Key::GoSiblings(dir.to_owned(), pkg.clone()));
                    if let Some((root, (_, module))) = owner {
                        let external_test =
                            pkg.ends_with("_test") && path.to_string_lossy().ends_with("_test.go");
                        if let Some(module) = module {
                            if !external_test {
                                let sub = dir
                                    .strip_prefix(root)
                                    .unwrap()
                                    .to_string_lossy()
                                    .replace('\\', "/");
                                let name = if sub.is_empty() {
                                    (*module).to_owned()
                                } else {
                                    format!("{}/{}", module, sub)
                                };
                                graph.edge(&Key::GoImport(name), file.clone());
                            }
                        }
                    }
                }
                for i in a.imports {
                    graph.edge(&file, Key::GoImport(i.raw_path));
                }
                continue;
            }
            _ => continue,
        }
        // Java and related mappers carry only ancestor project manifests, not every module's POM.
        for parent in dir.ancestors() {
            let pom = parent.join("pom.xml");
            if poms.contains(pom.as_path()) {
                graph.edge(&file, Key::File(pom));
            }
        }
    }
    java_values.add_expression_edges(&java_types, &mut graph);
    for (file, name, is_static) in imports {
        if let Some(pkg) = name.strip_suffix(".*") {
            if !is_static {
                graph.edge(&file, Key::JavaPackage(pkg.into()));
            }
        }
        if let Some(owner) = java_owner(&name, &java_types) {
            graph.edge(&file, Key::JavaType(owner.into()));
        }
    }
    for (xml, name, owns_mapper) in mapper_refs {
        let name = name.trim();
        if let Some(owner) = java_owner(name, &java_types).or_else(|| {
            name.split_once('$')
                .and_then(|(outer, _)| java_owner(outer, &java_types))
        }) {
            let ty = Key::JavaType(owner.into());
            if owns_mapper {
                graph.edge(&ty, xml.clone());
            }
            graph.edge(&xml, ty);
        } else if let Some(Some(owner)) = unnamed_types.get(name) {
            if owns_mapper {
                graph.edge(owner, xml.clone());
            }
            graph.edge(&xml, owner.clone());
        }
    }
    let mut todo: VecDeque<_> = output.keys().cloned().map(Key::File).collect();
    while let Some(key) = todo.pop_front() {
        if let Some(edges) = graph.0.remove(&key) {
            todo.extend(edges);
        }
        if let Key::File(path) = key {
            if ambiguous.contains(&path) {
                return Err(CosveilError::Config(format!(
                    "ambiguous protobuf import in '{}'; use explicit --only paths with --deps none",
                    path.display()
                )));
            }
            let code = LanguageKind::from_path(&path).is_source_code()
                && !lang::python::manifest::filename(&path);
            output
                .entry(path)
                .or_insert(if code && mode == DependencyMode::Skeleton {
                    Form::Skeleton
                } else {
                    Form::Full
                });
        }
    }
    Ok(output)
}
