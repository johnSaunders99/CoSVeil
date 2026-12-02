//! An expression such as `model.ID` is not necessarily a type name. Bind
//! values before adding a graph edge: otherwise a coincidentally named mapper
//! may disclose its entire SQL file. Type-position names never need this veto.
use super::{java_owner, Graph, Key};
use crate::lang::java::{dotted, referenced_types, Header};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use tree_sitter::Node;

#[derive(Clone, Copy)]
enum Access {
    Private,
    Package,
    Inherited,
}

struct Class {
    name: String,
    package: String,
    fields: BTreeMap<String, Access>,
    // Candidate FQCNs in lexical/import resolution order, one list per supertype.
    supers: Vec<Vec<String>>,
}

#[derive(Default)]
pub(super) struct FieldIndex {
    classes: Vec<Class>,
    named: BTreeMap<String, Vec<usize>>,
    expressions: BTreeSet<(Key, String, Vec<usize>)>,
}

fn enclosing(mut n: Node, bodies: &BTreeMap<usize, usize>) -> Vec<usize> {
    let mut result = Vec::new();
    while let Some(parent) = n.parent() {
        if let Some(id) = bodies.get(&parent.id()) {
            result.push(*id);
        }
        n = parent;
    }
    result
}

fn candidates(
    raw: &str,
    owners: &[usize],
    classes: &[Class],
    pkg: &str,
    h: &Header,
) -> Vec<String> {
    let mut names: Vec<_> = owners
        .iter()
        .map(|&i| format!("{}.{}", classes[i].name, raw))
        .collect();
    let first = raw.split('.').next().unwrap();
    for (import, _) in &h.imports {
        if import.rsplit('.').next() == Some(first) {
            names.push(format!("{}{}", import, &raw[first.len()..]));
            return names; // An explicit external import isn't a same-spelled local base.
        }
    }
    names.push(format!("{}.{}", pkg, raw));
    if raw.contains('.') {
        names.push(raw.into());
    }
    for (import, _) in &h.imports {
        if let Some(wildcard) = import.strip_suffix(".*") {
            names.push(format!("{}.{}", wildcard, raw));
        }
    }
    names
}

fn direct_fields(body: Node, source: &str) -> BTreeMap<String, Access> {
    let mut fields = BTreeMap::new();
    let mut c = body.walk();
    let mut items: Vec<_> = body.named_children(&mut c).collect();
    while let Some(n) = items.pop() {
        let mut c = n.walk();
        match n.kind() {
            "enum_body_declarations" => items.extend(n.named_children(&mut c)),
            "enum_constant" => {
                if let Some(k) = n.child_by_field_name("name") {
                    fields.insert(source[k.byte_range()].into(), Access::Inherited);
                }
            }
            "field_declaration" | "constant_declaration" => {
                let mut access = if n.kind() == "constant_declaration" {
                    Access::Inherited
                } else {
                    Access::Package
                };
                if let Some(mods) = n.named_children(&mut c).find(|v| v.kind() == "modifiers") {
                    let mut mc = mods.walk();
                    for m in mods.children(&mut mc) {
                        match m.kind() {
                            "public" | "protected" => access = Access::Inherited,
                            "private" => access = Access::Private,
                            _ => {}
                        }
                    }
                }
                for var in n.children_by_field_name("declarator", &mut c) {
                    if let Some(k) = var.child_by_field_name("name") {
                        fields.insert(source[k.byte_range()].into(), access);
                    }
                }
            }
            _ => {}
        }
    }
    fields
}

impl FieldIndex {
    pub(super) fn record(
        &mut self,
        file: &Key,
        dir: &Path,
        root: Node,
        src: &str,
        h: &Header,
    ) -> BTreeSet<String> {
        let pkg = h
            .package
            .clone()
            .unwrap_or_else(|| format!("<{}>", dir.display()));
        let mut bodies = BTreeMap::new();
        let mut c = root.walk();
        loop {
            let body = c.node();
            if matches!(
                body.kind(),
                "class_body" | "enum_body" | "interface_body" | "annotation_type_body"
            ) {
                let decl = body.parent().unwrap();
                let owners = enclosing(body, &bodies);
                let id = self.classes.len();
                let owner = owners
                    .first()
                    .map_or(pkg.as_str(), |&i| &self.classes[i].name);
                let name = match decl.child_by_field_name("name") {
                    Some(n) => format!("{}.{}", owner, &src[n.byte_range()]),
                    None => format!("{}.#{}", owner, id), // anonymous class, lexical scope only
                };
                let mut bases = Vec::new();
                let mut dc = decl.walk();
                for sup in decl.named_children(&mut dc) {
                    if matches!(
                        sup.kind(),
                        "superclass" | "super_interfaces" | "extends_interfaces"
                    ) {
                        let mut sc = sup.walk();
                        if let Some(t) = sup.named_children(&mut sc).find(|t| !t.is_extra()) {
                            if t.kind() == "type_list" {
                                let mut tc = t.walk();
                                bases.extend(t.named_children(&mut tc).filter(|t| !t.is_extra()));
                            } else {
                                bases.push(t);
                            }
                        };
                    }
                }
                if decl.kind() == "object_creation_expression" {
                    bases.extend(decl.child_by_field_name("type"));
                }
                let supers = bases
                    .into_iter()
                    .map(|t| candidates(&dotted(t, src), &owners, &self.classes, &pkg, h))
                    .collect();
                self.named.entry(name.clone()).or_default().push(id);
                self.classes.push(Class {
                    name,
                    package: pkg.clone(),
                    fields: direct_fields(body, src),
                    supers,
                });
                bodies.insert(body.id(), id);
            }
            if c.goto_first_child() {
                continue;
            }
            while !c.goto_next_sibling() {
                if !c.goto_parent() {
                    return referenced_types(root, src, |n, path| {
                        self.expressions
                            .insert((file.clone(), path, enclosing(n, &bodies)));
                    });
                }
            }
        }
    }

    pub(super) fn add_expression_edges(self, types: &BTreeSet<String>, graph: &mut Graph) {
        let edges: Vec<Vec<usize>> = self
            .classes
            .iter()
            .map(|c| {
                c.supers
                    .iter()
                    .filter_map(|names| names.iter().find_map(|name| self.named.get(name)))
                    .flatten()
                    .copied()
                    .collect()
            })
            .collect();
        for (file, path, owners) in self.expressions {
            if let Some(owner) = java_owner(&path, types) {
                let root = path.split('.').next().unwrap();
                if !owners
                    .into_iter()
                    .any(|start| visible(start, root, &self.classes, &edges))
                {
                    graph.edge(&file, Key::JavaType(owner.into()));
                }
            }
        }
    }
}

fn visible(start: usize, field: &str, classes: &[Class], edges: &[Vec<usize>]) -> bool {
    let package = &classes[start].package;
    let mut todo = vec![(start, true)];
    let mut seen = BTreeSet::new();
    while let Some((id, same_package)) = todo.pop() {
        if !seen.insert((id, same_package)) {
            continue;
        }
        if let Some(access) = classes[id].fields.get(field) {
            if id == start
                || matches!(access, Access::Inherited)
                || (same_package && matches!(access, Access::Package))
            {
                return true;
            }
            continue; // A nearer declaration hides the more distant field.
        }
        todo.extend(
            edges[id]
                .iter()
                .map(|&p| (p, same_package && &classes[p].package == package)),
        );
    }
    false
}
