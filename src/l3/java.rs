use super::*;

fn is_type(n: Node) -> bool {
    matches!(
        n.kind(),
        "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "annotation_type_declaration"
    )
}
fn class_id(n: Node, u: &Unit) -> String {
    let mut names = vec![u.field(n, "name").unwrap_or("")];
    let mut cur = n;
    while let Some(t) = ancestor(cur, is_type) {
        names.push(u.field(t, "name").unwrap_or(""));
        cur = t;
    }
    names
        .into_iter()
        .rev()
        .fold(u.ns.clone(), |owner, name| qualified(&owner, name))
}
fn owner(n: Node, u: &Unit) -> Option<String> {
    ancestor(n, |p| {
        is_type(p)
            || (p.kind() == "class_body"
                && p.parent().map_or(false, |d| {
                    matches!(d.kind(), "object_creation_expression" | "enum_constant")
                }))
    })
    .filter(|p| is_type(*p))
    .map(|t| class_id(t, u))
}
pub(super) fn primary(name: Node, u: &Unit) -> bool {
    name.parent().map_or(false, |n| {
        is_type(n)
            && n.child_by_field_name("name") == Some(name)
            && n.parent() == Some(u.tree.root_node())
    }) && u.path.file_stem().and_then(|s| s.to_str()) == Some(u.text(name))
}
fn dotted(n: Node, u: &Unit) -> String {
    lang::java::dotted(n, &u.src)
}
pub(super) fn inventory(u: &mut Unit, db: &mut Catalog, cfg: &Config) {
    let root = u.tree.root_node();
    let header = lang::java::header(root, &u.src);
    if let Some(pkg) = header.package {
        db.l2.extend(pkg.split('.').map(str::to_owned));
        db.packages.insert(pkg.clone(), pkg.clone());
        u.ns = pkg;
    }
    for (path, is_static) in header.imports {
        if is_static {
            u.static_imports.insert(path);
        } else if let Some(pkg) = path.strip_suffix(".*") {
            u.wildcards.push(pkg.to_owned());
        } else if let Some(name) = path.rsplit('.').next() {
            u.imports.insert(name.to_owned(), path);
        }
    }
    visit(root, |n| {
        if is_type(n) {
            let name = u.field(n, "name").unwrap_or("");
            db.types.insert(class_id(n, u));
            db.declare(name, Role::Type);
            if lang::java::is_protected_java_import(&class_id(n, u), cfg) {
                db.keep.insert(name.into());
                db.protected_packages.insert(u.ns.clone());
                db.external_parents.insert(class_id(n, u));
            }
            if n.parent().map_or(false, |p| p.kind() == "block") {
                db.shadow_types.insert(name.into());
            }
        } else if n.kind() == "type_parameter" {
            let mut c = n.walk();
            for t in n
                .named_children(&mut c)
                .filter(|t| t.kind() == "type_identifier")
            {
                db.shadow_types.insert(u.text(t).into());
                db.l2.insert(u.text(t).into());
            }
        }
    });
}

// Resolve in the enclosing type/package/import namespace, never by a repo-wide
// "unique simple name" guess: an identically named JDK/third-party type can exist.
fn resolve(name: &str, at: Node, u: &Unit, db: &Catalog) -> Option<String> {
    let first = name.split('.').next()?;
    if db.shadow_types.contains(first) {
        return None;
    }
    if let Some(import) = u.imports.get(first) {
        let full = format!("{}{}", import, &name[first.len()..]);
        return db.types.get(&full).cloned();
    }
    let mut cur = at;
    while let Some(t) = ancestor(cur, is_type) {
        let full = qualified(&class_id(t, u), name);
        if db.types.contains(&full) {
            return Some(full);
        }
        cur = t;
    }
    let local = qualified(&u.ns, name);
    if db.types.contains(&local) {
        return Some(local);
    }
    if name.contains('.') && db.types.contains(name) {
        return Some(name.into());
    }
    let mut matches = u
        .wildcards
        .iter()
        .map(|w| qualified(w, name))
        .filter(|w| db.types.contains(w));
    let first = matches.next()?;
    if matches.next().is_none() {
        Some(first)
    } else {
        None
    }
}

// Another indexed package may be imported on demand if it has no competing
// type. Without a classpath we cannot make that promise for an external wildcard.
fn unambiguous_util_wildcard(simple: &str, u: &Unit, db: &Catalog) -> bool {
    u.wildcards.iter().any(|pkg| pkg == "java.util")
        && u.wildcards.iter().all(|pkg| {
            matches!(pkg.as_str(), "java.util" | "java.lang")
                || (db.packages.contains_key(pkg) && !db.types.contains(&qualified(pkg, simple)))
        })
        && !u.static_imports.iter().any(|p| {
            matches!(p.rsplit('.').next(), Some(name) if name == "*" || name == simple)
        })
}

fn ty(n: Node, u: &Unit, db: &Catalog) -> Option<String> {
    match n.kind() {
        "type_identifier" | "identifier" => resolve(u.text(n), n, u, db),
        "scoped_type_identifier" | "scoped_identifier" => resolve(&dotted(n, u), n, u, db),
        "generic_type" | "annotated_type" => {
            let mut c = n.walk();
            let base = n.named_children(&mut c).find(|v| {
                matches!(
                    v.kind(),
                    "type_identifier" | "scoped_type_identifier" | "generic_type"
                )
            })?;
            if let Some(t) = ty(base, u, db) {
                return Some(t); // a project-defined List or Map is not java.util
            }
            if n.kind() != "generic_type" {
                return None;
            }
            let raw = dotted(base, u);
            if db.shadow_types.contains(&raw) {
                return None;
            }
            let name = u.imports.get(&raw).unwrap_or(&raw).as_str();
            let simple = name.strip_prefix("java.util.").unwrap_or(name);
            let (index, make): (usize, fn(&str) -> String) = match simple {
                "List" => (0, list_of),
                "Map" => (1, map_of),
                _ => return None,
            };
            if name == simple && !unambiguous_util_wildcard(simple, u, db) {
                return None;
            }
            let args = n
                .named_children(&mut c)
                .find(|v| v.kind() == "type_arguments")?;
            let mut a = args.walk();
            let mut arg = args
                .named_children(&mut a)
                .filter(|v| v.kind() != "comment")
                .nth(index)?;
            if arg.kind() == "wildcard" {
                let mut w = arg.walk();
                if !arg.children(&mut w).any(|v| v.kind() == "extends") {
                    return None;
                }
                arg = arg.named_children(&mut w).find(|v| {
                    !matches!(v.kind(), "annotation" | "marker_annotation" | "comment")
                })?;
            }
            ty(arg, u, db).map(|s| make(&s))
        }
        _ => None,
    }
}
fn property(name: &str) -> Option<String> {
    let rest = name
        .strip_prefix("get")
        .or_else(|| name.strip_prefix("set"))
        .or_else(|| name.strip_prefix("is"))?;
    if !rest.as_bytes().first()?.is_ascii_uppercase() {
        return None;
    }
    // Introspector.decapitalize("URL") == "URL".
    if rest.as_bytes().get(1).map_or(false, u8::is_ascii_uppercase) {
        Some(rest.into())
    } else {
        Some(format!("{}{}", rest[..1].to_ascii_lowercase(), &rest[1..]))
    }
}
fn modifier(n: Node, u: &Unit, name: &str) -> bool {
    let mut c = n.walk();
    let mods = n.named_children(&mut c).find(|p| p.kind() == "modifiers");
    mods.map_or(false, |m| {
        let mut c = m.walk();
        let found = m.children(&mut c).any(|a| {
            u.text(a) == name
                || a.child_by_field_name("name")
                    .map_or(false, |s| u.text(s).rsplit('.').next() == Some(name))
        });
        found
    })
}
fn annotated(n: Node) -> bool {
    let mut c = n.walk();
    let mods = n.named_children(&mut c).find(|p| p.kind() == "modifiers");
    mods.map_or(false, |m| {
        let mut c = m.walk();
        let found = m
            .named_children(&mut c)
            .any(|a| matches!(a.kind(), "marker_annotation" | "annotation"));
        found
    })
}
fn record_param(n: Node) -> bool {
    n.kind() == "formal_parameter"
        && n.parent()
            .and_then(|p| p.parent())
            .map_or(false, |p| p.kind() == "record_declaration")
}

// A class printing its own name in toString is a display label, not an
// external/reflective veto. Change it together with the declaration and
// constructor. Unclassified string references remain conservative.
pub(super) fn displayed_type<'a>(n: Node, u: &'a Unit) -> Option<&'a str> {
    let method = ancestor(n, |p| p.kind() == "method_declaration")?;
    if u.field(method, "name") != Some("toString") {
        return None;
    }
    u.field(ancestor(method, is_type)?, "name")
}
pub(super) fn declarations(u: &Unit, db: &mut Catalog, cfg: &Config) {
    visit(u.tree.root_node(), |n| {
        if is_type(n) {
            let id = class_id(n, u);
            let mut c = n.walk();
            for sup in n.named_children(&mut c).filter(|s| {
                matches!(
                    s.kind(),
                    "superclass" | "super_interfaces" | "extends_interfaces"
                )
            }) {
                let mut items = Vec::new();
                let mut c = sup.walk();
                for item in sup.named_children(&mut c) {
                    if item.kind() == "type_list" {
                        let mut c = item.walk();
                        items.extend(item.named_children(&mut c));
                    } else {
                        items.push(item);
                    }
                }
                for base in items {
                    if let Some(internal) = ty(base, u, db) {
                        db.parents.entry(id.clone()).or_default().insert(internal);
                    } else {
                        db.external_parents.insert(id.clone());
                    }
                }
            }
        } else if n.kind() == "method_declaration" {
            if let Some(name) = u.field(n, "name") {
                db.declare(name, Role::Function);
                db.no_locals.insert(name.into());
                if let Some(id) = owner(n, u) {
                    if !modifier(n, u, "private") && !modifier(n, u, "static") {
                        db.methods
                            .entry(id.clone())
                            .or_default()
                            .insert(name.into());
                    }
                    let result = n
                        .child_by_field_name("type")
                        .filter(|_| n.child_by_field_name("dimensions").is_none())
                        .and_then(|t| ty(t, u, db));
                    db.member(&id, name, result);
                } else {
                    db.keep.insert(name.into());
                }
                if lang::java::is_standard_java_object_method(name)
                    || (modifier(n, u, "Override")
                        && !owner(n, u).map_or(false, |id| db.overrides_schema_method(&id, name)))
                {
                    db.keep.insert(name.into());
                } else if annotated(n) {
                    // Spring/ORM annotations and lifecycle callbacks are not private contracts.
                    db.l2.insert(name.into());
                }
                if let Some(prop) = property(name) {
                    db.beans
                        .entry(prop.clone())
                        .or_default()
                        .insert(name.into());
                    db.l2.insert(name.into());
                    db.l2.insert(prop);
                }
            }
        } else if n.kind() == "enum_constant"
            || record_param(n)
            || (n.kind() == "variable_declarator"
                && n.parent().map_or(false, |p| {
                    matches!(p.kind(), "field_declaration" | "constant_declaration")
                }))
        {
            if let (Some(name), Some(id)) = (u.field(n, "name"), owner(n, u)) {
                db.declare(name, Role::Field);
                if lang::java::is_protected_java_import(&id, cfg) {
                    db.keep.insert(name.into());
                }
                let typ = n
                    .child_by_field_name("type")
                    .or_else(|| n.parent()?.child_by_field_name("type"))
                    .filter(|_| n.child_by_field_name("dimensions").is_none())
                    .and_then(|t| ty(t, u, db));
                db.member(&id, name, typ);
                if record_param(n) {
                    db.no_locals.insert(name.into());
                }
            }
        } else if matches!(n.kind(), "string_literal" | "text_block") {
            // Reflection, @Param, serialization annotations, embedded OGNL.
            let display = displayed_type(n, u);
            db.literals.extend(
                words(u.text(n))
                    .filter(|w| Some(*w) != display)
                    .map(str::to_owned),
            );
        } else if matches!(
            n.kind(),
            "element_value_pair" | "annotation_type_element_declaration"
        ) {
            if let Some(key) = u.field(n, "key").or_else(|| u.field(n, "name")) {
                db.keep.insert(key.into());
            }
        }
    });
}

pub(super) fn inherit_contracts(db: &mut Catalog) {
    loop {
        let old = db.external_parents.len();
        for (class, parents) in &db.parents {
            if parents.iter().any(|p| db.external_parents.contains(p)) {
                db.external_parents.insert(class.clone());
            }
        }
        if old == db.external_parents.len() {
            break;
        }
    }
    // A subclass can implement an external interface entirely through a method
    // inherited from an otherwise internal superclass. Walk back to suppliers,
    // without marking their unrelated descendants as externally constrained.
    db.protect_method_sets(db.external_parents.iter().cloned().collect());
}

fn bindings<'a>(u: &'a Unit) -> Bindings<'a> {
    let mut b = Bindings::default();
    visit(u.tree.root_node(), |n| {
        if n.kind() == "lambda_expression" {
            if let Some(args) = n.child_by_field_name("parameters") {
                if args.kind() == "identifier" {
                    b.add(u.text(args), n.start_byte(), n, Bound::Unknown);
                } else if args.kind() == "inferred_parameters" {
                    let mut c = args.walk();
                    for arg in args.named_children(&mut c).filter(|v| ident(*v)) {
                        b.add(u.text(arg), n.start_byte(), n, Bound::Unknown);
                    }
                }
            }
        }
        if n.kind() == "spread_parameter" {
            let mut c = n.walk();
            let name = n
                .named_children(&mut c)
                .find(|v| v.kind() == "variable_declarator")
                .and_then(|v| v.child_by_field_name("name"));
            if let Some(name) = name {
                if let Some(scope) = ancestor(n, |p| {
                    matches!(
                        p.kind(),
                        "method_declaration" | "constructor_declaration" | "lambda_expression"
                    )
                }) {
                    b.add(u.text(name), name.start_byte(), scope, Bound::Unknown);
                }
            }
        }
        let p = n.parent().map(|p| p.kind());
        let local = n.kind() == "variable_declarator" && p == Some("local_variable_declaration");
        if !(local
            || matches!(
                n.kind(),
                "formal_parameter"
                    | "spread_parameter"
                    | "catch_formal_parameter"
                    | "enhanced_for_statement"
                    | "resource"
            ))
        {
            return;
        }
        let decl = if local { n.parent().unwrap() } else { n };
        if let Some(name) = n.child_by_field_name("name") {
            let scope = if n.kind() == "enhanced_for_statement" {
                Some(n)
            } else {
                ancestor(n, |p| {
                    matches!(
                        p.kind(),
                        "block"
                            | "constructor_body"
                            | "method_declaration"
                            | "constructor_declaration"
                            | "lambda_expression"
                            | "for_statement"
                            | "catch_clause"
                            | "try_with_resources_statement"
                            | "record_declaration"
                    )
                })
            };
            if let Some(scope) = scope {
                let t = decl
                    .child_by_field_name("type")
                    .filter(|_| n.child_by_field_name("dimensions").is_none());
                let value = if t.map_or(false, |t| u.text(t) == "var") {
                    n.child_by_field_name("value").map(Bound::Expr)
                } else {
                    t.map(Bound::Type)
                };
                b.add(
                    u.text(name),
                    name.start_byte(),
                    scope,
                    value.unwrap_or(Bound::Unknown),
                );
            }
        }
    });
    b
}

fn accessible(n: Node, name: &str, u: &Unit, db: &Catalog) -> bool {
    let mut cur = n;
    while let Some(cls) = ancestor(cur, is_type) {
        if db.has_member(&class_id(cls, u), name) {
            return true;
        }
        cur = cls;
    }
    u.static_imports.iter().any(|p| {
        p.rsplit_once('.').map_or(false, |(o, m)| {
            (m == name || m == "*") && db.has_member(o, name)
        })
    })
}

// Internal type descriptors, not owned classes. java.util.List/Map methods
// keep their external spellings even if the project declares a method called get.
pub(super) fn list_of(item: &str) -> String {
    format!("list:{}", item)
}
pub(super) fn map_of(value: &str) -> String {
    format!("map:{}", value)
}

fn expr(n: Node, u: &Unit, db: &Catalog, b: &Bindings, depth: u8) -> Option<String> {
    if depth > 24 {
        return None;
    }
    let sub = |c| expr(c, u, db, b, depth + 1);
    match n.kind() {
        "this" => owner(n, u),
        "identifier" => {
            let name = u.text(n);
            if let Some(binding) = b.get(name, n.start_byte()) {
                return match binding {
                    Bound::Type(t) => ty(t, u, db),
                    Bound::Expr(e) => {
                        let t = sub(e)?;
                        if e.parent().map_or(false, |p| {
                            p.kind() == "enhanced_for_statement"
                                && p.child_by_field_name("value") == Some(e)
                        }) {
                            t.strip_prefix("list:").map(str::to_owned)
                        } else {
                            Some(t)
                        }
                    }
                    Bound::Unknown => None,
                };
            }
            if let Some(field) = owner(n, u).and_then(|id| db.lookup(&id, name)) {
                return field.clone();
            }
            resolve(name, n, u, db)
        }
        "object_creation_expression" | "cast_expression" => {
            ty(n.child_by_field_name("type")?, u, db)
        }
        "parenthesized_expression" => sub(n.named_child(0)?),
        "method_invocation" | "field_access" => {
            let recv = match n.child_by_field_name("object") {
                Some(obj) => sub(obj),
                None => owner(n, u),
            };
            let name = u.field(n, "name").or_else(|| u.field(n, "field"))?;
            if let Some(id) = recv {
                if n.kind() == "method_invocation" {
                    if let Some(t) =
                        id.strip_prefix("list:")
                            .filter(|_| name == "get")
                            .or_else(|| {
                                id.strip_prefix("map:")
                                    .filter(|_| matches!(name, "get" | "getOrDefault"))
                            })
                    {
                        return Some(t.into());
                    }
                }
                if let Some(result) = db.lookup(&id, name) {
                    return result.clone();
                }
            }
            if n.kind() == "field_access" {
                resolve(u.text(n), n, u, db)
            } else {
                None
            }
        }
        _ => ty(n, u, db),
    }
}
pub(super) fn uses(
    u: &Unit,
    db: &mut Catalog,
    cfg: &Config,
    vault: &Vault,
) -> BTreeMap<Span, String> {
    let mut schema_uses = BTreeMap::new();
    let b = bindings(u);
    for name in b.0.keys() {
        // Preserve the existing distinction between a stem-mapped member and a
        // cvSym local with the same spelling in another scope.
        if db.names.get(name) == Some(&Role::Field)
            && stemmer::forward_map_identifier(name, vault, false) != *name
        {
            db.l2.insert(name.clone());
        }
    }
    visit(u.tree.root_node(), |n| {
        match n.kind() {
            "switch_label" => {
                if let Some(en) = ancestor(n, |p| p.kind() == "switch_expression")
                    .and_then(|s| s.child_by_field_name("condition"))
                    .and_then(|e| expr(e, u, db, &b, 0))
                {
                    let mut c = n.walk();
                    for label in n
                        .named_children(&mut c)
                        .filter(|l| l.kind() == "identifier")
                    {
                        if let Some(mapped) =
                            db.schema_accessors.get(&qualified(&en, u.text(label)))
                        {
                            schema_uses.insert(span(label), mapped.clone());
                        }
                    }
                }
            }
            "marker_annotation" | "annotation" => {
                if let Some(path) = n.child_by_field_name("name") {
                    let name = dotted(path, u);
                    if resolve(&name, path, u, db).is_none() {
                        // Annotation uses are identifiers, not type_identifier nodes.
                        // This covers implicit java.lang names without a JDK version list.
                        if let Some(simple) = name.rsplit('.').next() {
                            db.keep.insert(simple.into());
                        }
                    }
                }
            }
            "method_declaration"
                if owner(n, u).map_or(true, |id| db.external_parents.contains(&id)) =>
            {
                if let Some(name) = u.field(n, "name") {
                    db.keep.insert(name.into());
                }
            }
            "formal_parameter"
                if record_param(n)
                    && owner(n, u).map_or(false, |id| db.external_parents.contains(&id)) =>
            {
                if let Some(name) = u.field(n, "name") {
                    db.keep.insert(name.into());
                }
            }
            "method_invocation" | "field_access" | "method_reference" => {
                let (recv, member) = if n.kind() == "method_reference" {
                    let recv = n.named_child(0);
                    (
                        recv,
                        n.named_child_count()
                            .checked_sub(1)
                            .and_then(|i| n.named_child(i))
                            .filter(|m| Some(*m) != recv && m.kind() == "identifier"),
                    )
                } else {
                    (
                        n.child_by_field_name("object"),
                        n.child_by_field_name("name")
                            .or_else(|| n.child_by_field_name("field")),
                    )
                };
                if let (Some(obj), Some(name)) = (recv, member) {
                    let position = span(name);
                    let name = u.text(name);
                    let nested_type =
                        n.kind() == "field_access" && resolve(u.text(n), n, u, db).is_some();
                    let receiver = expr(obj, u, db, &b, 0);
                    if let Some(mapped) = receiver
                        .as_ref()
                        .and_then(|id| db.schema_accessors.get(&qualified(id, name)))
                    {
                        schema_uses.insert(position, mapped.clone());
                    }
                    if receiver.is_none()
                        && obj.kind() == "identifier"
                        && db.names.get(u.text(obj)) == Some(&Role::Type)
                    {
                        // A static receiver such as java.lang.System can be parsed as
                        // an expression identifier, not a type_identifier.
                        db.keep.insert(u.text(obj).into());
                    }
                    if !nested_type && !receiver.map_or(false, |id| db.has_member(&id, name)) {
                        db.keep.insert(name.into());
                    }
                } else if let Some(name) = member {
                    let name = u.text(name);
                    if !accessible(n, name, u, db) {
                        db.keep.insert(name.into());
                    }
                }
            }
            "identifier" if db.names.get(u.text(n)) == Some(&Role::Field) => {
                // A bare name may refer to a field inherited from an external class
                // (or a static wildcard import), rather than our same-spelled field.
                let name = u.text(n);
                if b.get(name, n.start_byte()).is_none()
                    && owner(n, u).map_or(false, |o| {
                        db.external_parents.contains(&o) || !u.static_imports.is_empty()
                    })
                    && !accessible(n, name, u, db)
                    && !n.parent().map_or(false, |p| {
                        p.kind() == "field_access" && p.child_by_field_name("field") == Some(n)
                    })
                {
                    db.keep.insert(name.into());
                }
            }
            "import_declaration" => {
                let path = dotted(n, u);
                let mut cursor = n.walk();
                let star = n
                    .named_children(&mut cursor)
                    .any(|c| c.kind() == "asterisk");
                let internal = db.types.contains(&path)
                    || db.members.contains_key(&path)
                    || (star
                        && db
                            .types
                            .iter()
                            .any(|t| t.starts_with(&format!("{}.", path))));
                if !internal || lang::java::is_protected_java_import(&path, cfg) {
                    if !star {
                        if let Some(name) = path.rsplit('.').next() {
                            db.keep.insert(name.into());
                        }
                    }
                }
            }
            "scoped_type_identifier" => {
                if ty(n, u, db).is_none() {
                    if let Some(last) = n.named_child(n.named_child_count().saturating_sub(1)) {
                        if last.kind() == "type_identifier" {
                            db.keep.insert(u.text(last).into());
                        }
                    }
                }
            }
            "type_identifier"
                if n.parent()
                    .map_or(true, |p| p.kind() != "scoped_type_identifier") =>
            {
                match ty(n, u, db) {
                    Some(id) => {
                        if let Some(mapped) = db.schema_accessors.get(&id) {
                            schema_uses.insert(span(n), mapped.clone());
                        }
                    }
                    None => {
                        db.keep.insert(u.text(n).into());
                    }
                }
            }
            _ => {}
        }
        if n.kind() == "identifier"
            && !u.static_imports.is_empty()
            && u.text(n)
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            && n.parent().map_or(false, |p| {
                !matches!(p.kind(), "scoped_identifier" | "switch_label")
                    && p.child_by_field_name("name") != Some(n)
                    && p.child_by_field_name("field") != Some(n)
            })
            && b.get(u.text(n), n.start_byte()).is_none()
            && !owner(n, u).map_or(false, |id| db.has_member(&id, u.text(n)))
        {
            for import in &u.static_imports {
                if let Some((owner, member)) = import.rsplit_once('.') {
                    if member == "*" || member == u.text(n) {
                        if let Some(mapped) = db.schema_accessors.get(&qualified(owner, u.text(n)))
                        {
                            schema_uses.insert(span(n), mapped.clone());
                        }
                    }
                }
            }
        }
    });
    if u.tree.root_node().has_error() {
        db.l2.extend(words(&u.src).map(str::to_owned));
    }
    schema_uses
}

fn mapped_package(pkg: &str, db: &Catalog, cfg: &Config, vault: &Vault) -> String {
    if db.protected_packages.contains(pkg) || lang::java::is_protected_java_import(pkg, cfg) {
        return pkg.into();
    }
    pkg.split('.')
        .map(|s| stemmer::forward_map_identifier(s, vault, false))
        .collect::<Vec<_>>()
        .join(".")
}

// A package component is not a field or a method, even if the same spelling
// was vetoed by an external receiver. Resolve these paths *after* normal uses.
pub(super) fn qualifiers(u: &Unit, db: &Catalog, p: &mut FilePlan, cfg: &Config, vault: &Vault) {
    p.java_package = Some(mapped_package(&u.ns, db, cfg, vault));
    visit(u.tree.root_node(), |n| {
        let decl = matches!(n.kind(), "import_declaration" | "package_declaration");
        if !decl && !matches!(n.kind(), "scoped_type_identifier" | "field_access") {
            return;
        }
        // Walk only the outermost qualifier, not every suffix of a long chain.
        if !decl && n.parent().map_or(false, |parent| parent.kind() == n.kind()) {
            return;
        }
        let mut names = Vec::new();
        if n.kind() == "package_declaration" {
            let mut c = n.walk();
            for path in n
                .named_children(&mut c)
                .filter(|v| matches!(v.kind(), "scoped_identifier" | "identifier"))
            {
                visit(path, |v| {
                    if ident(v) {
                        names.push(v);
                    }
                });
            }
        } else {
            // An expression such as make().field is not a dotted package path.
            if !decl
                && !u.text(n).bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'.' | b'_' | b'$')
                        || b.is_ascii_whitespace()
                })
            {
                return;
            }
            visit(n, |v| {
                if ident(v) {
                    names.push(v);
                }
            });
        }
        let mut path = String::new();
        let mut pkg = None;
        let mut owned_type = false;
        for (i, v) in names.iter().enumerate() {
            path = qualified(&path, u.text(*v));
            // A generated nested type or its static label must have precisely
            // the spelling derived from the schema, not a fresh stem pass on
            // protoc's flattened or digit-capitalized Java identifier.
            if n.kind() == "import_declaration" || n.kind() == "scoped_type_identifier" {
                let id = if decl { None } else { resolve(&path, n, u, db) };
                if let Some(mapped) = db.schema_accessors.get(id.as_ref().unwrap_or(&path)) {
                    p.tokens.insert(span(*v), mapped.clone());
                }
            }
            if db.packages.contains_key(&path) {
                pkg = Some((i + 1, path.clone()));
            }
            if db.types.contains(&path) {
                owned_type = true;
            }
        }
        let external = (n.kind() == "import_declaration"
            && (lang::java::is_protected_java_import(&path, cfg)
                || (!owned_type && pkg.is_none())))
            || (n.kind() == "scoped_type_identifier"
                && !owned_type
                && pkg.is_none()
                && ty(n, u, db).is_none());
        if external {
            for v in names {
                p.tokens.insert(span(v), u.text(v).into());
            }
        } else if let Some((count, pkg)) = pkg {
            if decl || owned_type {
                let mapped = mapped_package(&pkg, db, cfg, vault);
                for (v, part) in names.into_iter().take(count).zip(mapped.split('.')) {
                    p.tokens.insert(span(v), part.into());
                }
            }
        }
    });
}

pub(super) fn xml_type(
    value: &str,
    base: usize,
    db: &Catalog,
    map: &BTreeMap<String, String>,
    p: &mut FilePlan,
    cfg: &Config,
    vault: &Vault,
) {
    // Qualified names must match the actual type, not an unrelated external DTO
    // with the same simple name. Java nested/binary type names use '.' or '$'.
    let value_path = value.replace('$', ".");
    if value.contains('.') && !db.types.contains(&value_path) {
        return;
    }
    let mut namespace = value_path.as_str();
    while !namespace.is_empty() && !db.packages.contains_key(namespace) {
        namespace = namespace.rsplit_once('.').map_or("", |(head, _)| head);
    }
    let pkg = mapped_package(namespace, db, cfg, vault);
    let mut pkg_parts = pkg.split('.').filter(|s| !s.is_empty());
    let mut prefix = String::new();
    let mut off = 0;
    for part in value.split(&['.', '$'][..]) {
        prefix = qualified(&prefix, part);
        if let Some(mapped) = pkg_parts.next() {
            p.tokens.insert(
                Span::new(base + off, base + off + part.len()),
                mapped.into(),
            );
        } else if (db.types.contains(&prefix) || !value.contains('.'))
            && db.names.get(part) == Some(&Role::Type)
        {
            let replacement = if db.keep.contains(part) {
                Some(part)
            } else {
                map.get(part).map(String::as_str)
            };
            if let Some(fake) = replacement {
                p.tokens
                    .insert(Span::new(base + off, base + off + part.len()), fake.into());
            }
        }
        off += part.len() + 1;
    }
}
