use super::*;
mod contracts;
pub(super) use contracts::Index as Contracts;

pub(super) fn modules(
    files: &[(PathBuf, String)],
    cfg: &Config,
    vault: &mut Vault,
) -> Result<BTreeMap<PathBuf, String>> {
    let mut modules = BTreeMap::new();
    for (p, raw) in files
        .iter()
        .filter(|(p, _)| LanguageKind::from_path(p) == LanguageKind::GoMod)
    {
        let source = l1::mask_for_kind(raw, vault, cfg, LanguageKind::GoMod)?;
        for name in lang::go::module_names(&source) {
            modules.insert(p.parent().unwrap_or(Path::new("")).to_owned(), name.into());
        }
    }
    Ok(modules)
}

fn package_level(n: Node) -> bool {
    n.parent()
        .and_then(|p| p.parent())
        .map_or(false, |p| p.kind() == "source_file")
}
pub(super) fn inventory(u: &mut Unit, modules: &BTreeMap<PathBuf, String>, db: &mut Catalog) {
    let dir = u.path.parent().unwrap_or(Path::new(""));
    u.ns = dir
        .ancestors()
        .find_map(|d| {
            let module = modules.get(d)?;
            let suffix = dir.strip_prefix(d).ok()?.to_str()?.replace('\\', "/");
            Some(if suffix.is_empty() {
                module.clone()
            } else {
                format!("{}/{}", module, suffix)
            })
        })
        .unwrap_or_else(|| format!("./{}", dir.display()));
    let root = u.tree.root_node();
    let mut c = root.walk();
    if let Some(pkg) = root
        .named_children(&mut c)
        .find(|n| n.kind() == "package_clause")
        .and_then(|n| n.named_child(0))
    {
        let name = u.text(pkg).to_owned();
        if name.ends_with("_test") {
            u.ns.push_str("#test");
        }
        db.packages.insert(u.ns.clone(), name.clone());
        db.l2.insert(name);
    }
    visit(root, |n| {
        if matches!(n.kind(), "type_spec" | "type_alias") {
            if let Some(name) = u.field(n, "name") {
                if package_level(n) {
                    db.types.insert(qualified(&u.ns, name));
                    db.member(&u.ns, name, Some(qualified(&u.ns, name)));
                    db.declare(name, Role::Type);
                    if n.child_by_field_name("type").map_or(false, |t| {
                        matches!(
                            t.kind(),
                            "map_type" | "array_type" | "slice_type" | "implicit_length_array_type"
                        )
                    }) {
                        db.map_keys.insert(qualified(&u.ns, name));
                    }
                } else {
                    db.l2.insert(name.into());
                    db.shadow_types.insert(name.into());
                }
            }
        } else if n.kind() == "parameter_declaration"
            && n.parent()
                .map_or(false, |p| p.kind() == "type_parameter_list")
        {
            let mut c = n.walk();
            for name in n
                .children_by_field_name("name", &mut c)
                .filter(|n| ident(*n))
            {
                db.shadow_types.insert(u.text(name).into());
                db.l2.insert(u.text(name).into());
            }
        }
    });
}
pub(super) fn imports(u: &mut Unit, packages: &BTreeMap<String, String>) {
    let mut imports = BTreeMap::new();
    visit(u.tree.root_node(), |n| {
        if n.kind() == "import_spec" {
            if let Some(raw) = u.field(n, "path") {
                let path = raw.trim_matches(&['"', '`'][..]);
                let alias = u
                    .field(n, "name")
                    .or_else(|| packages.get(path).map(String::as_str))
                    .unwrap_or_else(|| path.rsplit('/').next().unwrap_or(path));
                imports.insert(alias.to_owned(), path.to_owned());
            }
        }
    });
    u.imports = imports;
}
fn ty(n: Node, u: &Unit, db: &Catalog) -> Option<String> {
    match n.kind() {
        "type_identifier" | "identifier" if !db.shadow_types.contains(u.text(n)) => {
            db.types.get(&qualified(&u.ns, u.text(n))).cloned()
        }
        "qualified_type" => db
            .types
            .get(&qualified(
                u.imports.get(u.field(n, "package")?)?,
                u.field(n, "name")?,
            ))
            .cloned(),
        "pointer_type" | "parenthesized_type" => ty(n.named_child(0)?, u, db),
        "generic_type" => ty(n.child_by_field_name("type")?, u, db),
        _ => None,
    }
}
fn record_owner(n: Node, u: &Unit) -> Option<String> {
    let record = ancestor(n, |a| matches!(a.kind(), "struct_type" | "interface_type"))?;
    let decl = record.parent()?;
    if matches!(decl.kind(), "type_spec" | "type_alias") && package_level(decl) {
        return Some(qualified(&u.ns, u.field(decl, "name")?));
    }
    None
}
/// The locked grammar wraps a single interface embedding in constraint_elem.
/// A union or ~term is a type constraint, not a promoted method set.
fn interface_embed(n: Node) -> Option<Node> {
    if n.kind() != "constraint_elem" {
        return None;
    }
    let mut c = n.walk();
    let t = n.named_children(&mut c).find(|t| !t.is_extra())?;
    if matches!(
        t.kind(),
        "type_identifier" | "qualified_type" | "generic_type" | "parenthesized_type"
    ) {
        Some(t)
    } else {
        None
    }
}
fn receiver(n: Node, u: &Unit, db: &Catalog) -> Option<String> {
    let param = n.child_by_field_name("receiver")?.named_child(0)?;
    ty(param.child_by_field_name("type")?, u, db)
}
fn function_contract(name: &str) -> bool {
    matches!(name, "main" | "init")
        || ["Test", "Benchmark", "Example", "Fuzz"]
            .iter()
            .any(|pre| name.starts_with(pre))
}
fn predeclared(name: &str) -> bool {
    matches!(
        name,
        "_" | "nil"
            | "true"
            | "false"
            | "iota"
            | "any"
            | "comparable"
            | "bool"
            | "string"
            | "byte"
            | "rune"
            | "error"
            | "int"
            | "int8"
            | "int16"
            | "int32"
            | "int64"
            | "uint"
            | "uint8"
            | "uint16"
            | "uint32"
            | "uint64"
            | "uintptr"
            | "float32"
            | "float64"
            | "complex64"
            | "complex128"
            | "append"
            | "cap"
            | "clear"
            | "close"
            | "complex"
            | "copy"
            | "delete"
            | "imag"
            | "len"
            | "make"
            | "max"
            | "min"
            | "new"
            | "panic"
            | "print"
            | "println"
            | "real"
            | "recover"
    )
}
pub(super) fn declarations(u: &Unit, db: &mut Catalog, vault: &Vault) {
    let pkg = db.packages.get(&u.ns).cloned().unwrap_or_default();
    let pkg_stems: BTreeSet<_> = stemmer::split_identifier(&pkg)
        .into_iter()
        .map(|s| s.normalized)
        .filter(|s| vault.stems.contains_original(s))
        .collect();
    for alias in u.imports.keys() {
        db.l2.insert(alias.clone());
    }
    visit(u.tree.root_node(), |n| {
        let k = n.kind();
        if let Some(embedded) = interface_embed(n) {
            if let (Some(owner), Some(base)) = (record_owner(n, u), ty(embedded, u, db)) {
                db.parents.entry(owner).or_default().insert(base);
            }
            return;
        }
        let scope = match k {
            "function_declaration" | "type_alias" | "type_spec" | "var_spec" | "const_spec"
                if k == "function_declaration" || package_level(n) =>
            {
                Some(u.ns.clone())
            }
            "method_declaration" => receiver(n, u, db),
            "method_spec" | "field_declaration" => record_owner(n, u),
            _ => return,
        };
        let role = match k {
            "type_alias" | "type_spec" => Role::Type,
            "var_spec" | "const_spec" => Role::Variable,
            "field_declaration" => Role::Field,
            _ => Role::Function,
        };
        let result = n
            .child_by_field_name("result")
            .or_else(|| n.child_by_field_name("type"))
            .and_then(|t| ty(t, u, db));
        if k == "field_declaration" && n.child_by_field_name("name").is_none() {
            // Only an embedded field promotes a method set. A named field of the
            // same type is not a parent; pointer/qualified/generic embeds use ty().
            if let (Some(owner), Some(embedded)) = (&scope, &result) {
                db.parents
                    .entry(owner.clone())
                    .or_default()
                    .insert(embedded.clone());
            }
        }
        let mut c = n.walk();
        for name in n
            .children_by_field_name("name", &mut c)
            .filter(|n| ident(*n))
        {
            let name = u.text(name);
            db.declare(name, role);
            if role != Role::Field {
                db.no_locals.insert(name.into());
            }
            if let Some(ref owner) = scope {
                if role != Role::Type {
                    db.member(owner, name, result.clone());
                }
                if matches!(k, "method_declaration" | "method_spec") {
                    db.methods
                        .entry(owner.clone())
                        .or_default()
                        .insert(name.into());
                }
            } else {
                db.l2.insert(name.into());
            }
            if k == "type_alias" {
                if let Some(ref target) = result {
                    db.parents
                        .entry(qualified(&u.ns, name))
                        .or_default()
                        .insert(target.clone());
                }
            }
            if (k == "function_declaration" && function_contract(name))
                || (matches!(k, "method_declaration" | "method_spec")
                    && lang::go::is_standard_go_interface_method(name))
                || predeclared(name)
            {
                db.keep.insert(name.into());
            }
            // Existing domain/package and tagged wire spellings are an L2 contract.
            // Keep them when they are already veiled; ordinary English definitions
            // do not depend on the stem dictionary for their protection.
            if stemmer::split_identifier(name)
                .iter()
                .any(|s| pkg_stems.contains(&s.normalized))
            {
                db.l2.insert(name.into());
            }
            if let Some(tag) = u.field(n, "tag") {
                if stemmer::forward_map_identifier(name, vault, true) != name
                    || tag.contains(":\",")
                    || tag.contains(":\"\"")
                {
                    db.l2.insert(name.into());
                }
            }
        }
    });
}
// In Go a bare identifier is never an implicit field access. A literal key
// is the exception, and only when its struct ownership has actually been proven.
pub(super) fn field_position(n: Node, u: &Unit, db: &Catalog) -> bool {
    if n.kind() == "field_identifier" {
        return true;
    }
    let outer = n
        .parent()
        .filter(|p| p.kind() == "literal_element")
        .unwrap_or(n);
    let keyed = match outer.parent() {
        Some(k) if k.kind() == "keyed_element" && k.named_child(0) == Some(outer) => k,
        _ => return false,
    };
    keyed
        .parent()
        .and_then(|body| body.parent())
        .filter(|lit| lit.kind() == "composite_literal")
        .and_then(|lit| lit.child_by_field_name("type"))
        .and_then(|t| ty(t, u, db))
        .map_or(false, |id| db.has_member(&id, u.text(n)))
}

fn binding_block(n: Node) -> Option<Node> {
    ancestor(n, |p| {
        matches!(
            p.kind(),
            "block"
                | "if_statement"
                | "for_statement"
                | "expression_case"
                | "type_case"
                | "default_case"
                | "communication_case"
                | "expression_switch_statement"
                | "type_switch_statement"
                | "source_file"
        )
    })
}

fn bindings<'a>(u: &'a Unit) -> Bindings<'a> {
    let mut b = Bindings::default();
    visit(u.tree.root_node(), |n| {
        let k = n.kind();
        if !matches!(
            k,
            "parameter_declaration"
                | "variadic_parameter_declaration"
                | "short_var_declaration"
                | "range_clause"
                | "var_spec"
                | "const_spec"
        ) {
            return;
        }
        let param = k.ends_with("parameter_declaration");
        let scope = if param {
            // A named parameter of a nested function *type* isn't a local
            // variable of the enclosing executable function.
            n.parent()
                .and_then(|p| p.parent())
                .filter(|f| {
                    matches!(
                        f.kind(),
                        "function_declaration" | "method_declaration" | "func_literal"
                    )
                })
                .and_then(|f| f.child_by_field_name("body"))
        } else {
            binding_block(n)
        };
        let scope = match scope {
            Some(s) => s,
            None => return,
        };
        let mut c = n.walk();
        let names: Vec<_> = if let Some(lhs) = n.child_by_field_name("left") {
            let mut c = lhs.walk();
            lhs.named_children(&mut c).collect()
        } else {
            n.children_by_field_name("name", &mut c)
                .filter(|n| ident(*n))
                .collect()
        };
        let rhs = n
            .child_by_field_name("right")
            .or_else(|| n.child_by_field_name("value"));
        for (i, name) in names.iter().enumerate() {
            if !ident(*name) || u.text(*name) == "_" {
                continue;
            }
            if k == "short_var_declaration"
                && b.declared_in(u.text(*name), name.start_byte(), scope)
            {
                // In x, ok := f(), a pre-existing x keeps its declared type.
                continue;
            }
            let value = if k == "range_clause" || k == "variadic_parameter_declaration" {
                Bound::Unknown
            } else if let Some(t) = n.child_by_field_name("type") {
                Bound::Type(t)
            } else {
                rhs.filter(|r| r.named_child_count() == names.len())
                    .and_then(|r| r.named_child(i))
                    .map(Bound::Expr)
                    .unwrap_or(Bound::Unknown)
            };
            let start = if package_level(n) || param {
                scope.start_byte()
            } else {
                n.end_byte()
            };
            b.add(u.text(*name), start, scope, value);
        }
    });
    b
}
fn expr(n: Node, u: &Unit, db: &Catalog, b: &Bindings, depth: u8) -> Option<String> {
    if depth > 24 {
        return None;
    }
    let sub = |v| expr(v, u, db, b, depth + 1);
    match n.kind() {
        "identifier" => {
            let name = u.text(n);
            if let Some(binding) = b.get(name, n.start_byte()) {
                return match binding {
                    Bound::Type(t) => ty(t, u, db),
                    Bound::Expr(e) => sub(e),
                    Bound::Unknown => None,
                };
            }
            if let Some(import) = u.imports.get(name) {
                return db.packages.get(import).map(|_| import.clone());
            }
            db.lookup(&u.ns, name).cloned().flatten()
        }
        "selector_expression" => db
            .lookup(
                &sub(n.child_by_field_name("operand")?)?,
                u.field(n, "field")?,
            )?
            .clone(),
        "call_expression" => {
            let fun = n.child_by_field_name("function")?;
            if u.text(fun) == "new" {
                let arg = n.child_by_field_name("arguments")?.named_child(0)?;
                ty(arg, u, db).or_else(|| sub(arg))
            } else {
                sub(fun)
            }
        }
        "composite_literal" | "type_assertion_expression" | "type_conversion_expression" => {
            ty(n.child_by_field_name("type")?, u, db)
        }
        "unary_expression" if matches!(u.field(n, "operator"), Some("&" | "*")) => {
            sub(n.child_by_field_name("operand")?)
        }
        "parenthesized_expression" => sub(n.named_child(0)?),
        _ => ty(n, u, db),
    }
}
pub(super) fn uses<'a>(u: &'a Unit<'a>, db: &mut Catalog, contracts: &Contracts<'a>) {
    let b = bindings(u);
    db.protect_method_sets(contracts.protected_owners(u, db, &b));
    if u.tree.root_node().has_error() {
        db.l2.extend(words(&u.src).map(str::to_owned));
    }
    visit(u.tree.root_node(), |n| {
        match n.kind() {
            "selector_expression" => {
                if let (Some(obj), Some(name)) =
                    (n.child_by_field_name("operand"), u.field(n, "field"))
                {
                    if !expr(obj, u, db, &b, 0).map_or(false, |id| db.has_member(&id, name)) {
                        db.keep.insert(name.into());
                    }
                }
            }
            "qualified_type" => {
                if ty(n, u, db).is_none() {
                    if let Some(name) = u.field(n, "name") {
                        db.keep.insert(name.into());
                    }
                }
            }
            "keyed_element" => {
                let key = n
                    .named_child(0)
                    .and_then(|v| v.named_child(0))
                    .filter(|v| ident(*v));
                if let Some(key) = key {
                    let name = u.text(key);
                    let typ = n
                        .parent()
                        .and_then(|b| b.parent())
                        .filter(|lit| lit.kind() == "composite_literal")
                        .and_then(|lit| lit.child_by_field_name("type"));
                    if let Some(t) = typ {
                        if matches!(
                            t.kind(),
                            "map_type" | "array_type" | "slice_type" | "implicit_length_array_type"
                        ) {
                            return;
                        }
                        if let Some(id) = ty(t, u, db) {
                            if db.has_member(&id, name) || db.map_keys.contains(&id) {
                                return;
                            }
                        }
                    }
                    // Unknown key may denote an external field rather than a variable.
                    db.keep.insert(name.into());
                }
            }
            "comment" if lang::is_go_compiler_directive(u.text(n)) => {
                db.keep.extend(words(u.text(n)).map(str::to_owned));
            }
            _ if ident(n)
                && u.imports.contains_key(".")
                && !db.packages.contains_key(&u.imports["."]) =>
            {
                if db.names.contains_key(u.text(n)) {
                    db.keep.insert(u.text(n).into());
                }
            }
            _ => {}
        }
    });
}
