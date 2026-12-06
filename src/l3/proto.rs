//! A .proto is evidence of ownership even when generated sources are not checked in.
//! Record generator-visible names in the ordinary language catalogs. Use the stem
//! vocabulary for this ABI: a whole-symbol alias cannot generate getFoo()/foo_pb2.
use super::*;
use crate::lang::proto::{FieldShape, Schema};
use crate::types::SymbolKind::*;

pub(super) struct Contracts(Vec<(PathBuf, Schema)>);

pub(super) fn title(s: &str) -> String {
    s.split('_')
        .filter(|v| !v.is_empty())
        .map(|v| {
            let mut b = v.as_bytes().to_vec();
            b[0].make_ascii_uppercase();
            String::from_utf8(b).unwrap()
        })
        .collect()
}
// protoc's Java UpperCamelCase also starts a new word after each digit.
// This is not the Go generator's naming policy.
fn java_title(s: &str) -> String {
    let mut out = String::new();
    let mut upper = true;
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() {
            out.push(char::from(if upper { b.to_ascii_uppercase() } else { b }));
        }
        upper = !b.is_ascii_alphabetic();
    }
    out
}
fn lower_first(s: &str) -> String {
    let mut b = s.as_bytes().to_vec();
    if let Some(c) = b.first_mut() {
        c.make_ascii_lowercase();
    }
    String::from_utf8(b).unwrap()
}
fn java_roots(path: &Path, s: &Schema) -> (String, String) {
    let package = s
        .java_package
        .as_ref()
        .or(s.analysis.package_name.as_ref())
        .cloned()
        .unwrap_or_default();
    let outer = s.java_outer.clone().unwrap_or_else(|| {
        let mut n = java_title(path.file_stem().and_then(|v| v.to_str()).unwrap_or(""));
        if s.declarations.iter().any(|d| d.name == n) {
            n.push_str("OuterClass");
        }
        n
    });
    (package, outer)
}
type JavaTypes = BTreeMap<String, (String, crate::types::SymbolKind)>;
fn field_type<'a>(
    types: &'a JavaTypes,
    package: &str,
    owner: &str,
    ty: &str,
) -> Option<&'a (String, crate::types::SymbolKind)> {
    if let Some(fq) = ty.strip_prefix('.') {
        return types.get(fq);
    }
    let scope = qualified(package, owner);
    let mut prefix = scope.as_str();
    loop {
        if let Some(hit) = types.get(&qualified(prefix, ty)) {
            return Some(hit);
        }
        if prefix.is_empty() {
            return None;
        }
        prefix = prefix.rsplit_once('.').map_or("", |(p, _)| p);
    }
}

// Methods belong to the generated message (or its view / mutable builder), not
// to every Java receiver with the same spelling. Only builder mutations chain.
fn java_field(
    j: &mut Catalog,
    owner: &str,
    field: &str,
    mapped: &str,
    shape: FieldShape,
    ty: &str,
    value: Option<&(String, crate::types::SymbolKind)>,
) {
    use FieldShape::*;
    let builder = qualified(owner, "Builder");
    let view = format!("{}OrBuilder", owner);
    let value_ty = value.map(|(id, _)| id.clone());
    let message = value.map_or(false, |(_, k)| *k == StructDecl);
    // Imported message/enum definitions need not be in the export. The shape
    // still proves generator-owned selectors on this receiver; no return-type guess.
    let unresolved = value.is_none()
        && !matches!(
            ty,
            "double"
                | "float"
                | "int32"
                | "int64"
                | "uint32"
                | "uint64"
                | "sint32"
                | "sint64"
                | "fixed32"
                | "fixed64"
                | "sfixed32"
                | "sfixed64"
                | "bool"
                | "string"
                | "bytes"
                | ""
        );
    let enumeration = value.map_or(false, |(_, k)| *k == EnumDecl) || unresolved;
    let case = if shape == Oneof {
        Some(add_type(j, owner, &format!("{}Case", field)))
    } else {
        None
    };
    let mut method = |prefix: &str, suffix: &str, read: bool, result: Option<String>| {
        let name = format!("{}{}{}", prefix, field, suffix);
        let mapped = format!("{}{}{}", prefix, mapped, suffix);
        j.l2.insert(name.clone());
        for receiver in [owner, view.as_str(), builder.as_str()] {
            if read || receiver == builder {
                j.member(receiver, &name, result.clone());
                j.schema_accessors
                    .insert(qualified(receiver, &name), mapped.clone());
            }
        }
    };
    let mutation = Some(builder.clone());
    method("clear", "", false, mutation.clone());
    if shape == Oneof {
        method("get", "Case", true, case);
        return;
    }
    if shape == Map {
        let map = value_ty.as_deref().map(java::map_of);
        method("get", "", true, map.clone());
        method("get", "Map", true, map.clone());
        method("get", "Count", true, None);
        method("contains", "", true, None);
        for s in ["OrThrow", "OrDefault"] {
            method("get", s, true, value_ty.clone());
        }
        for p in ["put", "putAll", "remove"] {
            method(p, "", false, mutation.clone());
        }
        method("getMutable", "", false, map);
        if message || unresolved {
            method(
                "put",
                "BuilderIfAbsent",
                false,
                value_ty.as_ref().map(|t| qualified(t, "Builder")),
            );
        }
        if enumeration {
            for s in ["Value", "ValueMap", "ValueOrThrow", "ValueOrDefault"] {
                method("get", s, true, None);
            }
            for p in ["put", "putAll"] {
                method(p, "Value", false, mutation.clone());
            }
            method("getMutable", "Value", false, None);
        }
        return;
    }
    method("get", "", true, value_ty.clone());
    method("set", "", false, mutation.clone());
    if shape == Repeated {
        method("get", "Count", true, None);
        method("get", "List", true, value_ty.as_deref().map(java::list_of));
        for p in ["add", "addAll", "remove"] {
            method(p, "", false, mutation.clone());
        }
    } else {
        method("has", "", true, None);
    }
    if ty == "string" {
        method("get", "Bytes", true, None);
        method(
            if shape == Repeated { "add" } else { "set" },
            "Bytes",
            false,
            mutation.clone(),
        );
    }
    if enumeration {
        method("get", "Value", true, None);
        method("set", "Value", false, mutation.clone());
        if shape == Repeated {
            method("get", "ValueList", true, None);
            for p in ["add", "addAll"] {
                method(p, "Value", false, mutation.clone());
            }
        }
    }
    if message || unresolved {
        let child_builder = value_ty.as_ref().map(|t| qualified(t, "Builder"));
        let child_view = value_ty.as_ref().map(|t| format!("{}OrBuilder", t));
        method("get", "OrBuilder", true, child_view.clone());
        method("get", "Builder", false, child_builder.clone());
        if shape == Repeated {
            method(
                "get",
                "OrBuilderList",
                true,
                child_view.as_deref().map(java::list_of),
            );
            method(
                "get",
                "BuilderList",
                false,
                child_builder.as_deref().map(java::list_of),
            );
            method("add", "Builder", false, child_builder);
        } else {
            method("merge", "", false, mutation);
        }
    }
}
impl Contracts {
    pub(super) fn new(
        files: &[(PathBuf, String)],
        cfg: &Config,
        vault: &mut Vault,
    ) -> Result<Self> {
        let mut v = Vec::new();
        for (path, text) in files
            .iter()
            .filter(|(p, _)| LanguageKind::from_path(p) == LanguageKind::Proto)
        {
            let src = l1::mask_for_kind(text, vault, cfg, LanguageKind::Proto)?;
            v.push((path.to_owned(), lang::proto::parse(&src)));
        }
        Ok(Self(v))
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Resolve observed generated imports against the eligible inventory (no filesystem reads).
    pub(super) fn python(&self, module: &str) -> Option<&Schema> {
        let stem = module
            .strip_suffix("_pb2_grpc")
            .or_else(|| module.strip_suffix("_pb2"))?;
        let path = format!("{}.proto", stem.replace('.', "/"));
        let mut hits = self.0.iter().filter(|(p, _)| p.ends_with(&path));
        let first = hits.next()?;
        if hits.next().is_some() {
            None
        } else {
            Some(&first.1)
        }
    }
    pub(super) fn catalog(
        &self,
        j: &mut Catalog,
        g: &mut Catalog,
        vault: &mut Vault,
    ) -> Result<()> {
        let mut types = JavaTypes::new();
        for (path, s) in &self.0 {
            let (jp, outer) = java_roots(path, s);
            let root = if s.java_multiple {
                jp
            } else {
                qualified(&jp, &outer)
            };
            for d in s
                .declarations
                .iter()
                .filter(|d| matches!(d.kind, StructDecl | EnumDecl))
            {
                let n = qualified(&d.owner, &d.name);
                types.insert(
                    qualified(s.analysis.package_name.as_deref().unwrap_or(""), &n),
                    (qualified(&root, &n), d.kind),
                );
            }
        }
        for (path, s) in &self.0 {
            let (package, outer) = java_roots(path, s);
            let jp = package.as_str();
            let jo = qualified(jp, &outer);
            add_type(j, jp, &outer);
            j.packages.insert(jp.into(), jp.into());
            j.l2.extend(jp.split('.').map(str::to_owned));
            let (gp, alias) = s
                .go_package
                .as_deref()
                .map(|v| {
                    v.split_once(';')
                        .unwrap_or_else(|| (v, v.rsplit('/').next().unwrap_or(v)))
                })
                .unwrap_or(("", ""));
            if !gp.is_empty() {
                g.packages.insert(gp.into(), alias.into());
            }
            for d in &s.declarations {
                let (owner, kind, name) = (&d.owner, &d.kind, &d.name);
                let go_owner = owner.replace('.', "_");
                let j_root = if s.java_multiple { jp } else { &jo };
                let jt = if owner.is_empty() {
                    j_root.to_owned()
                } else {
                    qualified(j_root, owner)
                };
                let gt = qualified(gp, &go_owner);
                match kind {
                    StructDecl | EnumDecl => {
                        let ty = add_type(j, &jt, name);
                        if *kind == StructDecl {
                            add_type(j, &jt, &format!("{}OrBuilder", name));
                        }
                        let builder = add_type(j, &ty, "Builder");
                        j.member(&ty, "newBuilder", Some(builder.clone()));
                        j.member(&ty, "toBuilder", Some(builder.clone()));
                        j.member(&builder, "build", Some(ty));
                        if !gp.is_empty() {
                            let n = if owner.is_empty() {
                                name.clone()
                            } else {
                                format!("{}_{}", go_owner, name)
                            };
                            add_type(g, gp, &n);
                        }
                    }
                    InterfaceDecl => {
                        let service = add_type(j, jp, &format!("{}Grpc", name));
                        for suffix in ["ImplBase", "Stub", "BlockingStub", "FutureStub"] {
                            add_type(j, &service, &format!("{}{}", name, suffix));
                        }
                        if !gp.is_empty() {
                            for suffix in ["Client", "Server"] {
                                add_type(g, gp, &format!("{}{}", name, suffix));
                            }
                            add_type(g, gp, &format!("Unimplemented{}Server", name));
                            let client = format!("New{}Client", name);
                            g.member(gp, &client, Some(qualified(gp, &format!("{}Client", name))));
                            g.l2.insert(client);
                            let register = format!("Register{}Server", name);
                            g.member(gp, &register, None);
                            g.l2.insert(register);
                        }
                    }
                    FieldDecl | ConstantDecl => {
                        let fld = title(name);
                        if let Some((shape, ty)) = &d.field {
                            let mapped_name = stemmer::forward_map_identifier(name, vault, false);
                            let java_name = java_title(name);
                            let mapped = java_title(&mapped_name);
                            let value = field_type(
                                &types,
                                s.analysis.package_name.as_deref().unwrap_or(""),
                                owner,
                                ty,
                            );
                            java_field(j, &jt, &java_name, &mapped, *shape, ty, value);
                            if *shape == FieldShape::Oneof {
                                java_case(
                                    j,
                                    vault,
                                    &jt,
                                    name,
                                    format!("{}_NOT_SET", java_name.to_ascii_uppercase()),
                                    format!("{}_NOT_SET", mapped.to_ascii_uppercase()),
                                )?;
                            } else if let Some(oneof) = &d.oneof {
                                java_case(
                                    j,
                                    vault,
                                    &jt,
                                    oneof,
                                    name.to_ascii_uppercase(),
                                    mapped_name.to_ascii_uppercase(),
                                )?;
                            }
                        }
                        if *kind == ConstantDecl && !gp.is_empty() {
                            let generated = format!("{}_{}", go_owner, name);
                            g.l2.insert(generated.clone());
                            g.member(gp, &generated, Some(gt.clone()));
                        }
                        j.member(&jt, name, None);
                        j.l2.insert(name.clone());
                        g.l2.insert(fld.clone());
                        g.member(&gt, &fld, None);
                        g.member(&gt, &format!("Get{}", fld), None);
                    }
                    MethodDecl => {
                        let method = lower_first(name);
                        j.l2.insert(method.clone());
                        g.l2.insert(name.clone());
                        let service = qualified(jp, &format!("{}Grpc", owner));
                        for suffix in ["ImplBase", "Stub", "BlockingStub", "FutureStub"] {
                            let stub = qualified(&service, &format!("{}{}", owner, suffix));
                            j.member(&stub, &method, None);
                            j.schema_methods.insert(qualified(&stub, &method));
                        }
                        for suffix in ["Client", "Server"] {
                            g.member(&qualified(gp, &format!("{}{}", owner, suffix)), name, None);
                        }
                    }
                    _ => (),
                }
            }
        }
        Ok(())
    }
}

fn java_case(
    j: &mut Catalog,
    vault: &mut Vault,
    owner: &str,
    oneof: &str,
    label: String,
    mapped: String,
) -> Result<()> {
    let case = format!("{}Case", java_title(oneof));
    let shadow_case = format!(
        "{}Case",
        java_title(&stemmer::forward_map_identifier(oneof, vault, false))
    );
    let id = qualified(owner, &case);
    j.schema_accessors.insert(id.clone(), shadow_case.clone());
    j.member(&id, &label, Some(id.clone()));
    j.l2.insert(label.clone());
    j.schema_accessors
        .insert(qualified(&id, &label), mapped.clone());
    // protoc uppercases away word boundaries (PayrollChoice -> PAYROLLCHOICE).
    // Retain only exceptions the ordinary stem inverse cannot recover, scoped
    // to their enum so an unrelated Java constant is not silently translated.
    if stemmer::reverse_map_identifier(&mapped, vault, false) != label {
        let entries = vault.java_case_labels.entry(mapped.clone()).or_default();
        if let Some(previous) = entries.insert(shadow_case.clone(), label.clone()) {
            if previous != label {
                return Err(CosveilError::Config(format!(
                    "ambiguous generated Java case label: {}.{}",
                    shadow_case, mapped
                )));
            }
        }
    }
    Ok(())
}
fn add_type(db: &mut Catalog, owner: &str, name: &str) -> String {
    let id = qualified(owner, name);
    db.l2.insert(name.into());
    db.no_locals.insert(name.into());
    db.member(owner, name, Some(id.clone()));
    db.types.insert(id.clone());
    id
}
