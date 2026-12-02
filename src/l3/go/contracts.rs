//! Track where an owned Go value is assigned to an external type. We do not
//! know a third-party interface's method set offline, so keep the methods of
//! that value (including promotions), not every type mentioned in the file.
use super::*;

/// Keep a type with its declaring import namespace when following it across files.
#[derive(Clone, Copy)]
struct Site<'a> {
    n: Node<'a>,
    u: &'a Unit<'a>,
}
impl<'a> Site<'a> {
    fn at(self, n: Node<'a>) -> Self {
        Self { n, ..self }
    }
    fn field(self, key: &str) -> Option<Self> {
        self.n.child_by_field_name(key).map(|n| self.at(n))
    }
    fn child(self) -> Option<Self> {
        children(self.n).next().map(|n| self.at(n))
    }
}

fn children(n: Node) -> impl Iterator<Item = Node> {
    let mut c = n.walk();
    let mut more = c.goto_first_child();
    std::iter::from_fn(move || {
        while more {
            let n = c.node();
            more = c.goto_next_sibling();
            if n.is_named() && !n.is_extra() {
                return Some(n);
            }
        }
        None
    })
}

fn slots(site: Option<Site>) -> Vec<Site> {
    let s = match site {
        Some(s) => s,
        None => return vec![],
    };
    if s.n.kind() != "parameter_list" {
        return vec![s];
    }
    let mut out = Vec::new();
    for param in children(s.n) {
        if let Some(t) = param.child_by_field_name("type") {
            let mut c = param.walk();
            let count = param
                .children_by_field_name("name", &mut c)
                .filter(|n| ident(*n))
                .count()
                .max(1);
            out.extend(std::iter::repeat(s.at(t)).take(count));
        }
    }
    out
}

#[derive(Clone, Copy)]
enum Global<'a> {
    Typed(Site<'a>),
    Inferred(Site<'a>),
}

pub(in crate::l3) struct Index<'a> {
    types: BTreeMap<String, Site<'a>>,
    vars: BTreeMap<String, Global<'a>>,
    funcs: BTreeMap<String, Site<'a>>,
}

impl<'a> Index<'a> {
    pub(in crate::l3) fn new(units: &'a [Unit<'a>], db: &mut Catalog) -> Self {
        let mut index = Self {
            types: BTreeMap::new(),
            vars: BTreeMap::new(),
            funcs: BTreeMap::new(),
        };
        for u in units {
            visit(u.tree.root_node(), |n| {
                let s = Site { n, u };
                match n.kind() {
                    "type_spec" | "type_alias" if package_level(n) => {
                        if let (Some(name), Some(t)) = (u.field(n, "name"), s.field("type")) {
                            index.types.insert(qualified(&u.ns, name), t);
                        }
                    }
                    "var_spec" if package_level(n) => {
                        let mut c = n.walk();
                        let names: Vec<_> = n
                            .children_by_field_name("name", &mut c)
                            .filter(|n| ident(*n))
                            .collect();
                        let values: Vec<_> = s
                            .field("value")
                            .into_iter()
                            .flat_map(|v| children(v.n))
                            .collect();
                        for (i, name) in names.iter().enumerate() {
                            if u.text(*name) == "_" {
                                continue;
                            }
                            let value = s.field("type").map(Global::Typed).or_else(|| {
                                if names.len() == values.len() {
                                    Some(Global::Inferred(s.at(values[i])))
                                } else {
                                    None
                                }
                            });
                            if let Some(v) = value {
                                index.vars.insert(qualified(&u.ns, u.text(*name)), v);
                            }
                        }
                    }
                    "function_declaration" | "method_declaration" | "method_spec" => {
                        let owner = match n.kind() {
                            "function_declaration" => Some(u.ns.clone()),
                            "method_declaration" => receiver(n, u, db),
                            _ => record_owner(n, u),
                        };
                        if let (Some(o), Some(name)) = (owner, u.field(n, "name")) {
                            index.funcs.insert(qualified(&o, name), s);
                        }
                    }
                    _ => {}
                }
            });
        }
        // A newly defined interface keeps the underlying interface's methods;
        // a newly defined concrete type does not inherit its explicit methods.
        for (owner, &def) in &index.types {
            if let Some(base) = index.type_key(def, db) {
                if index.layout(def, db).n.kind() == "interface_type" {
                    db.parents.entry(owner.clone()).or_default().insert(base);
                }
            }
        }
        index
    }

    // The grammar also emits selector_expression for pkg.Type(x) and (*Type)(x).
    fn type_key(&self, s: Site, db: &Catalog) -> Option<String> {
        if s.n.kind() == "selector_expression" {
            let pkg = s.u.imports.get(s.u.field(s.n, "operand")?)?;
            self.types
                .get_key_value(&qualified(pkg, s.u.field(s.n, "field")?))
                .map(|(k, _)| k.clone())
        } else {
            ty(s.n, s.u, db)
        }
    }

    /// Follow named and aliased container types without traversing their members.
    fn layout(&self, mut s: Site<'a>, db: &Catalog) -> Site<'a> {
        let mut seen = BTreeSet::new();
        loop {
            if !seen.insert(s.n.id()) {
                return s;
            }
            let next = match s.n.kind() {
                "pointer_type" | "parenthesized_type" | "parenthesized_expression" => s.child(),
                "generic_type" => s.field("type"),
                _ => self
                    .type_key(s, db)
                    .and_then(|k| self.types.get(&k).copied()),
            };
            match next {
                Some(v) => s = v,
                None => return s,
            }
        }
    }

    fn external(&self, s: Site<'a>, db: &Catalog) -> bool {
        let mut todo = vec![s];
        let mut seen = BTreeSet::new();
        while let Some(next) = todo.pop() {
            let s = self.layout(next, db);
            if !seen.insert(s.n.id()) {
                continue;
            }
            match s.n.kind() {
                "qualified_type" => return true, // all inventoried type names were followed by layout()
                "selector_expression" => {
                    return s
                        .u
                        .field(s.n, "operand")
                        .and_then(|p| s.u.imports.get(p))
                        .map_or(false, |p| !db.packages.contains_key(p))
                }
                "interface_type" => {
                    todo.extend(children(s.n).filter_map(interface_embed).map(|n| s.at(n)))
                }
                _ => {}
            }
        }
        false
    }

    fn fields(&self, s: Site<'a>, db: &Catalog) -> Vec<(&'a str, Site<'a>, bool)> {
        let s = self.layout(s, db);
        let mut fields = Vec::new();
        if s.n.kind() != "struct_type" {
            return fields;
        }
        if let Some(list) = s.child() {
            for f in children(list.n) {
                if let Some(t) = f.child_by_field_name("type") {
                    let mut c = f.walk();
                    let mut named = false;
                    for name in f
                        .children_by_field_name("name", &mut c)
                        .filter(|v| ident(*v))
                    {
                        fields.push((s.u.text(name), s.at(t), false));
                        named = true;
                    }
                    if !named {
                        let base = if t.kind() == "generic_type" {
                            t.child_by_field_name("type").unwrap_or(t)
                        } else {
                            t
                        };
                        fields.push((
                            s.u.field(base, "name").unwrap_or_else(|| s.u.text(base)),
                            s.at(t),
                            true,
                        ));
                    }
                }
            }
        }
        fields
    }

    fn field_type(&self, s: Site<'a>, name: &str, db: &Catalog) -> Option<Site<'a>> {
        let mut todo = std::collections::VecDeque::from([s]);
        let mut seen = BTreeSet::new();
        while let Some(s) = todo.pop_front() {
            if !seen.insert(s.n.id()) {
                continue;
            }
            // The declared field type isn't visible for an external aggregate.
            if self.external(s, db) {
                return Some(s);
            }
            for (field, t, embed) in self.fields(s, db) {
                if field == name {
                    return Some(t);
                }
                if embed {
                    todo.push_back(t)
                }
            }
        }
        None
    }

    fn package<'s>(&self, s: Site<'s>, b: &Bindings) -> Option<&'s str> {
        let name = s.u.text(s.n);
        if s.n.kind() != "identifier" || b.get(name, s.n.start_byte()).is_some() {
            return None;
        }
        s.u.imports.get(name).map(String::as_str)
    }

    fn global_type(&self, key: &str, db: &Catalog, depth: u8) -> Option<Site<'a>> {
        match *self.vars.get(key)? {
            Global::Typed(t) => Some(t),
            // Package declarations do not inherit local bindings in the using file.
            Global::Inferred(e) => self.value_type(e, &Bindings::default(), db, depth + 1),
        }
    }

    fn callable(&self, s: Site<'a>, b: &Bindings<'a>, db: &Catalog) -> Option<Site<'a>> {
        let key = match s.n.kind() {
            "identifier" => {
                if let Some(bound) = b.get(s.u.text(s.n), s.n.start_byte()) {
                    return match bound {
                        Bound::Type(t) => {
                            Some(self.layout(s.at(t), db)).filter(|t| t.n.kind() == "function_type")
                        }
                        Bound::Expr(e) if e.kind() == "func_literal" => Some(s.at(e)),
                        _ => None,
                    };
                }
                qualified(&s.u.ns, s.u.text(s.n))
            }
            "selector_expression" => {
                let obj = s.field("operand")?;
                let name = s.u.field(s.n, "field")?;
                if let Some(pkg) = self.package(obj, b) {
                    qualified(pkg, name)
                } else {
                    let owner = expr(obj.n, s.u, db, b, 0)?;
                    let mut todo = std::collections::VecDeque::from([owner.as_str()]);
                    let mut seen = BTreeSet::new();
                    while let Some(owner) = todo.pop_front() {
                        if !seen.insert(owner) {
                            continue;
                        }
                        if let Some(sig) = self.funcs.get(&qualified(owner, name)) {
                            return Some(*sig);
                        }
                        if let Some(parents) = db.parents.get(owner) {
                            todo.extend(parents.iter().map(String::as_str));
                        }
                    }
                    return None;
                }
            }
            "func_literal" => return Some(s),
            _ => return None,
        };
        self.funcs
            .get(&key)
            .copied()
            .or_else(|| match self.vars.get(&key)? {
                Global::Typed(t) => {
                    Some(self.layout(*t, db)).filter(|t| t.n.kind() == "function_type")
                }
                Global::Inferred(e) if e.n.kind() == "func_literal" => Some(*e),
                _ => None,
            })
    }

    fn conversion(&self, mut s: Site<'a>, b: &Bindings<'a>, db: &Catalog) -> bool {
        while s.n.kind() == "parenthesized_expression" {
            s = match s.child() {
                Some(c) => c,
                None => return false,
            };
        }
        match s.n.kind() {
            "identifier" if b.get(s.u.text(s.n), s.n.start_byte()).is_none() => {
                self.type_key(s, db).is_some()
            }
            "selector_expression" => s
                .field("operand")
                .and_then(|o| self.package(o, b))
                .map_or(false, |p| {
                    !db.packages.contains_key(p) || self.type_key(s, db).is_some()
                }),
            _ => false,
        }
    }

    fn value_type(
        &self,
        s: Site<'a>,
        b: &Bindings<'a>,
        db: &Catalog,
        depth: u8,
    ) -> Option<Site<'a>> {
        if depth > 24 {
            return None;
        }
        let sub = |v| self.value_type(v, b, db, depth + 1);
        match s.n.kind() {
            "identifier" => match b.get(s.u.text(s.n), s.n.start_byte()) {
                Some(Bound::Type(t)) => Some(s.at(t)),
                Some(Bound::Expr(e)) => sub(s.at(e)),
                Some(Bound::Unknown) => None,
                None => self.global_type(&qualified(&s.u.ns, s.u.text(s.n)), db, depth),
            },
            "composite_literal" | "type_assertion_expression" | "type_conversion_expression" => {
                s.field("type")
            }
            "parenthesized_expression" | "literal_element" => sub(s.child()?),
            "unary_expression" => sub(s.field("operand")?),
            "index_expression" => {
                let t = self.layout(sub(s.field("operand")?)?, db);
                t.field("element").or_else(|| t.field("value"))
            }
            "selector_expression" => {
                let obj = s.field("operand")?;
                let name = s.u.field(s.n, "field")?;
                if let Some(pkg) = self.package(obj, b) {
                    return self.global_type(&qualified(pkg, name), db, depth);
                }
                self.field_type(sub(obj)?, name, db)
            }
            "call_expression" => {
                let fun = s.field("function")?;
                if self.conversion(fun, b, db) {
                    return Some(fun);
                }
                if matches!(s.u.text(fun.n), "make" | "new") {
                    return s.field("arguments")?.child();
                }
                let results = slots(self.callable(fun, b, db)?.field("result"));
                if results.len() == 1 {
                    results.first().copied()
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn flow(
        &self,
        expected: Site<'a>,
        value: Site<'a>,
        b: &Bindings<'a>,
        db: &Catalog,
        keep: &mut BTreeSet<String>,
    ) {
        let mut todo = vec![(expected, value)];
        while let Some((dest, mut src)) = todo.pop() {
            if src.n.kind() == "literal_element" {
                src = match src.child() {
                    Some(s) => s,
                    None => continue,
                };
            }
            if src.n.kind() != "literal_value" {
                if self.external(dest, db) {
                    let owner = expr(src.n, src.u, db, b, 0).or_else(|| {
                        self.value_type(src, b, db, 0)
                            .and_then(|t| self.type_key(t, db))
                    });
                    keep.extend(owner);
                }
                continue;
            }
            // Also handle elided inner types, e.g. map[string][]io.WriterTo{"x": {w}}.
            // Literal keys/values and individual struct fields have distinct types.
            let t = self.layout(dest, db);
            let fields = self.fields(t, db);
            for (i, n) in children(src.n).enumerate() {
                let element = src.at(n);
                let (key, val) = if n.kind() == "keyed_element" {
                    let mut parts = children(n);
                    match (parts.next(), parts.next()) {
                        (Some(k), Some(v)) => (Some(src.at(k)), src.at(v)),
                        _ => continue,
                    }
                } else {
                    (None, element)
                };
                let target = match t.n.kind() {
                    "map_type" => {
                        if let (Some(kt), Some(k)) = (t.field("key"), key) {
                            todo.push((kt, k));
                        }
                        t.field("value")
                    }
                    "array_type" | "implicit_length_array_type" | "slice_type" => {
                        t.field("element")
                    }
                    "struct_type" => match key {
                        Some(k) => k
                            .child()
                            .and_then(|k| fields.iter().find(|(name, _, _)| *name == k.u.text(k.n)))
                            .map(|f| f.1),
                        None => fields.get(i).map(|f| f.1),
                    },
                    // The field types of an external concrete struct aren't available offline.
                    _ if self.external(t, db) => Some(t),
                    _ => None,
                };
                if let Some(target) = target {
                    todo.push((target, val));
                }
            }
        }
    }

    fn assign(
        &self,
        dests: Vec<Option<Site<'a>>>,
        list: Site<'a>,
        b: &Bindings<'a>,
        db: &Catalog,
        keep: &mut BTreeSet<String>,
    ) {
        let values: Vec<_> = children(list.n).map(|v| list.at(v)).collect();
        if values.len() == 1 && dests.len() > 1 && values[0].n.kind() == "call_expression" {
            if let Some(func) = values[0]
                .field("function")
                .and_then(|f| self.callable(f, b, db))
            {
                for (dst, src) in dests.into_iter().zip(slots(func.field("result"))) {
                    if dst.map_or(false, |d| self.external(d, db)) {
                        keep.extend(self.type_key(src, db));
                    }
                }
            }
        } else {
            for (dst, src) in dests.into_iter().zip(values) {
                if let Some(d) = dst {
                    self.flow(d, src, b, db, keep)
                }
            }
        }
    }

    pub(super) fn protected_owners(
        &self,
        u: &'a Unit<'a>,
        db: &Catalog,
        b: &Bindings<'a>,
    ) -> Vec<String> {
        let mut keep = BTreeSet::new();
        visit(u.tree.root_node(), |n| {
            let s = Site { n, u };
            match n.kind() {
                "var_spec" => {
                    if let (Some(t), Some(rhs)) = (s.field("type"), s.field("value")) {
                        let mut c = n.walk();
                        let count = n
                            .children_by_field_name("name", &mut c)
                            .filter(|v| ident(*v))
                            .count();
                        self.assign(vec![Some(t); count], rhs, b, db, &mut keep);
                    }
                }
                "return_statement" => {
                    let func = ancestor(n, |p| {
                        matches!(
                            p.kind(),
                            "function_declaration" | "method_declaration" | "func_literal"
                        )
                    });
                    if let (Some(f), Some(values)) = (func, s.child()) {
                        let dests = slots(s.at(f).field("result"))
                            .into_iter()
                            .map(Some)
                            .collect();
                        self.assign(dests, values, b, db, &mut keep);
                    }
                }
                "assignment_statement" | "short_var_declaration" => {
                    if let (Some(lhs), Some(rhs)) = (s.field("left"), s.field("right")) {
                        let short = if n.kind() == "short_var_declaration" {
                            binding_block(n)
                        } else {
                            None
                        };
                        let dests = children(lhs.n)
                            .map(|v| {
                                if u.text(v) == "_"
                                    || short.map_or(false, |scope| {
                                        !b.declared_in(u.text(v), v.start_byte(), scope)
                                    })
                                {
                                    None
                                } else {
                                    self.value_type(s.at(v), b, db, 0)
                                }
                            })
                            .collect();
                        self.assign(dests, rhs, b, db, &mut keep);
                    }
                }
                "type_conversion_expression" => {
                    if let (Some(t), Some(v)) = (s.field("type"), s.field("operand")) {
                        self.flow(t, v, b, db, &mut keep)
                    }
                }
                "call_expression" => {
                    if let (Some(fun), Some(args)) = (s.field("function"), s.field("arguments")) {
                        if let Some(sig) = self.callable(fun, b, db) {
                            let mut params = slots(sig.field("parameters"));
                            if sig
                                .field("parameters")
                                .and_then(|p| children(p.n).last())
                                .map_or(false, |p| p.kind() == "variadic_parameter_declaration")
                            {
                                if let Some(&last) = params.last() {
                                    params.resize(params.len().max(children(args.n).count()), last);
                                }
                            }
                            self.assign(
                                params.into_iter().map(Some).collect(),
                                args,
                                b,
                                db,
                                &mut keep,
                            );
                        } else if children(args.n).count() == 1 && self.conversion(fun, b, db) {
                            // pkg.Name(w) is syntactically ambiguous with an external function.
                            // In either case this value crosses that package's unknown API.
                            self.flow(fun, args.child().unwrap(), b, db, &mut keep);
                        }
                    }
                }
                "composite_literal" => {
                    if let (Some(t), Some(body)) = (s.field("type"), s.field("body")) {
                        self.flow(t, body, b, db, &mut keep)
                    }
                }
                _ => {}
            }
        });
        keep.into_iter().collect()
    }
}
