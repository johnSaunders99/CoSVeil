//! Read *data* only: setup.py is inspected with tree-sitter, never evaluated.
use super::{string_body, tree, txt, visit};
use std::collections::BTreeSet;
use std::path::Path;
use toml::Value;

#[derive(Default)]
pub(crate) struct Manifest {
    pub projects: BTreeSet<String>,
    pub deps: BTreeSet<String>,
}
pub(crate) fn filename(path: &Path) -> bool {
    let name = path.file_name().and_then(|x| x.to_str()).unwrap_or("");
    matches!(name, "pyproject.toml" | "setup.cfg" | "setup.py")
        || (name.starts_with("requirements") && name.ends_with(".txt"))
}
/// Only syntactic packaging keys are protected. Values (notably distribution names,
/// entrypoint targets and private URLs) remain subject to the normal mapping policies.
pub(crate) fn syntax(path: &Path, source: &str) -> Vec<crate::types::Span> {
    use crate::types::Span;
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if !matches!(name, "pyproject.toml" | "setup.cfg") {
        return Vec::new();
    }
    let fixed = |s: &str| {
        matches!(
            s,
            "project"
                | "tool"
                | "poetry"
                | "build-system"
                | "metadata"
                | "options"
                | "group"
                | "dev-dependencies"
                | "dependencies"
                | "optional-dependencies"
                | "extras_require"
                | "entry_points"
                | "scripts"
                | "gui-scripts"
                | "entry-points"
                | "name"
                | "version"
                | "description"
                | "authors"
                | "maintainers"
                | "readme"
                | "requires-python"
                | "license"
                | "license-files"
                | "keywords"
                | "classifiers"
                | "urls"
                | "dynamic"
                | "build-backend"
                | "backend-path"
                | "requires"
                | "install_requires"
                | "python_requires"
                | "packages"
                | "package_dir"
                | "include-package-data"
                | "include_package_data"
        )
    };
    let mut spans = Vec::new();
    let mut offset = 0;
    for row in source.split_inclusive('\n') {
        let code = row.trim_start();
        let key = if code.starts_with('[') {
            code.find(']').map(|i| &code[1..i])
        } else {
            code.split_once('=').map(|(k, _)| k.trim_end())
        };
        if let Some(key) = key {
            let mut start = offset + row.len() - code.len() + usize::from(code.starts_with('['));
            for part in key.split('.') {
                if fixed(part) {
                    spans.push(Span::new(start, start + part.len()));
                }
                start += part.len() + 1;
            }
        }
        offset += row.len();
    }
    spans
}
fn valid(s: &str) -> bool {
    !s.is_empty()
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.as_bytes()[s.len() - 1].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
impl Manifest {
    fn project(&mut self, s: &str) {
        if valid(s) {
            self.projects.insert(s.into());
        }
    }
    fn dep(&mut self, s: &str) {
        let s = s.trim();
        let end = s
            .find(|c: char| !(c.is_ascii_alphanumeric() || "._-".contains(c)))
            .unwrap_or(s.len());
        let name = &s[..end];
        let rest = s[end..].trim_start();
        if valid(name)
            && (rest.is_empty()
                || rest.starts_with(&['[', '@', '(', '!', '=', '<', '>', '~', ';', '#'][..]))
        {
            self.deps.insert(name.to_ascii_lowercase());
        }
    }
    fn array(&mut self, v: Option<&Value>) {
        if let Some(a) = v.and_then(Value::as_array) {
            for s in a.iter().filter_map(Value::as_str) {
                self.dep(s);
            }
        }
    }
    pub(crate) fn read(path: &Path, src: &str) -> Self {
        let mut m = Self::default();
        let name = path.file_name().and_then(|x| x.to_str()).unwrap_or("");
        if !filename(path) {
            return m;
        }
        match name {
            "pyproject.toml" => {
                if let Ok(doc) = src.parse::<Value>() {
                    if let Some(p) = doc.get("project") {
                        if let Some(s) = p.get("name").and_then(Value::as_str) {
                            m.project(s);
                        }
                        m.array(p.get("dependencies"));
                        if let Some(g) = p.get("optional-dependencies").and_then(Value::as_table) {
                            for a in g.values() {
                                m.array(Some(a));
                            }
                        }
                    }
                    if let Some(p) = doc.get("tool").and_then(|v| v.get("poetry")) {
                        if let Some(s) = p.get("name").and_then(Value::as_str) {
                            m.project(s);
                        }
                        let mut deps = |g: &Value| {
                            if let Some(t) = g.as_table() {
                                for k in t.keys().filter(|k| k.as_str() != "python") {
                                    m.dep(k);
                                }
                            }
                        };
                        for k in ["dependencies", "dev-dependencies"] {
                            if let Some(g) = p.get(k) {
                                deps(g);
                            }
                        }
                        if let Some(g) = p.get("group").and_then(Value::as_table) {
                            for s in g.values() {
                                if let Some(d) = s.get("dependencies") {
                                    deps(d);
                                }
                            }
                        }
                    }
                    m.array(doc.get("build-system").and_then(|x| x.get("requires")));
                }
            }
            "setup.cfg" => {
                let mut section = "";
                let mut deps = false;
                for line in src.lines() {
                    let s = line.trim();
                    if s.is_empty() || s.starts_with(&['#', ';'][..]) {
                        continue;
                    }
                    if s.starts_with('[') {
                        section = s;
                        deps = false;
                        continue;
                    }
                    if line.starts_with(char::is_whitespace) && deps {
                        m.dep(s);
                        continue;
                    }
                    deps = false;
                    if let Some((k, v)) = s.split_once('=') {
                        if section == "[metadata]" && k.trim() == "name" {
                            m.project(v.split('#').next().unwrap_or("").trim());
                        }
                        if (section == "[options]" && k.trim() == "install_requires")
                            || section == "[options.extras_require]"
                        {
                            deps = true;
                            m.dep(v);
                        }
                    }
                }
            }
            "setup.py" => {
                if let Some(t) = tree(src) {
                    visit(t.root_node(), |n| {
                        if n.kind() != "call"
                            || !n.child_by_field_name("function").map_or(false, |f| {
                                matches!(txt(src, f), "setup" | "setuptools.setup")
                            })
                        {
                            return;
                        }
                        if let Some(args) = n.child_by_field_name("arguments") {
                            let mut c = args.walk();
                            for arg in args
                                .named_children(&mut c)
                                .filter(|x| x.kind() == "keyword_argument")
                            {
                                let key = arg
                                    .child_by_field_name("name")
                                    .map(|x| txt(src, x))
                                    .unwrap_or("");
                                if let Some(v) = arg.child_by_field_name("value") {
                                    if key == "name" {
                                        if let Some(b) = string_body(v) {
                                            m.project(&src[b.start..b.end]);
                                        }
                                    }
                                    if key == "install_requires"
                                        && matches!(v.kind(), "list" | "tuple")
                                    {
                                        let mut cur = v.walk();
                                        for x in v.named_children(&mut cur) {
                                            if let Some(b) = string_body(x) {
                                                m.dep(&src[b.start..b.end]);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    });
                }
            }
            _ => {
                for line in src.lines() {
                    m.dep(line);
                }
            }
        }
        m
    }
}
