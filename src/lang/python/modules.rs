//! Resolve *only* modules in the filtered inventory. An import string is never a filesystem path.
use crate::types::LanguageKind;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Default)]
pub(crate) struct Modules {
    names: BTreeMap<PathBuf, (PathBuf, String, bool)>,
    paths: BTreeMap<(PathBuf, String), Vec<PathBuf>>,
}
impl Modules {
    pub(crate) fn new(files: &[(PathBuf, String)]) -> Self {
        let projects: BTreeSet<_> = files
            .iter()
            .filter(|(p, _)| {
                matches!(
                    p.file_name().and_then(|s| s.to_str()),
                    Some("pyproject.toml" | "setup.py" | "setup.cfg")
                )
            })
            .filter_map(|(p, _)| p.parent())
            .collect();
        let mut m = Self::default();
        for (path, _) in files
            .iter()
            .filter(|(p, _)| LanguageKind::from_path(p) == LanguageKind::Python)
        {
            let dir = path.parent().unwrap_or(Path::new(""));
            let project = dir
                .ancestors()
                .find(|p| projects.contains(p))
                .unwrap_or(Path::new(""));
            let src = project.join("src");
            let root = if dir.starts_with(&src) {
                src.as_path()
            } else {
                project
            };
            let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            let init = stem == "__init__";
            let mut parts: Vec<_> = dir
                .strip_prefix(root)
                .unwrap()
                .iter()
                .filter_map(|s| s.to_str())
                .collect();
            if !init {
                parts.push(stem);
            }
            let fq = parts.join(".");
            m.names
                .insert(path.clone(), (root.to_owned(), fq.clone(), init));
            m.paths
                .entry((root.to_owned(), fq))
                .or_default()
                .push(path.clone());
        }
        m
    }
    pub(crate) fn id(&self, path: &Path, module: &str) -> String {
        format!(
            "{}::{}",
            self.names
                .get(path)
                .map(|s| s.0.to_string_lossy())
                .unwrap_or_default(),
            module
        )
    }
    pub(crate) fn module(&self, path: &Path) -> &str {
        self.names.get(path).map_or("", |s| s.1.as_str())
    }
    pub(crate) fn absolute(&self, path: &Path, import: &str) -> Option<String> {
        if !import.starts_with('.') {
            return Some(import.into());
        }
        let (_, fq, init) = self.names.get(path)?;
        let dots = import.bytes().take_while(|b| *b == b'.').count();
        let mut parts: Vec<_> = fq.split('.').filter(|x| !x.is_empty()).collect();
        if !init {
            parts.pop();
        }
        if dots > parts.len() {
            return None;
        }
        parts.truncate(parts.len() + 1 - dots);
        if !import[dots..].is_empty() {
            parts.push(&import[dots..]);
        }
        Some(parts.join("."))
    }
    pub(crate) fn paths(&self, from: &Path, name: &str) -> &[PathBuf] {
        self.names
            .get(from)
            .and_then(|(root, _, _)| self.paths.get(&(root.clone(), name.to_owned())))
            .map_or(&[], Vec::as_slice)
    }
    pub(crate) fn internal(&self, from: &Path, name: &str) -> bool {
        if let Some((root, _, _)) = self.names.get(from) {
            if self.paths.contains_key(&(root.clone(), name.into())) {
                return true;
            }
            let prefix = format!("{}.", name);
            return self
                .paths
                .range((root.clone(), prefix.clone())..)
                .next()
                .map_or(false, |((r, p), _)| r == root && p.starts_with(&prefix));
        }
        false
    }
}
