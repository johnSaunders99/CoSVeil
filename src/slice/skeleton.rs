use crate::types::{CosveilError, LanguageKind, Result};
use std::path::Path;
use tree_sitter::{Node, Parser};

const JAVA_STUB: &str = "{ throw new UnsupportedOperationException(\"cosveil:skeleton\"); }";
const GO_STUB: &str = "{ panic(\"cosveil:skeleton\") }";

fn replacement(node: Node, java: bool) -> Option<(std::ops::Range<usize>, &'static str)> {
    if java {
        match node.kind() {
            "method_declaration"
            | "constructor_declaration"
            | "compact_constructor_declaration" => node
                .child_by_field_name("body")
                .map(|b| (b.byte_range(), JAVA_STUB)),
            "lambda_expression" => {
                let body = node.child_by_field_name("body")?;
                let mut c = node.walk();
                let mut children = node.children(&mut c).skip_while(|n| n.kind() != "->");
                children.next()?;
                // Comments between the arrow and an expression body belong to the
                // implementation too. Preserve only the whitespace before them.
                let start = children.next()?.start_byte();
                Some((start..body.end_byte(), JAVA_STUB))
            }
            // Java forbids an initializer that cannot complete normally. Keep the
            // static/instance declaration but never retain the initializer statements.
            "block"
                if node.parent().map_or(false, |p| {
                    matches!(
                        p.kind(),
                        "static_initializer" | "class_body" | "enum_body_declarations"
                    )
                }) =>
            {
                Some((node.byte_range(), "{}"))
            }
            _ => None,
        }
    } else if node.kind() == "block"
        && node.parent().map_or(false, |p| {
            matches!(
                p.kind(),
                "function_declaration" | "method_declaration" | "func_literal"
            ) && p.child_by_field_name("body") == Some(node)
        })
    {
        // Skip the body's children, not the declaration's: a parameter or
        // result array bound may itself contain a function literal with a body.
        Some((node.byte_range(), GO_STUB))
    } else {
        None
    }
}

/// Python has no closing brace. Comments immediately after the colon or after the last
/// statement can be tree-sitter extras *outside* the block. Consume those too, but not
/// a following module/class-level comment. A one-line suite is legal at any indentation.
fn python_body(body: Node, source: &str) -> Option<(std::ops::Range<usize>, &'static str)> {
    // Visit the body node, not the declaration. Defaults, annotations and
    // decorators may themselves contain lambdas and must be visited first.
    let n = body.parent()?;
    if !matches!(n.kind(), "function_definition" | "lambda")
        || n.child_by_field_name("body") != Some(body)
    {
        return None;
    }
    let mut c = n.walk();
    let colon = n.children(&mut c).find(|p| p.kind() == ":")?;
    if n.kind() == "lambda" {
        return Some((colon.end_byte()..body.end_byte(), " None"));
    }
    let mut end = body.end_byte();
    let line = &source[end..].split(&['\r', '\n'][..]).next().unwrap_or("");
    if line.trim_start().starts_with('#') || line.trim().is_empty() {
        end += line.len();
    }
    let start = source[..n.start_byte()].rfind('\n').map_or(0, |x| x + 1);
    let indent = |s: &str| {
        s.bytes()
            .take_while(|b| matches!(b, b' ' | b'\t'))
            .fold(0, |n, b| if b == b'\t' { (n / 8 + 1) * 8 } else { n + 1 })
    };
    let outer = indent(&source[start..n.start_byte()]);
    let mut at = end;
    for row in source[end..].split_inclusive('\n') {
        let code = row.trim_end_matches(&['\r', '\n'][..]);
        if !code.trim().is_empty() {
            if !code.trim_start().starts_with('#') || indent(code) <= outer {
                break;
            }
            end = at + code.len();
        }
        at += row.len();
    }
    Some((
        colon.end_byte()..end,
        " raise NotImplementedError(\"cosveil:skeleton\")",
    ))
}

/// Parse *mapped* text: L1 and L3 have already changed byte offsets. Copy only
/// intervals outside the disjoint body spans; never fall back to shipping full code.
pub(crate) fn skeletonize(source: &str, kind: LanguageKind, path: &Path) -> Result<String> {
    if kind == LanguageKind::Proto {
        return crate::lang::proto::skeleton(source, path);
    }
    let java = kind == LanguageKind::Java;
    let mut parser = Parser::new();
    parser
        .set_language(if kind == LanguageKind::Python {
            tree_sitter_python::language()
        } else if java {
            tree_sitter_java::language()
        } else {
            tree_sitter_go::language()
        })
        .map_err(|e| CosveilError::Other(e.to_string()))?;
    let invalid = || CosveilError::Parse {
        path: path.to_owned(),
        message: "cannot produce a syntax-valid API skeleton; no export published".into(),
    };
    let tree = parser.parse(source, None).ok_or_else(invalid)?;
    if tree.root_node().has_error() {
        return Err(invalid());
    }
    let mut out = String::new();
    let mut at = 0;
    let mut cursor = tree.walk();
    loop {
        let n = cursor.node();
        let edit = if kind == LanguageKind::Python {
            python_body(n, source)
        } else {
            replacement(n, java)
        };
        if let Some((body, stub)) = edit {
            out.push_str(&source[at..body.start]);
            out.push_str(stub);
            at = body.end;
        } else if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                out.push_str(&source[at..]);
                if parser
                    .parse(&out, None)
                    .map_or(true, |t| t.root_node().has_error())
                {
                    return Err(invalid());
                }
                return Ok(out);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn java_keeps_declarations_but_not_nested_implementations() {
        let source = r#"package example;
import java.util.function.IntSupplier;
interface Port { int read(); default void reset() { /* LOST: { } */ } }
abstract class Box {
    static final String BRACES = "{keep}";
    static { String key = "LOST"; }
    { /* LOST */ int n = 3; }
    Box() { this(4); /* LOST */ }
    Box(int size) { /* LOST */ }
    abstract int compute();
    native int external();
    IntSupplier callback = () -> /* LOST */ 758;
    Runnable body = () -> { String s = "LOST"; };
    Port nested = new Port() { public int read() { return 931; } };
    enum Mode { READY { int count() { return 932; } }; abstract int count(); }
    record Pair(int size) { Pair { if (size < 0) throw new Error("LOST"); } }
}
"#;
        let s = skeletonize(source, LanguageKind::Java, Path::new("Box.java")).unwrap();
        for hidden in ["LOST", "758", "931", "932", "this(4)"] {
            assert!(!s.contains(hidden), "{}", s);
        }
        assert_eq!(s.matches(JAVA_STUB).count(), 8);
        for keep in [
            "import java.util.function.IntSupplier;",
            "interface Port { int read();",
            "static final String BRACES = \"{keep}\";",
            "static {}",
            "\n    {}\n",
            "abstract int compute();",
            "native int external();",
            "record Pair(int size) { Pair { throw",
        ] {
            assert!(s.contains(keep), "{}", s);
        }
    }

    #[test]
    fn go_keeps_imports_types_constants_interfaces_and_stubs_function_literals() {
        let src = "package model\r\nimport f \"fmt\"\r\ntype Count int\r\nconst N = 7\r\n\
                   type Box struct { Name string \x60json:\"name\"\x60 }\r\ntype Reader interface { Read() error }\r\n\
                   func (b Box) Read() error { /* 隐私 } */ return f.Errorf(\"hidden\") }\r\n\
                   var Run = func() int { /* hidden */ return 8 }\r\nfunc Start() { Run() }\r\n";
        let want = src
            .replace("{ /* 隐私 } */ return f.Errorf(\"hidden\") }", GO_STUB)
            .replace("{ /* hidden */ return 8 }", GO_STUB)
            .replace("{ Run() }", GO_STUB);
        assert_eq!(
            skeletonize(src, LanguageKind::Go, Path::new("model.go")).unwrap(),
            want
        );
    }
}
