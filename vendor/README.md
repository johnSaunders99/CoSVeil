# Python grammar provenance

`tree-sitter-python-0.20.4/` is the published MIT-licensed [tree-sitter-python 0.20.4 crate](https://crates.io/crates/tree-sitter-python/0.20.4). Its registry SHA-256 is `e6c93b1b1fbd0d399db3445f51fd3058e43d0b4dcff62ddbdb46e66550978aa5`. The [upstream revision](https://github.com/tree-sitter/tree-sitter-python/tree/c01fb4e38587e959b9058b8cd34b9e6a3068c827) supplies the included MIT license, omitted from the published tarball.

**Runtime pin:** in the normalized `Cargo.toml`, the runtime requirement is `=0.20.9` rather than `~0.20.10`. Cargo cannot resolve the upstream requirement alongside CoSVeil's exact 0.20.9 pin. Runtime 0.20.10 also declares Rust 1.65; CoSVeil supports Rust 1.64.

**Two warning-only C edits:** in lexer state 26 of `src/parser.c`, parentheses make the existing `&&` precedence explicit. In `src/scanner.c`, the nonnegative serialization-loop index has the same unsigned type as the indentation vector length. Neither change alters the ABI-14 grammar, parse tables, or serialization format. All other crate sources, including the build script and queries, are unchanged. The root manifest's local patch requires neither registry edits nor runtime downloads.

When updating, verify the published crate digest against the registry, review the runtime's declared MSRV and ABI, and rerun the Python syntax and compiler/runtime integration tests. Remove the patch when the published pins become compatible.
