## Change and reason

Describe the observable behavior, the using command or caller, and anything that is intentionally unchanged.

## Evidence

- [ ] A synthetic case checks the new behavior and any relevant refusal/no-write path.
- [ ] Runtime stays offline; no new crates or private data in fixtures and output. Explain any required MSRV lockfile pins.
- [ ] Both READMEs and architecture/CLI contracts reflect any user-visible changes.
- [ ] Rust 1.64.0: `cargo check --locked --all-targets`, `cargo test --locked --all-targets`, `cargo build --locked --release`.

List the checks actually run, the platform and any gaps. If this affects packaging, report checks against the **archived executable**. For sensitive disclosures use the private process in SECURITY.md instead.
