# Contributing to CoSVeil

Pick an observable contract: a name that must round-trip, a binding that must remain valid, an artifact that must be refused, or an original file that must not change. A small synthetic fixture showing the before/after state is more useful than a private repository dump.

## Compatibility and offline behavior

- **Rust 1.64.0**, Edition 2021, is the minimum supported toolchain, including Windows MSVC. Use `match` or `if let` instead of `let … else`; avoid `std::sync::OnceLock`, `Option::is_some_and`, `std::io::IsTerminal` and `div_ceil`.
- Do not add crates or refresh direct dependencies for v1.3. For an MSRV repair, update only the affected transitive versions; `cargo metadata --locked` includes target-only dependencies that a host build may miss. The CLI and audit certificate take their version from `Cargo.toml`. Keep existing entry points and serialized data readable.
- No sockets, `std::net`, HTTP clients, telemetry, remote model calls or registry lookups in the runtime. Do not introduce networking through FFI, dynamic loading or a helper process. Release Windows executables must have no WinSock, WinHTTP or WinINet imports. Use synthetic, locally prepared, offline inputs in tests.
- The original owns the vault and restore state. The shadow owns its Git baseline. The handoff owns neither. Keep raw evidence out of output by default. A test-only need is not a reason to expose a production cipher API or weaken a privacy check.

## Validate your change

Run the smallest relevant test first. For example, `cargo test --locked --test stress_property` exercises malformed encodings and mapping properties, and `cargo test --locked --lib seeded_aead` checks the private cipher with fixed-seed mutations. The [architecture notes](docs/ARCHITECTURE.md) describe the 200-file workload; the [demos](examples/README.md) exercise the CLI without a model.

Before handing over changes, verify `rustc -Vv` and run all three gates on MSRV, without compiler warnings:

```sh
cargo check --locked --all-targets
cargo test --locked --all-targets
cargo build --locked --release
```

Run the gates from the checkout root. The [test profile](.cargo/config.toml) uses optimization level 1 with debug assertions and overflow checks still enabled. The CLI integration tests exercise the actual 200,000-round vault KDF and full repository scans; keep those checks intact rather than lowering the work factor to meet the five-minute gate. Development and release builds keep their own profiles.

Use a C compiler, Git, Go 1.17+, a JDK with `javac` and Python 3 with SQLite 3.25+ for the complete suite. With build inputs already cached, set `CARGO_NET_OFFLINE=true`, `GOPROXY=off` and `GOSUMDB=off` for disconnected checks. For release tooling, also run `python -B -m unittest discover -s tests -p test_release.py`. Distribution builds use Rust 1.85.1 and `.github/release.py`; a normal MSRV release build is not the path-clean archive.

For a dependency change, run `python .github/check_lock_msrv.py --probe` on Rust 1.64. It checks the entire lock, not just your target. A package with no manifest floor needs a version-specific entry in [.github/msrv-evidence.txt](.github/msrv-evidence.txt); record upstream README/CI evidence when available rather than treating a successful compile as an upstream support policy.

The Java accessor regression always type-checks a mapped client with `javac`. To regenerate its classes from the mapped schema instead of the offline signature fixture, set `COSVEIL_TEST_PROTOC` and `COSVEIL_TEST_PROTOBUF_JAR` to absolute paths to a matching local compiler and Java runtime JAR. Run `cargo test --locked --test e2e_proto java_generated_collection`. Neither tool is used by CoSVeil itself.

Use a fixed seed for generated cases, cover error paths without touching live data, and assert the original bytes after refusal or preview. Keep benchmark setup separate from measured CLI time; report the profile, hardware, data shape and a real measurement. Do not weaken existing assertions to make CI green.

## Submitting

Explain the behavior change and its limits, list the checks actually run, and update both READMEs and command contracts when flags or output change. Do not attach originals, private paths, vaults, snippets or real credentials. Follow [SECURITY.md](SECURITY.md) for sensitive findings rather than filing a public bug.
