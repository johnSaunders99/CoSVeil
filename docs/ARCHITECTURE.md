# CoSVeil (CodeSyncVeil) — Architecture & Interface Specification

**CoSVeil (CodeSyncVeil)** is a 100% offline, local-first Rust CLI tool that reversibly anonymizes proprietary enterprise repositories (first-class **Java**, **Go** and **Python** plus synchronized SQL/YAML/XML/properties/JSON/TOML/Markdown/`.env`/`go.mod` files) into a clean shadow workspace for AI coding tools, gates privacy pre-flight, and surgically restores AI edits back to the original repository.

---

## How CoSVeil Compares

[Repo Cloak](https://github.com/shaznishiraz/repo-cloak-vs-code) offers selective workspaces and edit return from VS Code. CoSVeil puts those boundaries in an offline CLI: the original owns mapping and restore state, the local shadow owns the Git baseline, and the shareable handoff has neither. A snippet privacy gateway transforms messages rather than this three-directory workflow; a single-file Python AST transform need not maintain cross-file identities at all. Use the smaller tool when that is all the task needs.

## 1. Verified Build Environment & Crate Dependencies

### Toolchain and MSRV

The **core CLI** compiler floor is **Rust 1.64.0**, Edition 2021, including Windows MSVC. A platform C compiler builds the bundled tree-sitter grammars; parsing is local at runtime. Direct dependencies are pinned. The lockfile selects `libc 0.2.183` for Unix and `errno 0.3.7` to reuse the existing `windows-sys 0.48.0` without a second Windows dependency tree. `winapi-util` is pinned at 0.1.5 (upstream Rust 1.34); 0.1.6 documents 1.72 despite having no manifest `rust-version`. On Rust 1.64, run `python .github/check_lock_msrv.py --probe` to check manifest floors, verify [release-specific upstream evidence](../.github/msrv-evidence.txt), and compile exact locked libraries where no floor was established. That last check establishes compiler compatibility for its configuration, not an upstream support promise. Release distribution uses the separately pinned Rust 1.85.1 compiler. See [CONTRIBUTING.md](../CONTRIBUTING.md) for incompatible APIs and the three locked gates.

### Exact Crate Dependencies (`Cargo.toml`)
| Crate | Version | Purpose |
| :--- | :--- | :--- |
| `clap` (`derive`) | `=4.0.32` | Parsing and validation for the CLI workflows |
| `serde` (`derive`) | `=1.0.188` | Serialization for `Config`, `Vault`, `ShadowStateStore`, `AuditReport` |
| `serde_json` | `=1.0.107` | `.cosveil/vault.json`, `.cosveil/shadow-state.json`, `--json` output |
| `toml` | `=0.5.11` | `.cosveil/config.toml` (table fields placed after scalars/arrays) |
| `regex` | `=1.9.6` | L1 secret/infra detectors, config/SQL scanners, audit patterns |
| `once_cell` | `=1.18.0` | Static compiled `Lazy<Regex>` and embedded wordlist sets |
| `walkdir` | `=2.3.3` | Deterministic repository directory traversal |
| `sha2` / `hmac` / `hex` | `=0.10.6` / `=0.12.1` / `=0.4.3` | HMAC-SHA256 deterministic mapping seed & SHA-256 file hashes |
| `thiserror` / `anyhow` | `=1.0.49` / `=1.0.75` | Typed `CosveilError` hierarchy |
| `similar` | `=2.3.0` | Unified diff generation for `restore --dry-run` preview & surgical patch merging |
| `tree-sitter` | `=0.20.9` | Incremental AST parsing runtime |
| `tree-sitter-java` | `=0.20.2` | First-class Java AST grammar |
| `tree-sitter-go` | `=0.20.0` | First-class Go AST grammar |
| `tree-sitter-python` | `=0.20.4` | First-class Python grammar; [runtime pin and two warning-only C edits](../vendor/README.md) |
| `tempfile` | `=3.6.0` | Atomic metadata replacement, temporary Git inputs and isolated test directories |

---

## 2. Module boundaries

- **Dispatch:** `main.rs` delegates to `cli.rs`, which validates arguments and maps results to process exit codes. `lib.rs` owns the public re-exports and user-facing version.
- **Original-side state:** `types.rs` defines data and encoding contracts; `config.rs` stores project policy and export state. `vault.rs` owns namespaces and collisions; `vault/storage.rs` and `vault/envelope.rs` keep file mode, atomic writes and envelope validation separate from the private primitives in `crypto.rs`.
- **Vocabulary:** `lang/`, `discovery.rs` and `pinyin.rs` collect structural evidence. `init.rs` inventories the source; `classify.rs` validates optional local decisions. `l1.rs`, `stemmer.rs`, `mapper.rs` and `l3/` turn the resulting policy into reversible text and path transformations.
- **Artifact boundaries:** `export.rs` creates the Git-backed shadow; `slice/` projects selected files and read-only dependency skeletons. `handoff.rs` stages, audits and publishes a Git-free tree. `audit.rs` supplies findings to text/JSON and the passive renderer in `audit_html.rs`.
- **Operator loop:** `prompt.rs` and `prompt/vocabulary.rs` translate questions and replies using the same aliases as the export. `status.rs` inspects baselines; `restore.rs` and `restore/` validate paths and conflicts before reversing an edit. `ingest/` validates and stages web patches, then publishes only the affected shadow and original files. `output.rs` guards local output destinations.
- **Executable evidence:** [synthetic services and runners](../examples/README.md), integration tests under `tests/`, and the archive verifier in [release.py](../.github/release.py). The ZIP contains the executable only; no fixture, state or report is shipped inside it.

---

## 3. Core Architectural Invariants

### 3.1 Strict 1-to-1 Bijectivity & Determinism (`vault.rs`, `config.rs`)
- Every mapping namespace in `Vault` (`l1_tokens`, `stems`, `l3_symbols`, each role/case prefix in `l3_definitions`, `paths`, `packages`) is backed by `BijectiveMap { forward, reverse }` enforcing `forward.len() == reverse.len()` and `reverse[forward[k]] == k` on every insertion (`insert_strict`) and every `load`/`save` (`verify_integrity`).
- Deterministic generation derives candidate indices from `HMAC-SHA256(seed_hex, domain || 0x00 || input || 0x00 || nonce)`. Re-running `export` on the same initialized repo yields byte-for-byte identical shadow files; adding a new business stem leaves existing mappings unchanged.
- **Collision Rejection:**
  1. `Vault::register_repo_tokens` records every lowercase token observed in the original repo before stem assignment so generated fake stems NEVER collide with pre-existing identifiers in the repository.
  2. `Config::validate` and `Vault::register_pinned_stem` reject duplicate fake targets, plural-form collisions (`xeno` vs `xenos`), cross-collisions, and collisions with protected keywords/stdlib/dictionary words with a non-zero exit error.
  3. All generated fake stems are lowercase ASCII identifiers NOT ending in `'s'` (e.g., `velrik`, `torvek`, `nalvor`), making regular `+s` pluralization (`velriks`) unambiguous during reverse-mapping.

### 3.2 Syntax-Safe, Audit-Clean L1 Placeholders (`vault.rs`, `l1.rs`, `audit.rs`)
L1 placeholders are deterministic, valid in Java/Go/SQL/YAML/XML/URLs/`go.mod`, and unambiguously distinguishable by `cosveil audit` offline even without `vault.json` (via `vault::is_cosveil_l1_placeholder`):
- Secrets / Credentials: `COSVEIL_SECRET_NNNNNN`, `COSVEIL_AWSKEY_NNNNNN`, `COSVEIL_JWT_NNNNNN`, `COSVEIL_PRIVKEY_NNNNNN`, `COSVEIL_PASS_NNNNNN` (low Shannon entropy).
- Private IPs (RFC 1918): mapped to RFC 5737 documentation TEST-NET addresses (`198.51.100.X`, `203.0.113.X`, `192.0.2.X`).
- Internal Domains: `svc-NNNNNN.example.test` (RFC 2606 `.example.test`).
- Emails: `userNNNNNN@example.invalid` (RFC 2606 `.invalid`).
- Local OS Paths: `/workspace/masked_path_NNNNNN`.
- **Overlap safety:** L1 combines overlapping source spans before replacing them and checks surviving literals against active placeholders. Reverse mapping uses token boundaries. Mixed-case identifiers are transformed as segments unless the whole-word case can be reconstructed exactly.

### 3.3 Case, Delimiter, Acronym & Plural Morphology (`stemmer.rs`, `mapper.rs`)
- Segment splitting preserves camelCase, PascalCase, snake_case, SCREAMING_SNAKE_CASE, kebab-case, dot/slash paths, and acronym boundaries (`PayrollID`, `PayrollDTO`, `HTTPPayrollClient`, `getPayrollURL`, `XMLPayrollParser`, `isPayrollOK`).
- `StemEntry` stores `{ original, fake, original_plural, fake_plural, pinned }`:
  - Forward mapping maps both singular (`subsidiary` -> `torvek`) and plural (`subsidiaries` -> `torveks`) while recording `original_plural = Some("subsidiaries")`.
  - Reverse mapping calls `Vault::reverse_lookup_stem`, recognizing `<fake>s` and restoring exact original plural (`subsidiaries`, `payrolls`, `bonuses`, `batches`), falling back to morphological pluralization for newly AI-invented plural forms.

### 3.4 Go Exported / Unexported Visibility Invariant (`lang/go.rs`, `stemmer.rs`, `vault.rs`)
- Exported Go identifiers (`PayrollLedger`, `CalculatePayroll`, `MaxPayrollBatch`) MUST begin with an ASCII uppercase letter in shadow code (L2 and L3) and after restore.
- Unexported Go identifiers (`payrollCache`, `normalizePayrollKey`) MUST begin with an ASCII lowercase letter in shadow code (L2 and L3) and after restore.
- L3 first catalogs owned types, package-level definitions and members, then checks all files for external contracts and unresolvable receivers. A veto in a later file applies to the entire spelling in that language. A Java ancestor can supply a method for an externally bound subclass. In Go, the index follows methods through embedded structs and interfaces. It pairs owned values with their declared destination types in assignments, conversions, returns and composite literals; an external interface preserves the supplying method set, not every type in the enclosing expression. Only then are sorted, role-typed aliases allocated. Byte ranges refer to L1-masked source; Java filenames use the same decision as their matching top-level declaration.
- AST offsets and binding decisions are **not** persisted. The reversible aliases are: `Type`, `Fn`, `Fld`, `Var` distinguish definitions, and the existing `Sym` namespace remains for locals. A later export can stop using a now-ambiguous alias without invalidating restores from an older shadow. The optional private `prompt_l3` cache lists the aliases actually emitted by the last L3 export, by language; chat does not treat historical aliases as current forward decisions. Legacy vaults lacking `l3_definitions` load with an empty role map.
- Go package names remain lowercase valid identifiers; struct tags (`json:"payroll_id" db:"payroll_id"`) synchronize with field semantics; stdlib (`net/http`, `context`, `database/sql`, `fmt`, etc.) and public third-party modules (`gopkg.in/yaml.v3`, `github.com/...`) stay protected while internal `go.mod` module paths synchronize across `go.mod` and all `.go` imports.

### 3.5 Java Public Class <-> Filename & Package Sync (`lang/java.rs`, `mapper.rs`)
- For Java files declaring a `public class` / `interface` / `enum` / `record`, `mapper::map_file_path` and `anonymize_content` keep all five layers synchronized:
  1. Directory path & `.java` filename (`com/acme/payroll/controller/PayrollController.java` <-> `com/<org>/<dom>/controller/<Dom>Controller.java`)
  2. `package` declarations and cross-file internal `import` statements
  3. Primary `public` type name AND matching constructor declarations
  4. MyBatis XML type and namespace FQCNs, including the namespace portion of `extends="p.ParentMapper.base"`; the final `base` follows its binding ID
  5. Maven `pom.xml` `<groupId>` and `<artifactId>`
- Annotation names resolve in the declaring file's namespace. An unresolved annotation or ordinary type (including implicit `java.lang` uses) is not rewritten to the alias of an unrelated internal namesake.
- Protected JDK & ecosystem imports (`java.*`, `javax.*`, `jakarta.*`, `org.springframework.*`, `org.apache.ibatis.*`, `org.slf4j.*`, `lombok.*`, plus `config.protected_imports`) are NEVER renamed.

### Optional vault encryption at rest (`crypto.rs`, `vault/envelope.rs`, `vault/storage.rs`)

The plaintext mapping schema is unchanged. A **built-in** locked `vault.json` is a JSON object with `cosveil_vault_encrypted: true`, `format_version: 1`, `kdf: "pbkdf2-hmac-sha256"`, `iterations: 200000`, `cipher: "chacha20-poly1305"`, and four lowercase hex strings: `salt_hex` (16 bytes), `nonce_hex` (12), `ciphertext_hex` (the encrypted original file bytes), and `tag_hex` (16). Version 1 rejects other suites, work factors, duplicate fields and extensions. Before decryption, the AEAD authenticates the ciphertext and the following ASCII AAD, with no final newline:

```text
cosveil-vault-v1|pbkdf2-hmac-sha256|200000|<salt_hex>|<nonce_hex>
```

RustCrypto's `pbkdf2` derives one 32-byte key. Each built-in encrypted write obtains a fresh salt and nonce via `getrandom`. The pinned `chacha20poly1305` detached API verifies the tag before modifying the ciphertext. [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.8) specifies the AEAD; both SHA-256 PBKDF2 test vectors come from [RFC 7914 §11](https://www.rfc-editor.org/rfc/rfc7914.html#section-11) (RFC 6070 uses SHA-1). The v1.3 envelope encoding, AAD and status JSON are unchanged. The pinned backend reserves the terminal block counter, so its maximum message is **256 GiB minus 128 bytes**, one 64-byte block below the old implementation's theoretical limit. Inputs beyond that bound are refused before modifying the buffer. Passing vectors is not an independent audit.

The vault writer flushes a sibling temp file and atomically replaces the destination. Temp files are created with mode `0600` on Unix. On Windows, keep the containing directory's ACL private; file replacement is not a promise to retain a custom file ACL. A short-lived sibling `vault.json.write-lock` directory serializes storage-mode changes with writes and export rollback. After an interrupted writer, remove that **empty** directory only after confirming no writer is active. Read-only operations neither rewrite nor rotate the envelope. Explicit lock/unlock preserves the exact JSON bytes; subsequent explicit mapping updates serialize the updated mappings normally. File encryption is not secure deletion, process isolation, or protection against a user with write access replaying an older valid file.

#### External vault providers

**File contract.** Version 2 has exactly `cosveil_vault_encrypted: true`, `format_version: 2`, `provider: "external"` and `payload_hex` (nonempty, even-length lowercase hex; at most 64 MiB decoded). The only optional field is `provider_label`: 1–64 ASCII letters, digits, dots, underscores or hyphens; omitted when unset. It is public, editable display text, never an executable, key selector or proof of identity. Unknown or duplicate fields fail closed. A recognizable damaged envelope cannot be reset as plaintext. The marker is also the audit fingerprint, including for a renamed or extension-allowlisted copy.

**Pipe contract.** Seal reads the exact plaintext vault bytes on stdin and returns opaque encrypted bytes on stdout. Open reverses this and must exit nonzero on failed authentication. Both outputs must fit in 64 MiB; stderr is discarded, limited to 8 KiB per invocation. Scoped workers write stdin and drain stdout/stderr concurrently. CoSVeil waits for successful completion, then checks the complete opened vault's JSON and mapping integrity before using it. No plaintext temp file, shell string or provider stderr is used to move data or report an error.

**Command selection.** Only explicit CLI options or the caller's process environment can select a provider. A value beginning with `[` after leading whitespace is a strict JSON array of strings; any other value is one literal executable path. Empty programs, empty arrays and NULs are rejected. Use an absolute executable path or a bare name from a trusted absolute `PATH` entry. A relative path such as `./provider` is rejected. CoSVeil resolves links, checks the canonical executable and starts that path in its own directory, not the checkout. Windows accepts only `.exe` files (a bare name may omit the extension). On Linux/macOS the kernel runs the provider via `execve`: a rejected executable format is a launch error, never a retry through a shell. A provider script needs an explicit non-shell interpreter, either as the configured program or in a supported shebang. Use absolute key paths, with one argument per element. Nothing in the vault, including its label, or in `.cosveil/config.toml` adds arguments. The operator-selected program itself is trusted code, not sandboxed.

**Writes and recovery.** The existing vault is opened before an implicit write. The new data is sealed, then opened with the same opener and compared byte-for-byte before publication; a mispaired seal command must not strand the old vault. The writer rechecks the source revision under the exclusive guard, preserves the storage mode and label, and restores the old file bytes if publishing the companion output fails. Read-only operations need no seal command. Initial explicit lock needs only seal; verify the recovery key on disposable data first.

`--external` selects the environment-configured sealer. If `--seal-cmd` is also supplied, its explicit executable and arguments take precedence. The same explicit-over-environment rule applies to `--open-cmd` on unlock.

**Provider examples** (argv arrays for `COSVEIL_VAULT_SEAL_CMD` / `COSVEIL_VAULT_OPEN_CMD`; adapt paths to a trusted installation):

- **age:** see the [two-command setup in the README](../README.md#use-an-existing-encryption-provider-instead). Keep its identity file outside every shareable directory.
- **GnuPG:** with a verified recipient fingerprint already in a trusted local keyring, seal with `["/usr/bin/gpg","--batch","--no-tty","--encrypt","--recipient","FULL_FINGERPRINT"]`; open with `["/usr/bin/gpg","--batch","--no-tty","--decrypt"]`. Provision the key/agent noninteractively, disable key retrieval and use an adapter to enforce any required sender, packet or integrity policy. [GnuPG operations](https://www.gnupg.org/documentation/manuals/gnupg/Operational-GPG-Commands.html).
- **GmSSL:** an organization using [GmSSL](https://github.com/guanzhi/GmSSL) can supply its own reviewed `["/opt/team/gmssl-vault","seal"]` / `["/opt/team/gmssl-vault","open"]` adapter. The adapter owns key custody, nonce allocation, authenticated framing and tag verification. A raw unauthenticated block-cipher invocation is not a vault provider.
- **KMS/HSM:** similarly, `["/opt/team/kms-vault","seal"]` / `["/opt/team/kms-vault","open"]` can wrap a data key and encrypt the vault locally rather than sending the whole mapping file to a key service. See [envelope encryption](https://docs.aws.amazon.com/kms/latest/developerguide/kms-cryptography.html#enveloping). These adapter names illustrate an interface; CoSVeil does not ship them, provision keys or attest their security. A networked KMS child is not air-gapped.

### 3.6 Zero Vault Leakage & Clean Shadow Git Baseline (`export.rs`, `audit.rs`)
- `.cosveil/` (`config.toml`, `vault.json`, `shadow-state.json`) MUST NEVER exist in any exported shadow directory; `Config::should_ignore` unconditionally skips `.git/` and `.cosveil/`.
- `init` refuses linked or Git-tracked metadata, establishes a root ignore rule, and checks its effective result with Git before writing a vault. Before inspecting ignore rules, `init` acquires the empty `.cosveil/init.write-lock` directory. A second initializer fails immediately until the first has published or rolled back. If an interrupted process leaves the lock behind, remove it only after confirming no init is running. On failure, init undoes its own `.gitignore` append, restoring the previous bytes or removing the file it created. If another writer changed those bytes, init reports the rollback conflict instead of discarding the other edit.
- Export batches ignore decisions through `git check-ignore --no-index`. It decodes supported text, retains its original encoding and copies opaque bytes verbatim. It builds an isolated, single-commit baseline in sibling staging. Re-export compares the destination against the recorded baseline and protects edits, extra files and commits by default. Whole-directory renames retain the old workspace until local vault and state publication succeeds.

### 3.7 Comment Policy & Surgical Git-Diff Restore (`mapper.rs`, `restore.rs`)
- `CommentPolicy::Auto` resolves to:
  - `L1` -> `Keep` (masks only secrets/infra)
  - `L2` -> `RedactNonAscii` (replaces non-ASCII/CJK comments with safe ASCII placeholders so clean L2 exports pass `cosveil audit` with exit code `0`)
  - `L3` -> `Strip` (strips/redacts prose comments while preserving Go compiler directives; obfuscates eligible internal symbols)
- **Surgical Restore (`restore.rs`):**
  1. Loads `.cosveil/vault.json`, `.cosveil/config.toml`, and `.cosveil/shadow-state.json` (matching `shadow_dir` via `ShadowStateStore::find_for_shadow`).
  2. Inspects the shadow git repository against `baseline_commit` capturing **both committed and uncommitted** edits, untracked/added files, renames, and deletions.
  3. Checks original files slated for modification/deletion against `ShadowFileRecord::original_sha256`. Ordinary local drift is reported in the plan: `--dry-run` prints the conflicts, writes nothing and exits `0`. `--apply` refuses that plan with `CosveilError::Conflict` (exit `1`) unless `--force` permits the drift. A skeleton preflight failure never produces a plan: it exits `1` even on `--dry-run` or with `--force`.
  4. For modified files: applies **hunk-level surgical merge** (using `similar` / diff hunks against baseline shadow content), reverse-mapping ONLY changed lines/hunks (including brand-new AI-invented identifiers like `validateVelrikBatch` -> `validatePayrollBatch` and `ValidateVelrikBatch` -> `ValidatePayrollBatch`), leaving untouched lines and untouched original Chinese comments 100% byte-for-byte intact!
  5. For newly AI-created files (e.g., `<Alpha>AuditHelper.java`): keeps the path unchanged at L1; at L2/L3 it reverse-maps the relative file path (`mapper::reverse_map_file_path`) and applies the selected export level to content (`mapper::reverse_map_content`). A Java `META-INF/services/<FQCN>` leaf is a binary class name, not a filename with an extension.
  6. `--dry-run` (default) prints unified diffs without writing any files; `--apply` checks the whole plan for conflicting destinations and ambiguous comment restoration before writing. Each changed file is written and synced in a sibling temporary file before a rename/replace; new files are published without clobbering an existing path. An existing Unix file keeps its mode and refuses replacement if owner/group would change; arbitrary Unix extended attributes are not copied. Use a separate checkout for files that require custom ACLs or extended metadata. On Windows, `ReplaceFileW` preserves its DACL and named streams. Restore does not commit to the original repository, and applying multiple files is not a filesystem transaction.

### 3.8 Offline Pre-Flight Privacy Gate (`audit.rs`)
- Scans the working tree offline, **including ignored files**. Links are blocking and not followed. Opaque files block unless their extension has been explicitly approved. Commit identities, messages and historical blobs reachable from refs and reflogs are inspected separately. Keep the raw `.git/` local; `handoff` audits the staged Git-free artifact before publishing. Working-file checks include:
  1. Vault/metadata leak (`.cosveil/`, `vault.json`, `shadow-state.json`) -> `Critical`
  2. High-entropy strings, AWS keys (`AKIA...`), JWTs (`eyJ...`), PEM private keys, JDBC/DSN credentials -> `Critical`/`High`
  3. Emails, RFC 1918 private IPs (`10.x`, `172.16-31.x`, `192.168.x`), internal domains (`.internal`, `.corp`, `.local`, `.lan`, etc.), local OS paths (`C:\Users\...`, `/Users/...`, `/home/...`) -> `High`/`Medium`
  4. Non-ASCII / CJK text in comments or strings -> `High`
  5. Unknown Vocabulary Diff: identifier tokens not in English dictionary + programming terms + Java/Go keywords & stdlib + synthetic fake stems (`wordlists::is_synthetic_fake_stem`) + optional `--vault` fake stems + L1/L3 placeholders + third-party import tokens -> `Medium`
- Computes `risk_score` (`0..=100`), sets `passed = findings.is_empty()`, and returns exit code `0` (clean) or `2` (findings).

---

### 3.9 Selective export and read-only skeletons

1. **Select in the original namespace.** Validate each `--only` file/directory before normalizing it, reject linked components and intersect it with the existing ignore-aware walk. A directory selects its eligible descendants. The optional plan is separate from `ExportOptions`; legacy library callers and exports without selectors retain the full-repository path.
2. **Resolve locally.** Java's declaration index and slice resolver share an AST header reader. Named packages, actual top-level type owners, ordinary/static/wildcard imports, fully qualified source types, typed MyBatis attributes and qualified cross-mapper references form a graph. In expression position, a dotted name can start with a field rather than a package. The slice checks lexical bindings and visible fields on internal ancestors before adding a type edge; a name in type position is resolved independently. Only the owning mapper namespace gives a Java-to-XML edge: XML consumes DTOs, not the reverse; unnamed-package peers are scoped to their directory. Java sources and related mappers carry ancestor Maven manifests. Go groups by directory **and** declared package, derives import paths from the nearest module declaration, and includes the owning manifest. Group nodes let a cycle or a large package close without building all pairs of sibling edges. Python shares one flat/`src` module inventory between slicing and definition planning; static absolute or relative imports include the matching module and its ancestor package initializers. Imports are lookup keys, not filesystem paths, and only inventoried sources can enter the graph.
3. **Map before projecting.** Vocabulary and cross-file L3 decisions use the eligible original text inventory, not just the selected files. Only the plan's paths enter staging. Explicit targets always take precedence over dependency skeletons. A skeleton is parsed from the *mapped* source: L1 replacement lengths and L3 aliases can both move byte offsets. Copy the intervals outside exact AST body ranges, insert Java throw / Go panic / Python `raise NotImplementedError` stubs, and reparse before publishing. Java instance/static initializer blocks become empty; declarations without bodies are untouched. Go replaces each body block, not the enclosing declaration, so function literals nested in signature array bounds are stubbed too. A parse error aborts publication rather than falling back to a full implementation. Python similarly visits decorators and signatures before stubbing suites and lambda bodies. Manifests (including `setup.py`) and mapper XML use ordinary full-file mapping.
4. **Keep the trust decision in the original repo.** Only exported files enter the Git baseline and `files_by_original`. A slice privately records `omitted_paths`, including excluded directory roots without traversing them. Each skeleton records `shadow_readonly` and, on Unix, permission bits in `shadow_unix_mode`. `sliced` and `is_skeleton` still default to false for old whole-repository exports. Missing skeleton permission baselines refuse restore. A legacy slice without an omission inventory cannot add or rename files, or check Unix aliases before writing; re-export into a fresh shadow rather than discarding edits. The original hash always describes the real source; the shadow hash describes the actual emitted bytes, including encoding and skeletonization. No marker or sidecar travels in handoff.
5. **Refuse before merge.** Preview and apply both check skeleton paths, exact spelling, links, working-tree hashes, recorded permissions and staged changes, independently of Git's stat-cache shortcuts. Any mismatch is a non-overridable `CosveilError::Conflict`. Only recorded full files can be a source of modifications, deletes or renames; new/renamed paths cannot overwrite existing originals or recreate an omitted path that disappeared. A slice refuses edits to multiply linked files. On Unix, preflight compares `(device, inode)` for inventoried paths and ancestors: known aliases of a touched entry or directory refuse the plan. Atomic file replacement cannot isolate two names of one directory. Aliases outside the inventory (or mount changes during restore) are not observable here; use an ordinary, stable checkout without bind mounts for isolation. Absence from the slice is never a delete operation. Audit still inspects the actual bytes, handoff still stages and audits a Git-free copy, and status reports `sliced`, `exported_files` and `skeleton_files` for each recorded shadow.

A slice is not a build-system dependency resolver. Dynamic resources, external dependencies, build profiles and generated inputs may require explicit selection. Skeletons preserve declarations and import lists, not executable behavior or general type-checkability.

### 3.10 Protobuf across generated-code boundaries

`lang/proto.rs` lexes schema tokens, strings and comments and inventories packages, generator options, imports, nested messages, services/RPCs, enums, oneofs and fields. It does not execute protoc or discover include directories from disk. Local import edges terminate in the ignore-filtered inventory: prefer an ancestor-relative match, otherwise use a unique path suffix. Ambiguous suffixes on a selected dependency stop export. Standard Google and validate imports are not edges. For vocabulary checking only, audit excludes recognized schema grammar and external import spans; an explicit vault can still identify an unmapped private stem even when it is ordinary English. Comments and option data remain in the secret and non-ASCII scans. Skeletons retain every declaration, option and numeric tag, removing comment text without fusing adjacent tokens.

At L3 the Java and Go catalogs and Python import resolver recognize schema-owned generated names even without checked-in stubs. Wire-facing names stay on the common stem mapping; other eligible definitions retain ordinary L3 aliases. For a repeated `payroll_code` mapped to `velrik_code`, the [generated Java API](https://protobuf.dev/reference/java/java-generated/) has `getVelrikCodeCount()` and `getVelrikCodeList()`. Only a receiver resolved to that contract gets those spellings: a third-party type with its own `getPayrollCodeCount()` keeps it. Map, oneof, builder, and read-only `OrBuilder` accessors use the same receiver check. This is not a schema compiler or proof that every generator plugin, reflection string or external build rule survives. Regenerate and test real clients locally.

For oneofs, the Java case enum is part of the same contract. Protoc emits `PAYROLL_NAME` for the field but `PAYROLLCHOICE_NOT_SET` for the unset case (no boundary between `PAYROLL` and `CHOICE`). The vault records generated spellings that the stem inverse alone cannot recover. Lists of messages, views or builders and maps of messages retain their element type through `.get(...)`; the collection method itself is not renamed.

### 3.11 Web patch staging and restore

`ingest/patch.rs` parses a strict UTF-8 unified-diff subset, validates both Git and unified headers, then applies counted hunks to private copies of the named shadow files in memory. No diff text is passed to a shell, Git patch parser or external tool. The shared restore planner reads the overlay against the recorded baseline and checks the usual slice, collision, comment-recovery and original-drift constraints. The rest of the shadow is not implicitly restored. Preview never writes either tree or Git index.

The staged image is compared with the recorded shadow hash before original drift is considered. A return to baseline can update the named shadow without touching a drifted original. A missing final newline is part of a text change; the merger keeps the original line-ending style. Ingest refuses any recorded opaque target, and ordinary restore refuses to overwrite its contents.

For apply, the two-tree batch checks its preimages and writes through the same sibling-file publisher as restore. Short-lived rollback links on the original filesystems retain originals for recovery if a later write fails. This is not a crash-safe distributed transaction: use stable, recoverable local checkouts, not concurrently mounted or edited trees. A failed rollback reports its retained paths. The patch syntax does not express executable bits, binary objects, links, copy/rename records or arbitrary Git extended headers.

Before publishing, restore checks opaque reservations by filesystem identity as well as path spelling. It compares existing path components without following links; a missing suffix is checked relative to its deepest existing ancestor. Neither an alternate filename for the same file nor `--force` grants permission to overwrite it. On Windows, restore rejects alternate-stream names (`:`) and components ending in a dot or space rather than guessing which object was intended.

## 4. Core library entry points

Existing library callers can use these entry points directly:
- **`lang`** (`src/lang/*`): `LanguageAnalyzer`, `classify_file`, `analyzer_for`, `analyze_file`, `is_protected_java_import`, `is_protected_go_import`, `wordlists::{synthetic_fake_stem_pool, is_synthetic_fake_stem, is_protected_word, reserved_words_set, is_java_stdlib_or_keyword, is_go_stdlib_or_keyword, is_known_english_or_programming}`.
- **Mapping and restore** (`src/{stemmer,l1,mapper,restore}.rs`): `stemmer::{split_identifier, singularize, pluralize, apply_segment_case, forward_map_identifier, reverse_map_identifier}`, `l1::{L1Match, shannon_entropy, detect_l1_matches, mask_l1, unmask_l1}`, `mapper::{MappedFile, discover_repo_vocabulary, map_file_path, reverse_map_file_path, anonymize_content, reverse_map_content}`, `restore::{RestoreOptions, run_restore, format_restore_plan}`.
- **CLI workflows** (`src/{init,export,audit,cli}.rs`): `init::{InitOptions, run_init, ensure_gitignore_entry}`, `export::{ExportOptions, run_export}`, `audit::{AuditOptions, run_audit, format_audit_report}`, `cli::{Cli, Commands, run}`.

## 5. v2.1 command and distribution contracts

### Native companion boundary

The optional `cosveil-gui` has an independent manifest and lockfile in `gui/`, resolver 3 and Rust 1.85.1. The Rust 1.64 CLI never links eframe, a GUI runtime or new dependencies. Both binaries compile the same native executable resolver. An explicit absolute path or bare PATH name overrides discovery; otherwise the canonical running executable's sibling wins, then absolute PATH directories. Neither implicitly selects a program from the checkout. Windows requires a native `.exe`; Unix companions must be native images and use direct `execve`. The launcher passes only `--repo` and its own canonical `--cli` path.

`gui/src/app/` owns presentation and session state. `runner.rs` builds typed requests, runs the CLI on a worker thread, closes stdin while draining output, then notifies the event loop. Prompt and patch bytes use stdin. `models.rs` consumes CLI JSON, not vault internals. Audit/handoff exit 2 is a structured **blocked** result. Other failures produce classified messages rather than private transcripts. Native rendering uses available OS CJK fonts. Folder browsing and the selection index use the local filesystem.

The session drawer pins a directory handle, checks its OS identity before sending credentials, and zeroizes its owned credential buffers on clear/drop. Its editor exposes bullets, not plaintext, to widget history. Each CLI child gets explicit environment overrides; empty fields remove inherited credentials. The GUI stores no session preferences or history. Its pipe supervisor feeds stdin while draining stdout and stderr, caps prompt/patch input and prompt output at 16 MiB, structured output at 32 MiB and stderr at 64 KiB, and kills/reaps a child on overflow or timeout. A lost write receipt is reported as an uncertain outcome.

Editing the repository, shadow, mode, patch or force policy invalidates approval. Both CLI planners hash the baseline, force policy, sorted conflicts and sorted operation paths/kinds, including SHA-256 hashes for the original and replacement bytes. Renames include both endpoints; ingest also binds its shadow before/after images. Missing files and empty files are distinct. The GUI sends the digest with `--apply --expect-plan`; the applying process checks its fresh plan before the first write and publishes those planned bytes. This is not a lock against concurrent writers.

Build the root CLI first (`cargo build --locked`), then use Rust 1.85.1 for `cargo test --manifest-path gui/Cargo.toml --locked --all-targets`. CI performs both on Linux, macOS and Windows. Set `COSVEIL_TEST_CLI` to a trusted matching CLI if using a nondefault target directory. With both caches populated, add `--offline`; testing the bridge needs no display. In a restricted Windows session, use a writable test temp directory outside a checkout whose ancestors can be inspected (set TEMP and TMP); do not relax path guards.

### Core command interface

Python dataclass fields are keyword arguments at runtime. When a constructor or `dataclasses.replace` receives `**changes`, the export keeps that dataclass's field names (including inherited fields) and matching literal keys. If it cannot resolve the object passed to `replace`, it keeps the field names of all candidate dataclasses. Explicit, resolvable keywords still follow the normal mapping when no dynamic call requires the original spelling.

Language selection starts at `LanguageKind::from_path`, with content decoding separate from extension recognition. Java/Go/Python use bundled tree-sitter trees. The deterministic multi-signal engine (`discovery.rs`) combines parsed Maven ownership, Go require/module boundaries, identifier roles, SQL relations, table/resource annotations, MyBatis types and Go tags. A fixed Pinyin syllable inventory uses whole-word minimum-segment dynamic programming; single syllables and common programming vocabulary are not Pinyin evidence. A private inherited Maven group is ownership evidence; only known public parent groups supply dependency tokens. Go module ownership covers same-owner siblings and takes precedence over public-host exemptions in both mapping and audit. SQL protection applies to syntax roles, not all occurrences of a project stem. A ranking function followed by `OVER` is preserved; a table named `rank` is mapped consistently across quote styles. Where a contextual keyword cannot be disambiguated, both spellings are preserved. Prompt exclusion includes the decoded spelling of detected credentials as well as the spelling needed for restore. The four categories are ordered by specificity: project ownership, domain context, Pinyin, unknown. Frequency counts distinct observed occurrences, not the number of rules that matched. English domain terms are review candidates without automatically becoming forced stems.

Each original-side init/export recomputes manifest protection. Trusted dependency words travel in the private vault; audit with that vault uses them only for the vocabulary check. Standalone audit can corroborate recognized library names from the artifact's manifests but does not accept arbitrary new global exceptions from an untrusted artifact. Private repository coordinates take precedence over overlapping dependency terms. No package registry, external build resolver, XML entity loader, model client or socket is involved.

```text
cosveil --help | --version
cosveil gui [path] [--repo DIR] [--bin EXEC]
cosveil-gui [--repo DIR] [--cli EXEC] | --help | --version
cosveil init [path] [--force] [--json]
cosveil vault status [--repo DIR] [--json]
cosveil vault lock [--repo DIR] [--passphrase-env VAR | --passphrase-file FILE]
cosveil vault lock [--repo DIR] (--external | --seal-cmd EXEC [--seal-arg ARG]...) [--provider-label LABEL]
cosveil vault unlock [--repo DIR] [--passphrase-env VAR | --passphrase-file FILE | --open-cmd EXEC [--open-arg ARG]...]
cosveil classify [path] --export-prompt [--out NEW_FILE]
cosveil classify [path] --apply FILE_OR_DASH [--dry-run]
cosveil export [path] --out SHADOW_DIR [--level l1|l2|l3] [--only REL_PATH]... [--deps full|skeleton|none] [--force] [--json]
cosveil prompt (--mask|--unmask) [--repo REPO_DIR] [--level l1|l2|l3] [--text STR|--file FILE] [--out FILE] [--update-vault]
cosveil handoff --from SHADOW_DIR --out CLEAN_DIR [--repo REPO_DIR] [--vault VAULT_JSON] [--config CONFIG_TOML] [--allow-opaque-ext EXT]... [--show-snippets] [--force] [--json]
cosveil audit SHADOW_DIR [--vault VAULT_JSON] [--config CONFIG_TOML] [--format text|json] [--json] [--html FILE] [--allow-opaque-ext EXT]... [--show-snippets]
cosveil status [path] [--json]
cosveil restore [path] --from SHADOW_DIR [--repo REPO_DIR] [--dry-run|--apply [--expect-plan HEX_SHA256]] [--force] [--json]
cosveil ingest [path] --from SHADOW_DIR [--repo REPO_DIR] --patch FILE_OR_DASH [--dry-run|--apply [--expect-plan HEX_SHA256]] [--force] [--json]
```

Repository roots default to the current directory where applicable. Restore accepts an explicit `--repo` instead of its positional root. `--deps` requires `--only` (default dependency mode: full). `--update-vault` requires `prompt --mask`. Passphrase and external-provider flags do not mix. Implicit reads use `COSVEIL_PASSPHRASE` for built-in vaults or `COSVEIL_VAULT_OPEN_CMD` for external vaults; external writes also need `COSVEIL_VAULT_SEAL_CMD`. With neither `--text` nor `--file`, prompt reads UTF-8 stdin.

**Exit codes:** `0` = completed successfully (clean when auditing); a normal restore preview may list original-side conflicts and still exit 0. `1` = runtime failure, including a refused restore or failed vault authentication. A skeleton conflict can refuse even a preview. `2` = an audit or staged handoff found blocking issues; invalid CLI arguments also exit 2. `--html` neither changes that result nor replaces text/JSON on stdout. A handoff returning 2 discards its candidate instead of publishing it.

Successful `restore --json` and `ingest --json` reports share `applied`, `baseline_commit`, `operations[{kind, shadow_rel_path, original_rel_path, unified_diff}]` and `conflicts[{original_rel_path, shadow_rel_path, reason}]`. Ingest also reports `patch_files`. Neither includes internal replacement byte buffers. A preview may succeed with conflicts; a refused apply is an error. The diff is private.

`classify` exports exactly the review vocabulary and fixed structural metadata, not a source excerpt or an entire vault. The local model is an external operator-controlled process. Its JSON is untrusted input: normalize the envelope, validate actions/types/term membership and collisions, then atomically replace config only after the entire batch passes. Protect affects future forward transformations; historical reverse aliases remain available for older shadows.

`prompt` translates locally supplied prose, inline code and fenced passages. It collects language-specific credential spans from fences before applying L1 to the whole prompt. L1 spans take precedence over recorded paths and vocabulary; recovered plaintext is never fed back into substitutions. Without an L3 cache, the original can be indexed using the export engine in memory; re-export a legacy shadow if its original has since changed. No prompt opens a model connection.

- **Input and output:** Metadata paths and recognizable vault/state payloads are not prompt inputs. `--file` and `--out` must name different files, including hard-link aliases. Unmasked file output must stay outside this repository’s recorded shadows and handoffs; masked output has no such directory restriction.
- **Vault updates:** New L1 pairs are ephemeral unless explicitly saved. Under the exclusive write guard, the writer hashes the current file bytes (including any encrypted envelope) and compares the SHA-256 digest with the revision it loaded. A stale update exits `1` without emitting its new placeholder or replacing the vault. Retry with the original prompt to use the current mappings.

`audit --html` renders from the same findings that determine the exit code. The scanner counts skipped working-tree opaque files even when approved. In the default certificate, evidence uses a constant redaction, detector names come from categories rather than free-form messages, and both source and decoded spellings of detected literals are excluded from location labels. The certificate must be outside the inspected tree. Text resembling a plaintext or encrypted vault is blocked regardless of filename extension, even when that extension is approved as opaque. Explicit vault reads refuse linked paths. The HTML escapes dynamic text and uses only embedded CSS under a deny-by-default CSP. Raw snippets require explicit opt-in.

`handoff` copies the primary stream of regular files without following links, excludes the root Git database, audits the sibling staging tree, then renames that tree into place. On Unix, staged directories and files are owner-only at creation. A failed audit cannot replace an approved artifact. Replacing a nonempty destination also requires its canonical path and directory identity to match the previous publication record in the original repository. No marker is shipped. `status` uses export-time SHA-256 records for local drift; shadow counts use isolated, read-only Git plumbing against the recorded baseline, not just the latest commit.

Release packaging is separate from runtime: native GitHub runners build locked dependencies, remap build paths, strip symbols, and inspect each executable for runner/workspace paths before archiving that executable alone. For an offline local build from a populated cache, run `python .github/release.py TARGET --package cosveil-gui --offline` (omit `--package` for the CLI). The tag job publishes eight single-executable archives (two binaries for each of four targets) and verified checksums. A branch dispatch builds downloadable workflow artifacts without creating a tag or release. The Windows archive gate also rejects PDB/CodeView markers and WinSock, WinHTTP and WinINet DLL names. A tag must match each binary’s reported package version. Both manifests specify 2.1.0; the CLI and HTML certificate read the core manifest version. The two macOS jobs use separate Intel and arm64 [GitHub-hosted runners](https://docs.github.com/en/actions/reference/runners/github-hosted-runners).

## 6. Reproducible workload

For the interactive workflow, run `examples/run-demo.ps1` or `sh examples/run-demo.sh` from the checkout. Both use temporary Java and Go copies, a locked vault, an L3 slice with skeletons, a Git-free handoff and its HTML audit, masked/unmasked chat, and a one-line preview/apply. They do not require the application build tools. The [demo guide](../examples/README.md) explains how to run both original services offline.

**What the timing test measures.** [bench_200_files](../tests/stress_property.rs) writes 33 synthetic booking desks, each with two related Java classes, two Go files (wire type and consumer), a SQL query and a YAML file with a fake credential. Including `go.mod` and `.gitignore` this is exactly **200 files / 17,384 bytes**. A fixed test seed and one pinned domain stem give the same mappings on repeat runs. The vault stays plaintext here so the timing does not mix in the passphrase KDF.

```sh
cargo test --locked --release --test stress_property bench_200_files -- --exact --nocapture
```

**One Windows observation (2026-12-02): 13.514 s across seven CLI invocations.** Ryzen 7 4800H, 16 logical processors visible, Windows 10 x64 build 19045, Rust 1.64.0 MSVC release profile, Git 2.30.0.windows.2, local temporary storage. Init **954 ms**; L2 export **3,899 ms**; L3 export **4,709 ms**; audit of the L3 shadow including Git history and HTML **2,020 ms**; L3 handoff including its staged audit **570 ms**; preview **646 ms**; apply **712 ms**. Each phase includes process startup, local Git and I/O. Phase displays truncate to milliseconds; the total sums untruncated durations. Compilation, fixture generation, test assertions and teardown are excluded. This is not a cold-cache measurement, a median, or a claim about larger repositories. The test allows 180 s of total CLI time as a coarse regression guard, including in debug builds.

**Correctness before timing:** both exports must contain 200 text files with synchronized Java names, hidden domain terms and masked fixture passwords. The L3 audit must inspect 200 files and produce a clean HTML report; the published tree must byte-match the non-Git shadow. The test then changes one Java and one Go line in the handoff, copies those edits back, checks that preview changed nothing, and compares all 200 original files to the exact expected bytes after apply.

**Fixed-seed stress coverage:** 300 generated fragments go through Java, Go and six rotating config formats with UTF-8 and UTF-16 encodings, including malformed syntax, escapes and supplementary Unicode. An on-disk audit sees 300 text files plus 32 malformed UTF-16/opaque buffers. A second test checks seven case/plural forms of 1,024 generated compounds for injectivity and exact reversal. Three encrypted CLI fixtures also check single-bit ciphertext, nonce and tag mutations: failed unlock leaves the damaged file untouched, and intact unlock recovers the original bytes. A [companion unit test](../tests/support/stress_aead.rs) keeps the cipher private while testing 512 key/nonce/AAD/message tuples, including block boundaries. Single-bit changes to the key, nonce, tag and nonempty AAD/ciphertext must be rejected without changing the ciphertext buffer. These are reproducible cases, not exhaustive fuzzing or a security certification.
