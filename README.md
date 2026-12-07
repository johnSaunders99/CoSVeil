# CoSVeil 2.1 (CodeSyncVeil)

> **100% offline, reversible codebase anonymization & surgical diff restoration for AI coding tools.**

[English](README.md) | [简体中文](README.zh-CN.md) | [Runnable demos](examples/README.md) | [Security](SECURITY.md) | [Contributing](CONTRIBUTING.md)

**CoSVeil (`cosveil`)** lets you ask for a change using the same masked names in code and chat. The original keeps the reversible mapping; a local **shadow** keeps the Git baseline; only an audited, Git-free **handoff** is a candidate for sharing. Return edits to the shadow to preview and restore them under their original names. It understands Java, Go, Python and shared Protobuf contracts, as well as manifests, SQL and configuration files. If a web reviewer returns a unified diff, `ingest` previews it without changing either checkout. No model connection is involved.

---

## Positioning & Security Boundary

CoSVeil is designed as a **local Privacy Layer / Defense-in-Depth control**, not a legal substitute for enterprise governance:

- **What CoSVeil protects against:**
  - Hardcoded secrets, API keys, AWS keys, JWTs, PEM private keys, JDBC/DSN passwords, RFC 1918 internal IPs, `.internal`/`.corp` domains, employee emails, and local OS paths.
  - Proprietary company, product, and business-domain terminology leaking through identifiers, filenames, package paths, SQL schemas, MyBatis XML, Maven `pom.xml`, `go.mod`, or YAML configs.
  - Non-ASCII / CJK internal business comments and documentation leaking into external AI contexts.
  - Mapping metadata leakage (`.cosveil/` lives strictly inside the original repository and is never copied to the shadow workspace).
- **Honest Compliance Boundary:**
  - Always follow your organization's information security policies, data classification rules, and AI usage approvals before sending any code—even anonymized—to third-party cloud models.
  - Anonymization hides identifiers, secrets, and domain prose, not the underlying mathematical structure of a unique proprietary algorithm.
  - **Inspected Text vs. Preserved Opaque Binaries:** UTF-8 and UTF-16 (LE/BE) text and configuration files are decoded, anonymized, and inspected. Opaque binary files (e.g., `.png`, `.jar`, `.pdf`) are preserved byte-for-byte during export, are **not** counted as inspected, and cause `cosveil audit` to fail with `opaque_binary` (exit `2`) unless excluded or explicitly approved via `--allow-opaque-ext`.
  - **What to share:** Keep the shadow’s `.git/` **local** for restore. Audit checks working files (even ignored ones), links, and history reachable from Git refs and reflogs; it does **not** certify the entire `.git/` directory, such as configuration, hooks or unreachable objects. For external handoff, use `cosveil handoff` to publish a Git-free copy only after that exact tree passes audit. Apply returned edits to the local shadow before restore.
  - Always review `cosveil restore --dry-run` diffs and run your full build/test suite in the original repository after `cosveil restore --apply`.
- **Offline by default:** `cosveil` makes no network requests. The binary includes its AST grammars and dictionaries; Git runs with an empty template and disabled hooks/filters. Mapping state stays in the original repository. If you explicitly select an external vault provider, that program receives private bytes and needs its own offline policy.

---

## How CoSVeil Compares

- **VS Code sandbox extensions.** [Repo Cloak](https://github.com/shaznishiraz/repo-cloak-vs-code) also lets you select files, anonymize them in a separate workspace, and return edits. Choose it for an editor-driven pull/push workflow. Choose CoSVeil when you want a scriptable, editor-independent CLI, Java/Go/Python dependency skeletons and a separately audited, Git-free handoff.
- **Snippet-level LLM privacy gateways.** CoSVeil gives chat and exported files the same vocabulary: a Java type, its filename and its MyBatis reference can change together. Translate a question or reply locally with `cosveil prompt`; a returned code diff still has an original baseline to restore into. CoSVeil does not proxy model traffic.
- **Single-file Python AST scripts.** A small AST transform is easier to adapt for one file or one naming rule. CoSVeil is for changes that cross files: it keeps a private reverse map, records a baseline and checks for conflicts before restoring edits. Neither approach hides an algorithm you choose to share in full.

## How It Works

```mermaid
flowchart LR
    Orig["Original Repo (.cosveil/ config, vault, shadow-state)"]
    Init["1. cosveil init: Discover L1 secrets & domain stems"]
    Export["2. cosveil export --out shadow: L1/L2/L3 veil + clean git baseline"]
    Shadow["Shadow Workspace (NO .cosveil/, NO original git history)"]
    Audit["3. cosveil audit shadow: Offline privacy gate (exit 0 / 2)"]
    AI["AI Coding Tool: Edits code, invents new symbols & files"]
    Restore["4. cosveil restore --from shadow: --dry-run -> --apply surgical merge"]

    Orig --> Init --> Export --> Shadow
    Shadow --> Audit
    Audit -->|"handoff: stage, audit, publish without .git"| AI --> Restore --> Orig
    AI -->|"web reply: unified diff"| Ingest["cosveil ingest: validate, preview, optionally apply"] --> Orig
```

---

## Anonymization Levels (`--level`)

| Level | Scope | Default Comment Policy (`comment_policy = "auto"`) | Typical Use Case |
| :--- | :--- | :--- | :--- |
| `l1` | Deterministic reversible masking of secrets, passwords, AWS keys, JWTs, PEM keys, private IPs (mapped to RFC 5737 TEST-NET), internal domains (`.example.test`), emails (`@example.invalid`), and local paths (`/workspace/masked_path_*`). | `keep` | Enterprise-approved models where only credentials and internal infra must be masked. |
| `l2` *(default)* | Everything in `l1` + strict 1-to-1 **bijective stem-level isomorphic mapping** across identifiers, packages, filenames, Protobuf, SQL, YAML, XML, and `go.mod`, preserving casing, acronyms, plurals, Go visibility, and Java class-filename sync. | `redact_non_ascii` (replaces non-ASCII/CJK comments with safe ASCII placeholders) | Daily AI-assisted feature work & bug fixing on proprietary Java, Go or Python services. |
| `l3` | Everything in `l2` + repository-wide Java/Go/Python definition mapping (types, functions/methods, fields and owned package/module bindings), local-symbol mapping, and comment stripping. | `strip` | Hide proprietary definitions even when they use ordinary English names. |

L3 indexes definitions and their uses across the eligible original repository **before** rewriting files, even for a selective export. For example, a Java `SpreadQuote` can become `CvType123456` in its filename, constructor, imports and MyBatis type attributes. Go uses uppercase or lowercase `CvType`, `CvFn`, `CvFld` and `CvVar` according to export visibility; eligible locals retain the `CvSym` / `cvSym` format. Restore understands these aliases in AI-added source and filenames, including the full dotted name in a Java `META-INF/services/<interface>` descriptor.

L3 is intentionally conservative: it does not assign a whole-name alias to unresolved selectors, external contracts, or names coupled to JavaBean/MyBatis bindings or existing package/tag stem mappings. An inherited Java method or a promoted Go method can satisfy an external interface without being declared on the implementing type; L3 keeps those names when it sees the external contract. It also keeps implicit JDK annotations such as `@Deprecated` distinct from unrelated project types. An explicit Go wire tag is not a Go field reference. Audit still checks unmapped words and secrets; compile and test the actual project when reflection, generators or dependencies outside the export are involved.

---

## First-Class Language & Restoration Guarantees

- **Java (`.java`, powered by `tree-sitter-java`):**
  - Synchronizes directory paths, `.java` filenames, `package` statements, internal `import`s, primary `public class`/`interface`/`enum`/`record` declarations, matching constructors, MyBatis XML (`namespace`, `resultType`, `parameterType`), and Maven `pom.xml` (`groupId`, `artifactId`).
  - Protects JDK and ecosystem libraries (`java.*`, `javax.*`, `jakarta.*`, `org.springframework.*`, `org.apache.ibatis.*`, `org.slf4j.*`, `lombok.*`, plus custom `protected_imports`).
- **Go (`.go`, `go.mod`, powered by `tree-sitter-go`):**
  - **Visibility Invariant:** Exported symbols (`PayrollLedger`) always stay uppercase-initial and unexported symbols (`payrollCache`) always stay lowercase-initial across forward export (L2 & L3) and reverse restore.
  - Synchronizes lowercase `package` names, struct tags (`json:"..." db:"..."`), raw backtick SQL literals, and internal `go.mod` module paths across all `.go` imports while protecting Go stdlib, public third-party modules, and executable Go compiler directives (`//go:build`, `// +build`, `//go:embed`, `//go:generate`, etc., preserved even under L3 `strip`).
- **Protobuf (`.proto`):** Schema packages, generator options, local import paths and filenames share the same stem mappings as the service code. For example, `payroll.proto`, `payroll_pb2`, `PayrollEntry` and Java's `getPayrollCode()` stay in step at L2 and L3. L3 keeps the stem spelling for the generated API; it does not independently rename it to opaque symbols. Imports under `google/protobuf/`, `google/api/` and `validate/validate.proto` remain intact. A slice rooted at a schema follows its local imports; `--deps skeleton` keeps the dependent wire contracts, including field numbers, but removes their comments. For a client-only slice, select the schema as another `--only` target if the reviewer needs it. No compiler or generated stubs are required for export.

- **Python (`.py`, `.pyi`):** Absolute and relative imports follow renamed package paths; `__init__.py` and `__main__.py` keep their names. L3 follows owned definitions and static module references such as `patch("package.service.method")`. It keeps leading underscores, dunders, properties and external contracts, and does not guess which class owns an unresolved attribute. An f-string's literal text and its interpolation expressions are handled separately.
  - Discovery reads `pyproject.toml` (including Poetry), `requirements*.txt`, `setup.cfg` and literal `setup(...)` metadata in `setup.py`. It never imports the package, evaluates setup code or installs dependencies. Computed imports, constructed attribute names and custom import hooks require review.
- **Casing, Acronym & Plural Fidelity:**
  - Round-trips `PascalCase`, `camelCase`, `snake_case`, `SCREAMING_SNAKE_CASE`, `kebab-case`, acronyms (`PayrollID`, `HTTPPayrollClient`, `getPayrollURL`, `XMLPayrollParser`, `isPayrollOK`), and singular/plural forms (`payroll`/`payrolls`, `subsidiary`/`subsidiaries`, `bonus`/`bonuses`).
- **Synchronized Config & Data Files:**
  - `.sql`, `.yml`/`.yaml`, `.xml`, `.properties`, `.json`, `.toml`, `.md`, `.env`, `go.mod` (including UTF-8 and UTF-16 LE/BE encoded text/configs). Opaque binary files (e.g., `.png`, `.jar`) are preserved verbatim during export and gated as uninspected (`opaque_binary`) by `cosveil audit` unless explicitly approved via `--allow-opaque-ext`. `.gitignore` rules (including bracket character classes) are enforced fail-closed during export.
- **Strict Bijectivity & Collision Guard:**
  - Every mapping namespace in `.cosveil/vault.json` enforces strict 1-to-1 injectivity (`forward.len() == reverse.len()`), deterministic HMAC-SHA256 allocation, and collision rejection against existing repository identifiers, English/programming words, language keywords/stdlib, and duplicate custom glossary entries.
- **Surgical `git diff` Restore & AI-Invented Symbols:**
  - Reads committed, staged, unstaged, untracked, renamed, and deleted shadow changes since the recorded baseline commit.
  - Reverse-maps **newly AI-invented symbols and brand-new files** containing mapped stems (e.g., `validateVelrikBatch` -> `validatePayrollBatch`, `VelrikAuditHelper.java` -> `PayrollAuditHelper.java`).
  - Checks SHA-256 hashes of original files before writing to abort safely on local conflicts without partial mutations, preserving untouched files, untouched original Chinese comments, line endings (CRLF/LF), and original git history.

---

## Installation (Build from Source)

Requires Rust **MSRV `1.64.0`** (`rust-version = "1.64"`, Edition 2021 — checked by the Linux CI job), a C compiler (for `tree-sitter`), and `git` on `PATH`. Tests also use Go 1.17+ and a JDK with `javac` for offline multi-file compilation, plus Python 3 with SQLite 3.25+ to compile and run an exported package and execute exported SQL. These are test tools, not CoSVeil runtime requirements.

```bash
# From the repository root:
cargo build --release --locked
```

The standalone offline binary is created at `target/release/cosveil` (`target\release\cosveil.exe` on Windows).

---

Tagged releases package stripped executables for Linux x64, macOS arm64/x64 and Windows x64 with `SHA256SUMS.txt`. Verify the downloaded archive against the checksum before extracting. The release gate reads the executable back from each archive and rejects build and user-profile paths, even if they came from a prebuilt standard library. Windows executables must also be free of PDB/CodeView and networking-DLL markers. Distribution uses Rust 1.85.1; Rust 1.64.0 remains the compatibility gate. A local MSRV build is not necessarily a distributable artifact.

## Native desktop companion (optional)

Place the verified **`cosveil-gui`** beside **`cosveil`** (both `.exe` on Windows). Git must be available locally. The archives are separate: CLI-only installations need no GUI libraries or display.

```sh
cosveil gui ./my-enterprise-repo
# For a nonstandard installation, pass a trusted absolute executable.
cosveil-gui --repo ./my-enterprise-repo --cli /opt/cosveil/bin/cosveil
```

If the header says *Uninitialized*, choose **Init repo**. **Export & slice** starts in full-export mode. Select a file to start a slice. If its last file disappears, export stops until you select a file or choose **Switch to full export**. **Handoff gate** audits the shadow and publishes a separately audited, Git-free copy. **Prompt studio** masks a private question or unmasks a reply without calling a model. **Changes** previews a pasted/dropped patch or a modified shadow. Review the original-side diff and conflicts before applying; changing **force** requires a new preview. Relative destinations are relative to the selected repository (for example, `../my-shadow`).

The native UI communicates through local subprocess pipes: no localhost service, WebView, telemetry or browser launch. **Session credentials** are bound to this checkout's directory identity. The GUI passes them to the CLI in its child environment, not in arguments, logs or files. It wipes its own buffers on clear; transient process-builder and OS copies are not guaranteed to be wiped. Choose a trusted offline vault provider: values in its JSON argument array become **provider arguments**, so keep keys out of that array. CJK rendering uses an installed system font. Snippets are off by default; treat the original prompt, unmasked output, clipboard and restore diff as private.

For automation, `cosveil restore --repo ORIGINAL --from SHADOW --dry-run --json` returns `applied`, `baseline_commit`, `plan_digest`, `operations` (paths, change kind and unified diff) and `conflicts`. After review, use the same inputs and force setting with `--apply --expect-plan <plan_digest>`. The CLI refuses a mismatch before writing, even if two binary changes have identical display text. `ingest` supports the same guard. The existing text report and unguarded CLI apply remain available.

## Quickstart

**Try the whole loop without a private repository.** With Git and the v2.1 binary available, run one of these from the checkout:

```powershell
.\examples\run-demo.ps1
```

```sh
sh examples/run-demo.sh
```

Both runners make disposable copies of three **100% synthetic** night-shift services: Spring/MyBatis, Go JSON and FastAPI with a Protobuf contract. Watch `MooringPolicy` become the same alias in the L3 code and the chat, open the `audit.html` saved **beside** the Git-free handoff, and review a one-line change from 24 to 36 slots. The runners ingest a simulated web patch; the originals keep their Chinese comments and locked vaults. [Demo inputs, optional offline service builds and binary overrides](examples/README.md).

### Use your own repository

```bash
# 1. Initialize CoSVeil inside your proprietary repository
#    Creates .cosveil/config.toml & .cosveil/vault.json and adds .cosveil/ to .gitignore
cosveil init ./my-enterprise-repo

# 2. Export an anonymized shadow workspace (default level: l2)
cosveil export ./my-enterprise-repo --out ../my-shadow-repo

# 3. Audit the working files and reachable Git history. Keep the shadow local.
cosveil audit ../my-shadow-repo --vault ./my-enterprise-repo/.cosveil/vault.json --config ./my-enterprise-repo/.cosveil/config.toml
# Exit code 0 = CLEAN, Exit code 2 = blocking findings detected

# 4. Publish only the audited, Git-free copy. Keep both directories outside the original.
cosveil handoff --repo ./my-enterprise-repo --from ../my-shadow-repo --out ../my-handoff
cosveil audit ../my-handoff --vault ./my-enterprise-repo/.cosveil/vault.json --config ./my-enterprise-repo/.cosveil/config.toml --html ../audit.html
# Copy returned edits into ../my-shadow-repo, never into the original directly.
cosveil status ./my-enterprise-repo

# 5. Preview reverse-mapped changes safely (dry-run is the default)
cosveil restore ./my-enterprise-repo --from ../my-shadow-repo --dry-run

# 6. Apply changes cleanly to the original repository
cosveil restore ./my-enterprise-repo --from ../my-shadow-repo --apply
```

---

## CLI Reference

The [complete v2.1 command synopsis](docs/ARCHITECTURE.md#5-v21-command-and-distribution-contracts) lists the mutually exclusive forms together. Check the installed binary with `cosveil --version`; `cosveil --help` and `cosveil <command> --help` print its accepted arguments.

### `cosveil init [path]`
Scan a repository, detect L1 secrets/infrastructure and unknown business stems, create or incrementally update `.cosveil/config.toml` and `.cosveil/vault.json`, and idempotently append `.cosveil/` to `.gitignore`.

| Flag | Description |
| :--- | :--- |
| `[path]` | Repository root path (defaults to `.`). |
| `--force` | Overwrite existing `.cosveil/config.toml`, `vault.json`, and `shadow-state.json`. |
| `--json` | Output initialization summary as JSON. |

### Keep the mapping vault encrypted

`init` still creates a plaintext `.cosveil/vault.json`. To protect its credentials and reverse mappings on disk, use a strong passphrase kept outside the original, shadow and handoff directories:

```sh
cosveil vault lock --repo . --passphrase-file ../private/vault.pass
cosveil vault status --repo . --json
```

The built-in format is unchanged from v1.3: RustCrypto's PBKDF2-HMAC-SHA256 (200,000 rounds) and ChaCha20-Poly1305. While locked, supply the same passphrase in `COSVEIL_PASSPHRASE` to commands that use the vault. Reads decrypt in memory; saves generate a fresh salt and nonce. `vault status` checks the envelope format without a passphrase, **not** its authentication tag.

Only run `cosveil vault unlock --repo . --passphrase-file ../private/vault.pass` if you want plaintext back **on disk**. Lock and unlock also accept `--passphrase-env NAME`, defaulting to `COSVEIL_PASSPHRASE`; a passphrase file loses just one final LF or CRLF, not surrounding spaces. An incorrect passphrase or damaged tag leaves the file unchanged. There is no password recovery. Locking does not erase prior copies or encrypt the source, config, or shadow-state file. Never share the vault, even encrypted.

#### Use an existing encryption provider instead

For a team with [age](https://github.com/FiloSottile/age/blob/main/doc/age.1.ronn) identities, point CoSVeil at the trusted executable and absolute key-file paths. This POSIX example assumes the recipients and matching identity already exist **outside the checkout**:

```sh
export COSVEIL_VAULT_SEAL_CMD='["/usr/bin/age","--encrypt","-R","/etc/cosveil/team.recipients"]'
export COSVEIL_VAULT_OPEN_CMD='["/usr/bin/age","--decrypt","-i","/etc/cosveil/team.identity"]'
cosveil vault lock --external --provider-label team-age
cosveil vault status --json            # inspects the v2 header; runs nothing
cosveil export . --out ../shadow       # checks the old vault and re-seals the update
```

Reads need only the open command; writes to an external vault need **both** commands and preserve its label. A plain `vault lock` still uses the built-in passphrase even when provider variables are set. `vault unlock` puts plaintext back on disk. Test recovery on a disposable vault before entrusting a real mapping file to a provider.

For a one-off operation, pass `--seal-cmd EXEC` and repeat `--seal-arg ARG`, or use `--open-cmd EXEC` and `--open-arg ARG` on unlock. An environment value is either one executable (spaces are literal) or a JSON array of individual arguments. Use an absolute path or a bare name from a trusted absolute `PATH` entry. Checkout-relative paths such as `./provider` are rejected; Windows providers must be `.exe` files. No shell is involved. The vault stores only the sealed bytes and optional public label—not the program, arguments or key. [Provider limits, GnuPG, GmSSL and KMS examples](docs/ARCHITECTURE.md#external-vault-providers).

### `cosveil prompt (--mask | --unmask)`

Write a question with the real names from your repository; paste only its masked version into chat. Run the reply through the same command in reverse. Neither step contacts a model.

```sh
cosveil prompt --repo ./my-enterprise-repo --mask --file question.md --out question-for-ai.md
cosveil prompt --repo ./my-enterprise-repo --unmask --file reply-from-ai.md --out reply-local.md
```

The command reads UTF-8 stdin and writes stdout unless you choose `--text`, `--file` or `--out`. Prefer stdin or a local file for secrets: literal arguments can appear in shell history. The default level is the latest export's, or `config.default_level` before export. Override it with `--level l1|l2|l3`. L1 translates only credentials and infrastructure; L2 adds stems and paths; L3 adds emitted definition and local aliases. Java, Go and Python fences can disambiguate names with different roles; SQL fences use the database vocabulary. Prose, Markdown formatting and line endings are retained, **not** scrubbed of all sensitive meaning. Review the result before sharing.

Prompting does not change the vault by default. A newly typed credential is masked, but a later process cannot reverse its placeholder until you repeat the original mask with `--update-vault`. Established aliases still reverse normally. For example, `cosveil prompt --mask --update-vault --file question.md` records the new L1 pairs locally. Keep both the original question and any unmasked replies private.

Use a separate `--out` file: an alias of `--file` is refused, and an unmasked reply cannot be written into a recorded shadow or handoff. The command refuses private metadata files and recognizable vaults, even when pasted on stdin. Label code fences (e.g. `java` or `properties`) so multi-line and space-separated credentials are masked as a single value. If a vault update reports that the vault changed, retry the original command against the current vault.

### Review structural evidence before masking

CoSVeil selects the analyzer from the filename and extension: Java, Go and Python use their bundled tree-sitter grammars; manifests, SQL and configuration use deterministic text analyzers. It does not infer a language from a model. `init --json` adds `findings` and `auto_protected_dependencies` to the existing summary.

- **OrgOrProject / High:** a Maven project coordinate, Go module path, Python distribution name or internal Java package root can identify a codename even when it is an English word. Generic components such as `com`, `api` and `service` are not evidence.
- **DomainEntity / High:** SQL relations, Java table annotations, MyBatis types, REST resource segments, Go field tags and Python model fields/table definitions identify business nouns. An `order` table is strong evidence of a domain role, **not** an instruction to mask every use of “order.” Existing dictionary defaults stand until you pin a decision.
- **PinyinInternal / High:** whole identifier segments must split into multiple valid Mandarin syllables after dictionary and technology exclusions. The normal minimum is five letters; `kehu` and a small list of high-signal words such as `yewu` and `kefu` are explicit short exceptions. **UnknownTerm / Medium** covers remaining unfamiliar identifier stems. Confidence describes the evidence, not the probability of a leak.
- Maven dependencies, plugins, known public parents and external Go requirements contribute dependency vocabulary. A private inherited Maven group and Go modules under the project’s own host/owner are internal, not automatically protected. This is a local heuristic, not verification of a dependency's origin or license. No registry is contacted. Pass the original vault to audit for the full discovered vocabulary (handoff does this by default). Without it, the artifact cannot whitelist an arbitrary word just by declaring a dependency.

### `cosveil classify [path]`

```bash
cosveil classify ./repo --export-prompt --out ../terms.json
cosveil classify ./repo --apply ../decisions.json --dry-run
cosveil classify ./repo --apply ../decisions.json
# From the initialized original; preinstall the model and keep the runner offline:
cosveil classify --export-prompt | ollama run qwen2.5-coder:7b --format json | cosveil classify --apply - --dry-run
```

Without `--out`, the JSON prompt goes to stdout. With it, the file must be new. Only terms, categories, confidence, fixed role/signal labels and occurrence counts are exported—not paths, raw source, comments or detected credentials. **The terms themselves are still private.** CoSVeil neither launches a model nor opens a socket; Ollama, llama.cpp or LM Studio is a separate process controlled by you.

Return an array such as `[{"term":"merchant","action":"mask","semantic_type":"domain","reason":"Internal billing terminology"}]`. Actions: `mask`, `protect`, `review`; semantic types: `org`, `codename`, `domain`, `tech`, `generic`. A single decision, a `{"decisions":[...]}` envelope and Markdown-fenced JSON also work. Apply rechecks candidates against the repository and validates the **whole** batch before an atomic config write. Mask pins a deterministic alias under `[stems]` (older `[stem_glossary]` files still load); protect adds to `protected_words`; review does not change policy. An applied change reserializes TOML, so comments/formatting may change. Dry-run leaves all files untouched.

### `cosveil handoff --from <SHADOW_DIR> --out <CLEAN_DIR>`

Run from the original repository or pass `--repo <REPO_DIR>`. CoSVeil recognizes the recorded shadow, skips its root `.git/`, copies all remaining regular files (including ignored files) into sibling staging, and audits **that copy**, not the source's Git history. Exit `0` publishes the audited directory by rename. On audit findings (exit `2`) it discards the candidate; an existing approved directory is left alone. A link, nested metadata or I/O error is a refusal (exit `1`), not approval. Do not edit source or destination during publication.

The output parent must exist and be outside the original repository and shadow. A nonempty destination must be the same directory this repository previously published (ownership is recorded only in the original’s `.cosveil/shadow-state.json`), and replacement requires `--force`; even then, linked trees and directories containing Git/private metadata are refused. If the Unix filesystem cannot report a reliable directory birth time, use a fresh destination instead. Optional `--vault <VAULT_JSON>` and `--config <CONFIG_TOML>` override the original's metadata. `--allow-opaque-ext <EXT>` is repeatable or comma-separated; `--show-snippets` and `--json` work as in audit. An approved opaque file is copied, **not inspected**.

### `cosveil status [path] [--json]`

Inspect config, mapping and L1 counts without editing the repository or its shadows. Each recorded export shows its level, presence, working tree versus baseline (modified/added/deleted), nonignored untracked files and commits beyond the baseline. For a slice, it also reports the number of full files and read-only skeletons. Renames count as a delete and add. Original drift compares the actual contents of **exported originals** against their export hashes, including originals not tracked by Git; a nonzero count warns about potential restore conflicts, not inevitable conflicts.

### `cosveil export [path] --out <SHADOW_DIR>`
Produce an offline anonymized shadow workspace initialized with a single clean baseline git commit (via isolated git subprocesses), and record shadow baseline state in `<original-repo>/.cosveil/shadow-state.json` (never inside `<SHADOW_DIR>`). Builds the replacement in a sibling staging directory, then renames the old directory aside. The old shadow is retained until the new baseline and metadata have been published; a failed rollback reports the recovery location. Do not edit the shadow or run another export during replacement. Always refuses non-empty unrelated directories, and refuses re-exporting over an existing shadow directory containing modified, untracked, ignored-extra, or newly committed work unless `--force` is passed.

| Flag | Description |
| :--- | :--- |
| `[path]` | Repository root path (defaults to `.`). |
| `--out <SHADOW_DIR>` | Destination directory for the shadow workspace (required). |
| `--level <l1\|l2\|l3>` | Override anonymization level (defaults to `default_level` in `config.toml`, initially `l2`). |
| `--only <REL_PATH>` | Include this original file or directory; repeat or separate targets with commas. |
| `--deps <full\|skeleton\|none>` | How to include internal dependencies. Requires `--only`; defaults to `full`. |
| `--force` | Overwrite an existing CoSVeil shadow directory even if it contains pending or committed edits (still refuses unrelated non-empty directories). |
| `--json` | Output export summary as JSON. |

#### Selective export: choose the files you intend to edit

```bash
# Edit one Java class; give the assistant API signatures for its internal dependencies.
cosveil export ./repo --out ../shadow --level l3 --only src/main/java/app/OrderService.java --deps skeleton

# No automatic context: both directories are explicit, full-content targets.
cosveil export ./repo --out ../go-shadow --only cmd/server,internal/model --deps none
```

`--only <REL_PATH>` accepts files and directories; repeat it or separate paths with commas. Paths are relative to the original repo, not the shell's current directory. Ignore rules still apply. Traversal, absolute paths, metadata directories, links in a target path and targets with no eligible files are refused. Selecting a directory never follows linked descendants, including Windows reparse points. **Without `--only`, export is unchanged; `--deps` alone is an error.**

- **`--deps full`** (default with `--only`): include full targets and their transitive internal dependencies. Java follows imports, fully qualified source type references, same-package sources and ancestor `pom.xml` files. A mapper interface brings its XML, and that XML brings referenced types and qualified cross-mapper bindings. A DTO has no reverse edge to SQL that consumes it; a mapper in the same package may still enter as a package sibling. Go follows same-directory package peers and imports that resolve to packages in local `go.mod` modules, including the owning manifests. Python resolves static imports against the local project first (including a local `mailbox.py`), in flat and `src/` layouts, including ancestor package initializers and repository packaging manifests. No registry or build tool runs.
- **`--deps skeleton`:** keep explicit targets in full, even when another target depends on them. In dependency Java, Go and Python files, Tree-sitter keeps declarations and signatures but replaces implementation bodies with stubs (Python: `raise NotImplementedError("cosveil:skeleton")` for functions and `None` for lambda bodies, including lambdas in defaults); Java initializer blocks become empty. Abstract and interface declarations without bodies stay that way. Protobuf dependencies keep their mapped schema with comments removed. Mapper XML and manifests, including `setup.py`, remain full files under the selected anonymization level.
- **`--deps none`:** include only the requested files or directory contents. Use it when no surrounding code should leave the repository.

Named Java packages are matched across eligible source roots. If separate modules reuse a package and the boundary matters, use `--deps none` and list the files you want. A skeleton is syntax-checked API context, not runnable code. Imports used only by removed Go bodies or a Java constructor requiring a particular superclass call can prevent a build. Declarations, field/constant values and comments outside removed bodies remain subject to normal anonymization and audit. Add reflective resources, generated files or `go:embed` assets explicitly when needed.

`status` shows how many files a slice contains and how many are read-only skeletons. Audit and handoff work as usual. Restore accepts edits to full files and genuinely new paths. **Omitted originals are not deletions.** Their names stay reserved privately, even if the corresponding originals are deleted later. A skeleton with changed bytes, path, read-only flag or Unix permission bits refuses the entire restore before any original is written—even with `--force` or `--dry-run`. To edit it, select its original path in a fresh export and keep the old shadow until its edits are safe.

Restore replaces an edited file using a completed sibling file, rather than writing through its inode. Slices also refuse edits to multiply linked originals. On Unix, two bind-mounted paths can name the *same directory*: replacing an entry there is visible through both. CoSVeil refuses aliases it can identify among recorded paths, not aliases outside that inventory. Use a checkout without bind mounts for isolation, and keep both trees and their mounts stable during restore. If your Unix files depend on custom ACLs or extended attributes, apply in a separate checkout: replacement preserves permission bits, not arbitrary extended metadata.

### `cosveil audit <SHADOW_DIR>`
Run the offline pre-flight privacy gate across the entire shadow handoff tree **independently of `.gitignore`**. Checks UTF-8 and UTF-16 (LE/BE) text files, rejects symlinks and NTFS reparse points (`symlink`), flags unapproved opaque binary files (`opaque_binary`), checks commit identities, messages and blob contents reachable from refs or reflogs plus flags nested `.git` directories (`git_history_leak`), and detects `.cosveil/`/vault leaks, structured JSON/XML/config passwords, high-entropy secrets (including multi-line Go raw strings and Java text blocks), AWS keys, JWTs, PEM private keys, JDBC/DSN credentials, emails, RFC 1918 IPs, internal domains, local OS paths, non-ASCII/CJK text and filenames, and unmapped unknown business vocabulary. An unquoted numeric JSON credential blocks export rather than leaking its value or changing its JSON type. Use an external string reference or exclude that file. Raw source lines and detected credentials are **redacted by default** in both text and JSON output unless `--show-snippets` is explicitly passed.

| Flag | Description |
| :--- | :--- |
| `<SHADOW_DIR>` | Shadow workspace directory to audit (required). |
| `--vault <VAULT_JSON>` | Optional path to `vault.json` so custom-pinned fake stems are recognized (audit works standalone without it). |
| `--config <CONFIG_TOML>` | Optional path to `config.toml` for custom audit thresholds or `allowed_unknown_words`. |
| `--format <text\|json>` | Report output format (`text` or `json`). |
| `--json` | Output audit report as JSON (shorthand for `--format json`). |
| `--html <FILE>` | Also write a standalone HTML certificate with no scripts or external resources. The exit status and stdout format are unchanged. |
| `--allow-opaque-ext <EXT>` | Explicitly approve opaque binary file extensions (repeatable or comma-separated, e.g., `--allow-opaque-ext png,jpg`); unapproved opaque files fail with exit code `2`. |
| `--show-snippets` | Include raw source line snippets in findings for local inspection (omitted/redacted by default to avoid leaking credentials into CI logs). |

For example, `cosveil audit ../my-handoff --html ../privacy-audit.html` writes a certificate even when findings cause exit `2`. The certificate must be outside the audited tree; the CLI will not overwrite a file it just inspected. The default certificate withholds source lines and sensitive location names; `--show-snippets` produces a local diagnostic copy, **not** a shareable redacted report. An approved opaque binary still counts as skipped, not inspected. Renaming a recognizable text vault (plaintext or encrypted) does not exempt it from the gate, even with an approved extension. An explicit `--vault` path must not traverse a symlink or reparse point.

### Return a web-chat patch with `cosveil ingest`

Ask for a plain unified diff against the **handoff's names and contents**. Save the reply without Markdown fences. Use the matching **local shadow**, not the Git-free handoff, as `--from`:

```sh
cosveil ingest ./original --from ../shadow --patch reply.diff          # preview
cosveil ingest ./original --from ../shadow --patch reply.diff --apply  # update both trees
# Or pipe the patch to: cosveil ingest ./original --from ../shadow --patch - --json
```

The preview shows **original** names and code: keep it local. Only named files are restored; other pending shadow edits stay put. Existing edits **in a named file** are included against its export baseline. Text hunks must match the current shadow at the stated lines. UTF-8 file additions and deletions are supported; binary patches, quoted/escaped Git paths, renames and mode changes are rejected. Patch input is capped at 16 MiB. For a rename, edit the local shadow and use ordinary `restore`.

If the patched bytes match the export baseline, ingest does not write the original—even if `--force` is set and the original has local additions. Adding or removing the final newline is a real edit. Neither ingest nor restore will overwrite a file recorded as opaque at export, even if its name ends in `.txt` and its shadow now contains text.

Review drift conflicts before using `--force`: it permits an existing original to have changed, **not** an overwrite by a new file, a bad hunk, a linked path or a skeleton edit. Re-export a skeleton as an explicit `--only` target if it needs changes. Apply needs a filesystem supporting hard links for rollback of existing files; keep both trees stable during the command.

### `cosveil restore [path] --from <SHADOW_DIR>`
Inspect all changes in `<SHADOW_DIR>` since its recorded baseline commit, reverse-map symbols, L1 placeholders, paths, and AI-invented identifiers/files, enforce path-traversal and nested `.git/`/`.cosveil/` safety guards, check original files for conflicts, and preview or apply the changes. On a case-insensitive destination, a case-only rename or two shadow paths that map to the same file are conflicts, even with `--force`. Restore also refuses edits when it cannot match each redacted comment to its original.

| Flag | Description |
| :--- | :--- |
| `[path]` | Original repository root path (defaults to `.`). |
| `--repo <REPO_DIR>` | Explicit original repository root path (alternative to positional `[path]`). |
| `--from <SHADOW_DIR>` | Shadow workspace directory containing AI edits (required). |
| `--dry-run` | Preview reverse-mapped diffs without modifying the original repo *(default; conflicts with `--apply`)*. |
| `--apply` | Apply reverse-mapped changes cleanly to the original repo *(conflicts with `--dry-run`)*. |
| `--force` | Allow original-side drift; never override a skeleton conflict or overwrite an omitted original from a slice. |

### Exit Codes
| Code | Meaning |
| :---: | :--- |
| `0` | Success, including a clean audit. An ordinary `restore --dry-run` returns `0` after printing the plan **even if it lists local conflicts**; it writes nothing. |
| `2` | `cosveil audit` or the staged handoff audit found privacy or unknown-vocabulary issues; clap also returns 2 for invalid command-line arguments. Check the diagnostic to distinguish them. |
| `1` | Runtime error (configuration, I/O or Git, for example), or a refused restore. A skeleton preflight conflict returns `1` even with `--dry-run`; applying an ordinary unresolved conflict also returns `1` without `--force`. |

---

## Configuration (`.cosveil/config.toml`)

Generated automatically on `cosveil init` and safely customizable per repository:

```toml
schema_version = 1
default_level = "l2"
comment_policy = "auto" # "auto" | "keep" | "redact_non_ascii" | "strip"
force_anonymize_stems = ["acme"]
protected_words = []
protected_imports = ["com.vendor.sdk"]
ignore_patterns = [".git/", ".cosveil/", "target/", "build/", "dist/", "node_modules/"]

[l1]
mask_secrets = true
mask_passwords = true
mask_ips = true
mask_domains = true
mask_emails = true
mask_local_paths = true
entropy_threshold = 4.2
min_secret_len = 20

[audit]
entropy_threshold = 4.2
min_secret_len = 20
check_non_ascii = true
check_unknown_vocab = true
allowed_unknown_words = []

[stems]
# Optional explicit pinned mappings (validated for strict 1-to-1 collision freedom):
# payroll = "velrik"
# subsidiary = "torvek"
```

---

## Measured: 200-file Java + Go workflow

**13.514 s** across seven fresh CLI processes in one local release-profile run: init **0.954 s**, export L2 **3.899 s**, export L3 **4.709 s**, L3 shadow audit with HTML **2.020 s**, Git-free handoff **0.570 s**, restore preview **0.646 s**, apply **0.712 s**. Per-phase displays truncate to milliseconds; the total uses the untruncated durations.

The fixture contains 66 Java, 66 Go, 33 SQL and 33 YAML files plus a Go manifest and an ignore file (17,384 input bytes). Windows 10 x64, Ryzen 7 4800H, Rust 1.64.0 MSVC optimized CLI, Git 2.30.0.windows.2, local temporary storage and a **plaintext** benchmark vault. Process startup, local Git and filesystem I/O are included; compilation, fixture generation and assertions are not. This is one small-file observation, not a throughput guarantee or a vault-encryption benchmark. [Workload, correctness checks and reproduction command](docs/ARCHITECTURE.md#6-reproducible-workload).

## License

Licensed under the [MIT License](LICENSE).
