# Security policy

CoSVeil reduces what leaves an engineering workstation. It is **not** a sandbox for a coding agent, a secrets manager, a guarantee of anonymity or a compliance certification. Approval to share a handoff must come from the data owner.

## Trust boundary

- **Keep private:** the original checkout, all of `.cosveil/`, the local shadow (including its Git database), the original prompt, unmasked replies, restore diffs and diagnostic logs. Trust the machine, Git executable and OS account that operate on them.
- **Candidate for sharing:** only the Git-free directory published by `handoff`, after policy and human review. Handoff audits that exact staged tree, not just the selected filenames. A later edit invalidates that observation. Keep its HTML report outside the inspected tree.
- **What can survive masking:** control flow, algorithms, dataset shape, timing constants, ordinary words, prose and sensitive semantics. Unrecognized formats or secrets can escape heuristic detection. Opaque binaries are copied, not inspected; an extension allowlist accepts that risk, it does not inspect the bytes. Neither a zero score nor a redacted HTML report authorizes disclosure. Do not share `--show-snippets` output.
- **At rest:** `init` creates a plaintext vault containing reversible mappings and original literals. `vault lock` uses PBKDF2-HMAC-SHA256 (200,000 iterations) and ChaCha20-Poly1305 with fresh OS randomness. Use a strong private passphrase; implicit reads decrypt in memory. `vault unlock` intentionally restores plaintext to disk; `vault status` is not tag verification. Locking cannot erase old copies, protect an exposed process/environment, encrypt source/config/state or recover a lost passphrase. The tests include standard vectors; this is not an independent cryptographic audit.
- **Returning edits:** review the diff with `restore --dry-run` against the original. A preview can print conflicts and still return success. Review AI-authored code as untrusted before running it; compile/test in your normal isolated build environment after apply. Restore is not a multi-file filesystem transaction. Keep a recoverable original and do not race a writer.

## Verify the air-gap boundary

Use a **disposable offline VM**, not firewall changes on your workstation. Prepare a trusted Git installation and either the release and its checksum or a pre-populated, pinned toolchain/cache before disconnecting. CoSVeil does not install a model, proxy requests, contact registries or require network interfaces. Package managers, an editor with extensions and an external model are separate programs.

1. **Inspect the source and dependency graph.** From the checkout, run `git grep -nE 'std::net|Tcp(Stream|Listener)|UdpSocket|WSAStartup|WinHttpOpen|InternetOpen[AW]' -- src`. No matches is the expected result (Git exit 1). Review newly added FFI, process/loader calls and dependencies too: string searches alone cannot establish absence of network behavior.
2. **Verify the actual archive.** Compare `Get-FileHash -Algorithm SHA256 <archive.zip>` with the checksum from your trusted distribution channel. From this checkout, with the ZIP in the current directory, run:

   ```sh
   python -B -c "import runpy; from pathlib import Path; runpy.run_path('.github/release.py')['inspect_archive'](Path('cosveil-x86_64-pc-windows-msvc.zip'), 'cosveil.exe', [Path.cwd(),Path.home()])"
   ```

   It reads the executable *from the ZIP*, rejects extra entries and scans ASCII/UTF-16 markers for build/profile paths, PDB/RSDS and common networking DLLs. Extract into a fresh directory. Independently inspect `dumpbin /imports cosveil.exe` and `dumpbin /headers cosveil.exe` in a Visual Studio developer prompt: no `ws2_32`, `wsock32`, `mswsock`, `winhttp` or `wininet` imports (including delay imports), no CodeView debug entry or PDB reference. A COFF-group debug directory is not a CodeView record.
3. **Exercise the binary with networking unavailable.** In that isolated VM, point `examples/run-demo.ps1 -Cosveil <extracted-exe>` (or `COSVEIL_BIN=/path/to/cosveil sh examples/run-demo.sh`) at the verified executable. Both cases should publish a clean handoff, translate chat and restore one line. For runtime evidence, record attempted network operations for both the CLI **and its Git children** with your OS monitor while running it. A successful disconnected run demonstrates no network *dependency* for these paths; a trace and import inspection are complementary, not a proof for all possible inputs or host components.

## Report a suspected vulnerability privately

Use the upstream project's private security-reporting channel if available. If none is advertised, open a public issue **only to request a private contact**; do not post the technical details there. A maintainer can then arrange a confidential exchange. No dedicated mailbox, response deadline or bounty is promised here.

Include the CLI version, platform, affected command, expected boundary and the smallest **synthetic** example that shows what went wrong. Do not send proprietary code, raw credentials, passphrases, either form of a vault, or unredacted audit output. If a real credential may have been exposed, follow your organization's incident and rotation procedure rather than waiting for a software fix.
