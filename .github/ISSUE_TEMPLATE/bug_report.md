---
name: Bug report
about: Show a reproducible behavior difference using synthetic data
title: ""
labels: ""
assignees: ""
---

**Before posting:** for a suspected privacy or security vulnerability, follow [SECURITY.md](../../SECURITY.md) instead of disclosing details here. Do not attach a vault, real credentials, private code, or unredacted diagnostics.

**Expected / observed**
What should have happened? What actually changed or was refused? Include the exit code.

**Smallest synthetic reproduction**
List the commands and a few invented input lines. For restore, distinguish original, shadow and handoff, and preview versus apply.

**Environment**
`cosveil --version`, OS, Git version, and (for build issues) `rustc -Vv` without private paths.
