---
name: Bug report
about: Something doesn't work the way it should
title: ""
labels: bug
assignees: ""
---

**Is this a security vulnerability?** If it involves a seed leaking, app lock being bypassed, the
vault file being corrupted, or anything else that could expose or destroy someone's
two-factor-authentication codes, please don't file it here — use GitHub's private vulnerability
reporting (Security tab → Report a vulnerability) instead. See `SECURITY.md`.

## What happened

A clear description of the bug.

## What you expected instead

## Steps to reproduce

1.
2.
3.

## Platform

- [ ] iOS — device/simulator and OS version:
- [ ] Android — device/emulator and OS version:
- [ ] Rust core only (building/testing `core/` directly)

## Version / commit

Output of the app's About screen's version + build hash, or `git rev-parse --short HEAD` if
you're building from source.

## Anything else

Logs, screenshots, or a minimal reproducing file (never a real account's seed — use a throwaway
test secret if a vault/export file is needed to reproduce).
