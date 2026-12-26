# Validation of 0.1.0

Validated on 2026-12-26.

- Host build: Clang, `-Wall -Wextra -Werror`.
- 27 integration tests passed normally and with AddressSanitizer and
  UndefinedBehaviorSanitizer. Tests include invalid and mutated ELF headers,
  stripped files, ambiguous signatures, embedded helpers, bad references,
  stale scans, corrupted backups, symlinks, HTTP framing, Origin/token checks,
  copy/download integrity, replacement and restoration, and server relaunch.
- Two independent real payload fixtures reproduced the exact SHA-256 of the
  previously working Garlic and TorBox 14.42 fixes. Only 11 bytes differ in each.
- Native PS5 build used SDK `dfcd88c5b30c6afd60a8ee771e46fef23e6a6aa0`.
- On a PS5 running 14.42, the HTTP interface listed Payload Manager's files,
  scanned an isolated legacy Garlic copy, created and verified its backup and
  converted output, downloaded both with matching checksums, replaced the
  isolated input, and restored its exact original bytes.
- The installed working Garlic payload was scanned read-only and correctly
  recognised as already converted. No production payload was replaced by tests.
- Browser testing verified file browsing, the eligible scan result, creation
  of the copy/backup, and the resulting download/replace/restore controls.
  JavaScript produced no captured console errors; the narrow layout fitted its
  viewport without horizontal overflow.
- Console test files and their temporary backup record were removed afterward.

The first console server was started without automatic browser navigation
because Web File Manager had an unrelated large upload running. The normal
release ELF enables PS5 browser launch and reuses an existing server on relaunch;
automatic navigation on the PS5 was not invoked during that upload.

These tests verify supported runtime conversion and file operations. They do
not establish application compatibility for every payload that shares an SDK
runtime, and the tool does not execute converted payloads.
