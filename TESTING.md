# Validation of 0.2.0

Validated on 2026-12-27.

- Host build and PS5 ELF build pass with `-Wall -Wextra -Werror`.
- All 34 integration tests pass normally and with AddressSanitizer and
  UndefinedBehaviorSanitizer, including the optional private real-fixture test.
  A public checkout skips that one test because full third-party payloads are
  not distributed.
- Host matrix covers 14.00, 14.10, 14.20, 14.22, 14.23, 14.40 and 14.42:
  automatic selection from simulated firmware input, exact output bytes,
  target-specific output names, 11 changed bytes, unchanged original, repeated
  conversion identity, output rescan, native SDK recognition, replacement with
  permission preservation, and restoration from a different firmware.
- Wrong-firmware copies cannot be installed through the replacement API and
  are flagged for review by the scanner. Backup identities include firmware.
- No target, 13.60, unknown 14.41/14.99 and 15.00 refuse conversion. A browser
  request cannot override the console-derived target. Changing a record's
  target without changing its identity is rejected.
- Real v0.1.0 record layout is exercised for listing, downloading, replacing and
  restoring, without migrating or rewriting the stored record.
- Reusing a same-version server works; a different running version produces a
  restart instruction instead of presenting the old interface as the new one.
- Local browser testing under a simulated 14.20 console verified the automatic
  target badge, eligible scan, copy creation, replacement, restoration and
  correct button states. No browser console errors were captured.
- The PS5 ELF uses the same SDK commit and static libcrypto as v0.1.0. Firmware
  simulation arguments are not compiled into the PS5 payload.

**v0.2.0 has not yet been tested on a live console.** The seven-version matrix
is a host test of generated files and file operations. Prior console validation
is limited to 14.42 with v0.1.0, detailed below; it does not establish hardware
validation of the other six targets or every converted application's features.

## Prior validation of 0.1.0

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
