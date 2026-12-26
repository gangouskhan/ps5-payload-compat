# v0.1.0 — initial 14.42 SDK compatibility tool

PS5 ELF payload with an offline browser interface for recognised SDK runtime
conversions. Open `http://127.0.0.1:8094/` on the PS5, or
`http://<PS5-IP>:8094/` from another device on your LAN.

## Download and use

1. Download **payload-compat-fw1442.elf** and upload it to Payload Manager.
2. Launch it and select a candidate ELF from Payload Manager or Browse files.
3. Scan it. If the verified rule matches, create the separate fixed copy and
   backup, then choose whether to replace the selected file.
4. Launch-test the result yourself. Restore original is available for a file
   replaced through the tool, provided its backup and current checksum match.

The complete instructions are in the repository README.

## Coverage and limitations

- One conversion rule: the complete legacy SDK startup runtime verified in the
  tested Garlic and TorBox builds. Other files with the exact same runtime can
  match. This is not a universal 14.42 converter.
- Six verified edits change 11 bytes. Output targets **14.42 only** and replaces
  the old 13.60 firmware case.
- A second fingerprint recognises the known native 14.42 SDK runtime without
  changing it. Different or already-working builds may still be unsupported.
- Embedded helpers, ambiguous matches, unknown runtimes and unsupported formats
  are refused. Regular x86-64 ELF files only, up to 64 MiB.
- A successful conversion proves the supported edit and file integrity, not
  complete application compatibility. No selected payload is executed.
- No login authentication: use only on a trusted LAN and do not expose port 8094
  to the internet.

## Validation

27 local integration tests passed normally and under ASan/UBSan, including an
optional test using two independent real payload fixtures. Public CI skips that
private-fixture test. Native 14.42 console tests passed scan, backup, conversion,
downloads, replacement and restoration on an isolated temporary copy; no
production payload was replaced. Browser controls were tested from a computer.
Automatic PS5 browser navigation was not invoked during the original console
test because another upload was in progress. See TESTING.md.

## Assets

- **payload-compat-fw1442.elf** — tested console build.
- **payload-compat-v0.1.0-source-and-elf.zip** — project source, documentation,
  licences and the same ELF. No private test fixtures or console logs.
- **build-info.json** — build and validation metadata without local paths.
- **ps5-sdk-dfcd88c-source.tar.gz** — the pinned GPL SDK source used by the build.
- **SHA256SUMS** — checksums of the release assets.
