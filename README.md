# PS5 Payload Compatibility

A PS5 ELF payload with a browser interface for recognised 14.42 SDK conversions.
It works offline and never launches a selected payload.

**v0.1.0 has one conversion rule. It is not a universal firmware converter.**
It repairs a recognised SDK startup issue; it cannot fix every payload or all
of a payload's firmware-dependent application code.

[Download the ELF](https://github.com/gangouskhan/ps5-payload-compat/releases/latest/download/payload-compat-fw1442.elf)
· [Releases and checksums](https://github.com/gangouskhan/ps5-payload-compat/releases)
· [Test results](TESTING.md)

## Install and open

Requirements: a homebrew-enabled PS5, a working ELF loader or Payload Manager,
and free storage under `/data` for the backup and converted copy. The published
build and converted output target **14.42**, the console firmware used in testing.

1. Download `payload-compat-fw1442.elf` from the release linked above.
2. Upload it to Payload Manager and launch it, or use your usual ELF loader.
3. The payload attempts to open **`http://127.0.0.1:8094/`** in the PS5 browser.
4. If it does not open, use **`http://<PS5-IP>:8094/`** from a phone or computer
   on the same network. Replace `<PS5-IP>` with your console's address.

No PSN sign-in, internet connection, DNS change or external service is required.
Closing the browser does not stop the server. Relaunching the same version
reuses its server and attempts to open the interface again. Restarting the
console stops it. A conflicting application on port 8094 is not stopped.

## Scan, convert and restore

Select an ELF from Payload Manager or browse `/data` and `/mnt`. A scan returns
one of: convertible, a recognised 14.42 runtime, needs review, unsupported, or
invalid. Creating a copy writes an original backup and a separate fixed ELF
under `/data/payload-compat/jobs/`. It leaves the selected file unchanged.

1. Select a candidate ELF and read its scan result. Scanning makes no changes.
2. If it says **Ready to make a 14.42 copy**, choose
   **Create 14.42 copy + backup**.
3. Open **Copies & backups**. Download the fixed ELF, or use
   **Replace selected file** to install it at the selected source path.
4. Launch-test the result yourself. If needed, stop that payload and use
   **Restore original** to put the verified backup back at its source path.

Stop the selected payload before replacing its file. Replacing a file does not
stop a running instance, and this tool does not execute the converted copy.

Copies & backups offers downloads, a conversion report, **Replace selected file**
and **Restore original**. Replacement and restore verify both saved checksums
and the current source. An unrelated modification blocks replacement. There is
no automatic launch test: a converted runtime does not prove every application
feature works.

| Result | Meaning |
| --- | --- |
| Ready to make a 14.42 copy | Exactly one verified conversion rule matched. |
| 14.42 SDK runtime recognised | A known native or converted 14.42 SDK runtime matched; no conversion is offered. Application behavior still needs testing. |
| Needs review | Embedded ELF components or multiple matching runtimes were found; no changes are made. |
| No supported conversion rule | The ELF is valid but no rule matched. It may already work; this is not proof that it is incompatible. |
| Not a supported ELF | The format, architecture or ELF layout is unsupported. |

## Backup storage

Each `/data/payload-compat/jobs/<backup-id>/` directory contains:

- `original.elf`: the exact input before conversion.
- `converted-fw1442.elf`: the separately verified result.
- `record.bin`: source path, checksums and metadata needed by automatic restore.

The interface also offers a downloadable JSON report. Keep the whole directory
to retain automatic restore. Backups are not removed automatically; repeating
the same conversion at the same path reuses its verified backup.

Replacement and restore verify both stored files and the current source. They
refuse unrelated changes, write a temporary file beside the source, and rename
it into place while preserving permissions. Files inside the tool's own backup
storage cannot be replaced using these buttons. Missing source paths are not
automatically recreated; the original can still be downloaded for manual recovery.

## Supported rules

The first conversion rule recognises the complete, normalised 3,645-byte SDK
`__kernel_init` function independently verified in the installed legacy Garlic
and TorBox builds. It also recognises their already converted form. It supports
other ELFs with that exact runtime, including stripped files; filenames and
symbol names are not used to decide eligibility. See [RULES.md](RULES.md).

It replaces the 13.60 firmware case and five kernel-profile values. These
copies are **14.42 only**. Other firmware cases are retained. A second fingerprint
recognises the native 14.42 SDK runtime used in our klogsrv rebuild.

Unknown code, ambiguous matches, invalid address references and payloads with
embedded ELF components are left unchanged. Different SDK builds and embedded
helpers need separately verified rules. Files are limited to 64 MiB.

- Supported inputs are regular, little-endian **x86-64 ELF executables**.
  Stripped files can match, but symbolic-link selections are refused.
- SELF containers, PKGs, FFPFSC images, archives and 32-bit executables are not
  converted. Put a candidate ELF on the console first; there is no browser upload
  feature in this release.
- Custom kernel hooks, graphics patches, process offsets, missing dependencies
  and application bugs are outside this rule. The tool does not perform a source
  rebuild or replace the entire SDK in a binary.
- Different SDK versions or compiler output can need another verified rule.
  Rebuilding this tool with a newer SDK does not automatically add such rules.

## Local-network access

**There is no login authentication. Anyone who can reach port 8094 on your LAN
can open the interface and use its file actions.** Use a trusted local network
and do not forward this port to the internet.

The per-run action token, Origin checks and numeric-IP Host checks help prevent
unwanted browser requests. They do not restrict other devices that can reach
the server. The payload has privileged access to the selected console files;
it is a compatibility tool, not a malware scanner.

## Troubleshooting

- **Page unavailable:** check the ELF loader, console IP and port 8094. Try
  launching the entry again or use the phone/computer URL above.
- **Refresh before making changes:** reload the browser page. Tokens change
  when the server restarts.
- **Unsupported on a working payload:** unsupported means no verified rule
  matched. Do not force a conversion.
- **Selected file changed:** scan it again. Stale scans and unrelated source
  modifications are refused.
- **Checksum failure:** keep the backup directory and inspect it before manual
  recovery. Automatic replacement is refused.
- **Converted payload crashes:** stop it and restore the original. Other
  firmware-dependent code may need an upstream update or source fix.

## Build

Requires a PS5 payload SDK with firmware 14.42 support and target OpenSSL
headers/static libcrypto. The published ELF used SDK commit
[`dfcd88c5b30c6afd60a8ee771e46fef23e6a6aa0`](https://github.com/ps5-payload-dev/sdk/commit/dfcd88c5b30c6afd60a8ee771e46fef23e6a6aa0)
and OpenSSL 3.5.2. Build with existing toolchains:

```sh
make ps5 SDK=/path/to/ps5-payload-sdk CRYPTO=/path/to/target/user/homebrew
```

Output: `build/payload-compat-fw1442.elf`. `PS5_PAYLOAD_SDK` can supply the SDK
path, and `CRYPTO` defaults to its `target/user/homebrew` directory. The project
does not bootstrap or download the toolchains for you.

For host integration tests, install Clang, Python 3 and OpenSSL development files:

```sh
make host
make test
make clean
make test HOST_FLAGS='-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined'
```

The public suite uses synthetic fixtures. One additional integration test uses
independently linked real payload fixtures when available locally and is skipped
in a public checkout. The initial local validation passed all 27 tests, including
that optional test. No complete third-party payload binaries are bundled. See
[TESTING.md](TESTING.md) for the console checks and their limits, including the
PS5 automatic-browser-navigation test that was deferred during another upload.

Generated rule data is checked in and does not require Capstone to build. Rule
regeneration uses `tools/make_rules.py` with two independently linked legacy
SDK fixtures and a native 14.42 SDK fixture. Whole payloads are never embedded
or distributed with this project. `generated/rules.json` records the SDK code
fingerprints and verified edits.

All UI assets are embedded. The server accepts numeric IP/localhost Host headers,
uses a random per-run token for actions, checks browser Origin headers, and serves
no external scripts. The browser interface should be used on a trusted local
network. Backups are private files and are not removed automatically.

Source is GPL-3.0-or-later. SDK pattern attribution is in RULES.md. OpenSSL is
used through its existing SHA-256 API solely to verify file integrity.
