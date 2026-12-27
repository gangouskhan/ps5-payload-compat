# PS5 Payload Compatibility

A PS5 ELF payload with a browser interface that automatically targets supported
14.xx firmware when converting recognised SDK startup code.
It works offline and never launches a selected payload.

**v0.2.0 supports seven explicit firmware targets and one conversion rule.**
It repairs a recognised SDK startup issue; it cannot fix every payload or all
of a payload's firmware-dependent application code.

[Download the ELF](https://github.com/gangouskhan/ps5-payload-compat/releases/latest/download/payload-compat-auto14.elf)
· [Releases and checksums](https://github.com/gangouskhan/ps5-payload-compat/releases)
· [Test results](TESTING.md)

## Install and open

Requirements: a homebrew-enabled PS5, a working ELF loader or Payload Manager,
and free storage under `/data` for the backup and converted copy. The published
build automatically selects **14.00, 14.10, 14.20, 14.22, 14.23, 14.40 or 14.42**
from the running console. Other firmware is refused; a 14.xx prefix alone is not
enough. Each converted output targets one selected firmware.

All seven targets passed host conversion tests. **Only 14.42 has prior console
validation, using v0.1.0; v0.2.0 has not yet had a live console test.**

1. Download `payload-compat-auto14.elf` from the release linked above.
2. Upload it to Payload Manager and launch it, or use your usual ELF loader.
3. The payload attempts to open **`http://127.0.0.1:8094/`** in the PS5 browser.
4. If it does not open, use **`http://<PS5-IP>:8094/`** from a phone or computer
   on the same network. Replace `<PS5-IP>` with your console's address.

No PSN sign-in, internet connection, DNS change or external service is required.
**Updating from v0.1.0:** replace its Payload Manager ELF with the new file,
then restart the console before launching it. An already running old server
keeps its old code; this version refuses to silently reuse a different version.
Existing backup directories can stay in place.

Closing the browser does not stop the server. Relaunching the same version
reuses its server and attempts to open the interface again. Restarting the
console stops it. A conflicting application on port 8094 is not stopped.

## Scan, convert and restore

Select an ELF from Payload Manager or browse `/data` and `/mnt`. A scan returns
one of: convertible, a recognised runtime for this firmware, needs review,
unsupported firmware, unsupported runtime, or invalid. Creating a copy writes an original backup and a separate fixed ELF
under `/data/payload-compat/jobs/`. It leaves the selected file unchanged.

1. Select a candidate ELF and read its scan result. Scanning makes no changes.
2. Confirm the detected target at the top of the page. If it says
   **Ready to make a [firmware] copy**, choose **Create [firmware] copy + backup**.
   There is no console target selector: the console determines its own target.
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
| Ready to make a [firmware] copy | Exactly one conversion rule matched; the target is this console’s firmware. |
| [Firmware] SDK runtime recognised | A known native or converted SDK runtime matched for this firmware; application behavior still needs testing. |
| Console firmware is not supported | No allowed target matches this console. Conversion and replacement are blocked; existing backups can still be restored. |
| Needs review | Embedded ELFs, ambiguous runtimes, or a copy targeting different firmware. No conversion is offered. Restore that copy’s original before converting for this console. |
| No supported conversion rule | The ELF is valid but no rule matched. It may already work; this is not proof that it is incompatible. |
| Not a supported ELF | The format, architecture or ELF layout is unsupported. |

## Backup storage

Each `/data/payload-compat/jobs/<backup-id>/` directory contains:

- `original.elf`: the exact input before conversion.
- `converted-fwXXXX.elf`: the separately verified result, such as
  `converted-fw1400.elf` or `converted-fw1442.elf`.
- `record.bin`: source path, checksums and metadata needed by automatic restore.

The interface also offers a downloadable JSON report. Keep the whole directory
to retain automatic restore. Backups are not removed automatically; repeating
the same conversion at the same path for the same target reuses its verified
backup. New backup identities include the target firmware. v0.1.0 backup records
remain readable and retain their original identities; they target 14.42.

A saved copy can only be installed through **Replace selected file** when its
target matches the running console. **Restore original** remains available
across firmware versions, subject to the normal checksum and source guards.
An existing conversion is not automatically retargeted: restore its original
and convert that original for the current console.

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

It replaces the 13.60 firmware case with the automatically detected target and
updates five kernel-profile values shared by the seven allowed 14.xx versions
in SDK commit `dfcd88c`. It changes 11 bytes for each target. The converted
14.xx case accepts that target only; it is not one multi-firmware output. Other
pre-existing firmware cases are retained, but are outside this release’s target
and validation claims. The replaced 13.60 case is no longer available.

A second fingerprint recognises the native SDK runtime used in our klogsrv
rebuild, whose firmware table includes all seven allowed versions. Recognition
does not prove the payload’s own application code works on each version.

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

Requires a PS5 payload SDK with the listed 14.xx profiles and target OpenSSL
headers/static libcrypto. The published ELF used SDK commit
[`dfcd88c5b30c6afd60a8ee771e46fef23e6a6aa0`](https://github.com/ps5-payload-dev/sdk/commit/dfcd88c5b30c6afd60a8ee771e46fef23e6a6aa0)
and OpenSSL 3.5.2. Build with existing toolchains:

```sh
make ps5 SDK=/path/to/ps5-payload-sdk CRYPTO=/path/to/target/user/homebrew
```

Output: `build/payload-compat-auto14.elf`. `PS5_PAYLOAD_SDK` can supply the SDK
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
in a public checkout. The v0.2.0 local validation passed all 34 tests, including
that optional test. The firmware matrix is host simulation, not hardware testing
of seven console versions. No complete third-party payload binaries are bundled. See
[TESTING.md](TESTING.md) for the console checks and their limits, including the
PS5 automatic-browser-navigation test that was deferred during another upload.

The host binary defaults to no conversion target. For development only, use
`--test-firmware 14.42` (or another version) to simulate the firmware input.
This argument is excluded from the PS5 build and is not a browser option.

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
