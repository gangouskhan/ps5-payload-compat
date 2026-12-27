# PS5 Payload Compatibility v0.2.0 — automatic 14.xx targeting

The converter now reads the running PS5 firmware and automatically creates a
matching copy for recognised legacy SDK payloads.

Supported targets: **14.00, 14.10, 14.20, 14.22, 14.23, 14.40 and 14.42**.
Each converted ELF targets the detected version; this is not one converted ELF
that works across every 14.xx firmware. Unknown versions are refused.

## Install or update

1. Download **payload-compat-auto14.elf** and upload it to Payload Manager,
   replacing the old converter ELF, or launch it with your usual ELF loader.
2. If an older converter is running, **restart the PS5** before launching the
   new one. Existing backup folders can stay in place.
3. Open the payload. It attempts to open `http://127.0.0.1:8094/` on the PS5.
   A phone or computer on the same LAN can use `http://<PS5-IP>:8094/`.
4. Confirm the automatically detected target, select an ELF and scan it.
   Eligible inputs offer **Create [firmware] copy + backup**.
5. Download the copy or use **Replace selected file**, then launch-test it.
   **Restore original** keeps the normal checksum and source guards.

No internet connection, PSN sign-in or DNS change is required.

## Changes

- Seven explicit firmware targets using the shared SDK kernel profile.
- Target-aware scan results, filenames, reports and backup identities.
- Saved outputs for another firmware cannot be installed by the replacement
  action. Restore the original and convert for the current console instead.
- Existing v0.1.0 backups remain readable, downloadable and restorable.
- A running old server produces a restart instruction instead of being silently
  reused as the new version.

## Limits and validation

There is still **one conversion rule**, for the exact legacy SDK startup
verified in the Garlic and TorBox fixtures. It replaces the 13.60 case and five
kernel-profile values. Unknown builds, embedded ELFs, custom hooks and
application-specific firmware dependencies still need separate work.

All 34 host integration tests passed normally and with ASan/UBSan, including
the seven-target conversion matrix. The PS5 ELF builds successfully.
**v0.2.0 has not yet had a live console test. Only 14.42 has prior console
validation, with v0.1.0; the other six targets are host-tested against the SDK
profile.** No automatic launch test of converted payloads is performed.

Port 8094 has no login authentication: use a trusted LAN and do not expose it
to the internet. See README.md, RULES.md and TESTING.md for details.

## Assets

- `payload-compat-auto14.elf`: the PS5 payload.
- `payload-compat-v0.2.0-source-and-elf.zip`: application source and matching ELF.
- `ps5-sdk-dfcd88c-source.tar.gz`: exact SDK source used to build the runtime.
- `build-info.json`: build inputs, hashes and validation limits.
- `SHA256SUMS`: asset integrity checksums.
