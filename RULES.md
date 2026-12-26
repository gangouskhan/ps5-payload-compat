# Verified SDK rules

The generated patterns contain PS5 payload SDK startup machine code, normalised
only at direct external PC-relative references. They contain no application UI,
account information, game assets or full payload binaries.

SDK source: https://github.com/ps5-payload-dev/sdk, GPL-3.0-or-later.
Copyright John Törnblom and contributors. Firmware 14.42 profile reference:
`dfcd88c5b30c6afd60a8ee771e46fef23e6a6aa0`, `crt/kernel.c`.

The complete legacy function is identical in two independently linked fixtures
after normalisation. Internal branches, register choices, instructions, all
unmasked constants and structure offsets must match. Each masked external
reference must still point into a mapped ELF segment; call/jump references must
point into an executable segment. Scanning requires exactly one matching
function entirely inside a file-backed executable PT_LOAD segment.

Legacy conversion edits relative to the function start:

| Offset | Original | 14.42 |
| --- | --- | --- |
| 0x1e1 | 0x13600000 | 0x14420000 |
| 0x1f8 | 0xff340000 | 0xff320000 |
| 0x209 | 0x028c9e80 | 0x028d9ea0 |
| 0x21a | 0x00d9c064 | 0x00da4064 |
| 0x22b | 0x0314b510 | 0x0315b510 |
| 0x23b | 0x02098228 | 0x020a8878 |

This changes 11 individual bytes. The rest of the selected ELF is retained.
The output is rescanned and its runtime must match the converted fingerprint.
The original is backed up, fsynced and read back before conversion is published.

The new native 14.42 SDK fingerprint is recognition-only. It does not modify a
payload. Embedded ELF images cause a review result even if an outer runtime is
recognised, because an inner helper may need another conversion.

These are runtime rules, not a malware scanner or a complete application
compatibility proof. Adding a rule requires independent fixtures, known-good
console behavior, explicit patch boundaries and regression tests.
