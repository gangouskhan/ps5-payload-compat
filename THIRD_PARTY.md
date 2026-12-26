# Third-party components

The ELF links the PS5 payload SDK runtime at commit
`dfcd88c5b30c6afd60a8ee771e46fef23e6a6aa0` and uses fingerprints of its
`__kernel_init` code. Copyright John Törnblom and contributors;
GPL-3.0-or-later. Source: https://github.com/ps5-payload-dev/sdk.
See LICENSE and RULES.md.
The release includes `ps5-sdk-dfcd88c-source.tar.gz`, exported from this exact
upstream commit, alongside the application's source archive.

The PS5 build links OpenSSL 3.5.2 libcrypto for SHA-256 file integrity checks.
Copyright 1998-2025 The OpenSSL Project Authors. Licensed under Apache-2.0;
see OPENSSL-LICENSE.txt. Corresponding upstream source:
https://github.com/openssl/openssl/tree/openssl-3.5.2.

The rule-generation development script uses Capstone 5, under its BSD license.
Capstone is not linked into the payload, needed at runtime, or bundled in this
project. Source: https://github.com/capstone-engine/capstone.
