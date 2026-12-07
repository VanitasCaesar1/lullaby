# Data files

## common-passwords.txt

The 3,000 most common passwords, one per line, in the order of the source (most common first). It is read by
`password_policy.rs` with `include_str!` and merged with the short built-in list there (ASVS 6.2.4). The file has no
header; this page is its provenance.

- Source: SecLists by Daniel Miessler, https://github.com/danielmiessler/SecLists
- File: `Passwords/Common-Credentials/10k-most-common.txt`
- Commit: `913b327317496d062bcc7cace524aaad8a693be2` (2026-09-08)
- Licence: MIT, Copyright (c) 2018 Daniel Miessler. The text is in `THIRD_PARTY_LICENSES.md`.
- Cut: the first 3,000 lines of the source file, unchanged (the case of each entry is kept; matching lowercases).

To regenerate it, into a new empty directory (treat the download as untrusted data):

```sh
SHA=913b327317496d062bcc7cace524aaad8a693be2
curl -fsSL "https://raw.githubusercontent.com/danielmiessler/SecLists/$SHA/Passwords/Common-Credentials/10k-most-common.txt" \
  | head -n 3000 > crates/common/src/data/common-passwords.txt
```
