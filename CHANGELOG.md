# Changelog

All notable changes to scansecret-core are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the project version is derived from
git tags and follows
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Security
- Format extractors no longer take quadratic time on hostile input: an unterminated
  `stream`, `(`, `[`, `<x:xmpmeta`, `<row>`, `<c>`, `<si>`, `<t>`, `<Company` or `<` run in a PDF or
  OOXML part previously cost minutes of CPU per few hundred KB. PDF stream, string, XMP and
  spreadsheet XML parsing is now linear. `--file-timeout` in consumers only stops waiting on such a
  file; it cannot interrupt it.

## [0.5.0] - 2026-12-04

### Added
- VBA macro extraction. Office files with a VBA project (`.xlsm`/`.docm`/`.pptm`
  and legacy `.xls`/`.doc`/`.ppt`) now have their macro **source** decompressed
  from `vbaProject.bin` and scanned, so a credential hidden in a module (a DB
  connection string in `ThisWorkbook`, a hard-coded password in `AutoOpen`) is
  flagged like any other finding, tagged `found in vba:<module>`. Previously only
  the document's XML parts / strings were read, missing macro-borne secrets
  entirely. Implemented as a self-contained, bounded stdlib OLE2 (CFB) reader and
  MS-OVBA decompressor — no new dependency — with chain walks guarded against
  cyclic/out-of-range sector references on hostile input. Reaches smb-sharesift,
  scansecret, snmp-pentest-tool and mail-enum through the shared engine.
## [0.4.1] - 2026-12-04

Fixes from a cross-tool benchmark: a synthetic file-share loot corpus (34 targets, 10 look-alikes)
scanned alongside gitleaks, betterleaks, trufflehog and nine other scanners. On that corpus,
value-level hits went from 32/34 to 33/34 at any severity and from 24/34 to 27/34 at >= high,
with look-alikes flagged going from 4 to 3 (any) and from 1 to 0 (>= high). A synthetic code repo
(59 secrets) and 66 MB of real source code produce identical findings before and after.
Regressions are in `tests/test_benchmark_regressions.py`; every value there is synthetic.

### Fixed
- `unattend.xml`: the configuration-pass names in `<settings pass="...">` (`oobeSystem`,
  `specialize`, ...) are no longer reported as passwords (only in that `pass="..."` form; the same
  word assigned to a password key elsewhere is still reported), and the `*SENSITIVE*DATA*DELETED*`
  marker Windows writes over a consumed password is no longer a critical `ad.unattend-password`.
- `ad.vnc-password` now runs on UltraVNC's `ultravnc.ini`, which uses `passwd=` and `passwd2=`:
  the keyword prefilter only knew `password`, so the value was reported as an undecrypted hex
  string.
- A `docs/` folder no longer lowers confidence for files that are documents themselves (Office,
  legacy OLE, PDF, images): on a share, `IT\Docs\` holds the real handover documents. Code,
  config and Markdown under `docs/` are still demoted. The docs-folder pattern moved from
  `low_signal_paths` to a new `doc_folder_paths` allowlist key. Identity and e-mail findings in
  such documents rise from info to low along with everything else in them.
- Image EXIF/XMP text is now checked by the four password-in-prose rules ("guest wifi password: X"
  in an `ImageDescription` was extracted but never matched).
- `cred.colon-pair-in-cred-file` no longer reads Office/ODF document properties (`creator: ...`,
  `lastModifiedBy: ...`) as user:password pairs in files named like credential stores. It skips
  only the extracted `docProps/*.xml` / `meta.xml` segments (new `not_label` rule key), so a
  `company:...` or `creator:...` line in a plain-text credentials file is still reported at high.

## [0.4.0] - 2026-12-02

Minor release: new detectors, decoding passes and fixes. No change to the `Engine`/adapter API or
the finding schema; downstream tools move from `v0.3.0` without code changes.

Driven by replaying 115 credential artifacts from public penetration-test write-ups
(the files, command output and notes that led to access) plus 22 held-out
write-ups. Value-level hits went from 67/115 to 113/115 and 16/22 to 21/22; a clean
`/etc` + CPython stdlib tree went from 4 critical / 18 high / 25 medium findings to 2 / 13 / 20.
Every regression sample in `tests/test_credential_shapes.py` and the rule self-tests is synthetic.

### Added
- 26 content rules for shapes the write-ups relied on: `reg query` output
  (`cred.reg-query-password`), Redis `requirepass`/`masterauth`, a password on the line under a
  "...password"/"pw" label, `[section]`/user/password note blocks, "user X and password Y" prose,
  "passwords like 'a', 'b'" lists, "logged in with: user:pass", `user:pass` lines in files named
  like credentials, plain password-list files, LDIF attributes holding a password, a password typed
  into the user field of a failed-logon log line, generic `-u/-p` and `--user/--password` tool
  flags (with a note when the value is base64 of text), a random-looking positional argument to a
  script (process lists, cron), `.pgpass`, `.netrc`, two-line OpenVPN-style `auth.txt`, plaintext
  `Password` in PowerShell CliXml, a hash compared against a literal in code, `user:hexdigest`
  dumps, DES-crypt `passwd` entries, phpass hashes, `{"hashAlgorithm"}`-suffixed hashes, a
  hex-encoded private key, a password-shaped bare SNMP `STRING` value, and an HTML password
  `<input>` with a prefilled value.
- Encoded-blob pass: a file (or a file under one line of prose) that is one base64 or hex blob is
  unwrapped up to 32 layers and rescanned; two or more layers around a short value is reported as
  `enc.multi-layer-encoded-value`.
- SNMP `Hex-STRING:` / `BITS:` values are decoded back to text and rescanned.
- `vnc_decrypt` validator: TightVNC/RealVNC/UltraVNC registry and `.ini` passwords (including the
  `hex:6b,cf,...` `.reg` form, `Password2`, `PasswordViewOnly`) are decrypted with the fixed VNC
  DES key and reported as the plaintext.

### Changed
- Wider existing rules: password prose with an acronym qualifier and "set/changed/reset to"
  wording, curly quotes, positional `net use \\host\share user pass`, positional
  `mysqli_connect`/`mssql_connect`/`new mysqli` and `MapNetworkDrive`, Responder-format NetNTLM
  lines, and a bare `password=` value that contains a single `&`.
- `net.cisco-clear-password` only fires in files that read like a device config.
- The password judge keeps values ending in `?` when they carry a digit and no space.
- Directory pruning no longer skips `AppData\Roaming\Microsoft\Windows\PowerShell` (PSReadLine
  history) or `AppData\Local\Microsoft\{Credentials,Protect,Vault}`; other AppData caches are
  still skipped.

### Security
- A plaintext recovered by a validator ("type 7 decodes to: ...", "VNC DES decrypts to: ...") is
  now masked in the finding's notes unless `reveal` is on. Before this, Cisco type 7 notes carried
  the plaintext even in masked reports.
- The new decoding passes are bounded: 1 MB input, 32 layers, a cheap first-4 KB reject for
  ordinary files, 200 decoded SNMP lines; hostile-input tests cover nested base64, a 4 MB hex run
  and 20,000 Hex-STRING lines.

## [0.3.0] - 2026-12-02

Minor release: one new `EngineOptions` field, no change to existing API or the finding schema.

### Added
- `EngineOptions.max_extracted_text` (default 4 MB): the total extracted Office/PDF/carved-strings
  text handed to the rules from one file, the same as the plain-text file cap.

### Fixed
- The token judge drops alphabet / lookup-table runs (values whose adjacent characters step +1 in
  60%+ of pairs). With binary carving on, the standard JPEG Huffman table string was flagged by
  the free-floating entropy rule in every image.

### Security
- Resource exhaustion: a 48 KB docx whose `docProps/core.xml` inflates to 50 MB sent all of it to
  the rules (34 s, past the CLI's per-file timeout); the new extracted-text cap brings it to ~3 s.

## [0.2.0] - 2026-12-02

Minor release: new detectors and fixes, no change to the `Engine`/adapter API or the finding
schema, so downstream tools can move from `v0.1.0` without code changes.

### Added

- `cred.value-beside-password-prompt`: a password-shaped token on the line right before or after
  a password prompt (`administratorDecember31` / `Enter administrator password:` in a binary's
  string table), ASCII and UTF-16. Gated by the prompt and a new `password_shape` validator
  (drops DLL/API/algorithm names, format strings, paths, versions). 0 hits across 1,761 real
  ELF binaries and shared objects; binaries are only string-carved in deep mode.
- `cmd.chpasswd-pair`: `user:password` fed to `chpasswd` (`echo "u:p" | chpasswd`, escaped quotes
  inside `sh -c`, bare output lines from NET-SNMP-EXTEND-MIB, `chpasswd <<<`). The account is
  reported as the paired user.
- Rules that capture the account (`user`/`user2` groups) report it as `paired_user` in the
  finding metadata (additive field).
- `EngineOptions.max_archive_bytes`: a total decompression budget (default 256 MB) across one
  top-level archive and its nested members.
- Test suites: labelled rule table (rule + severity), golden corpus findings, adversarial suite,
  worker process-pool test, live impacket-SMB2 and net-snmp integration tests.
- CI (Python 3.9-3.13, 80% coverage gate, live services required) and a benchmark job;
  `make benchmark` with `bench/METHODOLOGY.md`.
- Docs site (`docs/`, MkDocs) holding the architecture, API and benchmark detail; `LICENSE` file.

### Changed

- README trimmed to install, how it works, why it exists and a docs link.
- README install URLs point at `imhasin/scansecret-core`.

### Fixed

- `chpasswd` pairs were missed in snmpbulkwalk output files: the rule that covered `| chpasswd`
  was gated on the keyword `stdin` and never ran.
- `cred.password-in-prose` reported dpkg/rpm package versions as passwords
  (`passwd-1:4.5-1ubuntu2.3` -> secret `1:4.5-1ubuntu2.3`).
- `.git/config` and `.hg/hgrc` are read even though VCS directories are excluded, so remote URLs
  with embedded credentials are found again. Symlinked dirs/configs are not followed.
- `file.network-device-config` no longer flags any name starting `f5`/`asa` (`f59.txt`,
  `asap_notes.txt`); `fin.bank-routing-column` no longer matches 9 digits inside a hex id.

### Security

- ReDoS: ten content rules ran in seconds on hostile input (stacked whitespace quantifiers;
  gitleaks' double `[\w.-]{0,50}?` lead-in); `cred.connection-string-password` took 5 s on a
  20 KB line. Rewritten with atomic groups / the lead-in stripped at load time; worst rule is now
  ~10 ms and every capture is unchanged (differential fuzz: 44,000 inputs, the only differences
  are whitespace-padded connection-string values under 3 characters, now dropped).
- Archive bombs: nested archives now share one decompression budget instead of each member
  getting its own.
- `SMBBackend.read` never returns more than `limit` bytes; `LocalBackend` drops `..` components
  (path traversal).

## [0.1.0] - 2026-12-02

### Added

- Extracted from `smb-sharesift`'s in-repo `sharesift-core` subdirectory package into this
  standalone package, `scansecret-core`, split into two layers:
  - `detectors/` (source-agnostic): `engine.py` (path-classification policy, format dispatch,
    the regex/entropy/confidence-scoring pipeline), `rules.py` (YAML rule table loader),
    `validators.py` (JWT/AWS-key-id structural validators), `textutil.py` (entropy/charset/
    mask/hex primitives), `selftest.py` (runs every rule's own `tests:` block - moved here from
    smb-sharesift's `selftest.py`, since it only exercises the rule table and the engine).
  - `adapters/` (source-specific): `formats.py` (renamed from `extract.py` - PDF/image/
    Office/OLE/binary-strings decoders, zip-bomb/ReDoS-safe decompression caps), `filesystem.py`
    (the directory walker originally built for the standalone filesystem scanner - gitignore
    excludes, symlink-loop safety, size/count caps - plus a `FilesystemAdapter.walk_and_read()`
    convenience that applies the engine's classify+read-limit policy), `smb.py` (the `Backend`
    interface, `SMBBackend`/`LocalBackend`, and the recursive share-walk algorithm - reparse-
    point and junction-cycle protection - migrated out of smb-sharesift's `backend.py`/
    `scanner.py`), `snmp.py` (the generic GETNEXT/GETBULK OID-subtree walk loop - including the
    non-increasing-OID guard against a buggy/hostile agent - migrated out of snmp-pentest-tool's
    `cli.py`; MIB-specific result triage stays in that tool, it has no equivalent here).
  - `schema.py` (unchanged): the shared cross-tool finding schema and `--json`/`--report`
    writers, with `0600`/`0700` private-file permissions.
  - `pipeline.py` (new): `scan_item()`, a thin synchronous wrapper tying an adapter's
    `(FileCtx, data, head, full_ok)` stream to the detectors' classify+scan step.
- `impacket` and `pysnmp` are now optional extras (`scansecret-core[smb]`,
  `scansecret-core[snmp]`) rather than being out of scope entirely - previously neither
  smb-sharesift's SMB walker nor snmp-pentest-tool's generic walk loop were part of this
  package at all, so this is new shared surface, not a behaviour change for either tool's
  existing users.
- New tests for the migrated walkers: `SMBAdapter`/`LocalBackend` exercised without a live SMB
  server (reparse-point skip, planted-secret-through-the-real-engine), and the SNMP adapter's
  pure GETBULK scope/progress guard and value-to-bytes conversion, both unit-testable without a
  live agent or `pysnmp` installed.

### Notes

- `classify_path`/`scan_bytes`/`scan_text` were kept together inside `Engine` rather than split
  further across the two layers - see the docs site's Architecture page for why.
- No detection-logic behaviour change versus the `sharesift-core` package this replaces; this
  release is a pure structural move plus the new walker code, not a rules/scoring change.

[Unreleased]: https://github.com/imhasin/scansecret-core/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/imhasin/scansecret-core/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/imhasin/scansecret-core/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/imhasin/scansecret-core/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/imhasin/scansecret-core/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/imhasin/scansecret-core/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/imhasin/scansecret-core/releases/tag/v0.1.0
