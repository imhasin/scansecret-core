# Changelog

All notable changes to scansecret-core are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the project version is derived from
git tags and follows
[Semantic Versioning](https://semver.org/).

## [Unreleased]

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

[Unreleased]: https://github.com/imhasin/scansecret-core/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/imhasin/scansecret-core/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/imhasin/scansecret-core/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/imhasin/scansecret-core/releases/tag/v0.1.0
