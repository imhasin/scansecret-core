# Changelog

All notable changes to scansecret-core are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the project version is derived from
git tags.

## [Unreleased]

- Still living at `imhasin/smb-sharesift` under a `#subdirectory=` git dependency pending
  `imhasin/scansecret-core` being created as its own repo and this package's history being
  pushed there. Once that happens, downstream tools repoint from
  `scansecret-core @ git+https://github.com/imhasin/smb-sharesift.git#subdirectory=sharesift-core`
  (the old `sharesift-core` name/location) to a proper `scansecret-core>=0.1,<0.2` PyPI-style
  version range against the new repo.

## [0.1.0] - initial extraction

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
  further across the two layers - see the README's Architecture section for why.
- No detection-logic behaviour change versus the `sharesift-core` package this replaces; this
  release is a pure structural move plus the new walker code, not a rules/scoring change.
