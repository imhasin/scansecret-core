# Using it from a tool

```python
from scansecret_core import pipeline
from scansecret_core.adapters.filesystem import FilesystemAdapter
from scansecret_core.detectors import Engine, EngineOptions, load_ruleset

engine = Engine(load_ruleset(), EngineOptions(reveal=False))
adapter = FilesystemAdapter("/path/to/scan")
for ctx, data, head, full_ok in adapter.walk_and_read(engine):
    for finding in pipeline.scan_item(engine, ctx, data, head, full_ok):
        print(finding.severity, finding.rule_id, finding.secret)
```

The SMB and SNMP adapters follow the same `(FileCtx, data, head, full_ok)`
shape (SNMP via `adapters.snmp.iter_origin_bytes` wrapping
`walk_getnext`/`walk_getbulk`'s raw `(oid, value)` rows). Concurrency (thread
pools, process pools, rate limiting), credential/auth handling, host/target
enumeration, progress UI, and `--json`/`--report`-vs-other-formats CLI
plumbing are tool-level concerns and stay in each downstream tool's own
`scanner.py`/`cli.py` - this package hands back a stream of `Finding`
objects and the schema to serialise them, nothing more.

## Versioning

Semver via `setuptools-scm` from git tags. Downstream tools pin a release tag (`@vX.Y.Z`); a minor release adds rules or API without breaking callers, a major release is reserved for a change to the `Engine`/adapter API or the finding schema.

## Extras

| Extra | Pulls in | Needed for |
|---|---|---|
| `pdf` | `pypdf>=6.21.4,<8` | PDF text/metadata extraction in `adapters.formats` |
| `image` | `Pillow>=10.3.0` | EXIF/XMP metadata extraction from images |
| `smb` | `impacket>=0.12.0,<0.15` | `adapters.smb.SMBBackend` (live SMB) |
| `snmp` | `pysnmp>=7.0,<8` | `adapters.snmp.walk_getnext`/`walk_getbulk` |
| `dev` | `pytest>=8.0`, `pytest-cov>=5.0` | running the test suite |

`PyYAML`, `regex` and `cryptography` are always installed (core rule loading and PFX/PKCS#12 inspection need them). Every extra is imported lazily inside the one function that needs it, so importing `scansecret_core` itself never requires any of them - `adapters.smb`/`adapters.snmp` only raise `ImportError` once you actually construct an `SMBBackend` or call `walk_getnext`/`walk_getbulk` without the extra installed.

## Environment variables

None. `scansecret_core` reads no environment variables of its own - every tunable is a constructor/dataclass argument (`EngineOptions`, `Walker`/`FilesystemAdapter`, `SMBAdapter`, `SNMPWalkOptions`). A downstream tool's own `--max-size`/`-Deep`/`PRIVCHK_SUDOPASS`-style env vars and CLI flags are tool-level concerns that translate into these constructor arguments; they are not read here.

## `Engine` / `EngineOptions`

```python
from scansecret_core.detectors import Engine, EngineOptions, load_ruleset

rules = load_ruleset()                      # built-in rules only
engine = Engine(rules, EngineOptions(
    mode="normal",            # quick | normal | deep
    reveal=False,              # True shows secrets unmasked - never the default
    max_size=0,                # 0 = use the per-extension defaults below
    scan_binaries=False,       # also strings-carve .exe/.dll/.bin/... (binary_exts)
    pii=True,                  # False disables the pii.* rule group (credit cards, SSNs, IBANs, ...)
    context_lines=1,           # lines of context around a finding's line in Finding.context
    max_archive_members=400,   # zip members inspected per top-level archive
    max_archive_depth=2,       # nested-zip-in-zip recursion limit
    max_archive_bytes=256 * 1024 * 1024,   # total decompressed bytes per top-level archive
    max_extracted_text=4 * 1024 * 1024,    # text handed to the rules per extracted segment
))
```

`EngineOptions` field defaults, all overridable:

| Field | Default | Meaning |
|---|---|---|
| `mode` | `"normal"` | `quick` only scans path-rule priority ≤ 1 hits; `normal` also scans every known text/doc/archive/image extension plus extension-less files; `deep` additionally sniffs every unknown extension regardless of size |
| `reveal` | `False` | unmask `Finding.secret`/notes that would otherwise show `wJ************EY`-style masking |
| `max_size` | `0` | `0` = per-extension default below; any other value overrides all of them |
| `scan_binaries` | `False` | strings-carve files whose extension is in `binary_exts` (`.exe .dll .msi .bin .dat .db .sdf .mdf .bak.bin .pst .ost .dmp .hve`) |
| `pii` | `True` | `False` drops every `category: pii` content rule (credit cards, SSNs, IBANs, ABA routing, EIN, NINO) before matching even starts |
| `context_lines` | `1` | lines of surrounding context captured per side in `Finding.context` |
| `max_archive_members` | `400` | members read out of one top-level zip/Office/archive, after which the rest are skipped |
| `max_archive_depth` | `2` | recursion depth for a zip nested inside a zip |
| `max_archive_bytes` | `268435456` (256 MiB) | total bytes decompressed out of one top-level archive across every member and nesting level - the real zip-bomb guard, since 400 members × a per-member cap × depth 2 is otherwise unbounded |
| `max_extracted_text` | `4194304` (4 MiB) | text handed to the content rules per extracted segment (Office/PDF/carved-strings output); caps a small file that decompresses to tens of MB of XML |

`Engine.classify_path(ctx) -> PathDecision` and `Engine.scan_bytes(ctx, data, decision)` / `Engine.scan_text(ctx, text, ...)` are the three pipeline stages described in [Architecture](architecture.md); most callers only need `pipeline.scan_item`, which chains all three.

## `FileCtx`

The generic "where did this come from" descriptor every adapter produces and every `Finding` is stamped with:

| Field | Type | Meaning |
|---|---|---|
| `host` | `str` | hostname/IP (SMB/SNMP) or local hostname (filesystem) |
| `share` | `str` | SMB share name, the filesystem scan root's directory name, or the fixed string `"snmp"` |
| `path` | `str` | path inside the share, backslash-separated, no leading slash; an OID string for SNMP |
| `size` | `int` | file size in bytes (default `0`) |
| `mtime` | `float` | modification time, Unix epoch seconds (default `0.0`) |
| `member` | `Optional[str]` | set when the bytes came from inside an archive: the member's own filename |

Derived read-only properties: `.name` (basename, archive member wins over path), `.ext` (lowercased extension via `ext_of()`, with single-dot dotfiles like `.env`/`.npmrc` treated as their own "extension"), `.unc` (`\\host\share\path`, the form every `Finding.unc` uses).

## `Finding`

One struck match, already scored, masked, and de-duplicated against overlapping rules. Every field downstream tools rely on:

| Field | Type | Meaning |
|---|---|---|
| `host`, `share`, `path`, `unc` | `str` | copied from the originating `FileCtx` |
| `rule_id` | `str` | the content/path rule's `id`, e.g. `cloud.aws-secret-access-key` |
| `rule_name` | `str` | the rule's human-readable `name` |
| `category` | `str` | rule category: `credential`, `token`, `cloud`, `vault`, `pii`, `archive`, `file`, ... |
| `severity` | `str` | `critical` \| `high` \| `medium` \| `low` \| `info` |
| `score` | `int` | `0-100`, `impact * (0.4 + 0.6 * confidence)` |
| `confidence` | `float` | `0.0-1.0`, rounded to 2 places in `to_dict()` |
| `source` | `str` | `filename` \| `content` \| `document` \| `archive` \| `decoded` |
| `line` | `int` | 1-based line number the match starts on (`0` for filename-only flags) |
| `snippet` | `str` | the matching line with every known secret span masked |
| `context` | `List[str]` | `context_lines` lines on each side, each prefixed `N:` (or `N>` for the match line) |
| `secret` | `str` | masked secret value (or unmasked if `reveal=True`); multi-line values (PEM blocks) show only the header + a length |
| `secret_len` | `int` | length of the real (unmasked) secret |
| `secret_fp` | `str` | first 16 hex chars of `sha256(secret)` - same value across files/findings means secret reuse |
| `paired_user` | `str` | a username/login found near the secret, if any |
| `entropy` | `float` | Shannon entropy of the secret, rounded to 2 places in `to_dict()` |
| `count` | `int` | number of matches collapsed into this one finding (rules with `collapse: true`) |
| `size`, `mtime` | `int`, `float` | copied from `FileCtx` |
| `member` | `str` | archive member name; dropped from `to_dict()` entirely when empty |
| `notes` | `List[str]` | short evidence/explanation strings (validator notes, "path looks like docs/test/vendor content", ...) |
| `hint` | `str` | the rule's static "why this matters / what to try" text |
| `also` | `List[str]` | other rule ids that also matched the same overlapping span, lower-scored and folded in |
| `tags` | `List[str]` | the rule's free-form tags |
| `id` | `str` | first 10 hex chars of `sha1(unc|member|rule_id|line|secret_fp)` - stable across re-scans of the same file for diffing two runs |

`Finding.to_dict()` returns a plain `dict` with `confidence`/`entropy` rounded and `member` omitted when empty - the shape to pass into your own tool's output writer before mapping onto the shared schema below.

## Rule loading: `load_ruleset`

```python
from scansecret_core.detectors import load_ruleset

rules = load_ruleset(
    extra=["/path/to/myrules.yml", "/path/to/rules-dir"],  # files or directories of *.yml/*.yaml
    disable=["pii.*", "file.keepass-db"],                  # fnmatch patterns against rule id
    enable=["cmdline.*"],                                   # turn on rules marked optional: true
    only_categories=["credential", "cloud", "vault"],       # drop every rule not in these categories
    builtin_vendor=True,    # False skips vendor_gitleaks.yml (gitleaks-derived provider-token rules)
    builtin_pii=True,       # False skips pii.yml entirely (same effect as EngineOptions.pii=False, but at load time)
)
```

Built-in rule files, loaded in order from `scansecret_core/data/`: `content.yml` (hand-curated content rules), `paths.yml` (filename/extension classifiers + `scan_policy`), `allowlist.yml` (placeholders, weak defaults, noisy paths), `vendor_gitleaks.yml` (provider-token rules imported from gitleaks' default config, MIT), `pii.yml` (credit cards, SSNs, IBANs, etc., each validated and context-boosted). User files passed via `extra` are parsed last and merged by `id`: a rule whose `id` matches a built-in replaces it; `disabled: true` on a rule (built-in or user) removes it outright, same effect as listing it in `disable`.

### Rule file format

A user rule file is YAML with any of these top-level keys:

```yaml
macros:
  ipv4: '\d{1,3}(?:\.\d{1,3}){3}'

content_rules:
  - id: custom.internal-api-key
    name: "Internal API key"
    severity: high            # critical | high | medium | low | info
    category: token
    confidence: high           # high=0.9 | medium=0.7 | low=0.45, or a float 0..1
    keywords: ["internal_api_key"]   # case-insensitive prefilter: regex only runs if one keyword is in the file (lowercased)
    group: val                 # capture group name (or int, or list - first that matched wins)
    regex: "internal_api_key[\"']?\\s*[:=]\\s*[\"']?(?P<val>[A-Za-z0-9]{32,})"
    entropy: 3.5                # minimum Shannon entropy to keep the candidate
    min_len: 32
    max_len: 128
    validators: []              # names from detectors/validators.py's REGISTRY
    judge: null                 # password | token - generic plausibility judge, in addition to validators
    stopwords: []                # secret dropped if it contains any of these (lowercased)
    exts: [".env", ".yml"]       # only apply to these extensions (omit = all)
    not_exts: []
    path: null                   # only apply when the path matches this regex
    boost: ["prod", "production"]  # words nearby that raise confidence
    require: []                  # context-gated rule: only counts if one of these is nearby or in the file head
    max_matches: 20
    collapse: false              # true = one finding with a count, not one per match
    density: 0                   # N+ matches in one file raises confidence
    optional: false              # true = off unless named in load_ruleset(enable=[...])
    hint: "Rotate it; check where else it's used."
    tags: ["custom"]
    tests:
      match: ["internal_api_key: abcdef0123456789abcdef0123456789"]
      nomatch: ["internal_api_key: changeme"]

path_rules:
  - id: custom.vault-backup
    name: "Password-vault backup"
    severity: high
    category: vault
    confidence: high
    exts: [".vdb"]
    action: flag                 # flag | scan | flag+scan
    magic: ["89504e47"]          # hex file-header bytes required to confirm (optional)
    priority: 1                  # 0 = scan first .. 4 = last
    hint: "..."

discard:
  dirs: ['\\node_modules\\']     # regex; matched directories are never descended into

allowlist:
  placeholder_values: ["changeme", "password123"]
  weak_defaults: ["admin", "password"]
```

Every rule's own `tests.match`/`tests.nomatch` strings are run by `detectors.selftest.run_selftests(ruleset)` - the same self-test mechanism `make test` runs over the built-in rule set, usable over a custom rule file too.

### Validators

Named in a content rule's `validators:` list, from `scansecret_core.detectors.validators.REGISTRY`:

| Validator | Checks |
|---|---|
| `github_token`, `npm_token` | provider-specific checksum embedded in the token |
| `jwt` | header/payload are valid base64url JSON; flags an expired `exp` |
| `aws_key_id` | AWS access-key-id structural checksum |
| `azure_storage_key` | base64 shape/length for an Azure storage account key |
| `not_uuid`, `not_repeating` | rejects a UUID-shaped or all-repeating-character value |
| `cisco_type7` | decodes a Cisco "type 7" obfuscated password to plaintext |
| `vnc_decrypt` | decrypts a VNC password hash (fixed DES key) |
| `b64_note` | notes when a captured value is itself base64 |
| `password_shape` | generic plausibility pass (also used internally by the `judge: password` path) |
| `private_key` | parses a PEM block; detects if an OpenSSH/PKCS#8 key is encrypted (lower severity) |
| `gpp_cpassword` | decrypts a Group Policy Preferences `cpassword` (MS14-025, fixed AES key) |
| `putty_key` | recognises a PuTTY `.ppk` private key block |
| `unattend_password` | decodes a Windows unattend/sysprep base64 password |
| `basic_auth_b64` | decodes an HTTP `Authorization: Basic` value to `user:pass` |
| `url_creds` | pulls `user:pass@host` credentials out of a URL |
| `ntlm_pair` | recognises an `LM:NTLM` hash pair |
| `credit_card`, `credit_card_track` | Luhn checksum; `_track` also validates magnetic-stripe track data |
| `ssn` | US SSN issuance-range validity (not just the `###-##-####` shape) |
| `iban` | IBAN mod-97 checksum |
| `aba_routing` | US bank routing-number checksum |
| `btc_wif`, `xprv` | Bitcoin WIF private key / BIP32 extended private key structural checks |
| `bip39_phrase` | every word is a real BIP-39 wordlist word (`data/bip39_english.txt`) |
| `us_ein`, `uk_nino` | US Employer ID Number / UK National Insurance Number shape+checksum |

A validator returns a `Verdict(keep, conf, note, severity, secret)`: `keep=False` drops the candidate outright; `conf` is added to confidence; `severity` can override the rule's own severity (an encrypted private key is far less severe than a plaintext one); `secret` can replace what's shown (a GPP `cpassword` shows the decrypted password, not the base64 blob).

## Size and format caps

Beyond `EngineOptions`, two more layers of caps apply, both hard-coded (not currently configurable) to keep a hostile/degenerate file from costing unbounded CPU or memory:

| Cap | Value | Where |
|---|---|---|
| Per-rule regex timeout | 3.0 s | `detectors.engine.REGEX_TIMEOUT`; a rule that times out on one file is skipped for that file only |
| Office/ODF zip member | 64 MiB | `adapters.formats.OFFICE_MEMBER_MAX` |
| Office/ODF zip total inflated | 256 MiB | `adapters.formats.OFFICE_TOTAL_MAX` |
| PDF decompressed stream | 16 MiB | `adapters.formats.PDF_STREAM_MAX` |
| PDF total decompressed | 128 MiB | `adapters.formats.PDF_TOTAL_MAX` |
| VBA `vbaProject.bin` read | 32 MiB | `adapters.formats.VBA_MAX_BIN` |
| VBA single CFB stream | 8 MiB | `adapters.formats.VBA_MAX_STREAM` |
| VBA FAT/mini-FAT chain length | 1,000,000 sectors (anti-loop) | `adapters.formats.VBA_MAX_SECTORS` |
| VBA directory entries / modules | 10,000 / 512 | `adapters.formats.VBA_MAX_DIR_ENTRIES` / `VBA_MAX_MODULES` |
| VBA one decompressed container / all macro text | 8 MiB / 16 MiB | `adapters.formats.VBA_MAX_DECOMPRESS` / `VBA_MAX_SOURCE_TOTAL` |
| Wrapped base64/hex blob input | 1 MiB | `Engine._WRAP_MAX_IN`, also the SNMP hex-string decode input cap |
| Wrapped base64/hex unwrap layers | 32 | `Engine._WRAP_MAX_LAYERS` |
| Binary strings-carving | 1,000,000 chars (2,000,000 for images/`scan_binaries`) | `adapters.formats.printable_strings()`'s `limit` argument |

Per-extension size limits applied by `Engine._size_limit()` / `scan_policy` in `paths.yml` (overridden entirely by `EngineOptions.max_size` when set):

| Extension group | Default max size |
|---|---|
| Office/legacy-Office/PDF (`doc_exts`/`legacy_doc_exts`/`pdf_exts`) | 20,971,520 bytes (20 MiB) - `doc_max_size` |
| Archives (`archive_exts`: `.zip`, `.7z.zip`, `.nupkg.zip`) | 20,971,520 bytes (20 MiB) - `archive_max_size` |
| Images (`image_exts`) | 15,728,640 bytes (15 MiB) - `image_max_size` |
| Everything else (plain text, unknown extensions that sniff as text) | 4,194,304 bytes (4 MiB) - `default_max_size` |
| Unknown extension, size-gated sniff | 262,144 bytes - `unknown_ext_max_size` |
| No extension, size-gated sniff | 1,048,576 bytes - `sniff_max_size` |

A container format (Office/legacy/PDF/archive/image) that exceeds its size limit is never partially read - `classify_path` turns `scan` back off for it, since these formats can't be usefully head-truncated the way plain text can.

## Format decoders

`Engine` sniffs each file's kind and hands it to a decoder in `adapters.formats`; every extracted segment is scanned (as `source="document"`, or `content` for carved strings) and its label lands in `Finding.notes` as `found in <label>` (the `strings`/`table` labels are not echoed). All segments of one file share the `max_extracted_text` budget:

| Kind | What is extracted | Label |
|---|---|---|
| Office / ODF (`.docx`/`.xlsx`/`.pptx`, `.odt`/`.ods`, ...) | document text, `docProps` metadata | per extracted part |
| **VBA macros, OOXML** (`.xlsm`/`.docm`/`.pptm`, any OOXML with a `vbaProject.bin`) | decompressed macro **source** of every module | `vba:<module>` (e.g. `vba:ThisWorkbook`, `vba:Module1`) |
| **VBA macros, legacy OLE** (`.xls`/`.doc`/`.ppt`) | carved strings, plus decompressed macro source of every module | `vba:<module>` |
| PDF (`pdf` extra) | page text, Info dict + XMP metadata | `pdf`, `pdf-metadata` |
| Images (`image` extra) | EXIF/XMP text (plus carved strings with `scan_binaries`) | `exif` |
| Zip archives | members, recursively, up to `max_archive_depth` / `max_archive_members` | `member` field |
| Binaries (`scan_binaries` or `mode="deep"`) | printable-strings carving | (none) |

VBA extraction is a self-contained stdlib OLE2/CFB reader plus an MS-OVBA decompressor (no extra dependency, no extra needed). Module streams are found through the VBA `dir` stream, with a fallback scan of the remaining streams when `dir` is damaged. Every chain walk is bounded against cyclic or out-of-range sector references, and every read is size-capped (see [Size and format caps](#size-and-format-caps)), so a hostile document degrades to "no macro segments" rather than a hang or crash. This is what catches a DB connection string in `ThisWorkbook` or a hard-coded password in `AutoOpen`, which the document's XML parts never contain.

## Adapters

### `adapters.filesystem.FilesystemAdapter`

```python
FilesystemAdapter(
    root, *, host=None, share=None, exclude=(), use_gitignore=True,
    follow_symlinks=False, max_depth=100, max_files=2_000_000, max_total_bytes=0,
)
```

`host` defaults to the local hostname, `share` to the scan root's directory name. `max_total_bytes=0` means unlimited. The underlying `Walker` is reusable standalone (no engine dependency): `.gitignore`-aware excludes (capped at 1 MB / 10,000 lines per file against a hostile `.gitignore`), symlink-loop safety via a visited `(st_dev, st_ino)` set, and `DEFAULT_EXCLUDE_DIRS` (`.git .hg .svn __pycache__ node_modules .venv venv .tox .mypy_cache .pytest_cache site-packages`) - with `.git/config`/`.hg/hgrc` still read out of an otherwise-skipped VCS directory, since a clone URL with embedded credentials lives there.

### `adapters.smb.SMBAdapter`

```python
SMBAdapter(backend, host, share, *, max_depth=30, exclude_dirs=())
```

`backend` is anything implementing the `Backend` interface (`list_shares`/`list_dir`/`read`/`close`): `SMBBackend(host, creds, timeout=15, port=445)` (requires the `smb` extra, wraps impacket) for a live share, or `LocalBackend(root, share=None)` for tests/offline use against a local directory standing in for a share. `SMBAdapter` itself never authenticates - callers construct and authenticate their own backend. Reparse points (junctions/symlinks) are never followed; `_looks_like_loop` additionally catches a junction-cycle path more than 12 components deep where one name repeats 4+ times, in case the reparse-point check is bypassed.

### `adapters.snmp`

```python
from scansecret_core.adapters.snmp import walk, walk_getnext, walk_getbulk, iter_origin_bytes, SNMPWalkOptions

rows = await walk(host, port, auth_data, "1.3.6.1.2.1", SNMPWalkOptions(bulk=True))
for ctx, data, head, full_ok in iter_origin_bytes(rows, host):
    ...
```

`SNMPWalkOptions` defaults: `port=161`, `timeout=2`, `retries=1`, `max_rows=2000`, `bulk=False`, `max_reps=25`. `walk_getbulk` additionally guards against a buggy/hostile agent: a non-increasing or repeating OID stops the walk rather than looping forever, and the round-trip count is capped independently of `max_rows`/`max_reps` so an agent that negotiates `max_reps` down to 1 can't turn one walk into unbounded requests. `auth_data`/community-string-vs-SNMPv3-USM construction, rate limiting and OID/vendor fingerprinting are left to the caller (`snmp-pentest-tool`'s own CLI). Requires the `snmp` extra (`pysnmp`); imported lazily, so importing `adapters.snmp` itself has no hard dependency on it.

## Multi-process scanning: `worker`

```python
from scansecret_core import worker
from scansecret_core.detectors import EngineOptions

worker.init({"extra": ["myrules.yml"]}, EngineOptions())   # call once per worker process (e.g. a Pool initializer)
findings = worker.detect(ctx, data, head, full_ok)         # call per item inside that process
```

Reading is I/O-bound (threads suit it); regex/entropy extraction is CPU-bound and serialises on the GIL, so a scanner typically reads with threads and hands bytes to a small pool of worker *processes*, each holding its own compiled `Engine`. `worker.init(load_kwargs, opts)` builds that process-local `Engine` once (`load_kwargs` is passed straight through to `load_ruleset(**load_kwargs)`); `worker.detect(ctx, data, head, full_ok)` scans one item against it. `worker.run(engine, ctx, data, head, full_ok)` is the same logic taking an explicit `Engine` - identical to `pipeline.scan_item`, kept under both names for backwards compatibility and because `worker.detect` calls it internally.

## The shared finding schema

`scansecret_core.schema` is the *only* place the cross-tool JSON/Markdown output shape is defined - sharesift and snmp-pentest-tool used to each hand-write the same dict literal and `SCHEMA_VERSION` constant; don't rename these keys without updating every consumer.

```python
from scansecret_core import schema

doc_finding = schema.build_finding(
    target=finding.unc, finding_type=finding.rule_id, severity=finding.severity,
    evidence=finding.secret, timestamp=schema.now_iso(),
    description=finding.rule_name, recommendation=finding.hint,
    metadata={"category": finding.category},
)
doc = schema.schema_doc([doc_finding], tool="my-tool", tool_version="1.0.0", target="/data", generated_at=schema.now_iso())
schema.write_shared_json("/tmp/out", doc)                                   # findings.schema.json, mode 0600
schema.write_findings_report("/tmp/out", [doc_finding], "my-tool", "/data", schema.now_iso())  # findings-report.md, mode 0600
```

`build_finding()` assembles one finding envelope (raises `ValueError` if `severity` isn't one of `critical`/`high`/`medium`/`low`/`info`) - it does not mask or re-derive anything, so pass `evidence` already masked unless the operator explicitly asked to reveal secrets. `schema_doc()` wraps a list of those into the whole-run document: `schema_version` (currently `"1.0"`), `tool`, `tool_version`, `target`, `generated_at`, `findings`. `write_shared_json`/`write_findings_report` write through `_open_private()`, which creates the file mode `0600` (owner read/write only, `fchmod`'d where available) since these documents hold harvested secrets by design. `findings_report_markdown()` groups by severity then by `finding_type`, one block per distinct issue with every affected target listed underneath (capped at 200 rows per block, with a "_N more_" note beyond that), front-mattered with `tool`/`target`/`generated_at`/`tags` for Obsidian/SysReptor import.

Engine-level `Finding` objects and this schema's finding dicts are two different shapes by design: `Finding` carries everything the engine itself knows (`line`, `snippet`, `context`, `entropy`, `secret_fp`, ...), while the schema is the minimal cross-tool envelope every one of the three downstream tools' `--json`/`--report` output actually emits. A tool maps its own `Finding` list onto `build_finding()` calls as shown above; `scansecret_core` does not do that mapping itself, since each tool's `target`/`finding_type`/`evidence` conventions differ slightly (a UNC path vs. an OID vs. a local path).
