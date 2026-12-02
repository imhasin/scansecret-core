# scansecret-core

The secret/sensitive-data detection engine shared by three of imhasin's
pentest tools: **smb-sharesift** (SMB share auditing), **scansecret**
(filesystem auditing), and **snmp-pentest-tool** (SNMP agent auditing). It
used to be duplicated (or, after a first pass, vendored as a git-subdirectory
dependency of smb-sharesift); it now lives here as its own independently
versioned package so none of the three tools has to track another tool's
repo to get an engine update.

## Architecture: two layers

```
adapters/            source-specific: turns a real thing into (FileCtx, bytes)
  formats.py          format sniffing + extraction: PDF Info-dict/XMP, image
                       EXIF/XMP, Office docProps, legacy OLE, binary strings-
                       carving, zip-bomb/ReDoS-safe decompression caps
  filesystem.py        local directory walker (gitignore excludes, symlink-
                       loop safety, size/count caps) - used by `scansecret`
  smb.py               SMB share walker (Backend interface: SMBBackend over
                       impacket, or LocalBackend for tests/offline use),
                       reparse-point + junction-cycle protection - used by
                       `smb-sharesift`
  snmp.py              GETNEXT/GETBULK OID-subtree walker, non-increasing-
                       OID guard against a buggy/hostile agent - used by
                       `snmp-pentest-tool`

detectors/            source-agnostic: regex/entropy/confidence-scoring
  engine.py            Engine: path-classification policy (what's worth
                       reading, how much, how urgently) + format dispatch +
                       the scan/score/judge/de-duplicate pipeline
  rules.py             YAML rule table loader (content/path/allowlist rules)
  validators.py        structural checksum validators (JWT, AWS key ID, ...)
  textutil.py          entropy/charset/mask/hex/base64-shape primitives
  selftest.py          runs every rule's own tests: {match, nomatch} block

schema.py             the shared cross-tool finding schema + --json/--report
                       writers (0600/0700 private-file permissions)
pipeline.py           scan_item(): classify + scan one (FileCtx, bytes) pair
worker.py             process-pool glue (CPU-bound detection off the GIL)
```

Nothing in `detectors/` knows what a share, a directory, or an OID is - it
takes a `FileCtx` (a generic host/share/path/member origin descriptor: a UNC
path for SMB, a relative filesystem path, or an OID string for SNMP) plus
bytes, and returns `Finding` objects. Everything in `adapters/` turns a real
source into that shape; each adapter module's optional dependency (impacket,
pysnmp, pypdf, Pillow) is only needed by the one tool that uses it.

`classify_path`/`scan_bytes`/`scan_text` stay together inside `Engine`
rather than being split further: the path-classification decision (worth
reading? how much? which format decoder?) and the text-scoring pipeline are
tightly coupled by design - a path rule can demand a format-decoder's
magic-byte confirmation before it fires, and the per-extension size cap
decides how much of a file the format decoder even gets to see.

## Installing

Each downstream tool installs only the extras it needs:

```bash
pip install "scansecret-core[smb,pdf,image] @ git+https://github.com/imhasin/scansecret-core.git"   # smb-sharesift
pip install "scansecret-core[pdf,image] @ git+https://github.com/imhasin/scansecret-core.git"       # scansecret (filesystem)
pip install "scansecret-core[snmp] @ git+https://github.com/imhasin/scansecret-core.git"            # snmp-pentest-tool
```

For local development: `pip install -e ".[smb,snmp,pdf,image,dev]"`.

## Using it from a tool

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

## Tests and benchmark

`make test` runs the full suite: rule self-tests, a labelled rule table that
asserts rule *and* severity, a golden file of every finding on the synthetic
corpus, a hostile-input suite (per-rule ReDoS budget, zip bombs, nested and
lying zips, random bytes in every format), and live tests against an impacket
SMB2 server and a net-snmp agent (they skip if neither is installed; CI runs
them on Python 3.9-3.13 with an 80% coverage gate).

`make benchmark` measures per-file P/R/F1/FPR, throughput and the worst
per-rule time on hostile input. Method, numbers and what is not measured:
[bench/METHODOLOGY.md](bench/METHODOLOGY.md).

## Versioning

Semver via `setuptools-scm` from git tags (`v0.1.0` is the first). A
downstream tool pins `scansecret-core>=0.1,<0.2`-style ranges once this
package is tagged and released past `0.1.0`.
