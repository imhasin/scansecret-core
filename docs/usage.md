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
