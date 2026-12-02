# Architecture: two layers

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
