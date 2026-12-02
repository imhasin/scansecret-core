"""scansecret-core - the secret/sensitive-data detection engine shared by
smb-sharesift (SMB share auditing), scansecret (filesystem auditing), and
snmp-pentest-tool (SNMP agent auditing).

Two layers:

- ``detectors`` - source-agnostic: the YAML rule table, the regex/entropy/
  confidence-scoring pipeline, and the structural value validators
  (JWT/AWS-key-id). Operates on an ``Origin`` descriptor plus text; has no
  idea what a share, a directory, or an OID is.
- ``adapters`` - source-specific: walkers that turn a real SMB share, local
  directory tree, or SNMP agent into a stream of ``(Origin, bytes)``, plus
  the byte-level format decoders (PDF metadata/XMP, image EXIF/XMP, Office
  docProps, legacy OLE, binary strings-carving) those walkers and the
  detectors' own format dispatch call into.

``schema`` holds the cross-tool finding schema and ``--json``/``--report``
writers used by all three downstream tools, so none of them re-implements it.
"""

try:  # written at build time by setuptools-scm from the git history
    from ._version import version as __version__
except ImportError:  # running from a bare source tree
    __version__ = "0.0.0+unknown"
