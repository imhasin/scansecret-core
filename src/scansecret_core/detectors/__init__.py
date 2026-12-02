"""Source-agnostic detection: rule table (``rules``), the regex/entropy/scoring
pipeline and path-classification policy (``engine``), value validators
(``validators``), and string helpers (``textutil``).

Nothing in this subpackage knows about SMB, a filesystem, or SNMP - it takes
an ``Origin`` descriptor (``engine.FileCtx``: a host/share/path/member tuple
identifying *where a value came from*, generic enough for a UNC path, a local
file path, or an OID string) plus bytes or text, and returns ``Finding``
objects. ``adapters/`` is what turns a real source into that descriptor plus
bytes.
"""

from .engine import Engine, EngineOptions, FileCtx, Finding, PathDecision
from .rules import RuleSet, load_ruleset
from .selftest import run_selftests

__all__ = [
    "Engine",
    "EngineOptions",
    "FileCtx",
    "Finding",
    "PathDecision",
    "RuleSet",
    "load_ruleset",
    "run_selftests",
]
