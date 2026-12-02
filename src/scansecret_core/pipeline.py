"""Thin glue between an ``adapters`` walker's ``(FileCtx, data, head,
full_ok)`` stream and the ``detectors`` engine.

Every adapter (``adapters.filesystem.FilesystemAdapter.walk_and_read``,
``adapters.smb.SMBAdapter.walk_and_read``,
``adapters.snmp.iter_origin_bytes``) already yields exactly this shape, so a
caller's main loop is uniformly::

    for ctx, data, head, full_ok in adapter.walk_and_read(engine):
        for finding in scan_item(engine, ctx, data, head, full_ok):
            ...

``scan_item`` is a synchronous, in-process call - ``worker.run`` is the same
function, kept for backwards-compatible naming and because it is also what
``worker.detect`` calls inside a process-pool worker. Concurrency (thread
pools, process pools, rate limiting, progress UI) is a tool-level concern
and stays out of this module; see each downstream tool's own scanner for
that.
"""

from __future__ import annotations

from typing import List, Optional

from .detectors.engine import Engine, FileCtx, Finding


def scan_item(engine: Engine, ctx: FileCtx, data: bytes, head: Optional[bytes] = None, full_ok: bool = False) -> List[Finding]:
    """Classify ``ctx`` and scan ``data`` for findings. Equivalent to
    ``worker.run`` - provided here under a name that doesn't presuppose a
    process-pool context, for callers that just want "scan one item"."""
    d = engine.classify_path(ctx)
    out: List[Finding] = []
    if d.flags:
        out += engine.path_findings(ctx, d, head=head, full=data if (d.needs_full and full_ok) else None)
    if d.scan and data:
        out += engine.scan_bytes(ctx, data, d)
    return out
