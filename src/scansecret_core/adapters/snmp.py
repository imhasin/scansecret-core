"""SNMP adapter: walks an OID subtree on an agent (GETNEXT or GETBULK) and
turns the result into a stream of ``(FileCtx, data, head, full_ok)`` ready
for ``detectors.engine.Engine`` - the same shape the SMB and filesystem
adapters produce, so the same detection pipeline runs over all three.

Requires ``pysnmp`` (``pip install 'scansecret-core[snmp]'``); imported
lazily so the rest of this package has no hard dependency on it.

What is *not* here, deliberately: building ``auth_data`` (community string
vs. SNMPv3 USM credentials - a transport/auth concern, same as SMB
credentials staying in the SMB adapter's caller), rate limiting, and MIB-
specific interpretation of *results* (vendor/CVE/service fingerprinting from
well-known OIDs - that is semantic triage over already-collected rows, not
part of "walk a subtree" and has no equivalent in a byte-stream engine).
Those stay in snmp-pentest-tool's own CLI.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Callable, Iterator, List, Optional, Tuple

if TYPE_CHECKING:
    from ..detectors.engine import FileCtx


def _oid_tuple(oid_str: str) -> Tuple[int, ...]:
    return tuple(int(part) for part in oid_str.split("."))


def _accept_bulk_row(
    name_str: str, base: str, base_prefix: str, base_tuple: Tuple[int, ...], prev_tuple: Optional[Tuple[int, ...]],
) -> Optional[Tuple[int, ...]]:
    """Pure decision for one row of a GETBULK response: returns the row's OID
    tuple if it is in-scope and makes forward progress, ``None`` otherwise
    (out of the subtree, malformed, or a non-increasing/repeating OID from a
    buggy or hostile agent - the signal that stops the walk rather than
    looping on it forever). Split out from :func:`walk_getbulk` so this
    guard is unit-testable without a live agent or pysnmp."""
    if not (name_str == base or name_str.startswith(base_prefix)):
        return None
    try:
        name_tuple = _oid_tuple(name_str)
    except ValueError:
        return None
    if name_tuple <= base_tuple or (prev_tuple is not None and name_tuple <= prev_tuple):
        return None
    return name_tuple


async def walk_getnext(
    host: str, port: int, auth_data, oid: str, *,
    timeout: float = 2, retries: int = 1, max_rows: int = 2000,
    on_round: Optional[Callable[[], None]] = None,
    on_error: Optional[Callable[[str], None]] = None,
) -> List[Tuple[str, object]]:
    """Walk a subtree using GETNEXT (RFC 1905 §4.2.2), one row per request.
    Returns a list of ``(oid_str, value)``. ``on_round`` is called once per
    round-trip (hook for a caller's own rate limiter); ``on_error`` is called
    with a message instead of raising, so one bad subtree never aborts a
    larger scan."""
    from pysnmp.hlapi.v3arch.asyncio import ContextData, ObjectIdentity, ObjectType, SnmpEngine, UdpTransportTarget, walk_cmd

    engine = SnmpEngine()
    target = await UdpTransportTarget.create((host, port), timeout=timeout, retries=retries)
    results: List[Tuple[str, object]] = []
    try:
        async for error_indication, error_status, _, var_binds in walk_cmd(
            engine, auth_data, target, ContextData(),
            ObjectType(ObjectIdentity(oid)), lexicographicMode=False,
        ):
            if on_round:
                on_round()
            if error_indication or error_status:
                break
            for name, val in var_binds:
                results.append((str(name), val))
            if len(results) >= max_rows:
                break
    except Exception as e:
        if on_error:
            on_error(f"walk error on {oid}: {e}")
    return results


async def walk_getbulk(
    host: str, port: int, auth_data, oid: str, *,
    timeout: float = 2, retries: int = 1, max_rows: int = 2000, max_reps: int = 25,
    on_round: Optional[Callable[[], None]] = None,
    on_error: Optional[Callable[[str], None]] = None,
) -> List[Tuple[str, object]]:
    """Walk a subtree using GETBULK (RFC 1905 §4.2.3) - the technique behind
    net-snmp's ``snmpbulkwalk``: each request asks the agent for up to
    ``max_reps`` rows at once instead of one GETNEXT round-trip per row,
    dramatically faster against agents exposing large tables (process
    lists, routing/ARP tables, installed software, ...).

    ``bulk_cmd`` is a single request/response primitive (unlike the GETNEXT
    walk above, which is already a full-walk generator), so this loops it
    manually, re-querying from the last OID returned each round. Two
    defensive guards keep this bounded even against a buggy or hostile
    agent: ``max_rows`` caps total output, and a non-increasing-OID check
    aborts if a round doesn't make forward progress (otherwise a malicious
    or broken agent that repeats or rewinds OIDs could make this loop
    forever). The number of round-trips is also capped independently of
    ``max_rows``/``max_reps``, so an agent that negotiates ``max_reps`` down
    to 1 can't turn this into an unbounded number of requests either.

    Returns a list of ``(oid_str, value)``."""
    from pysnmp.hlapi.v3arch.asyncio import ContextData, ObjectIdentity, ObjectType, SnmpEngine, UdpTransportTarget
    from pysnmp.hlapi.v3arch.asyncio import bulk_cmd

    engine = SnmpEngine()
    target = await UdpTransportTarget.create((host, port), timeout=timeout, retries=retries)
    base = str(oid)
    base_prefix = base + "."
    try:
        base_tuple = _oid_tuple(base)
    except ValueError:
        if on_error:
            on_error(f"bulkwalk error on {oid}: not a dotted-numeric OID")
        return []

    results: List[Tuple[str, object]] = []
    current = ObjectType(ObjectIdentity(oid))
    prev_tuple = None
    max_rounds = max(4, (max_rows // max(1, max_reps)) + 50)

    for _ in range(max_rounds):
        if len(results) >= max_rows:
            break
        if on_round:
            on_round()
        try:
            error_indication, error_status, _error_index, var_binds = await bulk_cmd(
                engine, auth_data, target, ContextData(), 0, max_reps, current,
            )
        except Exception as e:
            if on_error:
                on_error(f"bulkwalk error on {oid}: {e}")
            break
        if error_indication or error_status:
            break
        if not var_binds:
            break

        left_scope = False
        last_name = None
        for name, val in var_binds:
            name_str = str(name)
            name_tuple = _accept_bulk_row(name_str, base, base_prefix, base_tuple, prev_tuple)
            if name_tuple is None:
                left_scope = True
                break
            results.append((name_str, val))
            last_name = name_str
            prev_tuple = name_tuple
            if len(results) >= max_rows:
                break
        if left_scope or last_name is None:
            break
        current = ObjectType(ObjectIdentity(last_name))
    return results


def value_bytes(val) -> bytes:
    """Best-effort raw bytes for secret scanning. For an OCTET STRING this
    decodes the *raw bytes* rather than the pretty-printed display text,
    because pysnmp's own ``prettyPrint()`` renders an unprintable payload as
    an opaque ``0x...`` hex string - the exact "hex-STRING/encoded blob"
    shape that hides a secret (a password with control bytes, a binary key,
    ...) from both a human skimming output and a text-oriented scanner."""
    if hasattr(val, "asOctets"):
        try:
            raw = val.asOctets()
        except Exception:
            raw = None
        if raw is not None:
            return raw
    try:
        return val.prettyPrint().encode("utf-8", "replace")
    except Exception:
        return str(val).encode("utf-8", "replace")


@dataclass
class SNMPWalkOptions:
    port: int = 161
    timeout: float = 2
    retries: int = 1
    max_rows: int = 2000
    bulk: bool = False
    max_reps: int = 25


def iter_origin_bytes(
    rows: List[Tuple[str, object]], host: str,
) -> Iterator[Tuple["FileCtx", bytes, None, bool]]:
    """Wrap ``(oid_str, value)`` rows from :func:`walk_getnext`/
    :func:`walk_getbulk` into ``(FileCtx, data, head, full_ok)`` - the same
    shape the SMB and filesystem adapters produce. ``FileCtx.share`` is
    fixed to ``"snmp"`` and ``FileCtx.path`` is the OID string, so findings
    from any of the three sources share one finding schema with a
    recognisable, source-specific path."""
    from ..detectors.engine import FileCtx  # local import: avoids a hard cycle at module load time

    for oid_str, val in rows:
        data = value_bytes(val)
        ctx = FileCtx(host, "snmp", oid_str, size=len(data))
        yield ctx, data, (data[:64] if data else None), True


async def walk(host: str, port: int, auth_data, oid: str, opts: SNMPWalkOptions, **hooks) -> List[Tuple[str, object]]:
    """GETBULK when ``opts.bulk``, GETNEXT otherwise - same call shape either
    way. Convenience wrapper mirroring the dispatch the CLI tools already do
    based on their own ``--bulk`` flag."""
    if opts.bulk:
        return await walk_getbulk(
            host, port, auth_data, oid, timeout=opts.timeout, retries=opts.retries,
            max_rows=opts.max_rows, max_reps=opts.max_reps, **hooks,
        )
    return await walk_getnext(
        host, port, auth_data, oid, timeout=opts.timeout, retries=opts.retries,
        max_rows=opts.max_rows, **hooks,
    )
