"""The SNMP adapter's pure logic - no live agent or pysnmp needed for this
part: the GETBULK non-increasing-OID/out-of-scope guard, and value->bytes
conversion for feeding the engine (no path/filename concept for SNMP, so
these are tested directly rather than through classify_path/scan_bytes)."""

from scansecret_core.adapters import snmp


def test_accept_bulk_row_in_scope_and_increasing():
    base = "1.3.6.1.2.1.1"
    base_tuple = snmp._oid_tuple(base)
    t = snmp._accept_bulk_row("1.3.6.1.2.1.1.5.0", base, base + ".", base_tuple, None)
    assert t == (1, 3, 6, 1, 2, 1, 1, 5, 0)


def test_accept_bulk_row_rejects_out_of_scope():
    base = "1.3.6.1.2.1.1"
    base_tuple = snmp._oid_tuple(base)
    assert snmp._accept_bulk_row("1.3.6.1.2.1.2.1.0", base, base + ".", base_tuple, None) is None


def test_accept_bulk_row_rejects_non_increasing():
    base = "1.3.6.1.2.1.1"
    base_tuple = snmp._oid_tuple(base)
    prev = (1, 3, 6, 1, 2, 1, 1, 5, 0)
    # a buggy/hostile agent repeating the same row: must not accept (would loop forever)
    assert snmp._accept_bulk_row("1.3.6.1.2.1.1.5.0", base, base + ".", base_tuple, prev) is None
    # and rewinding to an earlier OID
    assert snmp._accept_bulk_row("1.3.6.1.2.1.1.3.0", base, base + ".", base_tuple, prev) is None


def test_accept_bulk_row_rejects_malformed_oid():
    base = "1.3.6.1.2.1.1"
    base_tuple = snmp._oid_tuple(base)
    assert snmp._accept_bulk_row("not.an.oid", base, base + ".", base_tuple, None) is None


class _FakeOctetValue:
    def __init__(self, raw: bytes):
        self._raw = raw

    def asOctets(self):
        return self._raw

    def prettyPrint(self):
        return "0x" + self._raw.hex()


class _FakeDisplayValue:
    def __init__(self, s: str):
        self._s = s

    def prettyPrint(self):
        return self._s


def test_value_bytes_prefers_raw_octets_over_pretty_print():
    # a password with a control byte: prettyPrint() would render it as an
    # opaque hex blob, hiding the secret from a text-oriented scanner
    v = _FakeOctetValue(b"p@ss\x01word")
    assert snmp.value_bytes(v) == b"p@ss\x01word"


def test_value_bytes_falls_back_to_pretty_print():
    v = _FakeDisplayValue("sw01")
    assert snmp.value_bytes(v) == b"sw01"


def test_value_bytes_never_raises_on_a_broken_value_object():
    class Broken:
        def asOctets(self):
            raise RuntimeError("boom")

        def prettyPrint(self):
            raise RuntimeError("boom too")

    assert isinstance(snmp.value_bytes(Broken()), bytes)


def test_iter_origin_bytes_shapes_rows_for_the_engine():
    rows = [("1.3.6.1.2.1.1.6.0", _FakeDisplayValue("Building 4, rack 12"))]
    out = list(snmp.iter_origin_bytes(rows, host="10.0.0.5"))
    assert len(out) == 1
    ctx, data, head, full_ok = out[0]
    assert ctx.host == "10.0.0.5" and ctx.share == "snmp" and ctx.path == "1.3.6.1.2.1.1.6.0"
    assert data == b"Building 4, rack 12"
    assert full_ok is True
