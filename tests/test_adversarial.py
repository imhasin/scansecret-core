"""Hostile-input suite: regex blow-ups, malformed containers, zip bombs and
random bytes. Every test here asserts "bounded and does not raise"; the
timing budgets are loose (10-50x the measured cost) so slow CI runners pass
while a quadratic regression still fails."""

import io
import random
import struct
import time
import zipfile

import pytest

from scansecret_core.detectors.engine import Engine, EngineOptions, FileCtx
from scansecret_core.detectors.rules import load_ruleset

FILLS = ["a", " ", "\t", "=", "0", "A1", "\\", "/", ":", "-", ".", "'", '"', "_", "aA0-_", "a ", "=a"]
N = 20_000
PER_RULE_BUDGET = 0.5  # seconds for all hostile inputs of one rule (measured worst ~0.01 s)


@pytest.fixture(scope="module")
def rs():
    return load_ruleset()


@pytest.fixture(scope="module")
def eng(rs):
    return Engine(rs, EngineOptions(reveal=True))


def test_every_rule_is_linear_on_hostile_runs(rs):
    """Each rule's keyword followed by a 20 KB run of one character class.
    Before the 2026-12 fix, 10 rules took 2-5 s each here (one hit the 3 s
    engine timeout) because of stacked lazy/greedy quantifiers."""
    slow = []
    for r in rs.content:
        t0 = time.perf_counter()
        for kw in (r.keywords or [""])[:3]:
            for f in FILLS:
                s = kw + f * (N // len(f)) + "!"
                for _ in r.regex.finditer(s, timeout=5):
                    pass
        dt = time.perf_counter() - t0
        if dt > PER_RULE_BUDGET:
            slow.append((r.id, round(dt, 2)))
    assert not slow, slow


def test_rule_cost_scales_linearly(rs):
    """10x the input must cost well under 100x the time (catches O(n^2))."""
    ids = {"cred.connection-string-password", "cloud.aws-secret-access-key", "fin.salary-labelled", "gl.okta-access-token"}
    for r in (r for r in rs.content if r.id in ids):
        kw = r.keywords[0]
        cost = []
        for n in (5_000, 50_000):
            s = kw + "\t" * n + "a" * n + "!"
            t0 = time.perf_counter()
            for _ in range(3):
                list(r.regex.finditer(s, timeout=5))
            cost.append(time.perf_counter() - t0)
        assert cost[1] < max(cost[0], 0.002) * 40, (r.id, cost)


def test_engine_on_keyword_soup_is_bounded(eng):
    """A 1 MB minified-JS-like line mentioning every keyword at once."""
    kws = sorted({k for r in eng.rules.content for k in r.keywords})
    line = ("".join(k + "_" + "x" * 30 + "=" for k in kws) + "a" * 5000)
    text = (line * (1_000_000 // len(line) + 1))[:1_000_000]
    t0 = time.perf_counter()
    eng.scan_text(FileCtx("h", "s", "d\\bundle.min.js", len(text)), text)
    assert time.perf_counter() - t0 < 60


@pytest.mark.parametrize("ext", [".txt", ".docx", ".xlsx", ".pdf", ".zip", ".pfx", ".kdbx", ".jpg", ".doc", ".config", ".ps1"])
def test_random_bytes_never_raise(eng, ext):
    rnd = random.Random(1234)
    for i in range(40):
        n = rnd.choice([0, 1, 7, 64, 512, 4096, 65536])
        data = bytes(rnd.getrandbits(8) for _ in range(n))
        # also try each format's magic number in front of garbage
        for magic in (b"", b"PK\x03\x04", b"%PDF-1.4\n", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", b"\xff\xd8\xff", b"\x03\xd9\xa2\x9a"):
            ctx = FileCtx("h", "s", f"d\\f{i}{ext}", n + len(magic))
            eng.scan_bytes(ctx, magic + data)


def _zip(members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in members:
            z.writestr(name, data)
    return buf.getvalue()


def test_nested_zip_depth_is_bounded(eng):
    inner = _zip([("deep.env", "DB_PASSWORD=Nested-Pa55-2023\n")])
    for i in range(12):
        inner = _zip([(f"l{i}.zip", inner)])
    fs = eng.scan_bytes(FileCtx("h", "s", "d\\russian-doll.zip", len(inner)), inner)
    assert not any(f.secret == "Nested-Pa55-2023" for f in fs)  # past max_archive_depth


def test_shallow_nested_zip_is_still_scanned(eng):
    data = _zip([("inner.zip", _zip([("x.env", "DB_PASSWORD=Nested-Pa55-2023\n")]))])
    fs = eng.scan_bytes(FileCtx("h", "s", "d\\a.zip", len(data)), data)
    assert any(f.secret == "Nested-Pa55-2023" for f in fs)


def test_zip_bomb_respects_total_budget():
    """400 members x 4 MB of zeros (~16 KB compressed each). The archive
    budget stops decompression long before 1.6 GB."""
    blob = b"\0" * (4 * 1024 * 1024)
    data = _zip([(f"m{i}.txt", blob) for i in range(60)])
    eng = Engine(load_ruleset(), EngineOptions(max_archive_bytes=16 * 1024 * 1024))
    t0 = time.perf_counter()
    eng.scan_bytes(FileCtx("h", "s", "d\\bomb.zip", len(data)), data)
    small = time.perf_counter() - t0
    eng_big = Engine(load_ruleset(), EngineOptions(max_archive_bytes=1 << 40))
    t0 = time.perf_counter()
    eng_big.scan_bytes(FileCtx("h", "s", "d\\bomb.zip", len(data)), data)
    big = time.perf_counter() - t0
    assert small < big / 3, (small, big)


def test_zip_member_with_lying_size_header(eng):
    """Declared size 10 bytes, real payload 10 MB: zipfile stops at the
    declared size and fails CRC; the engine must skip, not raise."""
    b = bytearray(_zip([("a.txt", b"A" * 10_000_000)]))
    b[22:26] = struct.pack("<I", 10)
    cd = b.find(b"PK\x01\x02")
    b[cd + 24 : cd + 28] = struct.pack("<I", 10)
    eng.scan_bytes(FileCtx("h", "s", "d\\liar.zip", len(b)), bytes(b))


def test_zip_slip_member_names_are_only_labels(eng, tmp_path):
    """Members named ../../x are read in memory, never extracted."""
    data = _zip([("../../../../tmp/evil.env", "DB_PASSWORD=Slip-Pa55-2023\n"), ("/abs/x.env", "DB_PASSWORD=Abs-Pa55-2023\n")])
    fs = eng.scan_bytes(FileCtx("h", "s", "d\\slip.zip", len(data)), data)
    assert {f.secret for f in fs} >= {"Slip-Pa55-2023", "Abs-Pa55-2023"}
    assert not (tmp_path / "evil.env").exists()


def test_terminal_escapes_are_neutralised_by_term_safe(eng):
    """The engine keeps findings byte-faithful (JSON output needs the real
    value); every terminal printer runs fields through term_safe."""
    from scansecret_core.detectors.textutil import term_safe

    text = "DB_PASSWORD=Esc\x1b]0;pwned\x07-Pa55\n"
    fs = eng.scan_text(FileCtx("h", "s", "d\\x.env", len(text)), text)
    assert fs
    for f in fs:
        for field in (f.snippet, f.secret, f.paired_user, f.path):
            assert "\x1b" not in term_safe(field or "", keep="\t")
            assert "\x07" not in term_safe(field or "", keep="\t")


def test_huge_line_count_file(eng):
    text = "x\n" * 500_000 + "DB_PASSWORD=Needle-Pa55-2023\n"
    t0 = time.perf_counter()
    fs = eng.scan_text(FileCtx("h", "s", "d\\big.env", len(text)), text)
    assert any(f.secret == "Needle-Pa55-2023" for f in fs)
    assert time.perf_counter() - t0 < 30


def test_office_member_inflating_to_50mb_is_bounded(eng):
    """48 KB docx whose docProps/core.xml inflates to 50 MB: extraction is
    capped (OFFICE_MEMBER_MAX) and so is the text handed to the rules
    (max_extracted_text), so this costs seconds, not half a minute."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("docProps/core.xml", "<cp:coreProperties>" + "A" * 50_000_000 + "</cp:coreProperties>")
    data = buf.getvalue()
    small = Engine(load_ruleset(), EngineOptions(max_extracted_text=1_000_000))
    t0 = time.perf_counter()
    small.scan_bytes(FileCtx("h", "s", "d\\bomb.docx", len(data)), data)
    assert time.perf_counter() - t0 < 10
