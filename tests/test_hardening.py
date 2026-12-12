import io
import zipfile
import zlib

from scansecret_core.adapters import formats
from scansecret_core.detectors.textutil import term_safe


def test_term_safe_escapes_ansi_and_osc():
    assert term_safe("a\x1b]0;pwn\x07b\x9bc") == "a\\x1b]0;pwn\\x07b\\x9bc"
    assert term_safe("line1\nline2", keep="\n") == "line1\nline2"
    assert term_safe("plain") == "plain"


def _xlsx(sheet_xml: str, extra=None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/workbook.xml", '<workbook><sheets><sheet name="S1"/></sheets></workbook>')
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)
        for n, d in (extra or {}).items():
            zf.writestr(n, d)
    return buf.getvalue()


def test_forged_xlsx_column_ref_does_not_allocate_huge_row():
    xml = '<sheetData><row r="1"><c r="ZZZZZZZZZZ1"><v>1</v></c><c r="A1" t="inlineStr"><is><t>ok</t></is></c></row></sheetData>'
    segs = formats.office_segments(_xlsx(xml))
    assert any("ok" in t for _, t in segs)


def test_office_zip_bomb_member_is_skipped(monkeypatch):
    monkeypatch.setattr(formats, "OFFICE_MEMBER_MAX", 1024)
    big = "<sst>" + "<si><t>AAAA</t></si>" * 5000 + "</sst>"
    data = _xlsx('<sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row></sheetData>', {"xl/sharedStrings.xml": big})
    formats.office_segments(data)  # no crash, oversized member ignored


def test_pdf_flate_stream_is_bounded(monkeypatch):
    monkeypatch.setattr(formats, "PDF_STREAM_MAX", 4096)
    bomb = zlib.compress(b"(A) Tj " * 200000)
    pdf = b"%PDF-1.4\n1 0 obj\nstream\n" + bomb + b"\nendstream\n"
    txt = formats.pdf_text(pdf)
    assert len(txt) < 10000


def test_corrupt_image_does_not_raise():
    assert formats.sniff(b"\xff\xd8\xff" + b"\x00" * 50, ".jpg") == "image"
    # truncated/corrupt JPEG: must degrade to "" rather than raise
    assert formats.image_metadata_text(b"\xff\xd8\xff\xe0\x00\x10JFIF\x00garbage") == "" or isinstance(
        formats.image_metadata_text(b"\xff\xd8\xff\xe0\x00\x10JFIF\x00garbage"), str
    )


def test_corrupt_pdf_does_not_raise():
    # no %PDF header, no streams: must return "" rather than raise
    assert formats.pdf_metadata_text(b"not a pdf at all" + b"\x00" * 100) == ""


# --- quadratic-regex regressions: each input was minutes of CPU before the linear rewrites ---

def _timed(fn, limit=5.0):
    import time

    t0 = time.monotonic()
    out = fn()
    assert time.monotonic() - t0 < limit
    return out


def test_unclosed_pdf_stream_keywords_are_linear():
    _timed(lambda: formats.pdf_text(b"%PDF-1.4\n" + b"stream\n" * 300_000))


def test_unclosed_pdf_string_and_array_runs_are_linear():
    _timed(lambda: formats.pdf_text(b"%PDF-1.4\nstream\n" + b"(" * 1_000_000 + b" Tj\nendstream"))
    _timed(lambda: formats.pdf_text(b"%PDF-1.4\nstream\n" + b"[" * 1_000_000 + b" TJ\nendstream"))


def test_unclosed_xmp_openers_are_linear():
    _timed(lambda: formats.pdf_metadata_text(b"%PDF-1.4\n" + b"<x:xmpmeta" * 300_000))


def test_unclosed_ooxml_openers_are_linear():
    _timed(lambda: formats.office_segments(_xlsx("<row>" * 300_000)))
    _timed(lambda: formats.office_segments(_xlsx("<row>" + '<c r="A1">' * 300_000 + "</row>")))
    _timed(lambda: formats.office_segments(_xlsx("<sheetData/>", {"xl/sharedStrings.xml": "<si>" * 300_000})))
    _timed(lambda: formats.office_segments(_xlsx("<sheetData/>", {"xl/sharedStrings.xml": "<si>" + "<t>" * 300_000 + "</si>"})))
    _timed(lambda: formats._xml_text("<" * 300_000))
    _timed(lambda: formats._docprops_text("<Company" * 300_000))


def test_rewritten_xlsx_parser_still_reads_cells():
    xml = (
        '<sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="inlineStr"><is><t>in</t></is></c>'
        '<c r="C1"/><c r="D1"><v>42</v></c></row></sheetData>'
    )
    data = _xlsx(xml, {"xl/sharedStrings.xml": "<sst><si><t>he</t><t>llo</t></si></sst>"})
    seg = dict(formats.office_segments(data))
    assert seg["sheet S1"] == "hello\tin\t\t42"


def test_pdf_text_fallback_extracts_tj_and_tj_arrays():
    stream = b"BT (hello there friend) Tj [(wor) 10 (ld of text)] TJ ET"
    pdf = b"%PDF-1.4\nstream\n" + zlib.compress(stream) + b"\nendstream"
    txt = formats.pdf_text(pdf)
    assert "hello" in txt and "world" in txt
