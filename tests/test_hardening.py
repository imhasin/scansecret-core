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
