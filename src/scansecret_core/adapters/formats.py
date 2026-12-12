"""Format sniffing and text extraction.

The goal is to hand the rule engine *text that a human would read* from every
format that commonly holds credentials on file shares: plain text in any of
three encodings, Office documents (docx/xlsx/pptx/odt), legacy Office files,
VBA project macros (vbaProject.bin, MS-OVBA-decompressed), PDFs, zip archives
and CSV/XLSX tables. Everything is stdlib except the two optional upgrades
(``pypdf``, ``cryptography`` for PKCS#12 checks).
"""

from __future__ import annotations

import base64
import io
import re
import zipfile
import zlib
from typing import List, Optional, Tuple
from xml.sax.saxutils import unescape

# ---------------------------------------------------------------- sniffing

_ZIP = (b"PK\x03\x04", b"PK\x05\x06")
_OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_OFFICE_ZIP_EXTS = {".docx", ".docm", ".dotx", ".xlsx", ".xlsm", ".xltx", ".pptx", ".pptm", ".odt", ".ods", ".odp", ".vsdx"}

# Images that commonly carry EXIF/XMP/IPTC metadata (camera owner, GPS, software,
# sometimes a stray comment field with a username or path). Magic bytes only -
# no library needed just to recognise the format.
_HEIF_BRANDS = (b"heic", b"heix", b"heim", b"heis", b"hevc", b"hevx", b"mif1", b"msf1", b"avif", b"avis")


def _is_heif(head: bytes) -> bool:
    return len(head) >= 12 and head[4:8] == b"ftyp" and head[8:12] in _HEIF_BRANDS


def sniff(head: bytes, ext: str) -> str:
    """Return text | office | ole | pdf | zip | image | binary."""
    if head.startswith(_ZIP):
        return "office" if ext in _OFFICE_ZIP_EXTS else "zip"
    if head.startswith(_OLE):
        return "ole"
    if head.startswith(b"%PDF"):
        return "pdf"
    is_webp = len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP"
    if head.startswith(b"\xff\xd8\xff") or head.startswith(b"\x89PNG\r\n\x1a\n") or head.startswith((b"II*\x00", b"MM\x00*")) or _is_heif(head) or is_webp:
        return "image"
    if head.startswith((b"\xff\xfe", b"\xfe\xff", b"\xef\xbb\xbf")):
        return "text"
    if not head:
        return "text"
    # UTF-16 without BOM: every other byte is NUL
    if len(head) >= 8 and head[1::2].count(0) > len(head) * 0.4 and head[0::2].count(0) < len(head) * 0.1:
        return "text"
    if head.count(0) > 0:
        return "binary"
    # high ratio of control chars => binary
    ctrl = sum(1 for b in head if b < 9 or 13 < b < 32)
    return "binary" if ctrl > len(head) * 0.1 else "text"


def decode_text(data: bytes) -> str:
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", "replace")
    if data.startswith(b"\xff\xfe"):
        return data[2:].decode("utf-16-le", "replace")
    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16-be", "replace")
    if len(data) >= 8 and data[1:400:2].count(0) > min(len(data), 400) * 0.2:
        return data.decode("utf-16-le", "replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", "replace")


# ---------------------------------------------------------------- strings

_ASCII_RUN = re.compile(rb"[\x20-\x7e\t]{6,}")
_UTF16_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")


def printable_strings(data: bytes, limit: int = 1_000_000) -> str:
    out: List[str] = []
    size = 0
    for m in _ASCII_RUN.finditer(data):
        s = m.group(0).decode("ascii", "replace")
        out.append(s)
        size += len(s)
        if size > limit:
            break
    for m in _UTF16_RUN.finditer(data):
        s = m.group(0).decode("utf-16-le", "replace")
        out.append(s)
        size += len(s)
        if size > limit:
            break
    return "\n".join(out)


# ---------------------------------------------------------------- office / pdf

# "[^<>]" (not "[^>]"): a run of "<" with no ">" fails each start at the next "<" instead of
# rescanning to the end of the document, so hostile XML cannot make tag stripping quadratic.
_TAG = re.compile(r"<[^<>]+>")


def _spans(xml: str, open_re: "re.Pattern[str]", close: str):
    """Yield ``(open_match, body)`` for each ``open_re ... close`` block, in linear time.

    ``re`` with a lazy ``(.*?)`` body rescans to the end of the document for every unclosed
    opener (quadratic on a hostile "<row><row><row>..."); ``str.find`` stops at the first
    missing closer, and no later opener can be closed either.
    """
    pos = 0
    while True:
        m = open_re.search(xml, pos)
        if not m:
            return
        e = xml.find(close, m.end())
        if e < 0:
            return
        yield m, xml[m.end():e]
        pos = e + len(close)


_SI_OPEN = re.compile(r"<si>")
_T_OPEN = re.compile(r"<t[^<>]*>")
_ROW_OPEN = re.compile(r"<row[^<>]*>")
_C_OPEN = re.compile(r"<c\s+([^<>]*)>")


def _joined_t(xml: str) -> str:
    return unescape("".join(b for _, b in _spans(xml, _T_OPEN, "</t>")))


def _xml_text(xml: str, para_tags=("</w:p>", "</a:p>", "</text:p>", "</text:h>", "<w:br/>", "<w:br ", "</w:tr>", "</row>")) -> str:
    for t in para_tags:
        xml = xml.replace(t, t + "\n")
    xml = xml.replace("</w:tc>", "</w:tc>\t").replace("<w:tab/>", "\t")
    return unescape(_TAG.sub("", xml), {"&quot;": '"', "&apos;": "'"})


# Office/ODF containers are zips: cap what we inflate so a planted zip bomb
# (tiny .xlsx, multi-GB sharedStrings.xml) can't exhaust the scanner's memory.
OFFICE_MEMBER_MAX = 64 * 1024 * 1024
OFFICE_TOTAL_MAX = 256 * 1024 * 1024
MAX_XLSX_COLUMN = 16384  # Excel's limit (XFD); a forged r="ZZZZZZZZ1" would otherwise allocate a giant row
PDF_STREAM_MAX = 16 * 1024 * 1024
PDF_TOTAL_MAX = 128 * 1024 * 1024


def office_segments(data: bytes) -> List[Tuple[str, str]]:
    """Text from docx/xlsx/pptx/odt containers (+ credential tables from sheets)."""
    segs: List[Tuple[str, str]] = []
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        return segs
    names = zf.namelist()
    budget = [OFFICE_TOTAL_MAX]

    def rd(n: str) -> str:
        try:
            info = zf.getinfo(n)
            if info.file_size > OFFICE_MEMBER_MAX or info.file_size > budget[0]:
                return ""
            budget[0] -= info.file_size
            with zf.open(info) as fh:  # zipfile never inflates past the declared file_size
                return fh.read(OFFICE_MEMBER_MAX).decode("utf-8", "replace")
        except Exception:
            return ""

    if "xl/workbook.xml" in names:
        shared: List[str] = []
        ss = rd("xl/sharedStrings.xml")
        if ss:
            for _, si in _spans(ss, _SI_OPEN, "</si>"):
                shared.append(_joined_t(si))
        sheet_names = re.findall(r'<sheet [^<>]*name="([^"]+)"', rd("xl/workbook.xml")[:1_000_000])
        for i, n in enumerate(sorted(x for x in names if re.match(r"xl/worksheets/sheet\d+\.xml$", x))):
            xml = rd(n)
            rows = _sheet_rows(xml, shared)
            label = f"sheet {sheet_names[i]}" if i < len(sheet_names) else f"sheet{i + 1}"
            segs.append((label, "\n".join("\t".join(r) for r in rows)))
            tbl = table_credentials(rows, label)
            if tbl:
                segs.append((f"{label} (table)", tbl))
        # comments / notes
        for n in names:
            if n.startswith("xl/comments"):
                segs.append(("comments", _xml_text(rd(n))))
    elif "word/document.xml" in names:
        for n in names:
            if re.match(r"word/(document|header\d*|footer\d*|footnotes|endnotes|comments)\.xml$", n):
                segs.append((n.split("/")[-1], _xml_text(rd(n))))
    elif any(n.startswith("ppt/slides/") for n in names):
        for n in sorted(x for x in names if re.match(r"ppt/(slides/slide|notesSlides/notesSlide)\d+\.xml$", x)):
            segs.append((n.split("/")[-1], _xml_text(rd(n))))
    elif "content.xml" in names:  # OpenDocument
        segs.append(("content.xml", _xml_text(rd("content.xml"))))
    else:
        for n in names:
            if n.endswith(".xml") and not n.startswith("_rels"):
                segs.append((n, _xml_text(rd(n))))
    # document properties: Author / Company / "last modified by" / custom fields.
    # People paste stray credentials into these almost as often as into comments,
    # and nobody thinks to check them - same OPC layout for docx/xlsx/pptx. Labelled
    # (not just _xml_text-stripped) so rules can anchor on "creator:"/"lastModifiedBy:".
    for n in names:
        if re.match(r"^docProps/(core|app|custom\d*)\.xml$", n) or n == "meta.xml":
            text = _docprops_text(rd(n))
            if text.strip():
                segs.append((n, text))
    return segs


_DOCPROPS_TAGS = (
    "dc:creator", "dc:title", "dc:subject", "dc:description", "cp:lastModifiedBy", "cp:keywords",
    "cp:category", "cp:contentStatus", "Company", "Manager", "meta:initial-creator", "meta:creator",
)
_DOCPROPS_RE = re.compile(
    r"<(" + "|".join(re.escape(t) for t in _DOCPROPS_TAGS) + r")[^<>]*>(.{0,4000}?)</\1>", re.S
)
_DOCPROPS_MAX = 131072  # real docProps parts are a few KB; bounds the per-opener rescans below
_VT_RE = re.compile(r"<vt:\w+[^<>]*>(.{0,2000}?)</vt:\w+>", re.S)


def _docprops_text(xml: str) -> str:
    """``docProps/core.xml`` & co: known identity/property fields as ``tag: value`` lines."""
    out: List[str] = []
    xml = xml[:_DOCPROPS_MAX]
    for m in _DOCPROPS_RE.finditer(xml):
        val = unescape(_TAG.sub("", m.group(2)))
        if val.strip():
            out.append(f"{m.group(1).rsplit(':', 1)[-1]}: {val.strip()}")
    # docProps/custom.xml: <property name="..."><vt:lpwstr>value</vt:lpwstr></property>
    for pm in re.finditer(r'<property[^<>]*name="([^"]*)"[^<>]*>(.{0,2000}?)</property>', xml, re.S):
        vm = _VT_RE.search(pm.group(2))
        if vm and vm.group(1).strip():
            out.append(f"{pm.group(1)}: {unescape(vm.group(1).strip())}")
    return "\n".join(out[:200])


def _sheet_rows(xml: str, shared: List[str]) -> List[List[str]]:
    rows: List[List[str]] = []
    for _, row_body in _spans(xml, _ROW_OPEN, "</row>"):
        cells: List[Tuple[int, str]] = []
        pos, no_closer = 0, False
        while True:
            cm = _C_OPEN.search(row_body, pos)
            if not cm:
                break
            attrs, body = cm.group(1), ""
            pos = cm.end()
            if attrs.endswith("/"):  # self-closing <c .../>
                attrs = attrs[:-1]
            elif no_closer:
                continue
            else:
                e = row_body.find("</c>", pos)
                if e < 0:
                    no_closer = True  # no later <c> can be closed either; don't rescan per opener
                    continue
                body, pos = row_body[pos:e], e + 4
            ref = re.search(r'r="([A-Z]+)\d+"', attrs)
            col = _col_index(ref.group(1)) if ref and len(ref.group(1)) <= 3 else len(cells)
            if col >= MAX_XLSX_COLUMN:
                continue
            t = re.search(r't="(\w+)"', attrs)
            vi = body.find("<v>")
            vj = body.find("</v>", vi + 3) if vi >= 0 else -1
            v = body[vi + 3:vj] if vj >= 0 else None
            val = ""
            if t and t.group(1) == "s" and v is not None:
                try:
                    val = shared[int(v)]
                except (ValueError, IndexError):
                    val = ""
            elif t and t.group(1) == "inlineStr":
                val = _joined_t(body)
            elif v is not None:
                val = unescape(v)
            cells.append((col, val))
        if cells:
            width = max(c for c, _ in cells) + 1
            row = [""] * width
            for c, v in cells:
                row[c] = v
            rows.append(row)
    return rows


def _col_index(letters: str) -> int:
    n = 0
    for ch in letters:
        n = n * 26 + ord(ch) - 64
    return n - 1


# ---------------------------------------------------------------- VBA macros
#
# Credentials hide in VBA project macros (a DB connection string in an .xlsm's
# ThisWorkbook module, a hard-coded password in a .docm AutoOpen) that neither
# the OOXML XML parts nor a plain strings-carve reach: the source lives in
# ``vbaProject.bin``, an OLE2/CFB compound file whose module streams are
# MS-OVBA-compressed. Both reads below are fully bounded so a hostile document
# can't exhaust memory or loop forever, and nothing is ever executed.
_VBA_SIG = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
VBA_MAX_BIN = 32 * 1024 * 1024          # cap on one vbaProject.bin we'll read
VBA_MAX_STREAM = 8 * 1024 * 1024        # cap on any single CFB stream
VBA_MAX_SECTORS = 1_000_000            # cap on FAT/mini chain length (anti-loop)
VBA_MAX_DIR_ENTRIES = 10_000
VBA_MAX_MODULES = 512
VBA_MAX_SOURCE_TOTAL = 16 * 1024 * 1024  # cap on all decompressed macro text
VBA_MAX_DECOMPRESS = 8 * 1024 * 1024     # cap on one CompressedContainer's output


def _ovba_decompress(data: bytes, start: int = 0) -> bytes:
    """MS-OVBA 2.4.1 CompressedContainer -> decompressed bytes.

    Bounded and total-failure-safe: a malformed token or a CopyToken offset
    that points before the current chunk stops decompression and returns what
    was recovered so far rather than raising or looping.
    """
    n = len(data)
    if start >= n or data[start] != 0x01:  # SignatureByte
        return b""
    out = bytearray()
    pos = start + 1
    while pos + 2 <= n and len(out) < VBA_MAX_DECOMPRESS:
        header = data[pos] | (data[pos + 1] << 8)
        pos += 2
        size = (header & 0x0FFF) + 3           # chunk size incl. the 2-byte header
        compressed = (header & 0x8000) != 0
        chunk_end = pos + (size - 2)
        if (header >> 12) & 0x7 != 0b011:      # bad signature -> give up cleanly
            break
        if not compressed:                     # raw 4096-byte DecompressedChunk
            out += data[pos:pos + 4096]
            pos += 4096
            continue
        chunk_start = len(out)                 # CopyToken offsets are chunk-relative
        while pos < chunk_end and pos < n and len(out) < VBA_MAX_DECOMPRESS:
            flag = data[pos]
            pos += 1
            for bit in range(8):
                if pos >= chunk_end or pos >= n:
                    break
                if not (flag >> bit) & 1:       # LiteralToken: one byte verbatim
                    out.append(data[pos])
                    pos += 1
                    continue
                if pos + 2 > n:                 # CopyToken: 2 bytes
                    pos = chunk_end
                    break
                token = data[pos] | (data[pos + 1] << 8)
                pos += 2
                diff = len(out) - chunk_start
                bitcount = max((diff - 1).bit_length(), 4) if diff > 1 else 4
                length_mask = 0xFFFF >> bitcount
                length = (token & length_mask) + 3
                offset = (token >> (16 - bitcount)) + 1
                src = len(out) - offset
                if src < chunk_start or src < 0:  # points before this chunk -> malformed
                    pos = chunk_end
                    break
                for _ in range(length):          # byte-by-byte so overlap copies work
                    if len(out) >= VBA_MAX_DECOMPRESS:
                        break
                    out.append(out[src])
                    src += 1
        pos = chunk_end
    return bytes(out)


class _Cfb:
    """Minimal read-only OLE2 / Compound File Binary reader (stdlib only)."""

    def __init__(self, data: bytes):
        if len(data) < 512 or data[:8] != _VBA_SIG:
            raise ValueError("not a CFB")
        self._d = data
        self._sec = 1 << int.from_bytes(data[30:32], "little")
        self._mini = 1 << int.from_bytes(data[32:34], "little")
        if self._sec not in (512, 4096) or self._mini != 64:
            raise ValueError("unsupported CFB sector size")
        self._cutoff = int.from_bytes(data[56:60], "little")
        num_fat = int.from_bytes(data[44:48], "little")
        first_dir = int.from_bytes(data[48:52], "little")
        first_minifat = int.from_bytes(data[60:64], "little")
        num_minifat = int.from_bytes(data[64:68], "little")
        first_difat = int.from_bytes(data[68:72], "little")
        num_difat = int.from_bytes(data[72:76], "little")
        self._nsec = max((len(data) - 512) // self._sec, 0)
        # DIFAT: 109 inline entries + optional chain of DIFAT sectors. The chain
        # is walked with a visited-set and bounded by the real sector count so a
        # cyclic or out-of-range chain in a hostile file can't grow difat without
        # bound (memory exhaustion) or loop forever.
        difat = [int.from_bytes(data[76 + i * 4:80 + i * 4], "little") for i in range(109)]
        sec, seen, visited = first_difat, 0, set()
        per = self._sec // 4 - 1
        while sec not in (0xFFFFFFFE, 0xFFFFFFFF) and num_difat and seen <= self._nsec:
            if sec < 0 or sec >= self._nsec or sec in visited:
                break
            visited.add(sec)
            raw = self._sector(sec)
            difat += [int.from_bytes(raw[i * 4:i * 4 + 4], "little") for i in range(per)]
            sec = int.from_bytes(raw[per * 4:per * 4 + 4], "little")
            seen += 1
        # FAT
        self._fat: List[int] = []
        for fs in difat[:num_fat + 1024]:
            if fs in (0xFFFFFFFE, 0xFFFFFFFF):
                continue
            raw = self._sector(fs)
            self._fat += [int.from_bytes(raw[i:i + 4], "little") for i in range(0, len(raw), 4)]
        self._minifat = self._read_minifat(first_minifat, num_minifat)
        self._entries = self._read_dir(first_dir)
        root = next((e for e in self._entries if e[1] == 5), None)  # type 5 = root
        self._mini_stream = self._read_chain(root[3], root[4]) if root else b""

    def _sector(self, idx: int) -> bytes:
        off = 512 + idx * self._sec
        return self._d[off:off + self._sec]

    def _chain(self, start: int) -> List[int]:
        out, sec, visited = [], start, set()
        while sec not in (0xFFFFFFFE, 0xFFFFFFFF):
            if sec < 0 or sec >= len(self._fat) or sec >= self._nsec or sec in visited:
                break  # visited-set stops a cyclic FAT chain; nsec stops out-of-range
            visited.add(sec)
            out.append(sec)
            sec = self._fat[sec]
        return out

    def _read_chain(self, start: int, size: int) -> bytes:
        size = min(size, VBA_MAX_STREAM)
        buf = bytearray()
        for sec in self._chain(start):
            buf += self._sector(sec)
            if len(buf) >= size:
                break
        return bytes(buf[:size])

    def _read_minifat(self, first: int, num: int) -> List[int]:
        if not num:
            return []
        raw = bytearray()
        sec, visited = first, set()
        while sec not in (0xFFFFFFFE, 0xFFFFFFFF) and len(visited) < num + 8:
            if sec < 0 or sec >= len(self._fat) or sec >= self._nsec or sec in visited:
                break
            visited.add(sec)
            raw += self._sector(sec)
            sec = self._fat[sec]
        return [int.from_bytes(raw[i:i + 4], "little") for i in range(0, len(raw), 4)]

    def _read_mini(self, start: int, size: int) -> bytes:
        size = min(size, VBA_MAX_STREAM)
        buf = bytearray()
        sec, visited = start, set()
        while sec not in (0xFFFFFFFE, 0xFFFFFFFF) and len(buf) < size:
            if sec < 0 or sec >= len(self._minifat) or sec in visited:
                break  # visited-set stops a cyclic miniFAT chain
            visited.add(sec)
            off = sec * self._mini
            buf += self._mini_stream[off:off + self._mini]
            sec = self._minifat[sec]
        return bytes(buf[:size])

    def _read_dir(self, first: int) -> list:
        raw = bytearray()
        for sec in self._chain(first):
            raw += self._sector(sec)
            if len(raw) >= VBA_MAX_DIR_ENTRIES * 128:
                break
        entries = []
        for i in range(0, min(len(raw), VBA_MAX_DIR_ENTRIES * 128), 128):
            e = raw[i:i + 128]
            if len(e) < 128:
                break
            etype = e[66]
            if etype not in (1, 2, 5):  # storage / stream / root
                entries.append(("", 0, 0, 0, 0))
                continue
            nlen = int.from_bytes(e[64:66], "little")
            nlen = max(0, min(nlen, 64) - 2)
            name = e[:nlen].decode("utf-16-le", "replace")
            start = int.from_bytes(e[116:120], "little")
            size = int.from_bytes(e[120:128], "little")
            if self._sec == 512:
                size &= 0xFFFFFFFF
            entries.append((name, etype, int.from_bytes(e[68:72], "little"), start, size))
        return entries

    def read_stream(self, start: int, size: int) -> bytes:
        if size < self._cutoff:
            return self._read_mini(start, size)
        return self._read_chain(start, size)

    def streams(self):
        """Yield (name, bytes) for every stream."""
        for name, etype, _child, start, size in self._entries:
            if etype == 2 and name:
                yield name, self.read_stream(start, size)


def _parse_vba_dir(dir_bytes: bytes) -> List[Tuple[str, int]]:
    """From a decompressed VBA 'dir' stream, return [(module_stream, text_offset)]."""
    mods: List[Tuple[str, int]] = []
    pos, n, cur = 0, len(dir_bytes), None
    count = 0
    while pos + 6 <= n and count < VBA_MAX_MODULES * 8:
        rid = int.from_bytes(dir_bytes[pos:pos + 2], "little")
        if rid == 0x0009:          # PROJECTVERSION: Reserved(4)+Major(4)+Minor(2), no Size field
            pos += 2 + 4 + 4 + 2
            count += 1
            continue
        size = int.from_bytes(dir_bytes[pos + 2:pos + 6], "little")
        body_at = pos + 6
        if size > n - body_at:     # malformed length -> stop cleanly
            break
        body = dir_bytes[body_at:body_at + size]
        if rid == 0x001A:          # MODULESTREAMNAME (MBCS)
            cur = body.decode("latin-1", "replace")
        elif rid == 0x0031 and len(body) >= 4:  # MODULEOFFSET
            off = int.from_bytes(body[:4], "little")
            if cur is not None:
                mods.append((cur, off))
                cur = None
                if len(mods) >= VBA_MAX_MODULES:
                    break
        pos = body_at + size
        count += 1
    return mods


def _vba_from_ole_bytes(ole: bytes) -> List[Tuple[str, str]]:
    """(module_label, source_text) for every VBA module in an OLE2 blob."""
    try:
        cfb = _Cfb(ole)
    except Exception:
        return []
    streams = {}
    dir_bytes = b""
    for name, raw in cfb.streams():
        low = name.lower()
        streams[low] = raw
        if low == "dir":
            dir_bytes = _ovba_decompress(raw)
    if not streams:
        return []
    out: List[Tuple[str, str]] = []
    total = [0]

    def _emit(label: str, src: bytes):
        if not src or total[0] >= VBA_MAX_SOURCE_TOTAL:
            return
        text = src.decode("latin-1", "replace")
        total[0] += len(text)
        out.append((f"vba:{label}", text))

    emitted = set()
    for stream_name, text_off in _parse_vba_dir(dir_bytes):
        raw = streams.get(stream_name.lower())
        if raw is None or text_off >= len(raw):
            continue
        _emit(stream_name, _ovba_decompress(raw, text_off))
        emitted.add(stream_name.lower())
    if not out:  # dir parse found nothing usable: scan module-ish streams directly
        skip = {"dir", "_vba_project", "project", "projectwm", "projectlk"}
        for low, raw in streams.items():
            if low in skip or low in emitted or total[0] >= VBA_MAX_SOURCE_TOTAL:
                continue
            idx = raw.find(b"\x01")  # a CompressedContainer begins with 0x01
            while 0 <= idx < min(len(raw), 65536):
                dec = _ovba_decompress(raw, idx)
                if b"Attribute VB_" in dec or b"\nSub " in dec or b"\nFunction " in dec:
                    _emit(low, dec)
                    break
                idx = raw.find(b"\x01", idx + 1)
    return out


def office_vba_segments(data: bytes) -> List[Tuple[str, str]]:
    """VBA macro source from an OOXML (.xlsm/.docm/.pptm) container's vbaProject.bin."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        return []
    segs: List[Tuple[str, str]] = []
    for info in zf.infolist():
        if not info.filename.lower().endswith("vbaproject.bin"):
            continue
        if info.file_size > VBA_MAX_BIN:
            continue
        try:
            with zf.open(info) as fh:
                blob = fh.read(VBA_MAX_BIN)
        except Exception:
            continue
        segs += _vba_from_ole_bytes(blob)
    return segs


def ole_vba_segments(data: bytes) -> List[Tuple[str, str]]:
    """VBA macro source from a legacy OLE Office file (.xls/.doc/.ppt)."""
    return _vba_from_ole_bytes(data[:VBA_MAX_BIN])


_PDF_STREAM_OPEN = re.compile(rb"stream\r?\n")
# "[^()\\]" / "[^\[\]]" rather than a lazy ".*?": an unclosed "(((((" or "[[[[[" run then fails each
# start at the next bracket instead of rescanning the whole (up to 16 MB) stream: linear, not quadratic.
_PDF_STR_RE = re.compile(rb"\(((?:\\.|[^()\\]){0,2000})\)", re.S)
_PDF_SHOW_RE = re.compile(rb"\(((?:\\.|[^()\\]){0,2000})\)\s*Tj|\[([^\[\]]{0,20000})\]\s*TJ", re.S)


def _pdf_streams(data: bytes):
    """Yield the raw bytes between ``stream\\n`` and ``\\nendstream`` markers (linear time:
    a lazy regex rescans to EOF for every unterminated "stream" keyword)."""
    pos = 0
    while True:
        m = _PDF_STREAM_OPEN.search(data, pos)
        if not m:
            return
        e = data.find(b"endstream", m.end())
        if e < 0:
            return
        body = data[m.end():e]
        yield body[:-2] if body.endswith(b"\r\n") else body[:-1] if body.endswith(b"\n") else body
        pos = e + 9


def pdf_text(data: bytes) -> str:
    try:  # best quality when available
        from pypdf import PdfReader  # type: ignore

        r = PdfReader(io.BytesIO(data))
        return "\n".join((p.extract_text() or "") for p in r.pages[:200])
    except Exception:
        pass
    out: List[str] = []
    budget = PDF_TOTAL_MAX
    for blob in _pdf_streams(data):
        try:  # bounded inflate: a flate bomb stream can't blow up memory
            blob = zlib.decompressobj().decompress(blob, min(PDF_STREAM_MAX, max(budget, 0)) or 1)
            budget -= len(blob)
        except Exception:
            pass
        if budget <= 0:
            break
        if b"Tj" in blob or b"TJ" in blob:
            for t in _PDF_SHOW_RE.finditer(blob):
                piece = t.group(1) or b"".join(_PDF_STR_RE.findall(t.group(2) or b""))
                out.append(piece.decode("latin-1", "replace").replace("\\(", "(").replace("\\)", ")"))
            out.append("\n")
    txt = "".join(out)
    return txt if len(txt) > 20 else printable_strings(data, limit=300_000)


_PDF_META_FIELDS = (b"Author", b"Producer", b"Creator", b"Keywords", b"Subject", b"Title", b"ModDate", b"CreationDate")
# Bounded body ({0,2000}) so a hostile file full of "(((((..." can't make this
# quadratic - the longest possible match is still O(1) per start position.
_PDF_LIT_RE = re.compile(rb"/(" + b"|".join(_PDF_META_FIELDS) + rb")\s*\(((?:\\.|[^()\\]){0,2000})\)")
_XMP_MAX = 200000


def _find_xmp(data: bytes) -> Optional[bytes]:
    """First ``<x:xmpmeta>...</x:xmpmeta>`` packet up to 200 KB, found in linear time (a bounded
    lazy regex still rescans 200 KB per unterminated opener)."""
    open_, close = b"<x:xmpmeta", b"</x:xmpmeta>"
    pos, end = 0, -1
    while True:
        s = data.find(open_, pos)
        if s < 0:
            return None
        if end < s:
            end = data.find(close, s)
            if end < 0:
                return None
        if end + len(close) - s <= _XMP_MAX + len(open_) + len(close):
            return data[s:end + len(close)]
        pos = s + 1


def pdf_metadata_text(data: bytes) -> str:
    """Document Info dictionary + embedded XMP packet, as ``PDF:<Key>: <Value>`` lines.

    ``pdf_text`` only pulls page *content*; the Info dict (Author, Producer,
    custom fields) and the XMP packet are metadata nobody thinks to scrub
    before sharing a PDF, and both have carried stray credentials/usernames
    in real audits.
    """
    lines: List[str] = []
    info = None
    try:
        from pypdf import PdfReader  # type: ignore

        r = PdfReader(io.BytesIO(data))
        info = r.metadata
    except Exception:
        info = None
    if info:
        for k, v in dict(info).items():
            k = str(k).lstrip("/")
            v = str(v).strip()
            if v:
                lines.append(f"PDF:{k}: {v[:2000]}")
    else:  # no pypdf, or it couldn't parse this file: pull the Info dict literals by hand
        for m in _PDF_LIT_RE.finditer(data[:5_000_000]):
            key = m.group(1).decode("ascii")
            val = m.group(2).decode("latin-1", "replace").replace("\\(", "(").replace("\\)", ")")
            if val.strip():
                lines.append(f"PDF:{key}: {val[:2000]}")
    xm = _find_xmp(data[:5_000_000])
    if xm:
        lines.append("PDF:XMP: " + _xml_text(xm.decode("utf-8", "replace"))[:4000])
    return "\n".join(lines[:200])


# ---------------------------------------------------------------- image metadata (EXIF/XMP)

_EXIF_SKIP_TAGS = {"ExifVersion", "ComponentsConfiguration", "FlashPixVersion", "MakerNote", "PrintImageMatching"}


def image_metadata_text(data: bytes) -> str:
    """EXIF tags (incl. GPS) + embedded XMP packet, as ``EXIF:<Tag>: <Value>`` lines.

    Uses Pillow for structured EXIF if it's installed; always tries the raw-bytes
    XMP regex too (XMP is a plain XML packet, no library needed to find it).
    Never raises: a corrupt/hostile image just yields no metadata.
    """
    lines: List[str] = []
    try:
        from PIL import ExifTags, Image

        with Image.open(io.BytesIO(data)) as img:
            img.verify()
        with Image.open(io.BytesIO(data)) as img:
            exif = img.getexif()
            tagmap = ExifTags.TAGS
            for tag_id, val in list(exif.items())[:300]:
                name = tagmap.get(tag_id, str(tag_id))
                if name in _EXIF_SKIP_TAGS:
                    continue
                if isinstance(val, bytes):
                    val = val.decode("utf-8", "replace")
                sval = str(val).strip()
                if sval and len(sval) < 4000:
                    lines.append(f"EXIF:{name}: {sval}")
            try:
                gps_ifd = exif.get_ifd(ExifTags.IFD.GPSInfo)
            except Exception:
                gps_ifd = {}
            for tag_id, val in list(gps_ifd.items())[:50]:
                name = ExifTags.GPSTAGS.get(tag_id, str(tag_id))
                lines.append(f"EXIF:GPS{name}: {val}")
    except Exception:
        pass
    xm = _find_xmp(data[:2_000_000])
    if xm:
        lines.append("EXIF:XMP: " + _xml_text(xm.decode("utf-8", "replace"))[:4000])
    return "\n".join(lines[:300])


# ---------------------------------------------------------------- tables

_PASS_HDR = re.compile(r"(?i)^\W*(?:pass(?:word|wd|phrase|code)?|pwd|pw|secret|kennwort|contrase[nñ]a|credential|creds?|key|token|api[_ ]?key)\W*$")
_USER_HDR = re.compile(r"(?i)^\W*(?:user(?:name|id|[_ ]?name)?|login|account|uid|admin|svc|service[_ ]?account|email|id)\W*$")
_HOST_HDR = re.compile(r"(?i)^\W*(?:host(?:name)?|server|system|device|ip|ip[_ ]?address|machine|computer|url|site|application|app|service|database|db)\W*$")


def table_credentials(rows: List[List[str]], label: str = "") -> str:
    """Turn a credentials *table* into ``Password: x`` lines the rules understand.

    Spreadsheets rarely say ``password = x``; they put "Password" in a header
    cell and the secrets in the column below it. Header cells that look like a
    credential column (found in the first 6 rows) make each cell below a
    synthetic ``user / host / Password:`` block, keeping the row number.
    """
    if len(rows) < 2:
        return ""
    hdr_i, hdr = None, None
    for i, r in enumerate(rows[:6]):
        if any(_PASS_HDR.match(c or "") for c in r):
            hdr_i, hdr = i, r
            break
    if hdr is None:
        return ""
    pcols = [j for j, c in enumerate(hdr) if _PASS_HDR.match(c or "")]
    ucols = [j for j, c in enumerate(hdr) if _USER_HDR.match(c or "")]
    hcols = [j for j, c in enumerate(hdr) if _HOST_HDR.match(c or "")]
    out: List[str] = []
    for ri, r in enumerate(rows[hdr_i + 1 :], start=hdr_i + 2):
        for pj in pcols:
            if pj >= len(r) or not r[pj].strip():
                continue
            u = next((r[j] for j in ucols if j < len(r) and r[j].strip()), "")
            h = next((r[j] for j in hcols if j < len(r) and r[j].strip()), "")
            out.append(f"# row {ri}{(' | host: ' + h) if h else ''}")
            if u:
                out.append(f"Username: {u}")
            out.append(f"Password: {r[pj].strip()}")
    return "\n".join(out)


def table_from_text(text: str) -> str:
    """Delimited text (csv/tsv/;): same header-aware credential extraction."""
    lines = [ln for ln in text.splitlines()[:50000] if ln.strip()]
    if len(lines) < 2:
        return ""
    head = lines[:6]
    delim = max(",;\t|", key=lambda d: sum(h.count(d) for h in head))
    if sum(h.count(delim) for h in head) == 0:
        return ""
    import csv

    try:
        rows = [r for r in csv.reader(lines, delimiter=delim)]
    except csv.Error:
        return ""
    return table_credentials(rows)


# ---------------------------------------------------------------- embedded encodings

_ENC_CMD = re.compile(r"(?i)(?:^|\s)-e(?:nc(?:odedcommand)?)?\s+(?P<b>[A-Za-z0-9+/]{40,}={0,2})")
_FROM_B64 = re.compile(r"(?i)FromBase64String\(\s*['\"](?P<b>[A-Za-z0-9+/]{40,}={0,2})['\"]\s*\)")


def decode_embedded(text: str) -> List[str]:
    """Decode PowerShell -EncodedCommand / FromBase64String payloads for re-scanning."""
    out: List[str] = []
    for rx, enc in ((_ENC_CMD, "utf-16-le"), (_FROM_B64, None)):
        for m in rx.finditer(text):
            try:
                raw = base64.b64decode(m.group("b") + "=" * (-len(m.group("b")) % 4))
            except Exception:
                continue
            for e in ([enc] if enc else ["utf-16-le", "utf-8"]):
                try:
                    t = raw.decode(e)
                except UnicodeDecodeError:
                    continue
                if t and sum(c.isprintable() or c in "\r\n\t" for c in t) / len(t) > 0.95:
                    out.append(t)
                    break
    return out[:10]


# ---------------------------------------------------------------- PKCS#12

def check_pfx(data: bytes) -> str:
    """'empty' (opens with a blank password), 'protected', or 'invalid'."""
    try:
        from cryptography.hazmat.primitives.serialization import pkcs12
    except ImportError:  # pragma: no cover
        return "protected"
    for pw in (b"", None):
        try:
            pkcs12.load_key_and_certificates(data, pw)
            return "empty"
        except ValueError as e:
            msg = str(e).lower()
            if "mac" in msg or "password" in msg or "decrypt" in msg or "invalid" in msg:
                continue
            return "invalid"
        except Exception:
            continue
    return "protected" if data[:2] == b"\x30\x82" or data[:1] == b"\x30" else "invalid"
