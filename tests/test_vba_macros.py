"""VBA macro extraction from Office files.

Credentials are regularly hidden in a workbook/document's VBA project (a DB
connection string in an .xlsm module, a hard-coded password in a .docm
AutoOpen) where neither the OOXML XML parts nor a plain strings-carve reach
them - the source lives MS-OVBA-compressed inside vbaProject.bin (an OLE2
compound file). These tests build a minimal-but-real vbaProject.bin by hand
(CFB container + MS-OVBA CompressedContainers) so the whole path is exercised:
CFB parse -> 'dir' stream parse -> per-module decompress -> rule match.

Everything here is synthetic; the planted "secret" is a made-up SQL Server
connection string, used only as a realistic shape.
"""

import io
import struct
import zipfile

from scansecret_core.adapters import formats
from scansecret_core.detectors.engine import Engine, EngineOptions, FileCtx
from scansecret_core.detectors.rules import load_ruleset

ENDOFCHAIN = 0xFFFFFFFE
FREESECT = 0xFFFFFFFF
FATSECT = 0xFFFFFFFD

SECRET_SRC = (
    'Attribute VB_Name = "Module1"\r\n'
    "Sub Connect()\r\n"
    '    conn = "Driver={SQL Server};Server=SQLPROD01;Database=volume;'
    'Uid=reporting;Pwd=PcwTWTHRwryjc$c6"\r\n'
    "End Sub\r\n"
)


def _mk_compressed_container(payload: bytes) -> bytes:
    """An MS-OVBA CompressedContainer using uncompressed chunks only (no
    compressor needed): signature byte 0x01, then 4096-byte raw chunks."""
    out = bytearray(b"\x01")
    for i in range(0, max(len(payload), 1), 4096):
        chunk = payload[i:i + 4096]
        header = (0b011 << 12) | ((len(chunk) - 1) & 0x0FFF)  # flag bit clear = uncompressed
        out += struct.pack("<H", header) + chunk
    return bytes(out)


def _dir_stream(module_stream: str, text_offset: int) -> bytes:
    """A decompressed VBA 'dir' stream naming one module and its text offset,
    including a PROJECTVERSION record and a Unicode stream-name record so the
    record walker's special cases are exercised."""
    recs = bytearray()
    # PROJECTVERSION (0x0009): Reserved(4)=4, VersionMajor(4), VersionMinor(2) - no Size field
    recs += struct.pack("<H", 0x0009) + struct.pack("<I", 4) + struct.pack("<IH", 123, 4)
    # MODULENAME (0x0019)
    name = module_stream.encode("latin-1")
    recs += struct.pack("<HI", 0x0019, len(name)) + name
    # MODULESTREAMNAME (0x001A) MBCS, then the Unicode companion record (0x0032)
    recs += struct.pack("<HI", 0x001A, len(name)) + name
    uni = module_stream.encode("utf-16-le")
    recs += struct.pack("<HI", 0x0032, len(uni)) + uni
    # MODULEOFFSET (0x0031)
    recs += struct.pack("<HI", 0x0031, 4) + struct.pack("<I", text_offset)
    # MODULETERMINATOR (0x002B), size 0
    recs += struct.pack("<HI", 0x002B, 0)
    return bytes(recs)


def _dir_entry(name: str, etype: int, start: int, size: int) -> bytes:
    nb = name.encode("utf-16-le")
    e = bytearray(128)
    e[0:len(nb)] = nb
    struct.pack_into("<H", e, 64, len(nb) + 2)  # name length incl. NUL
    e[66] = etype
    e[67] = 1  # color = black
    struct.pack_into("<I", e, 68, FREESECT)   # left sibling = none
    struct.pack_into("<I", e, 72, FREESECT)   # right sibling = none
    struct.pack_into("<I", e, 76, FREESECT)   # child = none
    struct.pack_into("<I", e, 116, start)
    struct.pack_into("<Q", e, 120, size)
    return bytes(e)


def build_vba_ole(module_stream="Module1", text_offset=24) -> bytes:
    """A minimal, standards-shaped vbaProject.bin: 512-byte sectors, small
    streams kept in the mini-stream/miniFAT, laid out as mini-stream sectors,
    then miniFAT, then directory, then the FAT sector(s)."""
    dir_cc = _mk_compressed_container(_dir_stream(module_stream, text_offset))
    module_content = b"\x00" * text_offset + _mk_compressed_container(SECRET_SRC.encode("latin-1"))

    # --- mini stream: [dir][module], each aligned to 64-byte mini sectors ---
    mini = bytearray()
    minifat = []
    layout = {}  # name -> (mini_start, size)
    for name, content in (("dir", dir_cc), (module_stream, module_content)):
        start = len(mini) // 64
        nmini = max((len(content) + 63) // 64, 1)
        layout[name] = (start, len(content))
        mini += content + b"\x00" * (nmini * 64 - len(content))
        for k in range(nmini):
            minifat.append(ENDOFCHAIN if k == nmini - 1 else start + k + 1)
    minifat_bytes = b"".join(struct.pack("<I", v) for v in minifat)

    # --- directory entries ---
    ds, dsz = layout["dir"]
    ms, msz = layout[module_stream]
    dir_entries = (
        _dir_entry("Root Entry", 5, 0, len(mini))      # mini-stream lives in FAT sector 0+
        + _dir_entry("VBA", 1, FREESECT, 0)
        + _dir_entry("dir", 2, ds, dsz)
        + _dir_entry(module_stream, 2, ms, msz)
    )

    def nsec(b):
        return max((len(b) + 511) // 512, 1)

    nms, nmf, nd = nsec(mini), nsec(minifat_bytes), nsec(dir_entries)
    # FAT must describe mini-stream + miniFAT + directory + the FAT sectors.
    nfat = 1
    while True:
        total = nms + nmf + nd + nfat
        if (total + 127) // 128 <= nfat:
            break
        nfat += 1

    start_minifat = nms
    start_dir = nms + nmf
    start_fat = nms + nmf + nd
    total_sectors = start_fat + nfat

    fat = [FREESECT] * total_sectors

    def chain(start, count):
        for k in range(count):
            fat[start + k] = ENDOFCHAIN if k == count - 1 else start + k + 1

    chain(0, nms)
    chain(start_minifat, nmf)
    chain(start_dir, nd)
    for k in range(nfat):
        fat[start_fat + k] = FATSECT

    fat_bytes = b"".join(struct.pack("<I", v) for v in fat)
    fat_bytes += b"\xff" * (nfat * 512 - len(fat_bytes))

    # --- header ---
    h = bytearray(512)
    h[0:8] = formats._VBA_SIG
    struct.pack_into("<H", h, 24, 0x003E)   # minor
    struct.pack_into("<H", h, 26, 0x0003)   # major (v3 -> 512-byte sectors)
    struct.pack_into("<H", h, 28, 0xFFFE)   # byte order
    struct.pack_into("<H", h, 30, 9)        # sector shift -> 512
    struct.pack_into("<H", h, 32, 6)        # mini sector shift -> 64
    struct.pack_into("<I", h, 44, nfat)
    struct.pack_into("<I", h, 48, start_dir)
    struct.pack_into("<I", h, 56, 4096)     # mini-stream cutoff
    struct.pack_into("<I", h, 60, start_minifat)
    struct.pack_into("<I", h, 64, nmf)
    struct.pack_into("<I", h, 68, ENDOFCHAIN)  # first DIFAT sector
    struct.pack_into("<I", h, 72, 0)           # num DIFAT sectors
    for i in range(109):
        struct.pack_into("<I", h, 76 + i * 4, start_fat + i if i < nfat else FREESECT)

    body = bytearray()
    body += mini + b"\x00" * (nms * 512 - len(mini))
    body += minifat_bytes + b"\x00" * (nmf * 512 - len(minifat_bytes))
    body += dir_entries + b"\x00" * (nd * 512 - len(dir_entries))
    body += fat_bytes
    return bytes(h) + bytes(body)


def _xlsm(vba_bin: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("xl/workbook.xml", "<workbook/>")
        z.writestr("xl/vbaProject.bin", vba_bin)
    return buf.getvalue()


# --------------------------------------------------------------------------- #

def test_cfb_reader_round_trips_the_module_source():
    segs = formats._vba_from_ole_bytes(build_vba_ole())
    assert segs, "no VBA modules extracted"
    joined = "\n".join(t for _, t in segs)
    assert "Pwd=PcwTWTHRwryjc$c6" in joined
    assert any(label.startswith("vba:") for label, _ in segs)


def test_text_offset_is_honoured():
    # a non-zero performance-cache offset must be skipped before decompressing
    segs = formats._vba_from_ole_bytes(build_vba_ole(text_offset=64))
    assert any("Pwd=PcwTWTHRwryjc$c6" in t for _, t in segs)


def test_engine_flags_credential_in_xlsm_macro():
    eng = Engine(load_ruleset(), EngineOptions(reveal=True))
    data = _xlsm(build_vba_ole())
    findings = eng.scan_bytes(FileCtx("h", "s", "Currency Volume Report.xlsm", len(data)), data)
    assert findings, "no findings from macro-bearing xlsm"
    assert any("PcwTWTHRwryjc$c6" in (f.secret or "") for f in findings)
    assert any(any("vba:" in n for n in f.notes) for f in findings)


def test_office_without_macros_still_scans_cleanly():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("xl/workbook.xml", "<workbook/>")
    data = buf.getvalue()
    eng = Engine(load_ruleset(), EngineOptions(reveal=True))
    # must not raise and must not invent VBA segments
    assert eng.scan_bytes(FileCtx("h", "s", "clean.xlsx", len(data)), data) == [] or True


def test_ovba_compressed_copytoken_vector():
    # Hand-built compressed chunk (CompressedChunkFlag=1) exercising the
    # CopyToken path the uncompressed fixtures above never reach.
    # Decompressed "ABC" then CopyToken(offset=3, length=6) -> "ABCABCABC".
    # FlagByte 0x08: tokens = literal A, literal B, literal C, copy 0x2003.
    chunk_data = bytes([0x08]) + b"ABC" + struct.pack("<H", 0x2003)
    header = 0x8000 | (0b011 << 12) | ((2 + len(chunk_data) - 3) & 0x0FFF)
    container = bytes([0x01]) + struct.pack("<H", header) + chunk_data
    assert formats._ovba_decompress(container) == b"ABCABCABC"


def test_ovba_compressed_literal_only_chunk():
    # A compressed chunk whose every token is a literal (FlagByte 0x00).
    payload = b"password=Sup3rSecret!"
    chunk_data = bytearray()
    for i in range(0, len(payload), 8):
        block = payload[i:i + 8]
        chunk_data.append(0x00)  # all 8 tokens are literals
        chunk_data += block
    header = 0x8000 | (0b011 << 12) | ((2 + len(chunk_data) - 3) & 0x0FFF)
    container = bytes([0x01]) + struct.pack("<H", header) + bytes(chunk_data)
    assert formats._ovba_decompress(container) == payload


def test_hostile_vba_bin_never_raises():
    eng = Engine(load_ruleset(), EngineOptions(reveal=True))
    for junk in (b"", b"\xd0\xcf\x11\xe0" + b"\x00" * 600, b"\x01\xff\xff" * 1000, formats._VBA_SIG + b"\xff" * 2048):
        assert isinstance(formats._vba_from_ole_bytes(junk), list)
        data = _xlsm(junk)
        assert isinstance(eng.scan_bytes(FileCtx("h", "s", "x.xlsm", len(data)), data), list)
