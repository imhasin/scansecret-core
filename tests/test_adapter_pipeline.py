"""The filesystem/SMB adapters' walk_and_read() -> pipeline.scan_item() path,
end to end with the real detection engine (not just the raw Walker)."""

import os

from scansecret_core import pipeline
from scansecret_core.adapters.filesystem import FilesystemAdapter
from scansecret_core.adapters.smb import LocalBackend, SMBAdapter
from scansecret_core.detectors.engine import Engine, EngineOptions
from scansecret_core.detectors.rules import load_ruleset


def _eng():
    return Engine(load_ruleset(), EngineOptions(reveal=True))


def _touch(path: str, content: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(content)


def test_filesystem_adapter_finds_planted_secret(tmp_path):
    _touch(str(tmp_path / "creds.txt"), 'db_password = "Zx9!kLm2pQ-prod"\n')
    eng = _eng()
    fa = FilesystemAdapter(str(tmp_path), host="h1", share="loot")
    findings = [f for ctx, data, head, full_ok in fa.walk_and_read(eng) for f in pipeline.scan_item(eng, ctx, data, head, full_ok)]
    assert any(f.secret == "Zx9!kLm2pQ-prod" for f in findings)


def test_filesystem_adapter_survives_symlink_loop(tmp_path):
    _touch(str(tmp_path / "ok.txt"), "nothing interesting here")
    os.symlink(str(tmp_path), str(tmp_path / "loop"))
    eng = _eng()
    fa = FilesystemAdapter(str(tmp_path), follow_symlinks=True, max_depth=50)
    # must terminate, not hang or raise
    list(fa.walk_and_read(eng))
    assert fa.stats.dirs_skipped_loop >= 1 or fa.stats.dirs_visited >= 1


def test_filesystem_adapter_discards_denylisted_extensions(tmp_path):
    _touch(str(tmp_path / "photo.gif"), "not actually a gif")
    eng = _eng()
    fa = FilesystemAdapter(str(tmp_path))
    assert list(fa.walk_and_read(eng)) == []


def test_smb_adapter_via_local_backend_finds_planted_secret(tmp_path):
    _touch(str(tmp_path / "creds.txt"), 'db_password = "Zx9!kLm2pQ-prod"\n')
    eng = _eng()
    be = LocalBackend(str(tmp_path), share="finance")
    sa = SMBAdapter(be, "fs01", "finance")
    findings = [f for ctx, data, head, full_ok in sa.walk_and_read(eng) for f in pipeline.scan_item(eng, ctx, data, head, full_ok)]
    assert any(f.secret == "Zx9!kLm2pQ-prod" for f in findings)
    assert any(f.unc.startswith(r"\\fs01\finance") for f in findings)


def test_smb_adapter_skips_reparse_points(tmp_path):
    # LocalBackend never reports reparse=True, so exercise the SMBAdapter's
    # own reparse-skip branch directly against a fake backend.
    from scansecret_core.adapters.smb import Backend, Entry

    class FakeBackend(Backend):
        def __init__(self):
            self.host = "h"

        def list_dir(self, share, path):
            if path == "":
                return [Entry("junction", is_dir=True, reparse=True), Entry("real.txt", is_dir=False, size=5)]
            raise AssertionError("must not descend into a reparse point")

        def read(self, share, path, limit, offset=0):
            return b"hello"

    eng = _eng()
    sa = SMBAdapter(FakeBackend(), "h", "s")
    results = list(sa.walk_and_read(eng))
    assert all(ctx.path != "junction" for ctx, *_ in results)
