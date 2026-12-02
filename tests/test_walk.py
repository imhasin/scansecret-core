from __future__ import annotations

import os

from scansecret_core.adapters.filesystem import Walker


def _touch(path: str, content: bytes = b"x") -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(content)


def test_finds_regular_files(tmp_path):
    _touch(str(tmp_path / "a.txt"))
    _touch(str(tmp_path / "sub" / "b.txt"))
    rels = sorted(e.relpath for e in Walker(str(tmp_path)).walk())
    assert rels == ["a.txt", "sub/b.txt"]


def test_exclude_glob_skips_matching_files(tmp_path):
    _touch(str(tmp_path / "keep.txt"))
    _touch(str(tmp_path / "skip.log"))
    rels = sorted(e.relpath for e in Walker(str(tmp_path), exclude=["*.log"]).walk())
    assert rels == ["keep.txt"]


def test_exclude_dir_pattern_skips_whole_subtree(tmp_path):
    _touch(str(tmp_path / "keep.txt"))
    _touch(str(tmp_path / "build" / "artifact.bin"))
    rels = sorted(e.relpath for e in Walker(str(tmp_path), exclude=["build/"]).walk())
    assert rels == ["keep.txt"]


def test_gitignore_file_is_honored(tmp_path):
    _touch(str(tmp_path / "keep.txt"))
    _touch(str(tmp_path / "ignored.secret"))
    (tmp_path / ".gitignore").write_text("*.secret\n")
    rels = sorted(e.relpath for e in Walker(str(tmp_path)).walk())
    assert "ignored.secret" not in rels
    assert "keep.txt" in rels


def test_gitignore_can_be_disabled(tmp_path):
    _touch(str(tmp_path / "ignored.secret"))
    (tmp_path / ".gitignore").write_text("*.secret\n")
    rels = [e.relpath for e in Walker(str(tmp_path), use_gitignore=False).walk()]
    assert "ignored.secret" in rels


def test_default_excludes_skip_vcs_and_venv_dirs(tmp_path):
    _touch(str(tmp_path / ".git" / "objects" / "ab" / "cdef"))
    _touch(str(tmp_path / ".git" / "HEAD"))
    _touch(str(tmp_path / "node_modules" / "pkg" / "index.js"))
    _touch(str(tmp_path / "real.txt"))
    rels = sorted(e.relpath for e in Walker(str(tmp_path)).walk())
    assert rels == ["real.txt"]


def test_vcs_remote_config_is_still_read(tmp_path):
    """A clone URL with credentials lives in .git/config / .hg/hgrc; the rest of the VCS dir stays excluded."""
    _touch(str(tmp_path / "repo" / ".git" / "config"))
    _touch(str(tmp_path / "repo" / ".git" / "objects" / "ab" / "cdef"))
    _touch(str(tmp_path / "hg" / ".hg" / "hgrc"))
    _touch(str(tmp_path / "hg" / ".hg" / "store" / "data"))
    rels = sorted(e.relpath for e in Walker(str(tmp_path)).walk())
    assert rels == ["hg/.hg/hgrc", "repo/.git/config"]


def test_vcs_config_symlinks_are_not_followed(tmp_path):
    secret = tmp_path / "outside.txt"
    _touch(str(secret))
    (tmp_path / "a" / ".git").mkdir(parents=True)
    os.symlink(str(secret), str(tmp_path / "a" / ".git" / "config"))       # symlinked config file
    (tmp_path / "real_git").mkdir()
    _touch(str(tmp_path / "real_git" / "config"))
    (tmp_path / "b").mkdir()
    os.symlink(str(tmp_path / "real_git"), str(tmp_path / "b" / ".git"))     # symlinked .git dir
    rels = sorted(e.relpath for e in Walker(str(tmp_path)).walk())
    assert "a/.git/config" not in rels and "b/.git/config" not in rels


def test_user_exclude_still_wins_over_vcs_config(tmp_path):
    _touch(str(tmp_path / "repo" / ".git" / "config"))
    rels = [e.relpath for e in Walker(str(tmp_path), exclude=[".git"]).walk()]
    assert rels == []


def test_symlinked_directory_not_followed_by_default(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    _touch(str(real / "inside.txt"))
    (tmp_path / "link").symlink_to(real, target_is_directory=True)
    rels = sorted(e.relpath for e in Walker(str(tmp_path)).walk())
    assert rels == ["real/inside.txt"]  # link/inside.txt is NOT also yielded


def test_symlinked_directory_cycle_terminates_when_followed(tmp_path):
    """a/loop -> a (an ancestor): following it must not recurse forever."""
    a = tmp_path / "a"
    a.mkdir()
    _touch(str(a / "f.txt"))
    (a / "loop").symlink_to(a, target_is_directory=True)
    entries = list(Walker(str(tmp_path), follow_symlinks=True, max_depth=50).walk())
    rels = sorted(e.relpath for e in entries)
    assert rels == ["a/f.txt"]  # terminates; the loop is entered exactly once (then skipped)


def test_symlinked_directory_mutual_cycle_terminates(tmp_path):
    """a/to_b -> b, b/to_a -> a: a two-step cycle, not a direct self-loop.

    Which of "a"/"b" the walker's os.scandir happens to list first is not
    something this test controls, so which path label each file ends up
    under isn't deterministic (e.g. fa.txt may surface as "a/fa.txt" or as
    "b/to_a/fa.txt", whichever side is visited first) - what must hold
    either way is that the walk terminates and each real file is still
    found exactly once.
    """
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    _touch(str(a / "fa.txt"))
    _touch(str(b / "fb.txt"))
    (a / "to_b").symlink_to(b, target_is_directory=True)
    (b / "to_a").symlink_to(a, target_is_directory=True)
    entries = list(Walker(str(tmp_path), follow_symlinks=True, max_depth=50).walk())
    names = sorted(e.relpath.rsplit("/", 1)[-1] for e in entries)
    assert names == ["fa.txt", "fb.txt"]


def test_self_referential_symlink_does_not_crash(tmp_path):
    """loop -> loop (the link's own name): os.stat(follow_symlinks=True) raises
    ELOOP; the walker must treat that as unreadable, not propagate the error."""
    link = tmp_path / "loop"
    os.symlink(str(link), str(link))
    _touch(str(tmp_path / "ok.txt"))
    rels = sorted(e.relpath for e in Walker(str(tmp_path)).walk())
    assert rels == ["ok.txt"]


def test_broken_symlink_is_skipped_not_raised(tmp_path):
    (tmp_path / "dangling").symlink_to(tmp_path / "does-not-exist")
    _touch(str(tmp_path / "ok.txt"))
    rels = sorted(e.relpath for e in Walker(str(tmp_path)).walk())
    assert rels == ["ok.txt"]


def test_symlinked_regular_file_is_still_read(tmp_path):
    target = tmp_path / "real.txt"
    target.write_text("hello")
    (tmp_path / "link.txt").symlink_to(target)
    rels = sorted(e.relpath for e in Walker(str(tmp_path)).walk())
    assert rels == ["link.txt", "real.txt"]


def test_unreadable_directory_is_skipped_not_raised(tmp_path):
    blocked = tmp_path / "blocked"
    blocked.mkdir(mode=0o000)
    _touch(str(tmp_path / "ok.txt"))
    try:
        rels = sorted(e.relpath for e in Walker(str(tmp_path)).walk())
    finally:
        blocked.chmod(0o755)  # restore so pytest's own tmp_path cleanup can remove it
    assert rels == ["ok.txt"]


def test_max_files_cap_stops_and_records(tmp_path):
    for i in range(10):
        _touch(str(tmp_path / f"f{i}.txt"))
    w = Walker(str(tmp_path), max_files=3)
    entries = list(w.walk())
    assert len(entries) <= 4  # cap checked right after increment, so a small overshoot by one is fine
    assert w.stats.cap_hit is True


def test_max_total_bytes_cap_stops(tmp_path):
    for i in range(10):
        _touch(str(tmp_path / f"f{i}.txt"), content=b"x" * 100)
    w = Walker(str(tmp_path), max_total_bytes=250)
    list(w.walk())
    assert w.stats.cap_hit is True
    assert w.stats.bytes_seen <= 350


def test_empty_directory_yields_nothing(tmp_path):
    assert list(Walker(str(tmp_path)).walk()) == []
