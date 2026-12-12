"""Local filesystem adapter: walks a directory tree and turns it into a
stream of ``(FileCtx, bytes)`` ready for ``detectors.engine.Engine``.

``Walker`` (gitignore-style excludes, symlink-loop safety via a visited
``(st_dev, st_ino)`` set, depth/file-count/total-byte caps, and graceful
skipping of permission errors and broken links) is the hardened directory
walker originally built for the standalone filesystem scanner; it has no
sharesift-core/engine dependency of its own, so it is also usable stand-alone
by anything that just wants a safe recursive file list.

``walk_and_read`` adds the policy step on top: for each file it asks the
engine's ``classify_path`` whether/how much of it is worth reading, reads at
most that many bytes, and yields ``(FileCtx, data, head, full_ok)`` - the
exact shape ``worker.run``/``worker.detect`` expect. No extra dependency
beyond the standard library.
"""

from __future__ import annotations

import fnmatch
import os
import socket
import stat
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Iterator, List, Optional, Sequence, Tuple

if TYPE_CHECKING:
    from ..detectors.engine import Engine, FileCtx

DEFAULT_EXCLUDE_DIRS = (
    ".git", ".hg", ".svn", "__pycache__", "node_modules", ".venv", "venv",
    ".tox", ".mypy_cache", ".pytest_cache", "site-packages",
)

GITIGNORE_FILENAME = ".gitignore"
# Default-excluded VCS dirs are skipped wholesale (object stores are huge and mostly noise), but
# their remote config is where a clone URL with embedded credentials lives
# (https://user:token@host/repo.git) - the engine has a rule for exactly that file. Read just these.
EXCLUDED_DIR_KEEP = {".git": ("config",), ".hg": ("hgrc",)}


@dataclass
class WalkEntry:
    """One regular file found by the walker, ready to hand to the engine."""

    abspath: str
    relpath: str  # posix-style, relative to the scan root
    size: int
    mtime: float
    is_symlink: bool


@dataclass
class WalkStats:
    dirs_visited: int = 0
    files_seen: int = 0
    files_skipped_excluded: int = 0
    files_skipped_error: int = 0
    dirs_skipped_symlink: int = 0
    dirs_skipped_loop: int = 0
    bytes_seen: int = 0
    cap_hit: bool = False


def _compile_patterns(patterns: Sequence[str]) -> List[str]:
    """Normalise a list of gitignore-ish glob patterns (both ``exclude`` and
    ``.gitignore`` lines land here). Not a full gitignore implementation
    (no ``!`` negation, no anchored-vs-unanchored distinction beyond a
    leading slash) - good enough for "skip this directory/these files"."""
    out = []
    for p in patterns:
        p = p.strip()
        if not p or p.startswith("#"):
            continue
        out.append(p)
    return out


_GITIGNORE_MAX_BYTES = 1_000_000  # a legitimate .gitignore is never close to this
_GITIGNORE_MAX_LINES = 10_000


def _load_gitignore(path: str) -> List[str]:
    """A directory being scanned is attacker-influenced input, so a
    ``.gitignore`` found while walking gets the same "don't let a hostile file
    make us do unbounded work" treatment as anything else read from disk."""
    try:
        if os.path.getsize(path) > _GITIGNORE_MAX_BYTES:
            return []
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            lines = []
            for i, line in enumerate(fh):
                if i >= _GITIGNORE_MAX_LINES:
                    break
                lines.append(line)
            return _compile_patterns(lines)
    except OSError:
        return []


def _matches_any(name: str, relpath: str, patterns: Sequence[str]) -> bool:
    posix_rel = relpath.replace(os.sep, "/")
    for pat in patterns:
        pat = pat.rstrip("/")
        if not pat:
            continue
        if pat.startswith("/"):
            # anchored to the scan root
            if fnmatch.fnmatch(posix_rel, pat.lstrip("/")):
                return True
        else:
            if fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(posix_rel, pat) or fnmatch.fnmatch(posix_rel, f"*/{pat}"):
                return True
    return False


class Walker:
    """Walks ``root``, yielding :class:`WalkEntry` for every regular file that
    survives the exclude list and size caps.

    Symlink safety: a symlinked *directory* is never descended into unless
    ``follow_symlinks=True``, in which case a (st_dev, st_ino) set is tracked
    across the whole walk so a cycle (``a/loop -> a``) terminates instead of
    recursing forever. A symlinked *file* is always just read normally (it
    resolves to whatever it resolves to - that is ordinary file reading, not
    a path-traversal bug, and finding where a secret-laden symlink points is
    useful pentest signal).
    """

    def __init__(
        self,
        root: str,
        exclude: Sequence[str] = (),
        use_gitignore: bool = True,
        follow_symlinks: bool = False,
        max_depth: int = 100,
        max_files: int = 2_000_000,
        max_total_bytes: int = 0,  # 0 = unlimited
        exclude_dirs: Sequence[str] = DEFAULT_EXCLUDE_DIRS,
    ):
        self.root = os.path.abspath(root)
        self.exclude = _compile_patterns(exclude)
        self.use_gitignore = use_gitignore
        self.follow_symlinks = follow_symlinks
        self.max_depth = max_depth
        self.max_files = max_files
        self.max_total_bytes = max_total_bytes
        self.exclude_dirs = set(exclude_dirs)
        self.stats = WalkStats()
        self._visited_dirs = set()  # (st_dev, st_ino) of directories already entered

    def _dir_key(self, path: str) -> Optional[tuple]:
        try:
            st = os.stat(path)
        except OSError:
            return None
        return (st.st_dev, st.st_ino)

    def _kept_from_excluded(self, e, rel: str) -> Iterator[WalkEntry]:
        """From a default-excluded VCS dir, yield only its small remote-config file(s). Never
        follows a symlinked dir or a symlinked/non-regular config file."""
        keep = EXCLUDED_DIR_KEEP.get(e.name)
        if not keep:
            return
        try:
            if e.is_symlink() or not e.is_dir(follow_symlinks=False):
                return
        except OSError:
            return
        for fname in keep:
            path = os.path.join(e.path, fname)
            try:
                st = os.lstat(path)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            self.stats.files_seen += 1
            if self.stats.files_seen > self.max_files:
                self.stats.cap_hit = True
                return
            if self.max_total_bytes and self.stats.bytes_seen + st.st_size > self.max_total_bytes:
                self.stats.cap_hit = True
                return
            self.stats.bytes_seen += st.st_size
            yield WalkEntry(abspath=path, relpath=f"{rel}/{fname}", size=st.st_size, mtime=st.st_mtime, is_symlink=False)

    def walk(self) -> Iterator[WalkEntry]:
        yield from self._walk_dir(self.root, "", self.exclude, depth=0)

    def _walk_dir(self, absdir: str, reldir: str, inherited_excludes: List[str], depth: int) -> Iterator[WalkEntry]:
        if self.stats.cap_hit:
            return
        if depth > self.max_depth:
            return
        # Every directory actually entered is tracked here - not just symlinked
        # ones - so a cycle closed by an ordinary (non-symlink) directory further
        # down a followed-symlink path is still caught (e.g. a/link -> b,
        # b/sub -> ... -> a would otherwise only have checked "b", not "a").
        key = self._dir_key(absdir)
        if key is not None:
            if key in self._visited_dirs:
                self.stats.dirs_skipped_loop += 1
                return
            self._visited_dirs.add(key)
        self.stats.dirs_visited += 1
        excludes = inherited_excludes
        if self.use_gitignore:
            gi = os.path.join(absdir, GITIGNORE_FILENAME)
            local = _load_gitignore(gi)
            if local:
                excludes = list(inherited_excludes) + local
        try:
            with os.scandir(absdir) as it:
                entries = list(it)
        except PermissionError:
            self.stats.files_skipped_error += 1
            return
        except OSError:
            self.stats.files_skipped_error += 1
            return

        for e in entries:
            if self.stats.cap_hit:
                return
            name = e.name
            rel = f"{reldir}/{name}" if reldir else name
            if _matches_any(name, rel, excludes):
                self.stats.files_skipped_excluded += 1
                continue
            if name in self.exclude_dirs:
                self.stats.files_skipped_excluded += 1
                yield from self._kept_from_excluded(e, rel)
                continue
            try:
                is_symlink = e.is_symlink()
            except OSError:
                self.stats.files_skipped_error += 1
                continue

            if is_symlink:
                # Resolve through the link with a single guarded stat: this is what
                # raises on a broken target or a self-referential loop (`a -> a`),
                # so any failure here just means "can't read this one", not a crash.
                try:
                    st = os.stat(e.path, follow_symlinks=True)
                except OSError:
                    self.stats.files_skipped_error += 1
                    continue
                if stat.S_ISDIR(st.st_mode):
                    if not self.follow_symlinks:
                        self.stats.dirs_skipped_symlink += 1
                        continue
                    yield from self._walk_dir(e.path, rel, excludes, depth + 1)
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue  # symlink to a device/socket/fifo: never read
                # else: a symlink to a regular file - read it like any other file,
                # using the resolved (target) stat below.
            else:
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    self.stats.files_skipped_error += 1
                    continue
                if stat.S_ISDIR(st.st_mode):
                    yield from self._walk_dir(e.path, rel, excludes, depth + 1)
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue  # device files, sockets, FIFOs: never read

            self.stats.files_seen += 1
            if self.stats.files_seen > self.max_files:
                self.stats.cap_hit = True
                return
            if self.max_total_bytes and self.stats.bytes_seen + st.st_size > self.max_total_bytes:
                self.stats.cap_hit = True
                return
            self.stats.bytes_seen += st.st_size
            yield WalkEntry(abspath=e.path, relpath=rel, size=st.st_size, mtime=st.st_mtime, is_symlink=is_symlink)


def _read_limited(path: str, limit: int) -> Optional[bytes]:
    """Read up to ``limit`` bytes; ``None`` means "could not read" (permission
    denied, broken symlink target, vanished between stat and open, ...) -
    the caller skips the file and keeps going, it never aborts the walk."""
    try:
        with open(path, "rb") as fh:
            return fh.read(limit)
    except (PermissionError, FileNotFoundError, IsADirectoryError, OSError):
        return None


class FilesystemAdapter:
    """Walks ``root`` and yields ``(FileCtx, data, head, full_ok)`` for every
    file worth reading - the exact shape ``scansecret_core.worker.run``/
    ``worker.detect`` expect. Files the engine's path policy discards, and
    files a cap/permission error rules out, are simply not yielded.

    ``host``/``share`` label the origin (``FileCtx.host``/``.share``); when
    omitted, ``host`` defaults to the local hostname and ``share`` to the
    scan root's directory name, mirroring how the SMB adapter labels a host
    and share. ``.stats`` is only populated once ``walk_and_read`` has been
    fully consumed (it is the underlying ``Walker``'s stats).
    """

    def __init__(
        self,
        root: str,
        *,
        host: Optional[str] = None,
        share: Optional[str] = None,
        exclude: Sequence[str] = (),
        use_gitignore: bool = True,
        follow_symlinks: bool = False,
        max_depth: int = 100,
        max_files: int = 2_000_000,
        max_total_bytes: int = 0,
    ):
        self.root = os.path.abspath(root)
        self.host = host or socket.gethostname()
        self.share = share or (os.path.basename(self.root.rstrip(os.sep)) or self.root)
        self._walker = Walker(
            self.root, exclude=exclude, use_gitignore=use_gitignore, follow_symlinks=follow_symlinks,
            max_depth=max_depth, max_files=max_files, max_total_bytes=max_total_bytes,
        )

    @property
    def stats(self) -> WalkStats:
        return self._walker.stats

    def walk_and_read(self, engine: "Engine") -> Iterator[Tuple["FileCtx", bytes, Optional[bytes], bool]]:
        from ..detectors.engine import FileCtx  # local import: avoids a hard cycle at module load time

        for entry in self._walker.walk():
            ctx = FileCtx(self.host, self.share, entry.relpath, entry.size, entry.mtime)
            d = engine.classify_path(ctx)
            if d.discard:
                continue
            if d.scan and entry.size > 0:
                limit = min(entry.size, d.max_size) if d.max_size else entry.size
            elif d.needs_full:
                limit = min(entry.size, 2_000_000)
            elif d.needs_head:
                limit = 64
            else:
                continue
            if limit <= 0:
                continue
            data = _read_limited(entry.abspath, limit)
            if data is None:
                continue
            head = data[:64] if data else None
            full_ok = d.needs_full and len(data) == entry.size
            yield ctx, data, head, full_ok
