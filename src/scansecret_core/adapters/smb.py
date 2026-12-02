"""SMB share adapter: walks one share over SMB (or a local directory standing
in for one, for tests/offline use) and turns it into a stream of
``(FileCtx, data, head, full_ok)`` ready for ``detectors.engine.Engine``.

Everything genuinely SMB-protocol-specific (impacket) lives behind the
``Backend`` interface (``list_shares``/``list_dir``/``read``) so the walking
algorithm itself - directory-listing recursion, reparse-point/loop
protection, per-entry classify+read decisions - is backend-agnostic and
testable with a fake/local backend, with no live SMB server needed.

Host/credential management (authentication, retry-on-failure, account-
lockout safety, rate limiting, LDAP-based host discovery) is *not* here -
that is tool-level policy specific to how smb-sharesift drives a scan across
many hosts, not part of "walk one share". Callers construct and authenticate
their own ``Backend`` and hand it to :class:`SMBAdapter`.
"""

from __future__ import annotations

import os
import re
import socket
import stat
from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING, Iterator, List, Optional, Sequence, Tuple

if TYPE_CHECKING:
    from ..detectors.engine import Engine, FileCtx


# --------------------------------------------------------------------------
# backend interface
# --------------------------------------------------------------------------


@dataclass
class Entry:
    name: str
    is_dir: bool
    size: int = 0
    mtime: float = 0.0
    reparse: bool = False  # junction / symlink: not followed (loop protection)


@dataclass
class ShareInfo:
    name: str
    remark: str = ""
    kind: str = "disk"  # disk | printer | ipc | device
    readable: bool = False
    error: str = ""


class BackendError(Exception):
    """Transient problem; the caller may reconnect and retry."""


class AccessDenied(Exception):
    pass


class AuthError(Exception):
    """Credentials rejected. ``fatal`` => stop everything (lockout / disabled)."""

    def __init__(self, msg: str, fatal: bool = False):
        super().__init__(msg)
        self.fatal = fatal


@dataclass
class Credentials:
    username: str = ""
    domain: str = ""
    password: str = ""
    lmhash: str = ""
    nthash: str = ""
    kerberos: bool = False
    aes_key: str = ""
    dc_ip: str = ""


class Backend:
    host: str = ""

    def list_shares(self) -> List[ShareInfo]:  # pragma: no cover - interface
        raise NotImplementedError

    def list_dir(self, share: str, path: str) -> List[Entry]:  # pragma: no cover
        raise NotImplementedError

    def read(self, share: str, path: str, limit: int, offset: int = 0) -> bytes:  # pragma: no cover
        raise NotImplementedError

    def close(self) -> None:
        pass


# --------------------------------------------------------------------------
# SMB (impacket) - optional dependency, install with scansecret-core[smb]
# --------------------------------------------------------------------------

_FATAL_AUTH = {"STATUS_ACCOUNT_LOCKED_OUT", "STATUS_ACCOUNT_DISABLED", "STATUS_ACCOUNT_EXPIRED"}
_AUTH = {
    "STATUS_LOGON_FAILURE", "STATUS_WRONG_PASSWORD", "STATUS_NO_SUCH_USER", "STATUS_PASSWORD_EXPIRED",
    "STATUS_PASSWORD_MUST_CHANGE", "STATUS_ACCOUNT_RESTRICTION", "STATUS_INVALID_LOGON_HOURS",
    "STATUS_INVALID_WORKSTATION", "STATUS_NOLOGON_WORKSTATION_TRUST_ACCOUNT",
} | _FATAL_AUTH
_DENIED = {"STATUS_ACCESS_DENIED", "STATUS_NETWORK_ACCESS_DENIED", "STATUS_SHARING_VIOLATION", "STATUS_PRIVILEGE_NOT_HELD", "STATUS_LOGON_TYPE_NOT_GRANTED"}
_GONE = {"STATUS_OBJECT_NAME_NOT_FOUND", "STATUS_OBJECT_PATH_NOT_FOUND", "STATUS_NO_SUCH_FILE", "STATUS_NOT_FOUND", "STATUS_BAD_NETWORK_NAME", "STATUS_FILE_IS_A_DIRECTORY", "STATUS_NOT_A_DIRECTORY", "STATUS_OBJECT_NAME_INVALID", "STATUS_OBJECT_PATH_INVALID", "STATUS_FILE_CORRUPT_ERROR", "STATUS_UNSUCCESSFUL", "STATUS_DELETE_PENDING"}


def _status_name(exc) -> str:
    try:
        return exc.getErrorString()[0]
    except Exception:
        return str(exc).split(" ")[0]


class SMBBackend(Backend):
    """Requires ``impacket`` (``pip install 'scansecret-core[smb]'``); imported
    lazily so the rest of this package has no hard dependency on it."""

    def __init__(self, host: str, creds: Credentials, timeout: int = 15, port: int = 445):
        from impacket.smbconnection import SMBConnection

        self.host = host
        self.creds = creds
        self._tids = {}
        self._max_read = 1 << 20
        try:
            self.conn = SMBConnection(host, host, sess_port=port, timeout=timeout)
        except (OSError, socket.error) as e:
            raise BackendError(f"connect failed: {e}") from e
        except Exception as e:
            raise BackendError(f"SMB negotiate failed: {e}") from e
        self._login()
        try:
            cap = self.conn.getIOCapabilities()
            self._max_read = max(65536, min(int(cap.get("MaxReadSize", 65536)), 1 << 20))
        except Exception:
            self._max_read = 65536

    def _login(self) -> None:
        from impacket.smbconnection import SessionError

        c = self.creds
        try:
            if c.kerberos:
                self.conn.kerberosLogin(c.username, c.password, c.domain, c.lmhash, c.nthash, c.aes_key, kdcHost=c.dc_ip or None)
            else:
                self.conn.login(c.username, c.password, c.domain, c.lmhash, c.nthash)
        except SessionError as e:
            name = _status_name(e)
            if name in _AUTH:
                raise AuthError(f"{self.host}: {name}", fatal=name in _FATAL_AUTH) from e
            raise BackendError(f"{self.host}: login error {name}") from e
        except (OSError, socket.error, EOFError) as e:
            raise BackendError(f"{self.host}: {e}") from e
        except Exception as e:  # kerberos errors etc.
            raise BackendError(f"{self.host}: {type(e).__name__}: {e}") from e

    def _wrap(self, fn, *a, **kw):
        from impacket.smbconnection import SessionError

        try:
            return fn(*a, **kw)
        except SessionError as e:
            name = _status_name(e)
            if name in _DENIED:
                raise AccessDenied(name) from e
            if name in _GONE or name == "STATUS_END_OF_FILE":
                raise FileNotFoundError(name) from e
            raise BackendError(name) from e
        except (OSError, socket.error, EOFError, BrokenPipeError) as e:
            raise BackendError(str(e)) from e

    def _tid(self, share: str) -> int:
        if share not in self._tids:
            self._tids[share] = self._wrap(self.conn.connectTree, share)
        return self._tids[share]

    def list_shares(self) -> List[ShareInfo]:
        raw = self._wrap(self.conn.listShares)
        out: List[ShareInfo] = []
        for s in raw:
            name = str(s["shi1_netname"][:-1])
            remark = str(s["shi1_remark"][:-1])
            t = s["shi1_type"] & 0xFF
            kind = {0: "disk", 1: "printer", 2: "device", 3: "ipc"}.get(t, "disk")
            out.append(ShareInfo(name, remark, kind))
        return out

    def probe(self, share: str) -> ShareInfo:
        info = ShareInfo(share)
        try:
            self.list_dir(share, "")
            info.readable = True
        except AccessDenied:
            info.error = "access denied"
        except FileNotFoundError:
            info.error = "not found"
        except BackendError as e:
            info.error = str(e)
        return info

    def list_dir(self, share: str, path: str) -> List[Entry]:
        self._tid(share)
        pattern = ("\\" + path.strip("\\") + "\\*") if path else "\\*"
        items = self._wrap(self.conn.listPath, share, pattern)
        out: List[Entry] = []
        for it in items:
            n = it.get_longname()
            if n in (".", ".."):
                continue
            attrs = it.get_attributes()
            out.append(Entry(n, it.is_directory() != 0, it.get_filesize(), float(it.get_mtime_epoch()), bool(attrs & 0x400)))
        return out

    def read(self, share: str, path: str, limit: int, offset: int = 0) -> bytes:
        from impacket.smb3structs import FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE

        tid = self._tid(share)
        p = "\\" + path.strip("\\")
        fid = self._wrap(self.conn.openFile, tid, p, desiredAccess=FILE_READ_DATA, shareMode=FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        buf = bytearray()
        try:
            pos = offset
            while len(buf) < limit:
                n = min(self._max_read, limit - len(buf))
                try:
                    chunk = self._wrap(self.conn.readFile, tid, fid, pos, n)
                except FileNotFoundError:  # END_OF_FILE
                    break
                if not chunk:
                    break
                buf += chunk
                pos += len(chunk)
        finally:
            try:
                self.conn.closeFile(tid, fid)
            except Exception:
                pass
        return bytes(buf[:limit])  # a server may return more than asked

    def close(self) -> None:
        try:
            self.conn.logoff()
        except Exception:
            pass


# --------------------------------------------------------------------------
# local directory stand-in (shares = top-level folders, or the given folder
# itself) - used for ``--local`` modes and for testing the walk algorithm
# without a live SMB server.
# --------------------------------------------------------------------------


class LocalBackend(Backend):
    """Treat a local directory as one share."""

    def __init__(self, root: str, share: Optional[str] = None):
        self.root = os.path.abspath(root)
        self.host = "local"
        self.share = share or (os.path.basename(self.root.rstrip(os.sep)) or "root")

    def list_shares(self) -> List[ShareInfo]:
        return [ShareInfo(self.share, "local directory", "disk", True)]

    def probe(self, share: str) -> ShareInfo:
        return ShareInfo(share, "", "disk", os.path.isdir(self.root))

    def _p(self, path: str) -> str:
        # ".." components are dropped so a crafted relative path can't leave root
        return os.path.join(self.root, *[x for x in path.replace("\\", "/").split("/") if x and x not in (".", "..")])

    def list_dir(self, share: str, path: str) -> List[Entry]:
        out: List[Entry] = []
        try:
            with os.scandir(self._p(path)) as it:
                for e in it:
                    try:
                        st = e.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    out.append(Entry(e.name, stat.S_ISDIR(st.st_mode), st.st_size, st.st_mtime, e.is_symlink()))
        except PermissionError as e:
            raise AccessDenied(str(e)) from e
        except FileNotFoundError:
            raise
        return out

    def read(self, share: str, path: str, limit: int, offset: int = 0) -> bytes:
        try:
            with open(self._p(path), "rb") as fh:
                fh.seek(offset)
                return fh.read(limit)
        except PermissionError as e:
            raise AccessDenied(str(e)) from e


# --------------------------------------------------------------------------
# walk
# --------------------------------------------------------------------------


def _looks_like_loop(rel: str) -> bool:
    """Catch junction loops that slip past the reparse-point check: a path
    twelve components deep where the same name repeats four times is a
    cycle, not a legitimately deep tree."""
    parts = [p.lower() for p in rel.split("\\")]
    if len(parts) > 12 and Counter(parts).most_common(1)[0][1] >= 4:
        return True
    return False


class SMBAdapter:
    """Walks one share on ``backend`` (an already-authenticated ``Backend``)
    and yields ``(FileCtx, data, head, full_ok)`` for every file worth
    reading - the exact shape ``scansecret_core.worker.run``/``worker.detect``
    expect. Directories the engine's path policy discards, reparse points
    (loop protection), and junction cycles that slip past that check are
    never descended into.
    """

    def __init__(self, backend: "Backend", host: str, share: str, *, max_depth: int = 30, exclude_dirs: Sequence[str] = ()):
        self.backend = backend
        self.host = host
        self.share = share
        self.max_depth = max_depth
        self._excl_dirs = [re.compile(p, re.I) for p in exclude_dirs]

    def walk_and_read(self, engine: "Engine", root_path: str = "") -> Iterator[Tuple["FileCtx", bytes, Optional[bytes], bool]]:
        yield from self._walk_dir(engine, root_path, depth=0)

    def _walk_dir(self, engine: "Engine", path: str, depth: int) -> Iterator[Tuple["FileCtx", bytes, Optional[bytes], bool]]:
        from ..detectors.engine import FileCtx  # local import: avoids a hard cycle at module load time

        try:
            entries = self.backend.list_dir(self.share, path)
        except (AccessDenied, FileNotFoundError, BackendError, AuthError):
            return
        for e in entries:
            rel = f"{path}\\{e.name}" if path else e.name
            if e.is_dir:
                if e.reparse or depth + 1 > self.max_depth:
                    continue
                if engine.dir_discarded(rel) or any(x.search(rel) for x in self._excl_dirs):
                    continue
                if _looks_like_loop(rel):
                    continue
                yield from self._walk_dir(engine, rel, depth + 1)
                continue
            ctx = FileCtx(self.host, self.share, rel, e.size, e.mtime)
            d = engine.classify_path(ctx)
            if d.discard:
                continue
            if d.scan and e.size > 0:
                limit = min(e.size, d.max_size) if e.size else d.max_size
            elif d.needs_full:
                limit = min(e.size, 2_000_000)
            elif d.needs_head:
                limit = 64
            else:
                continue
            if limit <= 0:
                continue
            try:
                data = self.backend.read(self.share, rel, limit)
            except (AccessDenied, FileNotFoundError, BackendError, AuthError):
                continue
            head = data[:64] if data else None
            full_ok = d.needs_full and len(data) == e.size
            yield ctx, data, head, full_ok
