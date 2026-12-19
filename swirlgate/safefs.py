"""Reading and writing files in a directory that an unprivileged user can also write, from a root process.

The console runs as the `swirlgate` user and owns /var/lib/swirlgate/console. Anything that user can create
there is hostile input to root: a symbolic link to a root-only file, a hard link, a FIFO, a file swapped in
between two steps. The rules, in one place:

  * a directory is opened once (O_NOFOLLOW | O_DIRECTORY) and its owner is checked on the descriptor; every later
    step names a file relative to that descriptor, so a component swapped for a link afterwards changes nothing;
  * a file is opened O_NOFOLLOW | O_NONBLOCK, and judged on the descriptor (fstat), not on its name: a regular
    file, one name only (a hard link to a root-only file has two), owned by root or by the console's user, and
    not larger than the caller's limit;
  * a new file is made exclusively (O_EXCL, no link followed) in the directory it ends in and renamed over its name
    with rename(2) on that one descriptor, which replaces whatever stands at the name (a link included) and follows
    nothing.

Tests run as an ordinary user, so the process's own user counts as trusted too."""
from __future__ import annotations

import contextlib
import os
import pwd
import secrets
import sqlite3
import stat
from collections.abc import Iterator
from pathlib import Path

SERVICE_USER = "swirlgate"
READ_LIMIT = 1 << 20


class Unsafe(OSError):
    """The file or directory is not what a root step may touch (a link, a device, someone else's, shared)."""


def trusted_uids() -> frozenset[int]:
    uids = {0, os.geteuid()}
    with contextlib.suppress(KeyError):
        uids.add(pwd.getpwnam(SERVICE_USER).pw_uid)
    return frozenset(uids)


def service_ids() -> tuple[int, int] | None:
    """(uid, gid) of the console's user, or None when it does not exist (a test, a box before the install)."""
    try:
        p = pwd.getpwnam(SERVICE_USER)
    except KeyError:
        return None
    return p.pw_uid, p.pw_gid


def open_dir(path: Path | str, *, owners: frozenset[int] | None = None) -> int:
    """A descriptor for the directory itself (never what a link there points to). FileNotFoundError when it is
    missing, Unsafe when it is not a directory of a trusted owner."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as e:
        if e.errno in (40, 20):                       # ELOOP, ENOTDIR: a link, or not a directory
            raise Unsafe(e.errno, f"{path} is not a plain directory") from None
        raise
    st = os.fstat(fd)
    if st.st_uid not in (trusted_uids() if owners is None else owners):
        os.close(fd)
        raise Unsafe(1, f"{path} belongs to another user")
    return fd


def open_root_dir(path: Path | str) -> int:
    """A directory only this process may write: owned by it, no group or other write. Made 0700 when it is missing
    or the mode drifted (a restore from an archive creates parents with the default mode)."""
    me = os.geteuid()
    p = Path(path)
    p.mkdir(parents=True, exist_ok=True)
    fd = open_dir(p, owners=frozenset({me}))
    try:
        if os.fstat(fd).st_mode & 0o077:
            os.fchmod(fd, 0o700)
    except OSError:
        os.close(fd)
        raise
    return fd


def read_bytes(dir_fd: int, name: str, *, limit: int = READ_LIMIT,
               owners: frozenset[int] | None = None) -> bytes:
    """The content of `name` in the directory, if it is a plain file of a trusted owner. FileNotFoundError when
    absent; Unsafe for a link, a special file, a second hard link, a stranger's file or one over `limit`."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
    except OSError as e:
        if e.errno in (40, 6):                       # ELOOP, ENXIO
            raise Unsafe(e.errno, f"{name} is not a plain file") from None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise Unsafe(1, f"{name} is not a plain file")
        if st.st_uid not in (trusted_uids() if owners is None else owners):
            raise Unsafe(1, f"{name} belongs to another user")
        if st.st_size > limit:
            raise Unsafe(1, f"{name} is larger than {limit} bytes")
        chunks = []
        got = 0
        while True:
            b = os.read(fd, 65536)
            if not b:
                break
            got += len(b)
            if got > limit:
                raise Unsafe(1, f"{name} is larger than {limit} bytes")
            chunks.append(b)
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_path(path: Path | str, *, limit: int = READ_LIMIT) -> bytes:
    """`read_bytes` for a full path: the last directory is opened without following links, then the file."""
    p = Path(path)
    dfd = open_dir(p.parent)
    try:
        return read_bytes(dfd, p.name, limit=limit)
    finally:
        os.close(dfd)


def is_plain(path: Path | str) -> bool:
    """Is the path a plain file of a trusted owner with one name (for handing to a library that wants a path)?"""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid in trusted_uids()


def sqlite_ro(path: Path | str, timeout: float = 5) -> sqlite3.Connection:
    """A read-only connection to a database in a directory the console's user can write. A link (to another
    database root can read) is refused: sqlite3.Error, which the callers already handle."""
    if not is_plain(path):
        raise sqlite3.OperationalError(f"{path} is not a plain database file")
    return sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=timeout)


@contextlib.contextmanager
def memory_file(data: bytes) -> Iterator[str]:
    """A path for bytes that must reach a library which wants a file name, with no file on any disk: an anonymous
    memory file, named through /proc/self/fd (only this process can open it)."""
    fd = os.memfd_create("swirlgate", os.MFD_CLOEXEC)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        yield f"/proc/self/fd/{fd}"
    finally:
        os.close(fd)


def install(dir_fd: int, name: str, data: bytes, mode: int, owner: tuple[int, int] | None = None) -> None:
    """Make `name` in the directory hold `data`: written to a new file made exclusively in the same directory
    (a name nobody else can have made, never followed), given its owner and mode, flushed, then renamed over the
    name. The rename stays inside one directory, so it works where two directories are separate mounts (a unit's
    sandbox makes each writable path its own) and cannot be a copy. A link, a file or a half-written copy standing
    at the name is replaced, never followed: rename(2) moves the new file onto the name itself."""
    tmp = f".new-{secrets.token_hex(8)}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dir_fd)
    try:
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fchmod(fd, mode)
            if owner is not None and os.geteuid() == 0:
                os.fchown(fd, *owner)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp, dir_fd=dir_fd)
        raise
    with contextlib.suppress(OSError):
        os.fsync(dir_fd)
