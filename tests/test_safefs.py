"""swirlgate/safefs.py: what root accepts from a directory another user can write."""
import errno
import os
import sqlite3

import pytest

from swirlgate import safefs


def test_plain_files_are_read_and_the_rest_is_refused(tmp_path):
    (tmp_path / "ok").write_bytes(b"data")
    (tmp_path / "link").symlink_to(tmp_path / "ok")
    os.mkfifo(tmp_path / "fifo")
    (tmp_path / "big").write_bytes(b"x" * 100)
    os.link(tmp_path / "ok", tmp_path / "twin")
    fd = safefs.open_dir(tmp_path)
    try:
        assert safefs.read_bytes(fd, "big", limit=100) == b"x" * 100
        with pytest.raises(safefs.Unsafe):
            safefs.read_bytes(fd, "big", limit=99)
        for name in ("link", "fifo", "ok", "twin"):
            with pytest.raises(safefs.Unsafe):
                safefs.read_bytes(fd, name)
        with pytest.raises(FileNotFoundError):
            safefs.read_bytes(fd, "absent")
    finally:
        os.close(fd)


def test_a_directory_that_is_a_link_is_not_opened(tmp_path):
    (tmp_path / "real").mkdir()
    (tmp_path / "dir").symlink_to(tmp_path / "real")
    with pytest.raises(safefs.Unsafe):
        safefs.open_dir(tmp_path / "dir")


def test_a_database_that_is_a_link_is_not_opened(tmp_path):
    db = tmp_path / "a.db"
    sqlite3.connect(db).executescript("CREATE TABLE t(v); INSERT INTO t VALUES (1);")
    (tmp_path / "b.db").symlink_to(db)
    assert safefs.sqlite_ro(db).execute("SELECT v FROM t").fetchall() == [(1,)]
    with pytest.raises(sqlite3.Error):
        safefs.sqlite_ro(tmp_path / "b.db")


def test_install_replaces_a_link_and_leaves_its_target(tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    target = tmp_path / "target"
    target.write_text("keep")
    (shared / "f").symlink_to(target)
    s = safefs.open_dir(shared)
    try:
        safefs.install(s, "f", b"new", 0o600)
    finally:
        os.close(s)
    assert target.read_text() == "keep" and (shared / "f").read_bytes() == b"new" and not (shared / "f").is_symlink()
    assert [p.name for p in shared.iterdir()] == ["f"]


def test_install_never_renames_between_two_directories(tmp_path, monkeypatch):
    """A unit's sandbox makes every writable path a mount of its own: a rename across two of them is EXDEV."""
    real = os.rename
    seen = []

    def rename(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
        seen.append((src_dir_fd, dst_dir_fd))
        if src_dir_fd != dst_dir_fd:
            raise OSError(errno.EXDEV, "Invalid cross-device link")
        return real(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr(os, "rename", rename)
    fd = safefs.open_dir(tmp_path)
    try:
        safefs.install(fd, "f", b"data", 0o640)
    finally:
        os.close(fd)
    assert seen and all(a == b for a, b in seen)
    assert (tmp_path / "f").read_bytes() == b"data" and (tmp_path / "f").stat().st_mode & 0o777 == 0o640


def test_install_leaves_no_half_written_file_when_the_rename_fails(tmp_path, monkeypatch):
    def rename(*a, **k):
        raise OSError(errno.EROFS, "Read-only file system")

    monkeypatch.setattr(os, "rename", rename)
    fd = safefs.open_dir(tmp_path)
    try:
        with pytest.raises(OSError):
            safefs.install(fd, "f", b"data", 0o600)
    finally:
        os.close(fd)
    assert list(tmp_path.iterdir()) == []
