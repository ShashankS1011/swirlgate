"""[backup] and swirlgate backup: the archive's contents, atomic write, pruning, refusals."""
import json
import os
import sqlite3
import tarfile

import pytest

from swirlgate import backup, config
from swirlgate.modules import backup as backup_module
from tests.conftest import EXAMPLE


def box(tmp_path):
    root = tmp_path / "root"
    (root / "etc/swirlgate/wireguard").mkdir(parents=True)
    (root / "etc/swirlgate/swirlgate.toml").write_text(EXAMPLE.read_text())
    (root / "etc/swirlgate/wireguard/wg0.key").write_text("secret\n")
    os.chmod(root / "etc/swirlgate/wireguard/wg0.key", 0o600)
    (root / "var/lib/swirlgate/history").mkdir(parents=True)
    (root / "var/lib/swirlgate/history/20251122-010000.toml").write_text("old\n")
    (root / "var/lib/swirlgate/confirmed.toml").write_text("old\n")
    (root / "var/lib/swirlgate/console").mkdir()
    db = sqlite3.connect(root / "var/lib/swirlgate/console/swirlgate.db")
    db.execute("CREATE TABLE users (name TEXT)")
    db.execute("INSERT INTO users VALUES ('admin')")
    db.commit()
    db.close()
    (root / "var/lib/swirlgate/dns-block.d").mkdir()
    (root / "var/lib/swirlgate/dns-block.d/big.conf").write_text("local=/x/\n")
    return root


def test_archive_holds_state_and_secrets_not_caches(tmp_path):
    root = box(tmp_path)
    out = backup.make(root, tmp_path / "out" / "b.tar.gz")
    assert oct(out.stat().st_mode & 0o777) == "0o600"
    with tarfile.open(out) as tar:
        names = set(tar.getnames())
        assert {"etc/swirlgate/swirlgate.toml", "etc/swirlgate/wireguard/wg0.key", "var/lib/swirlgate/history/20251122-010000.toml",
                "var/lib/swirlgate/confirmed.toml", "var/lib/swirlgate/console/swirlgate.db", "swirlgate-backup.json"} <= names
        assert not any("dns-block" in n for n in names)
        assert tar.getmember("etc/swirlgate/wireguard/wg0.key").mode & 0o777 == 0o600
        tar.extract("var/lib/swirlgate/console/swirlgate.db", tmp_path / "x", filter="data")
    rows = sqlite3.connect(tmp_path / "x/var/lib/swirlgate/console/swirlgate.db").execute("SELECT name FROM users").fetchall()
    assert rows == [("admin",)]
    assert not [p for p in out.parent.iterdir() if p.name.startswith(".swirlgate-backup-")]


def _tls_pair(root):
    d = root / "var/lib/swirlgate/console"
    for n, text in (("tls.crt", "certificate\n"), ("tls.key", "private key\n")):
        (d / n).write_text(text)
        os.chmod(d / n, 0o600)
    kept = root / "var/lib/swirlgate/console-keys"
    kept.mkdir(parents=True, exist_ok=True)
    for n, text in (("selfsigned.crt", "first certificate\n"), ("selfsigned.key", "first key\n")):
        (kept / n).write_text(text)
        os.chmod(kept / n, 0o600)
    return d


def test_the_consoles_certificate_and_key_travel_with_their_modes(tmp_path):
    root = box(tmp_path)
    _tls_pair(root)
    out = backup.make(root, tmp_path / "out" / "b.tar.gz")
    with tarfile.open(out) as tar:
        for n in ("tls.crt", "tls.key"):
            assert tar.getmember(f"var/lib/swirlgate/console/{n}").mode & 0o777 == 0o600
        for n in backup.KEPT_TLS:
            assert tar.getmember(f"var/lib/swirlgate/console-keys/{n}").mode & 0o777 == 0o600
    # a restore on another box puts back the very bytes: the key a paired brain pinned
    fresh = tmp_path / "fresh"
    (fresh / "var/lib/swirlgate/console").mkdir(parents=True)
    (fresh / "var/lib/swirlgate/console/tls.key").write_text("the new box's own key\n")
    with tarfile.open(out) as tar:
        tar.extractall(fresh, filter="data")
    d = fresh / "var/lib/swirlgate/console"
    assert (d / "tls.key").read_text() == "private key\n" and (d / "tls.crt").read_text() == "certificate\n"
    assert (fresh / "var/lib/swirlgate/console-keys/selfsigned.key").read_text() == "first key\n"
    assert sqlite3.connect(d / "swirlgate.db").execute("SELECT name FROM users").fetchall() == [("admin",)]


def test_a_box_without_a_certificate_pair_still_backs_up(tmp_path):
    root = box(tmp_path)
    with tarfile.open(backup.make(root, tmp_path / "b.tar.gz")) as tar:
        assert not [n for n in tar.getnames() if n.endswith((".crt", ".key")) and "console" in n]


def test_the_console_download_carries_the_same_certificate_files(tmp_path):
    import io
    root = box(tmp_path)
    _tls_pair(root)
    with tarfile.open(fileobj=io.BytesIO(backup.make_bytes(root))) as tar:
        assert ({"var/lib/swirlgate/console/tls.crt", "var/lib/swirlgate/console/tls.key",
                 "var/lib/swirlgate/console-keys/selfsigned.crt", "var/lib/swirlgate/console-keys/selfsigned.key"}
                <= set(tar.getnames()))


def test_scheduled_writes_prunes_and_refuses_a_missing_dir(tmp_path, monkeypatch):
    root = box(tmp_path)
    target = tmp_path / "share"
    (root / "run/swirlgate").mkdir(parents=True)
    (root / "run/swirlgate/backup.json").write_text(json.dumps({"dir": str(target), "keep": 2}))
    with pytest.raises(backup.BackupError, match="mounted"):
        backup.scheduled(root)
    target.mkdir()
    monkeypatch.setattr(backup.socket, "gethostname", lambda: "gw")
    (target / "notes.txt").write_text("keep me")
    (target / "swirlgate-other-20200101-000000.tar.gz").write_text("another box")
    for i in range(4):
        backup.scheduled(root, now=1_700_000_000 + i * 86400)
    mine = sorted(p.name for p in target.glob("swirlgate-gw-*"))
    assert len(mine) == 2 and (target / "notes.txt").exists() and (target / "swirlgate-other-20200101-000000.tar.gz").exists()
    (root / "run/swirlgate/backup.json").unlink()
    with pytest.raises(backup.BackupError, match="no \\[backup\\]"):
        backup.scheduled(root)


def test_config_and_render():
    base = EXAMPLE.read_text()
    cfg, e = config.loads(base + '\n[backup]\ndir = "/srv/backup/swirlgate"\n')
    assert e == [] and cfg.backup.keep == 14
    assert backup_module.MODULE.render(cfg) == {backup.PATH: '{"dir": "/srv/backup/swirlgate", "keep": 14}\n'}
    assert config.loads(config.dumps(cfg))[0].backup == cfg.backup
    assert backup_module.MODULE.render(config.loads(base)[0]) == {}
    for bad in ('dir = "/etc/swirlgate"', 'dir = "/var/lib/swirlgate/x"', 'dir = "rel/path"', 'dir = "/srv/../etc"',
                'dir = "/tmp"', 'dir = "/srv/a b"'):
        assert any("backup.dir" in str(x) for x in config.loads(base + f"\n[backup]\n{bad}\n")[1]), bad
    for keep in (0, 366, "3"):
        k = f'"{keep}"' if isinstance(keep, str) else keep
        assert any("backup.keep" in str(x) for x in config.loads(base + f'\n[backup]\ndir = "/srv/b"\nkeep = {k}\n')[1])


def test_a_link_in_the_consoles_directory_is_not_followed_into_the_archive(tmp_path):
    root = box(tmp_path)
    secret = tmp_path / "root-only.db"
    sqlite3.connect(secret).executescript("CREATE TABLE s(v); INSERT INTO s VALUES ('top secret');")
    d = root / "var/lib/swirlgate/console"
    (d / "swirlgate.db").unlink()
    (d / "swirlgate.db").symlink_to(secret)
    (d / "tls.key").symlink_to(secret)
    with tarfile.open(backup.make(root, tmp_path / "b.tar.gz")) as tar:
        names = tar.getnames()
        assert "var/lib/swirlgate/console/swirlgate.db" not in names and "var/lib/swirlgate/console/tls.key" not in names
