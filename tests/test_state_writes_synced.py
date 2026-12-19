"""State the next boot reads is on the disk before the rename that publishes it."""
import os
import stat

from swirlgate import brain, config

MAC = "02:00:00:00:00:77"


def _events(monkeypatch):
    events = []
    real_fsync, real_replace = os.fsync, os.replace
    monkeypatch.setattr(os, "fsync", lambda fd: (events.append("fsync"), real_fsync(fd))[1])
    monkeypatch.setattr(os, "replace", lambda a, b: (events.append("replace"), real_replace(a, b))[1])
    return events


def test_the_saved_config_is_synced_before_it_replaces_the_old_one(home, tmp_path, monkeypatch):
    target = tmp_path / "swirlgate.toml"
    target.write_text("old\n")
    events = _events(monkeypatch)
    config.save(home, target)
    assert events.index("fsync") < events.index("replace")
    assert config.load(target)[0] == home
    assert [p.name for p in tmp_path.iterdir()] == ["swirlgate.toml"]


def test_a_failed_save_leaves_the_old_config_and_no_temp_file(home, tmp_path, monkeypatch):
    target = tmp_path / "swirlgate.toml"
    target.write_text("old\n")
    monkeypatch.setattr(os, "replace", lambda a, b: (_ for _ in ()).throw(OSError("disk")))
    try:
        config.save(home, target)
    except OSError:
        pass
    assert target.read_text() == "old\n"
    assert [p.name for p in tmp_path.iterdir()] == ["swirlgate.toml"]


def test_the_wake_request_is_synced_before_the_rename_and_stays_group_readable(tmp_path, monkeypatch):
    events = _events(monkeypatch)
    brain.request_wake(MAC.upper(), tmp_path)
    path = brain.wake_file(tmp_path)
    assert events.index("fsync") < events.index("replace")
    assert path.read_text() == MAC + "\n"
    assert stat.S_IMODE(path.stat().st_mode) == 0o640
    assert [p.name for p in tmp_path.iterdir()] == [brain.WAKE_FILE]
