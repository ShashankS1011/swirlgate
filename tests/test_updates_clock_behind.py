"""A box whose clock is behind the package lists must not call them fresh: their time is in its future."""
import os
import time

from swirlgate import cli, updates
from tests.web_util import env  # noqa: F401


def lists_at(root, when):
    f = root / "var/lib/apt/lists/deb.example.net_debian_dists_trixie_InRelease"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("")
    os.utime(f, (when, when))


def test_the_lists_dated_in_the_future_are_reported_as_a_clock_behind_them(tmp_path):
    now = time.time()
    lists_at(tmp_path, now + 3 * 86400)
    assert updates.lists_age(tmp_path, now) == 0.0
    ahead = updates.lists_clock_behind(tmp_path, now)
    assert ahead is not None and 2.9 * 86400 < ahead < 3.1 * 86400


def test_a_few_minutes_of_difference_between_two_clocks_is_not_a_wrong_clock(tmp_path):
    now = time.time()
    lists_at(tmp_path, now + 120)
    assert updates.lists_clock_behind(tmp_path, now) is None
    lists_at(tmp_path, now - 86400)
    assert updates.lists_clock_behind(tmp_path, now) is None
    assert updates.lists_clock_behind(tmp_path / "none", now) is None


def test_the_status_carries_it_and_a_normal_box_has_none(tmp_path):
    from tests.test_updates import Runner
    assert updates.status(Runner(), tmp_path)["lists_clock_behind"] is None
    lists_at(tmp_path, time.time() + 86400)
    assert updates.status(Runner(), tmp_path)["lists_clock_behind"] > 80000


def _cli(monkeypatch, capsys, **status):
    monkeypatch.setattr("os.geteuid", lambda: 0)
    base = {"pending": [], "security_count": 0, "lists_age": 0.0, "kept_back": [], "held": [], "new": [],
            "last_auto": None, "last_manual": None, "upgrade": {"interrupted": None},
            "busy": {"busy": False, "reasons": []}, "reboot": {"required": False, "packages": []}, "errors": []}
    monkeypatch.setattr(updates, "status", lambda run: base | status)
    assert cli.main(["updates"]) == 0
    return capsys.readouterr().out


def test_the_command_does_not_say_days_old_for_lists_from_the_future(monkeypatch, capsys):
    out = _cli(monkeypatch, capsys, lists_clock_behind=86400.0)
    assert updates.AHEAD_TEXT in out and "0.0 days old" not in out
    assert "0.0 days old" in _cli(monkeypatch, capsys, lists_clock_behind=None)


def test_the_page_says_the_clock_is_behind_instead_of_fresh(env):
    client, csrf, stage, priv, running = env
    priv.up.update(lists_age=0.0, lists_clock_behind=86400.0)
    t = client.get("/updates").text
    assert "the box's clock is behind its package lists" in t and "package lists fresh" not in t
    priv.up.update(lists_age=60.0, lists_clock_behind=None)
    assert "package lists fresh" in client.get("/updates").text
    priv.up.update(lists_age=0.0, lists_clock_behind=86400.0, pending_skipped=True,
                   upgrade={"running": True, "started": None, "interrupted": None})
    t = client.get("/updates").text
    assert "The box's clock is behind its package lists, so their age cannot be told" in t
    assert "package lists are fresh" not in t


# A refresh in which one source failed leaves the lists incomplete until a refresh without a failure.
def _refresh_with(tmp_path, out, err, rc):
    import subprocess
    from tests.test_updates import Runner

    class Apt(Runner):
        def __call__(self, argv):
            if argv[:2] == ["apt-get", "-q"]:
                return subprocess.CompletedProcess(argv, rc, out, err)
            return super().__call__(argv)
    return updates.refresh(Apt(), tmp_path)


def test_a_failed_source_is_kept_until_a_clean_refresh(tmp_path):
    from tests.test_updates import Runner
    bad = "Hit:1 http://deb.example.org stable InRelease\nErr:2 http://apt.example.org stable InRelease\n  Connection failed\n"
    assert _refresh_with(tmp_path, bad, "W: Failed to fetch http://apt.example.org\n", 100)["ok"] is True
    st = updates.status(Runner(), tmp_path)
    assert st["lists_failed"].startswith("Err:2 http://apt.example.org stable InRelease")
    assert "\n" not in st["lists_failed"]
    assert _refresh_with(tmp_path, "Hit:1 http://deb.example.org stable InRelease\n", "", 0) == {"ok": True}
    assert updates.status(Runner(), tmp_path)["lists_failed"] == ""


def test_the_daily_run_after_a_failure_clears_it(tmp_path):
    bad = "Hit:1 http://deb.example.org stable InRelease\nErr:2 http://apt.example.org stable InRelease\n"
    _refresh_with(tmp_path, bad, "", 100)
    assert updates.lists_failed(tmp_path)
    stamp = tmp_path / updates.PERIODIC_STAMP
    stamp.parent.mkdir(parents=True, exist_ok=True)
    stamp.touch()
    later = time.time() + 60
    os.utime(stamp, (later, later))
    assert updates.lists_failed(tmp_path) == ""


def test_the_updates_cli_says_incomplete_and_at_least(monkeypatch, capsys):
    out = _cli(monkeypatch, capsys, lists_failed="Err:2 http://apt.example.org stable InRelease")
    assert "at least 0 updates pending" in out and "lists incomplete" in out and "days old" not in out


def test_the_page_does_not_say_fresh_while_a_source_failed(env):
    client, csrf, stage, priv, running = env
    priv.up.update(lists_age=60.0, lists_clock_behind=None, pending=[], security_count=0,
                   lists_failed="Err:1 http://apt.example.org stable InRelease")
    t = client.get("/updates").text
    assert "package lists fresh" not in t
    assert "at least 0 updates pending" in t
    assert "package lists incomplete, a source failed (Err:1 http://apt.example.org stable InRelease)" in t
    priv.up.update(lists_failed="")
    t = client.get("/updates").text
    assert "package lists fresh" in t and "at least" not in t
