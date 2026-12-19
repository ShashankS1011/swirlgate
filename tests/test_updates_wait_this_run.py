"""`swirlgate upgrade` reports the outcome of the run it started: the previous run's record is never taken for it,
and a run that was killed is reported as interrupted with a non-zero exit."""
import json
import time

from swirlgate import apply, cli, updates
from tests.test_updates import UnitRunner, put

STATE = "var/lib/swirlgate/upgrade"


def last(root, started, outcome="ok"):
    put(root, f"{STATE}/last.json", json.dumps({"started": started, "finished": started + 9, "outcome": outcome,
                                                "packages": [], "reboot_required": False, "apt_exit": 0}))


def test_the_previous_runs_record_is_not_this_runs_outcome(tmp_path):
    last(tmp_path, int(time.time()) - 86400)                         # yesterday's run, which succeeded
    out = updates.wait(UnitRunner(active_polls=0), tmp_path, sleep=lambda s: None, since=time.time())
    assert out["finished"] is False and out["interrupted"] is True
    assert "interrupted" in out["error"] and "ended without writing a record" in out["error"]


def test_a_run_that_left_its_in_progress_record_was_killed(tmp_path):
    started = int(time.time()) + 1
    last(tmp_path, started)
    put(tmp_path, f"{STATE}/current.json", json.dumps({"started": started + 3, "state": "running"}))
    out = updates.wait(UnitRunner(active_polls=0), tmp_path, sleep=lambda s: None, since=time.time())
    assert out["finished"] is False and out["interrupted"] is True and "interrupted" in out["error"]


def test_this_runs_record_is_its_outcome(tmp_path):
    last(tmp_path, int(time.time()) + 1)
    out = updates.wait(UnitRunner(active_polls=1), tmp_path, sleep=lambda s: None, since=time.time())
    assert out["finished"] and out["result"]["outcome"] == "ok"


def test_the_start_time_the_run_gave_is_in_the_sentence(tmp_path):
    class Killed(UnitRunner):
        def __call__(self, argv):
            if argv[:2] == ["systemctl", "is-active"] and self.polls == 0:
                put(tmp_path, f"{STATE}/current.json", json.dumps({"started": 1795000100, "state": "running"}))
            return super().__call__(argv)
    last(tmp_path, 1795000000)
    out = updates.wait(Killed(active_polls=1), tmp_path, sleep=lambda s: None, since=1795000090)
    assert updates.fmt_time(1795000100) in out["error"]


def test_the_command_exits_non_zero_with_the_interrupted_sentence_after_a_killed_run(tmp_path, monkeypatch, capsys):
    last(tmp_path, int(time.time()) - 86400)
    monkeypatch.setattr(apply, "system_run", UnitRunner(active_polls=1))
    monkeypatch.setattr(updates, "STATE_DIR", str(tmp_path / STATE))
    monkeypatch.setattr("os.geteuid", lambda: 0)
    assert cli.main(["upgrade"]) == 1
    captured = capsys.readouterr()
    assert "interrupted" in captured.err and "outcome: ok" not in captured.out
