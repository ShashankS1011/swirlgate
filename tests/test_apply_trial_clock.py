"""A change on trial is judged by the clock the rollback timer runs on, and is never left without a timer."""
import time

import pytest

from swirlgate import apply, fsio
from swirlgate.apply import Paths
from test_apply import GOOD, OTHER, FakeModule, Runner


@pytest.fixture
def paths(tmp_path):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(GOOD)
    apply.record_confirmed(p, GOOD)
    apply.boot(p, [FakeModule()])
    return p


def armed(run):
    return [c for c in run.calls if c[0] == "systemd-run"]


def test_the_state_carries_the_monotonic_deadline_and_the_boot(paths):
    apply.apply(OTHER, paths, Runner(), window=30, modules=[FakeModule()])
    st = apply.read_state(paths)
    assert st["deadline_mono"] > time.monotonic() and "boot_id" in st and st["deadline"] > time.time()


def test_a_clock_set_back_inside_the_window_still_rolls_back_when_the_timer_fires(paths, monkeypatch):
    apply.apply(OTHER, paths, Runner(), window=30, modules=[FakeModule()])
    now, mono = time.time(), time.monotonic()
    monkeypatch.setattr(time, "time", lambda: now - 3 * 3600)            # the wall clock was set back
    monkeypatch.setattr(time, "monotonic", lambda: mono + 31)            # the timer's 30 s ran out
    out = apply.rollback(paths, Runner(), modules=[FakeModule()], only_if_due=True)
    assert not out.get("skipped") and apply.read_state(paths)["state"] == "idle"
    assert paths.running.read_text() == GOOD


def test_the_timer_still_stands_down_while_the_monotonic_window_is_open_whatever_the_wall_clock_says(paths):
    apply.apply(OTHER, paths, Runner(), window=300, modules=[FakeModule()])
    st = apply.read_state(paths)
    assert not apply.trial_over(paths, st)
    out = apply.rollback(paths, Runner(), modules=[FakeModule()], only_if_due=True)
    assert out["skipped"] and apply.read_state(paths)["state"] == "pending"


def test_a_state_from_another_boot_has_no_trial_left(paths):
    apply.apply(OTHER, paths, Runner(), window=300, modules=[FakeModule()])
    st = apply.read_state(paths) | {"boot_id": "another-boot"}
    assert apply.trial_over(paths, st)


def test_a_state_written_by_an_older_version_is_judged_by_the_wall_clock(paths):
    apply.apply(OTHER, paths, Runner(), window=300, modules=[FakeModule()])
    st = apply.read_state(paths)
    old = {k: v for k, v in st.items() if k not in ("deadline_mono", "boot_id")}
    assert not apply.trial_over(paths, old)
    assert apply.trial_over(paths, old | {"deadline": int(time.time()) - 1})


def test_a_rollback_that_fails_arms_the_timer_again_and_stays_pending(paths, monkeypatch):
    apply.apply(OTHER, paths, Runner(), window=300, modules=[FakeModule()])
    st = apply.read_state(paths)
    apply._write_state(paths, **(st | {"deadline_mono": time.monotonic() - 1}))

    def broken(*a, **k):
        raise apply.ApplyError("the running config is invalid")
    monkeypatch.setattr(apply, "_rollback_target", broken)
    run = Runner()
    with pytest.raises(apply.ApplyError):
        apply.rollback(paths, run, modules=[FakeModule()], only_if_due=True)
    again = armed(run)
    assert len(again) == 1 and f"--on-active={apply.RETRY_SECONDS}s" in again[0]
    new = apply.read_state(paths)
    assert new["state"] == "pending" and paths.pending.exists() and new["deadline_mono"] > time.monotonic()


def test_a_persons_rollback_that_fails_does_not_leave_the_trial_without_a_timer_either(paths, monkeypatch):
    apply.apply(OTHER, paths, Runner(), window=300, modules=[FakeModule()])
    monkeypatch.setattr(apply, "activate", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    run = Runner()
    with pytest.raises(RuntimeError):
        apply.rollback(paths, run, modules=[FakeModule()])
    assert len(armed(run)) == 1 and apply.read_state(paths)["state"] == "pending"


def test_confirm_stops_the_timer_only_after_the_change_is_recorded(paths, monkeypatch):
    apply.apply(OTHER, paths, Runner(), window=300, modules=[FakeModule()])
    real = fsio.atomic_write

    def cut(path, text, *a, **k):
        if path.parent == paths.history:
            raise OSError("power cut")
        return real(path, text, *a, **k)
    monkeypatch.setattr(fsio, "atomic_write", cut)
    run = Runner()
    with pytest.raises(OSError):
        apply.confirm(paths, run)
    assert not [c for c in run.calls if c[:2] == ["systemctl", "stop"]]          # the timer still runs
    assert apply.read_state(paths)["state"] == "pending"


def test_confirm_still_stops_the_timer_and_goes_idle(paths):
    apply.apply(OTHER, paths, Runner(), window=300, modules=[FakeModule()])
    run = Runner()
    apply.confirm(paths, run)
    assert ["systemctl", "stop", "swirlgate-rollback.timer"] in run.calls and apply.read_state(paths)["state"] == "idle"


class SystemdRunner(Runner):
    """A runner that behaves like systemd about transient unit names: `systemd-run --unit=NAME` is refused while a
    unit of that name is loaded, and the unit the timer's own rollback runs in stays loaded until it ends."""

    def __init__(self, loaded=(), fail=None):
        super().__init__(fail)
        self.loaded = set(loaded)

    def __call__(self, argv):
        if argv[0] == "systemd-run":
            name = next(a.split("=", 1)[1] for a in argv if a.startswith("--unit="))
            self.calls.append(argv)
            if name in self.loaded:
                return __import__("subprocess").CompletedProcess(
                    argv, 1, "", f"Failed to start transient timer unit: Unit {name}.timer was already loaded or has a "
                                 "fragment file.")
            if any(" ".join(argv).startswith(p) for p in self.fail):
                return __import__("subprocess").CompletedProcess(argv, 1, "", "no bus")
            self.loaded.add(name)
            return __import__("subprocess").CompletedProcess(argv, 0, "", "")
        return super().__call__(argv)


def past_due(paths):
    st = apply.read_state(paths)
    apply._write_state(paths, **(st | {"deadline_mono": time.monotonic() - 1}))


def broken_rollback(monkeypatch):
    monkeypatch.setattr(apply, "activate", lambda *a, **k: (_ for _ in ()).throw(OSError("no space left on device")))


def test_a_rollback_that_fails_inside_the_timers_own_unit_is_retried_under_another_name(paths, monkeypatch):
    apply.apply(OTHER, paths, Runner(), window=300, modules=[FakeModule()])
    past_due(paths)
    broken_rollback(monkeypatch)
    run = SystemdRunner(loaded={apply.ROLLBACK_UNIT})                 # the failing rollback is running in this unit
    with pytest.raises(OSError):
        apply.rollback(paths, run, modules=[FakeModule()], only_if_due=True)
    (call,) = armed(run)
    assert f"--unit={apply.ROLLBACK_UNIT}-retry-1" in call and f"--unit={apply.ROLLBACK_UNIT}" not in call
    assert apply.read_state(paths)["state"] == "pending" and apply.read_state(paths)["rollback_attempts"] == 1


def test_each_retry_has_a_name_of_its_own_and_the_attempts_are_bounded(paths, monkeypatch):
    sent = []
    from swirlgate import notify
    monkeypatch.setattr(notify, "emit", lambda *a, **k: sent.append(a) or True)
    apply.apply(OTHER, paths, Runner(), window=300, modules=[FakeModule()])
    broken_rollback(monkeypatch)
    run = SystemdRunner()
    names = []
    for _ in range(apply.MAX_ROLLBACK_RETRIES + 2):
        past_due(paths)
        run.loaded.add(names[-1] if names else apply.ROLLBACK_UNIT)   # the unit the failing rollback runs in
        with pytest.raises(OSError):
            apply.rollback(paths, run, modules=[FakeModule()], only_if_due=True)
        names = [c[1].split("=", 1)[1] for c in armed(run)]
    assert names == [f"{apply.ROLLBACK_UNIT}-retry-{i}" for i in range(1, apply.MAX_ROLLBACK_RETRIES + 1)]
    assert len(sent) == 1 and sent[0][1] == "urgent" and "swirlgate rollback" in sent[0][3]    # told once: no timer is left
    assert apply.read_state(paths)["state"] == "pending"


def test_a_timer_that_cannot_be_armed_is_said_not_swallowed(paths, monkeypatch, capsys):
    sent = []
    from swirlgate import notify
    monkeypatch.setattr(notify, "emit", lambda *a, **k: sent.append(a) or True)
    apply.apply(OTHER, paths, Runner(), window=300, modules=[FakeModule()])
    past_due(paths)
    broken_rollback(monkeypatch)
    with pytest.raises(OSError):
        apply.rollback(paths, SystemdRunner(fail={"systemd-run": 1}), modules=[FakeModule()], only_if_due=True)
    assert "nothing will roll it back" in capsys.readouterr().err
    assert sent and "could not be armed" in sent[0][3]


def test_confirm_also_stops_a_retry_timer(paths):
    apply.apply(OTHER, paths, Runner(), window=300, modules=[FakeModule()])
    run = Runner()
    apply.confirm(paths, run)
    assert ["systemctl", "stop", f"{apply.ROLLBACK_UNIT}-retry-*.timer"] in run.calls
    assert "rollback_attempts" not in apply.read_state(paths)


RETRY_FAILED = ["systemctl", "reset-failed", f"{apply.ROLLBACK_UNIT}-retry-*.service", f"{apply.ROLLBACK_UNIT}-retry-*.timer"]


def test_confirm_forgets_the_failed_retry_units(paths):
    apply.apply(OTHER, paths, Runner(), window=300, modules=[FakeModule()])
    run = Runner()
    apply.confirm(paths, run)
    assert RETRY_FAILED in run.calls
    assert run.calls.index(RETRY_FAILED) > run.calls.index(["systemctl", "stop", f"{apply.ROLLBACK_UNIT}-retry-*.timer"])


def test_a_settled_rollback_forgets_the_failed_retry_units(paths):
    apply.apply(OTHER, paths, Runner(), window=300, modules=[FakeModule()])
    run = Runner()
    apply.rollback(paths, run, modules=[FakeModule()])
    assert RETRY_FAILED in run.calls


def test_a_rollback_that_fails_again_keeps_the_retry_units_as_they_are(paths, monkeypatch):
    apply.apply(OTHER, paths, Runner(), window=300, modules=[FakeModule()])
    broken_rollback(monkeypatch)
    run = Runner()
    with pytest.raises(OSError):
        apply.rollback(paths, run, modules=[FakeModule()])
    assert RETRY_FAILED not in run.calls
