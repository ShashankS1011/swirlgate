"""The units of a boot's own chain end red on a fallback boot or a boot that could not settle a trial. Once the owner
has settled it and the box is idle on its confirmed config with nothing unsettled they say nothing true, so they are
reset; while something is still wrong the red unit stays as the signal."""
import pytest

from swirlgate import apply
from swirlgate.apply import BOOT_UNITS, Paths
from test_apply import GOOD, OTHER, FakeModule, Runner

RESETS = [["systemctl", "reset-failed", u] for u in BOOT_UNITS]


@pytest.fixture
def paths(tmp_path):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(GOOD)
    apply.record_confirmed(p, GOOD)
    apply.boot(p, [FakeModule()])
    return p


def reset_any(run) -> bool:
    return any(c[:2] == ["systemctl", "reset-failed"] and c[2] in BOOT_UNITS for c in run.calls)


def mark(paths, **extra):
    apply._write_state(paths, **{**apply.read_state(paths), **extra})


def test_a_rollback_that_settles_an_unsettled_boot_resets_the_boot_units(paths):
    apply.apply(OTHER, paths, Runner(), window=300, modules=[FakeModule()])
    mark(paths, unsettled={"why": "a read failed", "at": 1, "rest": False})
    run = Runner()
    apply.rollback(paths, run, modules=[FakeModule()])
    assert all(c in run.calls for c in RESETS)


def test_a_rollback_of_a_trial_from_another_boot_resets_the_boot_units(paths, monkeypatch):
    """The unit that settles a trial failed without leaving a marker: the state is a plain pending record whose boot
    id is not this boot's."""
    monkeypatch.setattr(apply, "_boot_id", lambda p: "boot-a")
    apply.apply(OTHER, paths, Runner(), window=300, modules=[FakeModule()])
    monkeypatch.setattr(apply, "_boot_id", lambda p: "boot-b")
    run = Runner()
    apply.rollback(paths, run, modules=[FakeModule()])
    assert apply.read_state(paths)["state"] == "idle" and all(c in run.calls for c in RESETS)


def test_a_rollback_of_a_trial_of_this_boot_leaves_the_boot_units_alone(paths, monkeypatch):
    monkeypatch.setattr(apply, "_boot_id", lambda p: "boot-a")
    apply.apply(OTHER, paths, Runner(), window=300, modules=[FakeModule()])
    run = Runner()
    apply.rollback(paths, run, modules=[FakeModule()])
    assert not reset_any(run)


def test_a_confirm_that_ends_a_boot_fallback_resets_the_boot_units(paths):
    mark(paths, boot_fallback={"why": "unreadable", "used": "20200101-000000.toml"})
    apply.apply(OTHER, paths, Runner(), window=300, modules=[FakeModule()])
    run = Runner()
    apply.confirm(paths, run)
    assert all(c in run.calls for c in RESETS)


def test_a_rollback_that_leaves_the_boot_fallback_in_place_resets_nothing(paths):
    mark(paths, boot_fallback={"why": "unreadable", "used": apply.write_history(paths, GOOD)})
    apply.apply(OTHER, paths, Runner(), window=300, modules=[FakeModule()])
    run = Runner()
    apply.rollback(paths, run, modules=[FakeModule()])
    assert apply.read_state(paths).get("boot_fallback") and not reset_any(run)


def test_a_settle_that_reports_a_failure_resets_nothing(paths):
    mark(paths, state="idle")
    run = Runner()
    apply._reset_boot_units_when_settled(paths, run, True, ["a unit failed"])
    assert not reset_any(run)
    apply._reset_boot_units_when_settled(paths, run, True, [])
    assert all(c in run.calls for c in RESETS)


def test_an_ordinary_confirm_or_rollback_does_not_touch_the_boot_units(paths):
    apply.apply(OTHER, paths, Runner(), window=300, modules=[FakeModule()])
    run = Runner()
    apply.confirm(paths, run)
    apply.apply(GOOD, paths, Runner(), window=300, modules=[FakeModule()])
    run2 = Runner()
    apply.rollback(paths, run2, modules=[FakeModule()])
    assert not reset_any(run) and not reset_any(run2)
