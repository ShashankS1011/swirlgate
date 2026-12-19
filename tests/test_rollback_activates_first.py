"""A rollback activates the confirmed config before it repairs /etc: the activation is the safety net and does not
depend on a write the same fault may refuse. A repair that fails is retried on its own, loudly."""
import pytest

from swirlgate import apply, fsio, notify
from tests.test_apply import GOOD, OTHER, FakeModule, Runner
from tests.test_confirmed_basis import lan, make, unreadable

MODS = [FakeModule()]
OLD = "address=192.168.10.1/24\n"


@pytest.fixture(autouse=True)
def sent(monkeypatch):
    out = []
    monkeypatch.setattr(notify, "emit", lambda *a, **k: out.append(a) or True)
    return out


def on_trial(tmp_path, in_place=False):
    """GOOD confirmed; OTHER on trial (in_place: the file in /etc holds the trial's own text)."""
    p = make(tmp_path, GOOD, history=[GOOD], copy=GOOD)
    if in_place:
        p.running.write_text(OTHER)
    apply.apply(OTHER, p, Runner(), modules=MODS)
    return p


def fail_writes_to(monkeypatch, target):
    real = fsio.atomic_write

    def write(path, *a, **k):
        if path == target:
            raise OSError(28, "No space left on device")
        return real(path, *a, **k)
    monkeypatch.setattr(fsio, "atomic_write", write)


def counting(monkeypatch):
    calls = []
    real = apply.activate
    monkeypatch.setattr(apply, "activate", lambda *a, **k: calls.append(1) or real(*a, **k))
    return calls


def settle_by_timer(p, run, calls_before=0):
    apply._write_state(p, **{**apply.read_state(p), "deadline": 1, "deadline_mono": 0.0})
    return apply.rollback(p, run, modules=MODS, only_if_due=True)


def test_an_unreadable_etc_does_not_stop_the_confirmed_config_from_being_activated(tmp_path, monkeypatch, sent):
    p = on_trial(tmp_path)
    assert lan(p) == "address=192.168.20.1/24\n"
    with monkeypatch.context() as m:
        unreadable(m, p.running)
        run = Runner()
        with pytest.raises(apply.ApplyError, match="could not be put back"):
            apply.rollback(p, run, modules=MODS)
    assert lan(p) == OLD
    st = apply.read_state(p)
    assert st["state"] == "pending" and st["unsettled"]["repair"] is True and p.pending.exists()
    assert any("swirlgate-rollback-retry-1" in " ".join(c) for c in run.calls)
    assert any(a[1] == "urgent" for a in sent)


@pytest.mark.parametrize("what", ["the write into /etc", "the set-aside"])
def test_a_write_that_fails_after_the_activation_is_repaired_by_the_retry_alone(tmp_path, monkeypatch, what):
    p = on_trial(tmp_path, in_place=True)
    calls = counting(monkeypatch)
    with monkeypatch.context() as m:
        if what == "the set-aside":
            m.setattr(apply, "set_aside", lambda *a, **k: (_ for _ in ()).throw(OSError(28, "No space left on device")))
        else:
            fail_writes_to(m, p.running)
        with pytest.raises(apply.ApplyError):
            apply.rollback(p, Runner(), modules=MODS)
    assert lan(p) == OLD and p.running.read_text() == OTHER and len(calls) == 1
    done = settle_by_timer(p, Runner())
    assert len(calls) == 1                                  # the repair is retried, the activation is not
    st = apply.read_state(p)
    assert st["state"] == "idle" and not st.get("unsettled") and not p.pending.exists()
    assert p.running.read_text() == GOOD and open(done["set_aside"]).read() == OTHER


def test_a_repair_that_keeps_failing_ends_in_a_notification_that_nothing_will_retry(tmp_path, monkeypatch, sent):
    p = on_trial(tmp_path, in_place=True)
    fail_writes_to(monkeypatch, p.running)
    for _ in range(apply.MAX_ROLLBACK_RETRIES + 1):
        with pytest.raises(apply.ApplyError):
            apply.rollback(p, Runner(), modules=MODS)
    assert any("no rollback timer" in a[2] for a in sent)
    assert apply.read_state(p)["state"] == "pending" and lan(p) == OLD


def test_a_boot_activates_the_confirmed_config_even_when_it_cannot_put_etc_back(tmp_path, monkeypatch):
    p = on_trial(tmp_path, in_place=True)
    fail_writes_to(monkeypatch, p.running)
    run = Runner()
    failures = apply.boot_state(p, run, MODS)
    assert lan(p) == OLD and failures
    st = apply.read_state(p)
    assert st["state"] == "pending" and st["unsettled"]["repair"] is True
    assert any("swirlgate-rollback-retry-1" in " ".join(c) for c in run.calls)


def test_a_rollback_retried_after_its_write_failed_sets_the_text_aside_once(tmp_path, monkeypatch):
    p = on_trial(tmp_path, in_place=True)
    fail_writes_to(monkeypatch, p.running)
    for _ in range(3):
        with pytest.raises(apply.ApplyError):
            apply.rollback(p, Runner(), modules=MODS)
    assert [f.read_text() for f in p.set_aside.glob("*.toml")] == [OTHER]
