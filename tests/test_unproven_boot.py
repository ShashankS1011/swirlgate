"""A change on trial that a restart could not settle: it is never confirmable, it is retried until the box can tell,
and the doctor names a way out that works while the change is still pending."""
import pytest

from swirlgate import apply, doctor, notify
from tests.test_apply import GOOD, OTHER, FakeModule, Runner
from tests.test_confirmed_basis import lan, make, unreadable

MODS = [FakeModule()]


@pytest.fixture(autouse=True)
def sent(monkeypatch):
    out = []
    monkeypatch.setattr(notify, "emit", lambda *a, **k: out.append(a) or True)
    return out


@pytest.fixture
def unproven(tmp_path, monkeypatch):
    """A trial of OTHER over a confirmed GOOD; the box restarted and could not read /etc while it settled."""
    p = make(tmp_path, GOOD, history=[GOOD], copy=GOOD)
    apply.apply(OTHER, p, Runner(), modules=MODS)
    run = Runner()
    with monkeypatch.context() as m:
        unreadable(m, p.running)
        apply.boot_state(p, run, MODS)
    return p, run


def test_a_trial_the_boot_could_not_settle_stays_pending_and_unconfirmed(unproven):
    p, _ = unproven
    st = apply.read_state(p)
    assert st["state"] == "pending" and st["unsettled"] and p.pending.exists()


def test_confirm_refuses_a_trial_the_boot_could_not_settle_and_writes_nothing(unproven):
    p, _ = unproven
    with pytest.raises(apply.ApplyError, match="apply it again"):
        apply.confirm(p, Runner())
    assert p.running.read_text() == GOOD and p.confirmed.read_text() == GOOD
    assert len(apply.history_names(p)) == 1
    assert apply.read_state(p)["unsettled"] and apply.read_state(p)["state"] == "pending"


def test_confirm_refuses_a_trial_begun_in_another_boot(tmp_path, monkeypatch):
    p = make(tmp_path, GOOD, history=[GOOD], copy=GOOD)
    boot = ["boot-one"]
    monkeypatch.setattr(apply, "_boot_id", lambda paths: boot[0])
    apply.apply(OTHER, p, Runner(), modules=MODS)
    boot[0] = "boot-two"
    with pytest.raises(apply.ApplyError, match="restart does not confirm"):
        apply.confirm(p, Runner())
    assert p.running.read_text() == GOOD


def test_confirm_still_works_for_a_trial_this_boot_ran(tmp_path):
    p = make(tmp_path, GOOD, history=[GOOD], copy=GOOD)
    apply.apply(OTHER, p, Runner(), modules=MODS)
    apply.confirm(p, Runner())
    assert p.running.read_text() == OTHER


def test_the_boot_asks_for_the_rollback_again_instead_of_waiting_for_ever(unproven):
    p, run = unproven
    assert any(c[0] == "systemd-run" and "swirlgate-rollback-retry-1" in " ".join(c) for c in run.calls)
    assert apply.read_state(p)["rollback_attempts"] == 1


def test_the_retry_settles_the_trial_once_etc_reads_again(unproven):
    p, _ = unproven
    apply._write_state(p, **{**apply.read_state(p), "deadline": 1, "deadline_mono": 0.0})      # the timer fired
    apply.rollback(p, Runner(), modules=MODS, only_if_due=True)
    st = apply.read_state(p)
    assert st["state"] == "idle" and not st.get("unsettled") and not p.pending.exists()
    assert p.running.read_text() == GOOD and lan(p) == "address=192.168.10.1/24\n"


def test_the_doctor_names_a_command_that_works_while_the_change_is_pending(unproven):
    p, _ = unproven
    c = doctor.check_boot_config(p.root)
    assert c.level == "fail" and "swirlgate rollback" in c.fix and "reactivate" not in c.fix


def test_the_console_shows_the_refusal(env):
    client, csrf, stage, fake, running = env
    fake.state = {"state": "pending", "deadline": 10**10, "started": 1}
    fake.confirm_refused = "a restart does not confirm it, roll it back"
    r = client.post("/changes/confirm", data={"csrf": csrf})
    assert "a restart does not confirm it" in r.text


from tests.web_util import env  # noqa: E402,F401  (the console fixture)
