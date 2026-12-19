"""What the doctor says when a boot left the box unsettled, and what an idle boot does with a copy it cannot use."""
import subprocess
import time

import pytest

from swirlgate import apply, doctor, notify
from tests.test_apply import GOOD, FakeModule, Runner
from tests.test_confirmed_basis import UNKNOWN_KEY, make, unreadable

MODS = [FakeModule()]


@pytest.fixture
def sent(monkeypatch):
    out = []
    monkeypatch.setattr(notify, "emit", lambda *a, **k: out.append(a) or True)
    return out


def systemctl(answer):
    def run(argv):
        assert argv[:2] == ["systemctl", "is-active"] and argv[2] == doctor.REST_UNIT
        return subprocess.CompletedProcess(argv, 0 if answer == "active" else 3, answer + "\n", "")
    return run


def waiting_for_the_rest(tmp_path, age):
    p = make(tmp_path, GOOD, history=[GOOD], copy=GOOD)
    apply._unsettled(p, "the add-ons of the confirmed config are still being started", rest=True)
    st = apply.read_state(p)
    st["unsettled"]["at"] = int(time.time()) - age
    apply._write_state(p, **st)
    return p


def test_a_failed_rest_unit_is_named(tmp_path):
    p = waiting_for_the_rest(tmp_path, age=5)
    c = doctor.check_boot_config(p.root, systemctl("failed"))
    assert c.level == "fail" and doctor.REST_UNIT in c.detail and "failed" in c.detail
    assert "journalctl -u " + doctor.REST_UNIT in c.fix


def test_a_rest_unit_that_is_gone_a_minute_later_is_named_too(tmp_path):
    p = waiting_for_the_rest(tmp_path, age=300)
    c = doctor.check_boot_config(p.root, systemctl("inactive"))
    assert c.level == "fail" and doctor.REST_UNIT in c.detail and "not running" in c.detail


@pytest.mark.parametrize("answer, age", [("active", 300), ("activating", 300), ("inactive", 5)])
def test_a_rest_unit_that_works_or_may_still_start_is_not_blamed(tmp_path, answer, age):
    p = waiting_for_the_rest(tmp_path, age=age)
    c = doctor.check_boot_config(p.root, systemctl(answer))
    assert doctor.REST_UNIT not in c.detail and "still being started" in c.detail


def test_the_doctor_fails_on_a_copy_that_does_not_load(tmp_path):
    p = make(tmp_path, GOOD, history=[GOOD], copy=UNKNOWN_KEY)
    c = doctor.check_boot_config(p.root)
    assert c.level == "fail" and "confirmed copy" in c.detail and "not a config" in c.detail


def test_the_doctor_fails_on_a_copy_that_cannot_be_read(tmp_path, monkeypatch):
    p = make(tmp_path, GOOD, history=[GOOD], copy=GOOD)
    unreadable(monkeypatch, p.confirmed)
    c = doctor.check_boot_config(p.root)
    assert c.level == "fail" and "could not be read" in c.detail


def test_a_copy_this_user_may_not_read_is_no_finding(tmp_path, monkeypatch):
    p = make(tmp_path, GOOD, history=[GOOD], copy=GOOD)
    real = type(p.confirmed).read_bytes

    def denied(self):
        if self == p.confirmed:
            raise PermissionError(13, "Permission denied")
        return real(self)
    monkeypatch.setattr(type(p.confirmed), "read_bytes", denied)
    assert doctor.check_boot_config(p.root).level == "ok"


def reboot(p):
    import shutil
    shutil.rmtree(p.root / "run", ignore_errors=True)
    apply.boot(p, MODS)
    return apply.boot_state(p, Runner(), MODS)


def test_an_idle_boot_replaces_a_copy_it_cannot_load_and_keeps_it(tmp_path, sent):
    p = make(tmp_path, GOOD, history=[GOOD], copy=UNKNOWN_KEY)
    reboot(p)
    assert p.confirmed.read_text() == GOOD
    assert [f.read_text() for f in p.set_aside.glob("*.toml")] == [UNKNOWN_KEY]
    assert len(sent) == 1 and sent[0][1] == "warn" and str(p.set_aside) in sent[0][3]
    assert doctor.check_boot_config(p.root).level == "ok"


def test_an_idle_boot_replaces_a_copy_it_cannot_read(tmp_path, monkeypatch, sent):
    p = make(tmp_path, GOOD, history=[GOOD], copy=GOOD)
    with monkeypatch.context() as m:
        unreadable(m, p.confirmed)
        reboot(p)
    assert p.confirmed.read_text() == GOOD and len(sent) == 1
    assert not p.set_aside.exists()


def test_a_copy_that_is_fine_is_left_alone(tmp_path, sent):
    p = make(tmp_path, GOOD, history=[GOOD], copy=GOOD)
    reboot(p)
    assert not sent and not p.set_aside.exists()


def test_a_copy_is_not_replaced_while_a_change_was_on_trial(tmp_path, sent):
    p = make(tmp_path, GOOD, history=[GOOD], copy=UNKNOWN_KEY)
    apply.apply(GOOD.replace("192.168.10.1/24", "192.168.40.1/24"), p, Runner(), modules=MODS)
    reboot(p)
    assert p.confirmed.read_text() == UNKNOWN_KEY
