"""`unsettled` describes one trial or one boot: a trial applied later does not inherit it, a boot that fell back drops it,
and what is told about a trial that cannot be confirmed is true of the state it is told in."""
import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

from swirlgate import apply, cli, config, doctor, notify
from tests.test_apply import GOOD, OTHER, FakeModule, Runner
from tests.test_confirmed_basis import lan, make, unreadable
from tests.test_rollback_activates_first import fail_writes_to, on_trial

MODS = [FakeModule()]
REPO = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def sent(monkeypatch):
    out = []
    monkeypatch.setattr(notify, "emit", lambda *a, **k: out.append(a) or True)
    return out


def boot_ids(monkeypatch, current):
    monkeypatch.setattr(apply, "_boot_id", lambda paths: current[0])


# --- a trial starts without what an earlier boot left ---------------------------------------------------------

def test_a_trial_applied_after_a_boot_that_could_not_activate_everything_can_be_confirmed(tmp_path):
    p = make(tmp_path, GOOD, history=[GOOD], copy=GOOD)
    apply._unsettled(p, "the confirmed config could not be activated after a change on trial was dropped (X)")
    apply.apply(OTHER, p, Runner(), modules=MODS)
    assert "unsettled" not in apply.read_state(p)
    apply.confirm(p, Runner())
    assert p.running.read_text() == OTHER and apply.read_state(p)["state"] == "idle"


def test_a_trial_applied_while_the_add_ons_of_a_boot_are_still_to_start_can_be_confirmed(tmp_path):
    p = make(tmp_path, GOOD, history=[GOOD], copy=GOOD)
    apply._unsettled(p, "the add-ons of the confirmed config are still being started", rest=True)
    apply.apply(OTHER, p, Runner(), modules=MODS)
    assert lan(p) == "address=192.168.20.1/24\n"            # the apply activated every module
    assert apply.finish_fallback(p, Runner(), None) == []
    apply.confirm(p, Runner())
    assert p.running.read_text() == OTHER and "unsettled" not in apply.read_state(p)


def test_a_boot_that_fell_back_forgets_what_an_earlier_trial_left(tmp_path):
    p = make(tmp_path, GOOD, history=[GOOD], copy=GOOD)
    apply.apply(OTHER, p, Runner(), modules=MODS)
    apply._unsettled(p, "x", repair=True)
    p.running.write_text(GOOD + "\n[system]\nflux = 1\n")
    p.boot_failed.parent.mkdir(parents=True, exist_ok=True)
    p.boot_failed.write_text("bad\n")
    apply.boot_state(p, Runner(), MODS)
    assert "unsettled" not in apply.read_state(p)
    p.running.write_text(GOOD)                                # the owner mends the file
    apply.reactivate(p, Runner(), MODS)
    apply.apply(OTHER, p, Runner(), modules=MODS)
    apply.confirm(p, Runner())
    assert p.running.read_text() == OTHER


def test_a_trial_the_boot_could_not_settle_is_still_refused_at_confirm(tmp_path, monkeypatch):
    p = make(tmp_path, GOOD, history=[GOOD], copy=GOOD)
    apply.apply(OTHER, p, Runner(), modules=MODS)
    with monkeypatch.context() as m:
        unreadable(m, p.running)
        apply.boot_state(p, Runner(), MODS)
    assert apply.read_state(p)["unsettled"]
    with pytest.raises(apply.ApplyError, match="restart does not confirm"):
        apply.confirm(p, Runner())


# --- the add-ons of a boot whose repair of /etc failed -------------------------------------------------------

def reboot_with_unwritable_etc(p, monkeypatch):
    run = Runner()
    with monkeypatch.context() as m:
        fail_writes_to(m, p.running)
        apply.boot_state(p, run, None)
    return run


def test_a_repair_that_fails_at_boot_keeps_the_add_ons_waiting_for_their_start(tmp_path, monkeypatch):
    p = on_trial(tmp_path, in_place=True)
    run = reboot_with_unwritable_etc(p, monkeypatch)
    un = apply.read_state(p)["unsettled"]
    assert un["rest"] is True and apply.read_state(p)["state"] == "pending"
    assert any(c[:1] == ["systemd-run"] and "boot-fallback-rest" in c for c in run.calls)


def test_the_unit_that_starts_the_add_ons_activates_the_confirmed_config_while_the_change_is_pending(tmp_path, monkeypatch):
    p = on_trial(tmp_path, in_place=True)
    reboot_with_unwritable_etc(p, monkeypatch)
    seen = []
    real = apply.activate
    monkeypatch.setattr(apply, "activate", lambda cfg, paths, run, modules=None, **k: seen.append((cfg, modules)) or real(cfg, paths, run, modules, **k))
    assert apply.finish_fallback(p, Runner(), None) == []
    assert len(seen) == 1 and seen[0][1] is None and seen[0][0] == config.loads(GOOD)[0]
    un = apply.read_state(p)["unsettled"]
    assert un["rest"] is False and un["repair"] is True and apply.read_state(p)["state"] == "pending"


def test_a_rollback_that_comes_before_the_add_ons_were_started_activates_everything(tmp_path, monkeypatch):
    p = on_trial(tmp_path, in_place=True)
    reboot_with_unwritable_etc(p, monkeypatch)
    calls = []
    real = apply.activate
    monkeypatch.setattr(apply, "activate", lambda *a, **k: calls.append(1) or real(*a, **k))
    apply._write_state(p, **{**apply.read_state(p), "deadline": 1, "deadline_mono": 0.0})
    apply.rollback(p, Runner(), modules=MODS, only_if_due=True)
    assert len(calls) == 1 and apply.read_state(p)["state"] == "idle"


# --- messages that held only in some states --------------------------------------------------------------------

def test_a_trial_whose_rollback_could_not_put_etc_back_is_refused_with_its_own_sentence(tmp_path, monkeypatch):
    p = on_trial(tmp_path, in_place=True)
    fail_writes_to(monkeypatch, p.running)
    with pytest.raises(apply.ApplyError):
        apply.rollback(p, Runner(), modules=MODS)
    monkeypatch.undo()
    with pytest.raises(apply.ApplyError) as e:
        apply.confirm(p, Runner())
    assert "rolled back, but the file in /etc" in str(e.value) and "restarted" not in str(e.value)


def test_a_trial_a_restart_could_not_settle_keeps_the_restart_sentence_even_when_etc_could_not_be_put_back(tmp_path, monkeypatch):
    now = ["boot-one"]
    boot_ids(monkeypatch, now)
    p = on_trial(tmp_path, in_place=True)
    now[0] = "boot-two"
    reboot_with_unwritable_etc(p, monkeypatch)
    with pytest.raises(apply.ApplyError, match="when the box restarted"):
        apply.confirm(p, Runner())


def test_the_doctor_tells_a_failed_rollback_from_a_restart(tmp_path, monkeypatch):
    now = ["boot-one"]
    boot_ids(monkeypatch, now)
    p = on_trial(tmp_path, in_place=True)
    fail_writes_to(monkeypatch, p.running)
    with pytest.raises(apply.ApplyError):
        apply.rollback(p, Runner(), modules=MODS)
    monkeypatch.undo()
    boot_ids(monkeypatch, now)
    c = doctor.check_boot_config(p.root)
    assert c.level == "fail" and "rolled back, but the file in /etc could not be put back" in c.detail
    assert "restarted" not in c.detail + c.fix and "never ran it" not in c.fix
    now[0] = "boot-two"
    c = doctor.check_boot_config(p.root)
    assert "when the box restarted" in c.detail and "never ran it" in c.fix


def test_the_notification_of_a_failed_repair_says_what_happened_in_that_boot(tmp_path, monkeypatch, sent):
    p = on_trial(tmp_path, in_place=True)
    fail_writes_to(monkeypatch, p.running)
    with pytest.raises(apply.ApplyError):
        apply.rollback(p, Runner(), modules=MODS)
    title, text = sent[0][2], sent[0][3]
    assert "was rolled back" in text and "confirmed configuration" in title and "does not run" not in title
    assert "not confirmed and is rolled back as soon" not in text


def test_a_stuck_rollback_does_not_tell_the_owner_to_confirm_what_confirm_refuses(tmp_path, monkeypatch, sent):
    p = on_trial(tmp_path, in_place=True)
    apply._unsettled(p, "x")
    apply._rollback_stuck(p, "no retry is armed")
    assert "swirlgate confirm" not in sent[-1][3] and "swirlgate rollback" in sent[-1][3]


def test_a_stuck_rollback_of_a_confirmable_trial_still_offers_the_confirm(tmp_path, sent):
    p = on_trial(tmp_path)
    apply._rollback_stuck(p, "no retry is armed")
    assert "swirlgate confirm" in sent[-1][3]


def test_nothing_proven_does_not_tell_the_owner_to_confirm_what_confirm_refuses(tmp_path, monkeypatch, sent):
    p = on_trial(tmp_path)
    apply._unsettled(p, "x")
    apply._tell_nothing_proven(p, "no rollback target")
    assert "swirlgate confirm" not in sent[-1][3] and "swirlgate rollback" in sent[-1][3]


def test_the_rollback_of_an_idle_box_that_runs_something_else_names_the_doctors_command(tmp_path):
    p = make(tmp_path, GOOD, history=[GOOD], copy=GOOD)
    apply._unsettled(p, "the confirmed config could not be activated after a change on trial was dropped (X)")
    assert "swirlgate-priv reactivate" in cli.nothing_to_roll_back(p)
    apply._unsettled(p, "the add-ons of the confirmed config are still being started", rest=True)
    assert "boot-fallback-rest" in cli.nothing_to_roll_back(p)
    assert "swirlgate-priv reactivate" in doctor.check_boot_config(p.root).fix


# --- the login screen --------------------------------------------------------------------------------------------

def screen(tmp_path, unsettled):
    state = tmp_path / "state.json"
    state.write_text(json.dumps({"state": "idle", "unsettled": unsettled}))
    code = (REPO / "packaging/lib/issue").read_text().split("python3 -c '", 2)[2].split("' 2>/dev/null", 1)[0]
    r = subprocess.run([sys.executable, "-c", code.replace("/var/lib/swirlgate/state.json", str(state))],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return r.stdout.splitlines()


def test_the_screen_says_nothing_of_add_ons_that_are_still_being_started(tmp_path):
    assert screen(tmp_path, {"why": "still being started", "at": int(time.time()), "rest": True}) == [""]


def test_the_screen_names_add_ons_that_were_not_started_after_a_minute(tmp_path):
    out = screen(tmp_path, {"why": "w", "at": int(time.time()) - 300, "rest": True})
    assert "add-ons" in out[1] and "not started" in out[1]


def test_the_screen_does_not_say_the_confirmed_config_is_not_running_when_only_etc_is_wrong(tmp_path):
    out = screen(tmp_path, {"why": "could not be put back", "at": 1, "repair": True})
    assert "confirmed configuration runs" in out[1] and "does not run" not in out[1]
    assert "does not run its confirmed" in screen(tmp_path, {"why": "w", "at": 1})[1]


# --- a trial that nothing rolls back by itself --------------------------------------------------------------------

def exhaust(p, monkeypatch):
    def broken(*a, **k):
        raise OSError(5, "Input/output error")
    real = apply.activate
    monkeypatch.setattr(apply, "activate", broken)
    for _ in range(apply.MAX_ROLLBACK_RETRIES + 1):
        with pytest.raises(OSError):
            apply.rollback(p, Runner(), modules=MODS)
    monkeypatch.setattr(apply, "activate", real)


def test_a_trial_with_no_retry_left_is_recorded_told_once_and_failed_by_the_doctor(tmp_path, monkeypatch, sent):
    p = on_trial(tmp_path)
    exhaust(p, monkeypatch)
    assert apply.read_state(p)["no_timer"]
    assert len([a for a in sent if "no rollback timer" in a[2]]) == 1 and sent[0][1] == "urgent"
    c = doctor.check_boot_config(p.root)
    assert c.level == "fail" and "nothing will roll it back" in c.detail and "sudo swirlgate rollback" in c.fix


def test_a_new_trial_and_a_rollback_end_the_record_of_a_missing_timer(tmp_path, monkeypatch):
    p = on_trial(tmp_path)
    exhaust(p, monkeypatch)
    apply.rollback(p, Runner(), modules=MODS)
    assert "no_timer" not in apply.read_state(p) and doctor.check_boot_config(p.root).level != "fail"


def test_a_confirm_cut_short_whose_last_writes_fail_is_told_and_failed_by_the_doctor(tmp_path, monkeypatch, sent):
    now = ["boot-one"]
    boot_ids(monkeypatch, now)
    p = make(tmp_path, GOOD, history=[GOOD], copy=GOOD)
    apply.apply(OTHER, p, Runner(), modules=MODS)
    apply._write_state(p, **{**apply.read_state(p), "confirming": apply._digest(OTHER.encode())})
    p.running.write_text(OTHER)                      # the cut came after /etc was written
    now[0] = "boot-two"
    monkeypatch.setattr(apply, "_finish_confirm", lambda *a: (_ for _ in ()).throw(OSError(28, "No space left on device")))
    apply.boot_state(p, Runner(), MODS)
    assert apply.read_state(p)["state"] == "pending" and apply.read_state(p)["no_timer"]
    assert [a[1] for a in sent if "no rollback timer" in a[2]] == ["urgent"]
    c = doctor.check_boot_config(p.root)
    assert c.level == "fail" and "sudo swirlgate rollback" in c.fix
