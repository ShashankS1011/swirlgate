"""Which text counts as the last confirmed config, and what a rollback does when that cannot be shown.

The rule: the file in /etc is the confirmed config unless a trial says otherwise; the copy `confirm` keeps wins
whenever it reads; "never confirmed" is concluded only from positive evidence (no copy, a history that lists as empty,
and a /etc that is missing, does not load, or is the very text on trial). Everything else that fails to read makes a
rollback refuse to choose."""
import errno
import json
import pathlib

import pytest

from swirlgate import apply, configcheck, notify
from swirlgate.apply import Paths
from tests.test_apply import GOOD, OTHER, FakeModule, Runner

MODS = [FakeModule()]
EDITED = GOOD.replace("192.168.10.1/24", "192.168.30.1/24")
UNKNOWN_KEY = GOOD + "\n[system]\nflux_capacitor = true\n"


@pytest.fixture(autouse=True)
def sent(monkeypatch):
    out = []
    monkeypatch.setattr(notify, "emit", lambda *a, **k: out.append(a) or True)
    return out


def lan(p):
    f = p.root / "run/swirlgate/lan.conf"
    return f.read_text() if f.exists() else None


def make(tmp_path, etc=None, history=(), copy=None):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    if etc is not None:
        p.running.write_text(etc)
    for text in history:
        apply.write_history(p, text)
    if copy is not None:
        apply.record_confirmed(p, copy)
    return p


def unreadable(monkeypatch, *targets):
    """Reading these paths fails with an I/O error, as a disk with a bad block does."""
    real = pathlib.Path.read_bytes

    def read_bytes(self):
        if self in targets:
            raise OSError(errno.EIO, "Input/output error")
        return real(self)
    monkeypatch.setattr(pathlib.Path, "read_bytes", read_bytes)


def unlistable(monkeypatch, target):
    real = pathlib.Path.iterdir

    def iterdir(self):
        if self == target:
            raise OSError(errno.EIO, "Input/output error")
        return real(self)
    monkeypatch.setattr(pathlib.Path, "iterdir", iterdir)


def armed(run):
    return [c for c in run.calls if c[0] == "systemd-run"]


# --- no copy: a loadable /etc is the confirmed config -------------------------------------------------------

def test_the_first_rolled_back_apply_after_such_an_upgrade_returns_to_the_edited_file(tmp_path):
    p = make(tmp_path, EDITED, history=[OTHER, GOOD])
    apply.boot(p, MODS)
    configcheck.upgrade_check(p, notify_fn=lambda *a, **k: True)
    apply.reactivate(p, Runner(), MODS)
    apply.apply(OTHER, p, Runner(), modules=MODS)
    done = apply.rollback(p, Runner(), modules=MODS)
    assert lan(p) == "address=192.168.30.1/24\n" and p.running.read_text() == EDITED
    assert "set_aside" not in done and not p.set_aside.exists()


@pytest.mark.parametrize("etc", [None, "not toml ["])
def test_the_history_answers_only_where_etc_is_missing_or_does_not_load(tmp_path, etc):
    p = make(tmp_path, etc, history=[OTHER, GOOD])
    apply.bootstrap_copy(p)
    assert p.confirmed.read_text() == GOOD


def test_a_text_that_is_about_to_be_applied_is_no_answer_to_what_was_confirmed(tmp_path):
    """A file edited in place and applied from where it is: the history, not that file, is what was confirmed."""
    p = make(tmp_path, EDITED, history=[GOOD])
    apply.bootstrap_copy(p, applying=EDITED.encode())
    assert p.confirmed.read_text() == GOOD


def test_with_a_change_on_trial_and_no_copy_the_trial_text_is_never_adopted(tmp_path):
    """An upgrade in the middle of a trial: the file in /etc is the trial text itself (applied in place)."""
    p = make(tmp_path, GOOD, history=[GOOD])
    apply.apply(EDITED, p, Runner(), modules=MODS)
    p.running.write_text(EDITED)                       # the person edited the file and applied it as it was
    done = apply.rollback(p, Runner(), modules=MODS)
    assert p.running.read_text() == GOOD and lan(p) == "address=192.168.10.1/24\n"
    assert open(done["set_aside"]).read() == EDITED


def test_a_booted_hand_edit_is_the_confirmed_config_for_a_trial_begun_by_a_version_with_no_copy(tmp_path):
    """The history is older than the file the box booted; the trial wrote nothing to /etc."""
    p = make(tmp_path, EDITED, history=[GOOD])
    apply.boot(p, MODS)
    apply.apply(OTHER, p, Runner(), modules=MODS)
    p.confirmed.unlink()                               # what the earlier version's trial left: no copy
    done = apply.rollback(p, Runner(), modules=MODS)
    assert lan(p) == "address=192.168.30.1/24\n" and p.running.read_text() == EDITED
    assert "set_aside" not in done and p.confirmed.read_text() == EDITED


def test_the_basis_with_a_trial_is_etc_unless_etc_is_the_trial_or_does_not_load(tmp_path):
    p = make(tmp_path, EDITED, history=[GOOD])
    assert apply._basis(p, trial=OTHER.encode()).kind == "adopt"
    assert apply._basis(p, trial=EDITED.encode()).kind == "history"
    p.running.write_text(UNKNOWN_KEY)
    assert apply._basis(p, trial=OTHER.encode()).kind == "history"


def test_with_a_trial_and_no_copy_and_no_history_the_trial_text_is_nothing_older(tmp_path):
    p = make(tmp_path, GOOD)
    apply.apply(GOOD, p, Runner(), modules=MODS)         # a hand-placed file applied where it is
    done = apply.rollback(p, Runner(), modules=MODS)
    assert not p.running.exists() and lan(p) is None
    assert open(done["set_aside"]).read() == GOOD and "No configuration was ever confirmed" in apply.rollback_note(done)


def test_a_hand_written_file_on_a_plain_debian_survives_the_first_rolled_back_apply(tmp_path):
    p = make(tmp_path, EDITED)
    apply.boot(p, MODS)
    assert lan(p) == "address=192.168.30.1/24\n"
    apply.apply(OTHER, p, Runner(), modules=MODS)
    done = apply.rollback(p, Runner(), modules=MODS)
    assert p.running.read_text() == EDITED and lan(p) == "address=192.168.30.1/24\n"
    assert "set_aside" not in done and not p.set_aside.exists()


# --- a read that fails is not "never confirmed" --------------------------------------------------------------

def test_an_unreadable_copy_does_not_empty_the_box_the_file_in_etc_is_what_stands(tmp_path, monkeypatch, sent):
    p = make(tmp_path, GOOD, history=[GOOD], copy=GOOD)
    apply.apply(OTHER, p, Runner(), modules=MODS)
    unreadable(monkeypatch, p.confirmed)
    apply.rollback(p, Runner(), modules=MODS)
    assert p.running.read_text() == GOOD and lan(p) == "address=192.168.10.1/24\n"
    assert not p.set_aside.exists()


def test_an_unreadable_copy_and_a_trial_that_is_the_file_goes_back_to_the_newest_history_entry(tmp_path, monkeypatch):
    p = make(tmp_path, GOOD, history=[OTHER, GOOD], copy=GOOD)
    p.running.write_text(EDITED)
    apply.apply(EDITED, p, Runner(), modules=MODS)
    unreadable(monkeypatch, p.confirmed)
    done = apply.rollback(p, Runner(), modules=MODS)
    assert p.running.read_text() == GOOD and open(done["set_aside"]).read() == EDITED


def test_when_nothing_can_be_shown_the_rollback_changes_nothing_tells_the_owner_and_asks_again(tmp_path, monkeypatch, sent):
    p = make(tmp_path, GOOD, copy=GOOD)
    p.running.write_text(EDITED)
    apply.apply(EDITED, p, Runner(), modules=MODS)
    unreadable(monkeypatch, p.confirmed)
    run = Runner()
    with pytest.raises(apply.NothingProven) as e:
        apply.rollback(p, run, modules=MODS)
    assert "could not be read" in str(e.value)
    assert p.running.read_text() == EDITED and not p.set_aside.exists()          # /etc is as it was
    assert lan(p) == "address=192.168.30.1/24\n"                                   # and no empty config was activated
    assert apply.read_state(p)["state"] == "pending" and len(armed(run)) == 1      # the trial stays, with a timer
    assert [a[1:3] for a in sent] == [("urgent", "A rollback could not tell what to go back to")]


def test_an_unreadable_history_directory_is_not_evidence_that_nothing_was_confirmed(tmp_path, monkeypatch):
    p = make(tmp_path)                                  # no /etc file, no copy
    apply.apply(OTHER, p, Runner(), modules=MODS)
    unlistable(monkeypatch, p.history)
    with pytest.raises(apply.NothingProven):
        apply.rollback(p, Runner(), modules=MODS)
    assert lan(p) == "address=192.168.20.1/24\n"        # nothing was undone, nothing emptied


def test_texts_that_this_version_no_longer_loads_are_not_an_empty_history(tmp_path, monkeypatch):
    """After a downgrade the copy, the history and the file are all newer than this code."""
    p = make(tmp_path, UNKNOWN_KEY, history=[UNKNOWN_KEY], copy=UNKNOWN_KEY)
    apply.apply(OTHER, p, Runner(), modules=MODS)
    with pytest.raises(apply.NothingProven):
        apply.rollback(p, Runner(), modules=MODS)
    assert p.running.read_text() == UNKNOWN_KEY and not p.set_aside.exists()


def test_a_file_that_is_missing_with_nothing_else_anywhere_is_still_a_first_apply(tmp_path):
    p = make(tmp_path)
    apply.apply(OTHER, p, Runner(), modules=MODS)
    done = apply.rollback(p, Runner(), modules=MODS)
    assert done["state"] == "idle" and lan(p) is None and not p.running.exists()


def test_an_unreadable_file_in_etc_is_not_taken_for_a_missing_one(tmp_path, monkeypatch):
    p = make(tmp_path, GOOD)
    apply.apply(OTHER, p, Runner(), modules=MODS)
    unreadable(monkeypatch, p.running)
    with pytest.raises(apply.RepairFailed):                  # the copy GOOD is proven and runs; the file stays as it is
        apply.rollback(p, Runner(), modules=MODS)
    assert lan(p) == "address=192.168.10.1/24\n" and apply.read_state(p)["state"] == "pending"


def test_a_person_without_root_reads_nothing_into_the_copy(tmp_path, monkeypatch):
    p = make(tmp_path, EDITED, copy=GOOD)
    assert apply.edited_in_place(p)
    unreadable(monkeypatch, p.confirmed)                # what a non-root reader sees: the copy is 0600
    assert not apply.edited_in_place(p)
    from swirlgate import doctor
    assert doctor.edited_not_applied(p.root) is False


# --- a boot fallback and a refused config: back to what the box ran before the trial ------------------------

def fallback_box(tmp_path, state_key, copy):
    p = make(tmp_path, UNKNOWN_KEY, history=[OTHER, GOOD], copy=copy)
    if state_key == "boot_fallback":
        apply.boot(p, MODS)
        apply.boot_state(p, Runner(), MODS)
        assert apply.read_state(p)["boot_fallback"]["used"]
    else:
        apply._write_state(p, state="idle", config_refused={"at": 1, "problems": ["x"], "history": None, "fix": "y"})
    apply.apply(EDITED, p, Runner(), modules=MODS)
    return p


@pytest.mark.parametrize("state_key", ["boot_fallback", "config_refused"])
def test_a_rollback_on_a_fallback_or_a_refusal_goes_back_to_the_boxs_own_config_not_to_the_copy(tmp_path, state_key):
    p = fallback_box(tmp_path, state_key, copy=EDITED)         # a copy that is not what the box ran before the trial
    done = apply.rollback(p, Runner(), modules=MODS)
    assert lan(p) == "address=192.168.10.1/24\n" and done["state"] == "idle"
    assert p.running.read_text() == UNKNOWN_KEY and not p.set_aside.exists()      # the owner is mending the file
    assert p.confirmed.read_text() == EDITED                                       # and the copy was never consulted


@pytest.mark.parametrize("state_key", ["boot_fallback", "config_refused"])
def test_the_copy_may_be_unreadable_on_a_fallback(tmp_path, monkeypatch, state_key):
    p = fallback_box(tmp_path, state_key, copy=EDITED)
    unreadable(monkeypatch, p.confirmed)
    apply.rollback(p, Runner(), modules=MODS)
    assert lan(p) == "address=192.168.10.1/24\n"


def test_a_file_edited_on_a_refused_box_is_not_called_edited_and_not_replaced(tmp_path):
    p = make(tmp_path, UNKNOWN_KEY, history=[GOOD], copy=GOOD)
    apply._write_state(p, state="idle", config_refused={"at": 1, "problems": ["x"], "history": None, "fix": "y"})
    assert not apply.edited_in_place(p)


def test_a_box_that_is_locked_has_nothing_to_go_back_to_and_says_so(tmp_path):
    p = make(tmp_path, UNKNOWN_KEY, history=[GOOD], copy=GOOD)
    apply._write_state(p, state="idle", boot_fallback={"used": None, "why": "x", "at": 1, "locked": True})
    apply.apply(EDITED, p, Runner(), modules=MODS)
    with pytest.raises(apply.NothingProven):
        apply.rollback(p, Runner(), modules=MODS)
    assert apply.read_state(p)["state"] == "pending"


def test_the_state_is_readable_json_after_a_refused_rollback(tmp_path, monkeypatch):
    p = make(tmp_path, GOOD, copy=GOOD)
    p.running.write_text(EDITED)
    apply.apply(EDITED, p, Runner(), modules=MODS)
    unreadable(monkeypatch, p.confirmed)
    with pytest.raises(apply.NothingProven):
        apply.rollback(p, Runner(), modules=MODS)
    assert json.loads(p.state_file.read_text())["state"] == "pending"
