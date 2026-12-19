"""A reboot inside a trial: the trial's record is dropped only after /etc holds the confirmed text again, an
interruption at any step leaves a boot that finishes the job, and a correction that fails is never silent."""
import pathlib

import pytest

from swirlgate import apply, configcheck, doctor, fsio, notify
from swirlgate.apply import Paths
from tests.test_apply import GOOD, OTHER, FakeModule, Runner

MODS = [FakeModule()]
EDITED = GOOD.replace("192.168.10.1/24", "192.168.30.1/24")


@pytest.fixture(autouse=True)
def sent(monkeypatch):
    out = []
    monkeypatch.setattr(notify, "emit", lambda *a, **k: out.append(a) or True)
    return out


def lan(p):
    f = p.root / "run/swirlgate/lan.conf"
    return f.read_text() if f.exists() else None


def reboot(p, run=None):
    import shutil
    shutil.rmtree(p.root / "run", ignore_errors=True)
    apply.boot(p, MODS)
    return apply.boot_state(p, run or Runner(), MODS)


def trial_box(tmp_path):
    """A box that confirmed GOOD, then applied EDITED from the file in /etc and was cut before the confirm."""
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(GOOD)
    apply.apply(GOOD, p, Runner(), modules=MODS)
    apply.confirm(p, Runner())
    p.running.write_text(EDITED)
    apply.apply(EDITED, p, Runner(), window=300, modules=MODS)
    return p


def kept_texts(p):
    return [f.read_text() for f in p.set_aside.glob("*.toml")] if p.set_aside.exists() else []


class Cut(BaseException):
    pass


def count_steps(p):
    """How many writes and removals under the state and config directories one boot_state makes."""
    steps = []
    real_write, real_unlink = fsio.atomic_write, pathlib.Path.unlink

    def watch(path):
        return str(path).startswith(str(p.root / "var")) or str(path).startswith(str(p.root / "etc"))

    def write(path, *a, **k):
        real_write(path, *a, **k)
        if watch(path):
            steps.append(path.name)

    def unlink(self, *a, **k):
        real_unlink(self, *a, **k)
        if watch(self):
            steps.append("rm " + self.name)
    return steps, write, unlink


@pytest.fixture
def cut_after(monkeypatch):
    """boot_state of the first reboot is cut (the process dies) right after its k-th write or removal."""
    def arm(p, k):
        steps, write, unlink = count_steps(p)
        real_write, real_unlink = fsio.atomic_write, pathlib.Path.unlink

        def w(path, *a, **kw):
            write(path, *a, **kw)
            if k is not None and len(steps) == k and steps[-1] == path.name:
                raise Cut

        def u(self, *a, **kw):
            unlink(self, *a, **kw)
            if k is not None and len(steps) == k and steps[-1] == "rm " + self.name:
                raise Cut
        monkeypatch.setattr(fsio, "atomic_write", w)
        monkeypatch.setattr(pathlib.Path, "unlink", u)
        return steps, lambda: (monkeypatch.setattr(fsio, "atomic_write", real_write),
                               monkeypatch.setattr(pathlib.Path, "unlink", real_unlink))
    return arm


def test_a_boot_that_is_cut_after_any_step_is_finished_by_the_next_one_and_never_adopts_the_edit(tmp_path, cut_after):
    p = trial_box(tmp_path / "count")
    steps, restore = cut_after(p, None)
    apply.boot(p, MODS)
    apply.boot_state(p, Runner(), MODS)
    restore()
    total = len(steps)
    assert total >= 4
    for k in range(1, total + 1):
        q = trial_box(tmp_path / f"cut{k}")
        _, restore = cut_after(q, k)
        with pytest.raises(Cut):
            reboot(q)
        restore()
        failures = reboot(q)                          # the next boot, nothing interrupted
        assert q.running.read_text() == GOOD, f"cut after step {k} ({steps[k - 1]}): the edit was adopted"
        assert q.confirmed.read_text() == GOOD and lan(q) == "address=192.168.10.1/24\n", k
        assert EDITED in kept_texts(q), f"cut after step {k} ({steps[k - 1]}): the edit is lost"
        st = apply.read_state(q)
        assert st["state"] == "idle" and not q.pending.exists() and "unsettled" not in st, k
        assert failures == [], k


def test_a_failure_to_set_the_edit_aside_leaves_the_trial_on_record_and_the_next_boot_settles_it(tmp_path, monkeypatch):
    p = trial_box(tmp_path)
    real = apply.set_aside

    def full(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(apply, "set_aside", full)
    failures = reboot(p)
    assert any("last confirmed" in f for f in failures)
    assert p.running.read_text() == EDITED and p.pending.exists() and apply.read_state(p)["state"] == "pending"
    assert "No space left" in apply.read_state(p)["unsettled"]["why"]
    monkeypatch.setattr(apply, "set_aside", real)
    reboot(p)
    assert p.running.read_text() == GOOD and p.confirmed.read_text() == GOOD and kept_texts(p) == [EDITED]
    assert "unsettled" not in apply.read_state(p)


def test_a_correction_that_fails_is_recorded_notified_and_shown_by_the_doctor(tmp_path, monkeypatch, sent):
    p = trial_box(tmp_path)
    real = apply.activate

    def refuse(*a, **k):
        raise apply.ApplyError("nft refused the ruleset")
    monkeypatch.setattr(apply, "activate", refuse)
    failures = reboot(p)
    assert any("nft refused the ruleset" in f for f in failures)
    assert p.running.read_text() == GOOD and kept_texts(p) == [EDITED]             # /etc holds the confirmed text again
    st = apply.read_state(p)
    assert st["state"] == "idle" and "nft refused the ruleset" in st["unsettled"]["why"]
    assert any(a[1] == "urgent" and "does not run its confirmed" in a[2] for a in sent)
    check = doctor.check_boot_config(p.root)
    assert check.level == "fail" and "not the confirmed one" in check.detail and "nft refused" in check.detail
    monkeypatch.setattr(apply, "activate", real)
    reboot(p)                                              # the next boot renders the confirmed text
    assert lan(p) == "address=192.168.10.1/24\n" and "unsettled" not in apply.read_state(p)
    assert doctor.check_boot_config(p.root).level == "ok"


def test_the_login_screen_says_it(tmp_path, monkeypatch):
    import json
    import subprocess
    import sys
    from tests.test_issue_script import REPO
    code = (REPO / "packaging/lib/issue").read_text().split("python3 -c '", 2)[2].split("' 2>/dev/null", 1)[0]
    state = tmp_path / "state.json"
    state.write_text(json.dumps({"state": "idle", "unsettled": {"why": "the ruleset was refused", "at": 1}}))
    code = code.replace("/var/lib/swirlgate/state.json", str(state))
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True).stdout.splitlines()
    assert out[0] == "" and "does not run its confirmed configuration" in out[1] and "the ruleset was refused" in out[1]


def test_a_trial_that_cannot_be_judged_is_not_forgotten_and_nothing_is_changed(tmp_path, monkeypatch, sent):
    p = trial_box(tmp_path)
    p.confirmed.unlink()
    real = pathlib.Path.iterdir

    def iterdir(self):
        if self == p.history:
            raise OSError(5, "Input/output error")
        return real(self)
    monkeypatch.setattr(pathlib.Path, "iterdir", iterdir)
    failures = reboot(p)
    assert failures and p.running.read_text() == EDITED and p.pending.exists()
    assert apply.read_state(p)["state"] == "pending" and "unsettled" in apply.read_state(p)
    monkeypatch.undo()


def test_only_the_boot_units_modules_are_activated_and_the_rest_follows_in_its_own_unit(tmp_path, monkeypatch):
    p = trial_box(tmp_path)
    seen = []
    monkeypatch.setattr(apply, "activate", lambda cfg, paths, run, modules=None, **k: seen.append(modules) or [])
    run = Runner()
    import shutil
    shutil.rmtree(p.root / "run", ignore_errors=True)
    apply.boot(p, None, run=Runner())
    apply.boot_state(p, run, None)
    assert seen and {m.name for m in seen[0]} <= set(apply.FALLBACK_FIRST)
    assert any(c[:1] == ["systemd-run"] and "boot-fallback-rest" in c for c in run.calls)
    assert apply.read_state(p)["unsettled"]["rest"] is True
    later = []
    monkeypatch.setattr(apply, "activate", lambda cfg, paths, run, modules=None, **k: later.append(modules) or [])
    apply.finish_fallback(p, Runner(), None)
    assert later == [None] and "unsettled" not in apply.read_state(p)


def test_a_refusal_that_the_owner_has_mended_does_not_keep_the_note_while_files_say_otherwise(tmp_path):
    """The boot rendered /etc, so a refusal recorded at the upgrade is over: the state, the note and the files agree."""
    p = trial_box(tmp_path)
    apply._write_state(p, **(apply.read_state(p) | {"config_refused": {"at": 1, "problems": ["x"], "history": None, "fix": "y"}}))
    reboot(p)
    assert p.running.read_text() == GOOD and kept_texts(p) == [EDITED]
    assert "config_refused" not in apply.read_state(p) and apply.read_state(p)["set_aside"]


# --- the history never holds a text nobody confirmed ------------------------------------------------------------

def test_the_rewrite_of_an_edited_file_keeps_the_original_beside_the_history_not_in_it(tmp_path):
    old_form = GOOD.replace("192.168.10.1/24", "192.168.30.1/24") + "\n[dns]\ndoh_fallback = 5\n"
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(old_form)
    apply.write_history(p, GOOD)
    apply.record_confirmed(p, GOOD)
    out = configcheck.upgrade_check(p, notify_fn=lambda *a, **k: True)
    assert out["state"] == "normalised" and out["set_aside"]
    assert apply.history_names(p) == ["%s" % apply.history_names(p)[0]] and apply.newest_history(p) == GOOD
    assert open(out["set_aside"]).read() == old_form and p.confirmed.read_text() == GOOD
    assert p.running.read_text() != old_form


def test_an_edit_that_equals_the_newest_history_entry_is_still_not_confirmed_without_a_confirm_in_progress(tmp_path):
    p = trial_box(tmp_path)
    apply.write_history(p, EDITED)                       # an entry an older version wrote for an edited file
    reboot(p)
    assert p.running.read_text() == GOOD and p.confirmed.read_text() == GOOD and kept_texts(p) == [EDITED]


# --- no copy at the boot ------------------------------------------------------------------------------------------

def test_a_boot_in_a_trial_with_no_copy_goes_back_to_the_newest_history_entry_not_to_the_trial_text(tmp_path):
    p = trial_box(tmp_path)
    p.confirmed.unlink()
    reboot(p)
    assert p.running.read_text() == GOOD and kept_texts(p) == [EDITED] and p.confirmed.read_text() == GOOD
    assert lan(p) == "address=192.168.10.1/24\n"


def test_a_boot_in_a_trial_with_no_copy_and_no_history_that_applied_another_text_keeps_the_file(tmp_path):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(GOOD)
    apply.apply(OTHER, p, Runner(), window=300, modules=MODS)
    reboot(p)
    assert p.running.read_text() == GOOD and p.confirmed.read_text() == GOOD and not p.set_aside.exists()


def test_a_boot_that_cannot_read_the_copy_in_a_trial_that_is_not_the_file_keeps_the_file(tmp_path, monkeypatch):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(GOOD)
    apply.apply(GOOD, p, Runner(), modules=MODS)
    apply.confirm(p, Runner())
    apply.apply(OTHER, p, Runner(), window=300, modules=MODS)
    real = pathlib.Path.read_bytes

    def read_bytes(self):
        if self == p.confirmed:
            raise OSError(5, "Input/output error")
        return real(self)
    monkeypatch.setattr(pathlib.Path, "read_bytes", read_bytes)
    reboot(p)
    assert p.running.read_text() == GOOD and not p.set_aside.exists() and lan(p) == "address=192.168.10.1/24\n"
    assert apply.read_state(p)["state"] == "idle"
