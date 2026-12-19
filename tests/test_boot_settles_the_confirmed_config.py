"""What a boot makes of the last confirmed config: a file that rendered and runs becomes it, a change on trial never
does, and a trial cut short by a reboot goes back the way a rollback would."""
import pytest

from swirlgate import apply, notify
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
    """The /run of the old boot is gone; boot then boot_state, as the two units run them."""
    import shutil
    shutil.rmtree(p.root / "run", ignore_errors=True)
    apply.boot(p, MODS)
    return apply.boot_state(p, run or Runner(), MODS)


@pytest.fixture
def confirmed(tmp_path):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(GOOD)
    apply.apply(GOOD, p, Runner(), modules=MODS)
    apply.confirm(p, Runner())
    return p


def test_an_edit_applied_in_place_does_not_survive_a_reboot_inside_the_window(confirmed, sent):
    p = confirmed
    p.running.write_text(EDITED)
    apply.apply(EDITED, p, Runner(), window=300, modules=MODS)
    failures = reboot(p)
    assert failures == []
    assert p.running.read_text() == GOOD and lan(p) == "address=192.168.10.1/24\n"
    assert p.confirmed.read_text() == GOOD
    kept = apply.read_state(p)["set_aside"]
    assert open(kept).read() == EDITED
    st = apply.read_state(p)
    assert st["state"] == "idle" and not p.pending.exists() and "rolled_back" in st
    assert sent and "last confirmed config runs" in sent[0][3] and kept in sent[0][3]


def test_a_reboot_inside_the_window_of_a_change_from_elsewhere_keeps_the_file_untouched(confirmed, sent):
    p = confirmed
    apply.apply(OTHER, p, Runner(), window=300, modules=MODS)
    reboot(p)
    assert p.running.read_text() == GOOD and lan(p) == "address=192.168.10.1/24\n"
    assert not p.set_aside.exists() and not sent


def test_an_edit_that_was_never_applied_is_what_runs_after_a_reboot_and_what_a_rollback_returns_to(confirmed):
    p = confirmed
    p.running.write_text(EDITED)
    reboot(p)
    assert lan(p) == "address=192.168.30.1/24\n" and p.confirmed.read_text() == EDITED
    apply.apply(OTHER, p, Runner(), modules=MODS)
    apply.rollback(p, Runner(), modules=MODS)
    assert p.running.read_text() == EDITED and lan(p) == "address=192.168.30.1/24\n"


def test_a_factory_config_from_the_installer_is_what_the_first_rollback_returns_to(tmp_path):
    """The installer writes /etc and runs boot, then boot-state: no history, no apply ever."""
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(GOOD)
    apply.boot(p, MODS)
    apply.boot_state(p, Runner(), MODS)
    assert p.confirmed.read_text() == GOOD and apply.history_names(p) == []
    apply.apply(OTHER, p, Runner(), modules=MODS)
    done = apply.rollback(p, Runner(), modules=MODS)
    assert p.running.read_text() == GOOD and lan(p) == "address=192.168.10.1/24\n" and "set_aside" not in done


def test_a_file_placed_by_hand_after_a_purge_boots_and_then_counts_as_confirmed(tmp_path):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(OTHER)
    reboot(p)
    assert lan(p) == "address=192.168.20.1/24\n" and p.confirmed.read_text() == OTHER
    apply.apply(GOOD, p, Runner(), modules=MODS)
    apply.rollback(p, Runner(), modules=MODS)
    assert lan(p) == "address=192.168.20.1/24\n" and p.running.read_text() == OTHER


def test_a_hand_placed_file_applied_in_place_and_rebooted_inside_the_window_is_not_confirmed(tmp_path):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(GOOD)
    apply.apply(GOOD, p, Runner(), window=300, modules=MODS)
    reboot(p)
    assert not p.running.exists() and not p.confirmed.exists() and lan(p) is None
    assert len(list(p.set_aside.glob("*.toml"))) == 1


def test_a_hand_placed_file_with_an_apply_from_elsewhere_is_adopted_by_the_reboot(tmp_path):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(GOOD)
    apply.apply(OTHER, p, Runner(), window=300, modules=MODS)
    reboot(p)
    assert p.running.read_text() == GOOD and p.confirmed.read_text() == GOOD


def test_a_confirm_cut_between_etc_and_the_copy_is_finished_by_the_boot(confirmed, monkeypatch):
    p = confirmed
    apply.apply(OTHER, p, Runner(), window=300, modules=MODS)
    monkeypatch.setattr(apply, "record_confirmed", lambda *a, **k: (_ for _ in ()).throw(KeyboardInterrupt))
    with pytest.raises(KeyboardInterrupt):
        apply.confirm(p, Runner())
    monkeypatch.undo()
    assert p.confirmed.read_text() == GOOD and p.running.read_text() == OTHER
    reboot(p)
    assert p.confirmed.read_text() == OTHER and p.running.read_text() == OTHER and lan(p) == "address=192.168.20.1/24\n"


def test_a_confirm_cut_after_the_history_entry_boots_the_old_config(confirmed, monkeypatch):
    p = confirmed
    apply.apply(OTHER, p, Runner(), window=300, modules=MODS)
    real = apply.fsio.atomic_write

    def cut(path, *a, **k):
        if path == p.running:
            raise KeyboardInterrupt
        return real(path, *a, **k)
    monkeypatch.setattr(apply.fsio, "atomic_write", cut)
    with pytest.raises(KeyboardInterrupt):
        apply.confirm(p, Runner())
    monkeypatch.undo()
    reboot(p)
    assert p.running.read_text() == GOOD and p.confirmed.read_text() == GOOD and lan(p) == "address=192.168.10.1/24\n"


def test_a_boot_that_fell_back_confirms_nothing(confirmed):
    p = confirmed
    p.running.write_text(GOOD + "\n[system]\nflux_capacitor = true\n")
    reboot(p)
    assert p.confirmed.read_text() == GOOD
