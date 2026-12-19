"""A rollback goes back to the last confirmed config, not to whatever /etc/swirlgate/swirlgate.toml holds by then."""
import pytest

from swirlgate import apply
from swirlgate.apply import Paths
from tests.test_apply import GOOD, OTHER, FakeModule, Runner

MODS = [FakeModule()]
EDITED = GOOD.replace("192.168.10.1/24", "192.168.30.1/24")


def lan(p: Paths) -> str:
    return (p.root / "run/swirlgate/lan.conf").read_text()


@pytest.fixture
def box(tmp_path):
    """A box that confirmed GOOD through the product."""
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(GOOD)
    apply.apply(GOOD, p, Runner(), modules=MODS)
    apply.confirm(p, Runner())
    apply.boot(p, MODS)
    return p


def test_a_file_edited_in_place_and_applied_goes_back_to_the_confirmed_text(box):
    box.running.write_text(EDITED)
    apply.apply(EDITED, box, Runner(), window=30, modules=MODS)
    assert lan(box) == "address=192.168.30.1/24\n"
    done = apply.rollback(box, Runner(), modules=MODS)
    assert lan(box) == "address=192.168.10.1/24\n"                   # the services run the confirmed config
    assert box.running.read_text() == GOOD                           # and the next boot renders it
    kept = done["set_aside"]
    assert open(kept).read() == EDITED                               # the edit is kept, whole
    st = apply.read_state(box)
    assert st["state"] == "idle" and st["set_aside"] == kept and "rolled_back" in st
    assert "never confirmed" in apply.rollback_note(done) and kept in apply.rollback_note(done)


def test_a_file_edited_in_place_and_applied_from_elsewhere_is_restored_too(box):
    box.running.write_text(EDITED)
    apply.apply(OTHER, box, Runner(), modules=MODS)
    done = apply.rollback(box, Runner(), modules=MODS)
    assert box.running.read_text() == GOOD and open(done["set_aside"]).read() == EDITED


def test_an_untouched_file_leaves_nothing_aside(box):
    apply.apply(OTHER, box, Runner(), modules=MODS)
    done = apply.rollback(box, Runner(), modules=MODS)
    assert "set_aside" not in done and not box.set_aside.exists() and box.running.read_text() == GOOD
    assert "set_aside" not in apply.read_state(box)


def test_the_timers_rollback_does_the_same(box):
    box.running.write_text(EDITED)
    apply.apply(EDITED, box, Runner(), window=30, modules=MODS)
    st = apply.read_state(box)
    apply._write_state(box, **(st | {"deadline_mono": 0, "deadline": 1}))
    done = apply.rollback(box, Runner(), modules=MODS, only_if_due=True)
    assert box.running.read_text() == GOOD and open(done["set_aside"]).read() == EDITED


def test_a_second_edit_does_not_overwrite_the_first_kept_text(box):
    kept = []
    for text in (EDITED, OTHER):
        box.running.write_text(text)
        apply.apply(text, box, Runner(), modules=MODS)
        kept.append(apply.rollback(box, Runner(), modules=MODS)["set_aside"])
    assert kept[0] != kept[1] and open(kept[0]).read() == EDITED and open(kept[1]).read() == OTHER


def test_the_edit_is_not_what_a_rollback_returns_to_even_when_it_changes_during_the_window(box):
    apply.apply(OTHER, box, Runner(), modules=MODS)
    box.running.write_text(EDITED)                                    # touched while the change is on trial
    done = apply.rollback(box, Runner(), modules=MODS)
    assert lan(box) == "address=192.168.10.1/24\n" and box.running.read_text() == GOOD
    assert open(done["set_aside"]).read() == EDITED


def test_the_copy_is_private_and_confirm_writes_it(box):
    assert box.confirmed.read_text() == GOOD
    assert oct(box.confirmed.stat().st_mode & 0o777) == "0o600"
    apply.apply(OTHER, box, Runner(), modules=MODS)
    apply.confirm(box, Runner())
    assert box.confirmed.read_text() == OTHER and apply.read_state(box)["state"] == "idle"


def test_a_box_from_an_earlier_version_gets_its_copy_from_the_file_in_etc_at_apply(box):
    """No copy: the file in /etc is what ran and what the earlier version rolled back to, whatever the history holds."""
    box.confirmed.unlink()
    box.running.write_text(EDITED)
    apply.apply(OTHER, box, Runner(), modules=MODS)
    assert box.confirmed.read_text() == EDITED                        # taken before anything was installed
    apply.rollback(box, Runner(), modules=MODS)
    assert box.running.read_text() == EDITED and lan(box) == "address=192.168.30.1/24\n"


def test_with_nothing_ever_confirmed_a_file_applied_where_it_is_is_set_aside_and_the_owner_told(tmp_path):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(GOOD)                                        # placed by hand, never confirmed, never booted
    apply.apply(GOOD, p, Runner(), modules=MODS)
    done = apply.rollback(p, Runner(), modules=MODS)
    assert not p.running.exists() and open(done["set_aside"]).read() == GOOD
    assert not (p.root / "run/swirlgate/lan.conf").exists()
    assert "No configuration was ever confirmed" in apply.rollback_note(done)


def test_with_nothing_ever_confirmed_a_file_in_etc_that_is_not_the_change_is_what_the_rollback_returns_to(tmp_path):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(GOOD)                                        # placed by hand: it loads, so it is the running config
    apply.apply(OTHER, p, Runner(), modules=MODS)
    done = apply.rollback(p, Runner(), modules=MODS)
    assert p.running.read_text() == GOOD and lan(p) == "address=192.168.10.1/24\n" and "set_aside" not in done


def test_a_box_with_a_boot_fallback_keeps_its_file(box):
    """The owner is mending /etc then: a rollback must not replace it."""
    box.running.write_text("not toml [")
    st = apply.read_state(box)
    apply._write_state(box, **st, boot_fallback={"used": None, "why": "x", "at": 1})
    apply.rollback(box, Runner(), modules=MODS)
    assert box.running.read_text() == "not toml [" and not box.set_aside.exists()


def test_a_confirm_cut_before_the_copy_is_written_rolls_back_to_the_old_confirmed_text(box, monkeypatch):
    apply.apply(OTHER, box, Runner(), modules=MODS)

    def cut(*a, **k):
        raise KeyboardInterrupt
    monkeypatch.setattr(apply, "record_confirmed", cut)
    with pytest.raises(KeyboardInterrupt):
        apply.confirm(box, Runner())
    monkeypatch.undo()
    assert box.running.read_text() == OTHER and apply.read_state(box)["state"] == "pending"
    done = apply.rollback(box, Runner(), modules=MODS)                # the confirm never finished: the change is undone
    assert box.running.read_text() == GOOD and open(done["set_aside"]).read() == OTHER


def test_a_first_apply_from_the_file_in_etc_leaves_the_file_aside_after_the_rollback(tmp_path):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(GOOD)
    apply.apply(GOOD, p, Runner(), modules=MODS)
    apply.rollback(p, Runner(), modules=MODS)
    assert not p.running.exists() and len(list(p.set_aside.glob("*.toml"))) == 1
