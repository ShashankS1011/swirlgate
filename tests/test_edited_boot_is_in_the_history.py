"""A file in /etc that nobody applied and that an idle boot rendered becomes the confirmed config: the history keeps it
too, the previous text stays reachable, and the owner is told."""
import pytest

from swirlgate import apply, notify
from swirlgate.apply import Paths
from tests.test_apply import GOOD, OTHER, FakeModule, Runner
from tests.test_confirmed_basis import EDITED, UNKNOWN_KEY, lan, make

MODS = [FakeModule()]


@pytest.fixture
def sent(monkeypatch):
    out = []
    monkeypatch.setattr(notify, "emit", lambda *a, **k: out.append(a) or True)
    return out


def reboot(p):
    import shutil
    shutil.rmtree(p.root / "run", ignore_errors=True)
    apply.boot(p, MODS)
    return apply.boot_state(p, Runner(), MODS)


def test_an_edit_that_booted_enters_the_history_and_the_copy_does_not_run_ahead_of_it(tmp_path, sent):
    p = make(tmp_path, GOOD, history=[GOOD], copy=GOOD)
    p.running.write_text(EDITED)
    reboot(p)
    assert p.confirmed.read_text() == EDITED and apply.newest_history(p) == EDITED
    assert [(p.history / n).read_text() for n in apply.history_names(p)] == [GOOD, EDITED]


def test_the_owner_is_told_what_happened_and_where_the_previous_text_is(tmp_path, sent):
    p = make(tmp_path, GOOD, history=[GOOD], copy=GOOD)
    p.running.write_text(EDITED)
    reboot(p)
    assert len(sent) == 1 and sent[0][1] == "warn"
    body = sent[0][3]
    assert "edited outside apply" in body and "confirmed" in body
    first = apply.history_names(p)[0]
    assert str(p.history / first) in body


def test_a_previous_text_the_history_did_not_hold_is_kept_before_it_is_replaced(tmp_path, sent):
    p = make(tmp_path, GOOD, history=[OTHER], copy=GOOD)          # the copy is ahead of the history
    p.running.write_text(EDITED)
    reboot(p)
    held = [(p.history / n).read_text() for n in apply.history_names(p)]
    assert held == [OTHER, GOOD, EDITED]


def test_an_untouched_file_writes_no_history_and_says_nothing(tmp_path, sent):
    p = make(tmp_path, GOOD, history=[GOOD], copy=GOOD)
    reboot(p)
    assert len(apply.history_names(p)) == 1 and not sent


def test_a_boot_fallback_after_such_a_boot_lands_on_the_edit_not_on_something_older(tmp_path, sent):
    p = make(tmp_path, GOOD, history=[OTHER, GOOD], copy=GOOD)
    p.running.write_text(EDITED)
    reboot(p)
    p.running.write_text(UNKNOWN_KEY)                              # a later boot cannot render the file
    reboot(p)
    assert lan(p) == "address=192.168.30.1/24\n"


def test_a_box_with_no_copy_and_an_older_history_records_the_file_it_booted_too_without_announcing_it(tmp_path, sent):
    p = make(tmp_path, EDITED, history=[GOOD])
    reboot(p)
    assert apply.newest_history(p) == EDITED and p.confirmed.read_text() == EDITED and not sent


def test_a_factory_config_with_no_history_is_adopted_quietly(tmp_path, sent):
    p = make(tmp_path, GOOD)
    reboot(p)
    assert p.confirmed.read_text() == GOOD and apply.history_names(p) == [] and not sent


def test_reactivate_after_a_fallback_puts_the_file_that_runs_now_into_the_history(tmp_path, sent):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(UNKNOWN_KEY)
    apply.write_history(p, GOOD)
    apply.boot(p, MODS)
    apply.boot_state(p, Runner(), MODS)
    p.running.write_text(OTHER)                                   # the version that reads it is installed
    apply.reactivate(p, Runner(), modules=MODS)
    assert p.confirmed.read_text() == OTHER and apply.newest_history(p) == OTHER
