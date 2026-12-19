"""The package's rewrite of the config, `swirlgate config repair` and a reactivation keep what a rollback goes back to
in step with /etc, and make it for a box that confirmed under an earlier version."""
import pytest

from swirlgate import apply, configcheck
from swirlgate.apply import Paths
from tests.test_apply import GOOD, OTHER, FakeModule, Runner

OLD_FORM = GOOD + '\n[dns]\ndoh_fallback = 5\n'          # a form an earlier release took
EDITED = GOOD.replace("192.168.10.1/24", "192.168.30.1/24")


def box(tmp_path, running, history=None, copy=None):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(running)
    for text in history or []:
        apply.write_history(p, text)
    if copy is not None:
        apply.record_confirmed(p, copy)
    return p


def plain(text):
    from swirlgate import config
    return config.dumps(config.loads(text)[0])


def test_the_rewrite_of_a_confirmed_file_moves_the_copy_with_it(tmp_path):
    p = box(tmp_path, OLD_FORM, [OLD_FORM], copy=OLD_FORM)
    out = configcheck.upgrade_check(p, notify_fn=lambda *a, **k: True)
    assert out["state"] == "normalised"
    assert p.running.read_text() == plain(OLD_FORM) == p.confirmed.read_text()
    assert apply.history_names(p) and apply.newest_history(p) == p.running.read_text()


def test_the_rewrite_of_a_file_edited_in_place_leaves_the_confirmed_copy_alone(tmp_path):
    p = box(tmp_path, OLD_FORM.replace("10.1", "30.1"), [GOOD], copy=GOOD)
    configcheck.upgrade_check(p, notify_fn=lambda *a, **k: True)
    assert p.confirmed.read_text() == GOOD and apply.edited_in_place(p)


def test_a_box_of_an_earlier_version_gets_a_copy_at_the_upgrade(tmp_path):
    p = box(tmp_path, GOOD, [GOOD])
    configcheck.upgrade_check(p, notify_fn=lambda *a, **k: True)
    assert p.confirmed.read_text() == GOOD


def test_an_earlier_box_whose_file_was_edited_gets_the_file_as_its_copy(tmp_path):
    p = box(tmp_path, EDITED, [OTHER, GOOD])
    configcheck.upgrade_check(p, notify_fn=lambda *a, **k: True)
    assert p.confirmed.read_text() == EDITED


def test_an_earlier_box_that_never_confirmed_anything_keeps_what_runs(tmp_path):
    p = box(tmp_path, GOOD)
    configcheck.upgrade_check(p, notify_fn=lambda *a, **k: True)
    assert p.confirmed.read_text() == GOOD


def test_a_fresh_install_has_no_copy(tmp_path):
    p = Paths(tmp_path)
    assert configcheck.upgrade_check(p, notify_fn=lambda *a, **k: True)["state"] == "none"
    assert not p.confirmed.exists()


def test_a_pending_change_is_left_to_its_confirm_or_rollback(tmp_path):
    p = box(tmp_path, GOOD, [GOOD])
    apply._write_state(p, state="pending")
    configcheck.upgrade_check(p, notify_fn=lambda *a, **k: True)
    assert not p.confirmed.exists()


def test_a_config_mended_by_hand_after_a_refusal_becomes_the_confirmed_one_by_repair(tmp_path):
    refused = GOOD + "\n[system]\nflux_capacitor = true\n"
    p = box(tmp_path, refused, [GOOD], copy=refused)
    out = configcheck.upgrade_check(p, notify_fn=lambda *a, **k: True)
    assert out["state"] == "refused"
    p.running.write_text(OTHER)                                          # the owner corrects the file
    out = configcheck.repair(p, run=Runner())
    assert out["state"] == "ok" and p.confirmed.read_text() == OTHER


def test_reactivating_after_a_boot_fallback_makes_the_file_the_confirmed_one(tmp_path, monkeypatch):
    p = box(tmp_path, GOOD + "\n[system]\nflux_capacitor = true\n", [GOOD], copy=GOOD)
    apply.boot(p, [FakeModule()])
    apply.boot_state(p, Runner(), [FakeModule()])
    assert apply.read_state(p).get("boot_fallback")
    p.running.write_text(OTHER)
    apply.reactivate(p, Runner(), [FakeModule()])
    assert p.confirmed.read_text() == OTHER and not apply.read_state(p).get("boot_fallback")


@pytest.mark.parametrize("name", ["restore"])
def test_a_restored_box_with_the_copy_in_its_backup_is_consistent(tmp_path, name):
    from swirlgate import backup
    import tarfile
    src = Paths(tmp_path / "a")
    src.running.parent.mkdir(parents=True)
    src.running.write_text(GOOD)
    apply.record_confirmed(src, GOOD)
    out = backup.make(src.root, tmp_path / "b.tar.gz")
    dst = tmp_path / "c"
    with tarfile.open(out) as tar:
        tar.extractall(dst, filter="data")
    q = Paths(dst)
    assert q.confirmed.read_text() == q.running.read_text() == GOOD and not apply.edited_in_place(q)
