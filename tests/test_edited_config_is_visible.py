"""A hand edit of /etc/swirlgate/swirlgate.toml that nobody applied shows in the doctor and can be undone by
`swirlgate rollback`."""
import pytest

from swirlgate import apply, cli, doctor, priv
from swirlgate.apply import Paths
from tests.test_apply import GOOD, FakeModule, Runner

EDITED = GOOD.replace("192.168.10.1/24", "192.168.30.1/24")


@pytest.fixture
def box(tmp_path):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(GOOD)
    apply.apply(GOOD, p, Runner(), modules=[FakeModule()])
    apply.confirm(p, Runner())
    return p


def boot_config(p):
    return doctor.check_boot_config(p.root)


def test_an_untouched_file_is_ok(box):
    assert boot_config(box).level == "ok"


def test_an_edit_that_was_not_applied_is_a_warning_with_both_ways_out(box):
    box.running.write_text(EDITED)
    c = boot_config(box)
    assert c.level == "warn" and "edited and not applied" in c.detail
    assert "sudo swirlgate apply /etc/swirlgate/swirlgate.toml" in c.fix and "sudo swirlgate rollback" in c.fix


def test_a_change_on_trial_is_not_reported_as_an_edit(box):
    box.running.write_text(EDITED)
    apply.apply(EDITED, box, Runner(), modules=[FakeModule()])
    assert boot_config(box).level == "ok"


def test_a_box_that_never_confirmed_anything_has_nothing_to_differ_from(tmp_path):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(GOOD)
    assert boot_config(p).level == "ok"


def test_swirlgate_rollback_puts_the_confirmed_text_back_and_says_where_the_edit_went(box, monkeypatch, capsys):
    monkeypatch.setattr("os.geteuid", lambda: 0)
    monkeypatch.setattr(priv, "_audit", lambda *a, **k: True)

    class Here(Paths):
        def __init__(self, *a, **k):
            super().__init__(box.root)
    monkeypatch.setattr(apply, "Paths", Here)
    real = apply.rollback
    monkeypatch.setattr(apply, "rollback", lambda p, run=apply.system_run, **k: real(p, Runner(), modules=[FakeModule()], **k))
    box.running.write_text(EDITED)
    assert cli.main(["rollback", "--yes"]) == cli.EXIT_FILE_RESTORED       # a file nobody applied: not a change rolled back
    out = capsys.readouterr().out
    assert box.running.read_text() == GOOD and "never confirmed" in out and str(box.set_aside) in out
    assert boot_config(box).level == "ok"
    assert cli.main(["rollback"]) == 2                              # now there is nothing to undo


def test_the_consoles_roll_back_and_the_timers_go_through_the_same_function(box, capsys):
    """The console's button is the `rollback` verb of the root helper; the timer's is `rollback-due`."""
    import json
    box.running.write_text(EDITED)
    apply.apply(EDITED, box, Runner(), window=300, modules=[FakeModule()])
    assert priv.main(["rollback"], paths=box, run=Runner()) in (0, 1)
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert box.running.read_text() == GOOD and open(out["set_aside"]).read() == EDITED
