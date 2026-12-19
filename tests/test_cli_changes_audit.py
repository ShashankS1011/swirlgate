"""`swirlgate apply`, `confirm` and `rollback` leave the rows the console's buttons leave
(`changes.apply`, `changes.confirm`, `changes.rollback`), with the actor `root`; a refusal leaves one too."""
import json

import pytest

from swirlgate import apply, cli, db

GOOD = '[system]\nhostname = "gw"\n'


@pytest.fixture
def box(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr("os.geteuid", lambda: 0)
    f = tmp_path / "new.toml"
    f.write_text(GOOD)
    return f, tmp_path / "state"


def rows(state):
    c = db.connect(state)
    try:
        return [tuple(r) for r in c.execute("SELECT actor, action, detail FROM audit WHERE action LIKE 'changes.%' "
                                            "ORDER BY id")]
    finally:
        c.close()


def test_apply_leaves_the_row_the_console_leaves(box, monkeypatch, capsys):
    f, state = box
    monkeypatch.setattr(apply, "apply", lambda text, paths, **k: {"failures": []})
    assert cli.main(["apply", str(f)]) == 0
    assert rows(state) == [("root", "changes.apply", "pending")]


def test_a_refused_apply_leaves_a_row_that_says_why(box, monkeypatch, capsys):
    f, state = box

    def refuse(*a, **k):
        raise apply.ApplyError("another change is being applied or confirmed right now")
    monkeypatch.setattr(apply, "apply", refuse)
    assert cli.main(["apply", str(f)]) == 2
    assert rows(state) == [("root", "changes.apply", "refused: another change is being applied or confirmed right now")]
    assert "another change is being applied" in capsys.readouterr().err


def test_a_file_that_is_not_tried_leaves_no_row(box, tmp_path, monkeypatch):
    _, state = box
    called = []
    monkeypatch.setattr(apply, "apply", lambda *a, **k: called.append(a))
    bad = tmp_path / "bad.toml"
    bad.write_text("[system\n")
    assert cli.main(["apply", str(bad)]) == 2 and cli.main(["apply", str(tmp_path / "none.toml")]) == 2
    assert called == [] and rows(state) == []


def test_confirm_leaves_kept_and_what_failed(box, monkeypatch, capsys):
    _, state = box
    monkeypatch.setattr(apply, "confirm", lambda paths, **k: {"failures": []})
    assert cli.main(["confirm"]) == 0
    monkeypatch.setattr(apply, "confirm", lambda paths, **k: {"failures": ["initramfs: no space"]})
    assert cli.main(["confirm"]) == 1
    assert rows(state) == [("root", "changes.confirm", "kept"), ("root", "changes.confirm", "kept; initramfs: no space")]


def test_a_refused_confirm_leaves_its_reason(box, monkeypatch, capsys):
    _, state = box

    def refuse(*a, **k):
        raise apply.ApplyError("nothing is waiting for confirmation")
    monkeypatch.setattr(apply, "confirm", refuse)
    assert cli.main(["confirm"]) == 2
    assert rows(state) == [("root", "changes.confirm", "nothing is waiting for confirmation")]


def test_rollback_leaves_the_row_with_an_empty_detail_as_the_console_does(box, monkeypatch, capsys):
    _, state = box
    monkeypatch.setattr(apply, "read_state", lambda p: {"state": "pending"})
    monkeypatch.setattr(apply, "rollback", lambda paths, **k: {"failures": []})
    assert cli.main(["rollback"]) == 0
    assert rows(state) == [("root", "changes.rollback", "")]


def test_a_rollback_with_nothing_to_roll_back_leaves_the_refusal(box, monkeypatch, capsys):
    _, state = box
    monkeypatch.setattr(apply, "read_state", lambda p: {"state": "idle"})
    monkeypatch.setattr(apply, "rollback", lambda *a, **k: pytest.fail("rolled back"))
    assert cli.main(["rollback"]) == 2
    [(actor, action, detail)] = rows(state)
    assert (actor, action) == ("root", "changes.rollback") and detail.startswith("nothing is waiting for confirmation")


def test_the_os_rollback_is_not_a_config_change_and_writes_no_changes_row(box, monkeypatch, capsys):
    _, state = box
    from swirlgate import privsock
    monkeypatch.setattr(privsock, "request", lambda argv, input="": (2, '{"error": "no such snapshot"}', ""))
    assert cli.main(["rollback", "3", "--yes"]) == 2
    assert rows(state) == []


def test_the_rows_are_the_console_buttons_own_names():
    """The audit page, the tests of the console and this verb agree on the three names."""
    import re
    from pathlib import Path
    app_text = (Path(cli.__file__).parent / "web/app.py").read_text()
    assert set(re.findall(r'"(changes\.(?:apply|confirm|rollback))"', app_text)) == {
        "changes.apply", "changes.confirm", "changes.rollback"}


def test_an_audit_row_that_cannot_be_written_is_said(box, monkeypatch, capsys):
    from swirlgate import priv
    f, _ = box
    monkeypatch.setattr(apply, "apply", lambda text, paths, **k: {"failures": []})
    monkeypatch.setattr(priv, "_audit", lambda *a, **k: False)
    assert cli.main(["apply", str(f)]) == 0
    assert "changes.apply could not be written" in capsys.readouterr().err


def test_a_long_detail_keeps_what_the_console_keeps(box, monkeypatch):
    _, state = box
    monkeypatch.setattr(apply, "confirm", lambda paths, **k: {"failures": ["x" * 600]})
    assert cli.main(["confirm"]) == 1
    [(_, _, detail)] = rows(state)
    assert len(detail) == 500 and detail.startswith("kept; xxx")


def test_the_helpers_other_rows_keep_their_shorter_limit(tmp_path, monkeypatch):
    from swirlgate import priv
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(tmp_path / "state"))
    assert priv._audit("x.y", "z" * 600, "swirlgate")
    c = db.connect(tmp_path / "state")
    assert len(c.execute("SELECT detail FROM audit WHERE action = 'x.y'").fetchone()[0]) == 200
    c.close()


def test_a_row_written_here_leaves_no_side_file_of_another_owner(box):
    """SQLite gives a -wal or -shm file the database's owner when it runs as root; with the console not
    running both are gone after the write. Whatever is left must belong to the database's owner."""
    import os
    _, state = box
    cli._audit_change("changes.apply", "pending")
    main = state / "swirlgate.db"
    for side in state.glob("swirlgate.db-*"):
        assert os.stat(side).st_uid == os.stat(main).st_uid and os.stat(side).st_gid == os.stat(main).st_gid
    assert not list(state.glob("swirlgate.db-wal"))


# --- `swirlgate priv apply|confirm|rollback`: the same rows, written by the caller of the helper ----------

class Helper:
    """privsock.request replaced: answers (code, stdout, stderr) and records what it was asked."""
    def __init__(self, monkeypatch, code=0, out="{}", err=""):
        from swirlgate import privsock
        self.calls, self.answer = [], (code, out, err)
        monkeypatch.setattr(privsock, "request", self)

    def __call__(self, argv, input=""):
        self.calls.append(argv)
        return self.answer


def run_priv(monkeypatch, verb, code, doc=None, err="", out=None):
    h = Helper(monkeypatch, code, json.dumps(doc) if out is None and doc is not None else (out or ""), err)
    monkeypatch.setattr(cli, "_who", lambda: "root")
    return cli.main(["priv", verb]), h


@pytest.mark.parametrize("verb, code, doc, err, action, detail", [
    ("apply", 0, {"failures": []}, "", "changes.apply", "pending"),
    ("apply", 1, {"failures": ["dnsmasq: reload failed"]}, "", "changes.apply", "pending"),
    ("apply", 2, {"error": "nft refused the ruleset"}, "", "changes.apply", "refused: nft refused the ruleset"),
    ("apply", 124, None, "swirlgate-priv apply gave no answer within 150 s", "changes.apply",
     "timeout: swirlgate-priv apply gave no answer within 150 s"),
    ("confirm", 0, {"state": "idle", "failures": []}, "", "changes.confirm", "kept"),
    ("confirm", 1, {"state": "idle", "failures": ["initramfs: no space"]}, "", "changes.confirm",
     "kept; initramfs: no space"),
    ("confirm", 2, {"error": "nothing is waiting for confirmation"}, "", "changes.confirm",
     "nothing is waiting for confirmation"),
    ("rollback", 0, {"state": "idle", "failures": []}, "", "changes.rollback", ""),
    ("rollback", 2, {"error": "nothing is waiting for confirmation"}, "", "changes.rollback",
     "nothing is waiting for confirmation"),
])
def test_the_admins_path_leaves_the_row_the_console_leaves(box, monkeypatch, verb, code, doc, err, action, detail):
    """The detail is worded as the console's buttons word it (swirlgate/web/app.py), so System → Audit reads
    the same whichever way the change was made."""
    _, state = box
    rc, h = run_priv(monkeypatch, verb, code, doc, err)
    assert rc == code and h.calls == [[verb]]
    assert rows(state) == [("root", action, detail)]


def test_the_row_names_the_account_that_asked(box, monkeypatch):
    _, state = box
    h = Helper(monkeypatch, 0, json.dumps({"failures": []}))
    monkeypatch.setattr(cli, "_who", lambda: "swirlgate")
    assert cli.main(["priv", "apply"]) == 0
    assert rows(state) == [("swirlgate", "changes.apply", "pending")]
    assert h.calls == [["apply"]]


def test_a_helper_that_did_not_answer_leaves_no_row(box, monkeypatch):
    """Not reachable, or the socket refused the caller: nothing ran, and a row would say something did."""
    _, state = box
    run_priv(monkeypatch, "apply", 1, err="the root helper is not reachable (/run/swirlgate-priv.sock): No such file")
    run_priv(monkeypatch, "confirm", 2, err="not allowed")
    assert rows(state) == []


def test_other_verbs_through_the_helper_leave_no_changes_row(box, monkeypatch):
    _, state = box
    run_priv(monkeypatch, "state", 0, {"state": "idle"})
    run_priv(monkeypatch, "rollback-due", 0, {"state": "idle"})
    assert rows(state) == []


def test_a_row_that_cannot_be_written_is_said_on_this_path_too(box, monkeypatch, capsys):
    from swirlgate import priv
    monkeypatch.setattr(priv, "_audit", lambda *a, **k: False)
    run_priv(monkeypatch, "apply", 0, {"failures": []})
    assert "changes.apply could not be written" in capsys.readouterr().err


def test_who_is_the_account_the_process_runs_as(monkeypatch):
    import pwd
    assert cli._who() == pwd.getpwuid(__import__("os").geteuid()).pw_name
    monkeypatch.setattr("os.geteuid", lambda: 0)
    assert cli._who() == "root"
