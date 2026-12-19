"""The writes of a confirm and what a power cut between any two of them leaves.

Order: the state says a confirm began (a digest of the text), /etc, the private copy, the history entry, the pending
file goes, the state turns idle. /etc is the commit: a cut before it leaves the old config everywhere and the trial is
undone; a cut after it leaves /etc and the state naming the same text, and the next boot finishes the rest. A write
that fails (a full disk) is taken back as far as it got."""
import errno
import pathlib

import pytest

from swirlgate import apply, fsio, notify
from swirlgate.apply import Paths
from tests.test_apply import GOOD, OTHER, FakeModule, Runner

MODS = [FakeModule()]


class Cut(BaseException):
    """The process dies."""


@pytest.fixture(autouse=True)
def sent(monkeypatch):
    out = []
    monkeypatch.setattr(notify, "emit", lambda *a, **k: out.append(a) or True)
    return out


def lan(p):
    f = p.root / "run/swirlgate/lan.conf"
    return f.read_text() if f.exists() else None


def box(tmp_path):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(GOOD)
    apply.apply(GOOD, p, Runner(), modules=MODS)
    apply.confirm(p, Runner())
    apply.apply(OTHER, p, Runner(), window=300, modules=MODS)
    return p


def reboot(p):
    import shutil
    shutil.rmtree(p.root / "run", ignore_errors=True)
    apply.boot(p, MODS)
    return apply.boot_state(p, Runner(), MODS)


def watch_writes(monkeypatch, p, cut_at=None):
    """Record every write to the confirm's files; die right after the `cut_at`-th (None: never)."""
    seen = []
    real = fsio.atomic_write
    real_unlink = pathlib.Path.unlink

    def note(name):
        seen.append(name)
        if cut_at is not None and len(seen) == cut_at:
            raise Cut

    def write(path, *a, **k):
        real(path, *a, **k)
        if path.parent in (p.state_dir, p.running.parent, p.history):
            note(path.name if path.parent != p.history else "history/" + path.name)

    def unlink(self, *a, **k):
        real_unlink(self, *a, **k)
        if self == p.pending:
            note("rm pending.toml")
    monkeypatch.setattr(fsio, "atomic_write", write)
    monkeypatch.setattr(pathlib.Path, "unlink", unlink)
    return seen


def test_the_order_of_the_writes(tmp_path, monkeypatch):
    p = box(tmp_path)
    seen = watch_writes(monkeypatch, p)
    apply.confirm(p, Runner())
    names = [n for n in seen if n not in ("history/index.json",)]
    first = names.index("swirlgate.toml")
    assert names[0] == "state.json" and first == 1                       # the marker, then the commit
    assert names.index("confirmed.toml") == first + 1                    # then the copy
    assert [n for n in names if n.startswith("history/")][0] == names[first + 2]    # then the history entry
    assert names[-2:] == ["rm pending.toml", "state.json"]
    assert "confirming" not in apply.read_state(p)


def test_a_cut_at_any_point_leaves_the_old_config_or_the_new_one_never_a_mixture(tmp_path, monkeypatch):
    p = box(tmp_path / "count")
    seen = watch_writes(monkeypatch, p)
    apply.confirm(p, Runner())
    n = len(seen)
    monkeypatch.undo()
    outcomes = {}
    for k in range(1, n + 1):
        q = box(tmp_path / f"cut{k}")
        seen = watch_writes(monkeypatch, q, cut_at=k)
        try:
            apply.confirm(q, Runner())
        except Cut:
            pass
        monkeypatch.undo()
        reboot(q)
        run, copy = q.running.read_text(), q.confirmed.read_text()
        names = [x.name for x in q.history.iterdir() if x.name.endswith(".toml")]
        newest = apply.newest_history(q)
        assert run == copy, f"cut {k} ({seen[-1]}): /etc and the copy disagree"
        assert run in (GOOD, OTHER)
        assert lan(q) == ("address=192.168.10.1/24\n" if run == GOOD else "address=192.168.20.1/24\n"), k
        assert newest == run, f"cut {k} ({seen[-1]}): the newest history entry is not what runs"
        if run == GOOD:
            assert OTHER not in [(q.history / x).read_text() for x in names], f"cut {k}: an unconfirmed text is in the history"
        st = apply.read_state(q)
        assert st["state"] == "idle" and "confirming" not in st and not q.pending.exists()
        outcomes[seen[-1] if seen[-1] != "state.json" or k == 1 else f"state.json#{k}"] = run == OTHER
    assert outcomes["state.json"] is False and outcomes["swirlgate.toml"] is True and outcomes["confirmed.toml"] is True
    assert outcomes["rm pending.toml"] is True


def test_a_rollback_after_a_cut_goes_to_the_copy_so_to_the_old_config_until_the_copy_is_written(tmp_path, monkeypatch):
    """Without a reboot in between (the helper was killed): the timer fires on a trial whose confirm was cut. The copy is
    the commit of a rollback: before it the old config comes back, after it the new one stays; /etc and the copy never
    disagree."""
    for k, new in ((1, False), (2, False), (3, True), (4, True)):
        q = box(tmp_path / f"r{k}")
        watch_writes(monkeypatch, q, cut_at=k)
        try:
            apply.confirm(q, Runner())
        except Cut:
            pass
        monkeypatch.undo()
        apply.rollback(q, Runner(), modules=MODS)
        want, address = (OTHER, "20") if new else (GOOD, "10")
        assert q.running.read_text() == q.confirmed.read_text() == want, k
        assert lan(q) == f"address=192.168.{address}.1/24\n", k


def test_a_failure_writing_the_copy_takes_etc_back_and_the_trial_goes_on(tmp_path, monkeypatch):
    p = box(tmp_path)
    real = fsio.atomic_write

    def full(path, *a, **k):
        if path == p.confirmed:
            raise OSError(errno.ENOSPC, "No space left on device")
        return real(path, *a, **k)
    monkeypatch.setattr(fsio, "atomic_write", full)
    with pytest.raises(OSError):
        apply.confirm(p, Runner())
    monkeypatch.undo()
    assert p.running.read_text() == GOOD and p.confirmed.read_text() == GOOD
    st = apply.read_state(p)
    assert st["state"] == "pending" and "confirming" not in st and p.pending.exists()
    done = apply.rollback(p, Runner(), modules=MODS)                    # the timer: back to the old config, nothing set aside
    assert "set_aside" not in done and p.running.read_text() == GOOD and lan(p) == "address=192.168.10.1/24\n"


def test_a_failure_writing_the_history_takes_the_copy_and_etc_back(tmp_path, monkeypatch):
    p = box(tmp_path)
    real = fsio.atomic_write

    def full(path, *a, **k):
        if path.parent == p.history and path.name != "index.json":
            raise OSError(errno.ENOSPC, "No space left on device")
        return real(path, *a, **k)
    monkeypatch.setattr(fsio, "atomic_write", full)
    with pytest.raises(OSError):
        apply.confirm(p, Runner())
    monkeypatch.undo()
    assert p.running.read_text() == GOOD and p.confirmed.read_text() == GOOD
    assert apply.newest_history(p) == GOOD and apply.read_state(p)["state"] == "pending"


def test_a_failure_writing_etc_changes_nothing(tmp_path, monkeypatch):
    p = box(tmp_path)
    real = fsio.atomic_write

    def full(path, *a, **k):
        if path == p.running:
            raise OSError(errno.ENOSPC, "No space left on device")
        return real(path, *a, **k)
    monkeypatch.setattr(fsio, "atomic_write", full)
    with pytest.raises(OSError):
        apply.confirm(p, Runner())
    monkeypatch.undo()
    assert p.running.read_text() == GOOD and p.confirmed.read_text() == GOOD and "confirming" not in apply.read_state(p)


def test_a_state_that_names_another_text_does_not_finish_anything(tmp_path):
    """The marker is the digest of the text being confirmed: /etc holding something else is an edit on a trial."""
    p = box(tmp_path)
    apply._write_state(p, **(apply.read_state(p) | {"confirming": apply._digest(b"something else")}))
    p.running.write_text(GOOD + "\n")
    reboot(p)
    assert p.running.read_text() == GOOD and p.confirmed.read_text() == GOOD
