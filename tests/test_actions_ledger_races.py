"""The ledger is read and written by separate processes (the helper's add and release, the look every minute, the
hourly reconcile): what one of them decides from several reads must be decided about one state of the ledger."""
import sqlite3
import threading

import pytest

from swirlgate import actions, db
from tests.test_actions import Nft, cfg_with
from tests.test_actions_boot_clock import NOW

BOOT = "boot-a"


@pytest.fixture
def two(tmp_path):
    """The look's connection and the helper's, on one database file."""
    first = db.connect(tmp_path / "state")
    second = db.connect(tmp_path / "state", timeout=0.2)
    yield first, second
    first.close()
    second.close()


def add(conn, minutes, target, mono=10.0, now=NOW):
    return actions.add(conn, cfg_with(), "block_ip", target, minutes, actor="root", reason="t", run=Nft(), now=now,
                       mono=mono, boot=BOOT)


def insert_between_reads(monkeypatch, other, target):
    """Make the middle read of the look the moment another process commits a new action."""
    done = {"calls": 0}
    real = actions._tick

    def tick(conn):
        done["calls"] += 1
        if done["calls"] == 2 and "id" not in done:       # the first is `remaining`'s own: the reads that follow it
            try:
                done["id"] = add(other, 30, target, mono=20.0, now=NOW + 20).id
            except (sqlite3.OperationalError, actions.ActionError) as e:     # the write lock held: it has to wait
                done["blocked"] = str(e)
                done["id"] = None
        return real(conn)
    monkeypatch.setattr(actions, "_tick", tick)
    return done


def test_an_action_added_in_the_middle_of_a_look_is_not_marked_as_ended(two, monkeypatch):
    look, helper = two
    old = add(look, 30, "203.0.113.7")
    done = insert_between_reads(monkeypatch, helper, "203.0.113.8")
    actions.note_clock(look, NOW + 30, mono=40.0, boot=BOOT)
    monkeypatch.undo()
    if done.get("id") is None:              # it waited for the look: it comes after it
        done["id"] = add(helper, 30, "203.0.113.8", mono=50.0, now=NOW + 50).id
    live = {a.id for a in actions.live(look, NOW + 60, mono=60.0, boot=BOOT)}
    assert live == {old.id, done["id"]}
    assert actions.is_running(look, done["id"], NOW + 60)


def test_the_same_holds_for_the_short_look_and_the_ledger_comes_back_after_a_reboot(two, monkeypatch):
    look, helper = two
    add(look, 30, "203.0.113.7")
    done = insert_between_reads(monkeypatch, helper, "203.0.113.8")
    actions.look(look, NOW + 30, mono=40.0, boot=BOOT)
    monkeypatch.undo()
    if done.get("id") is None:
        done["id"] = add(helper, 30, "203.0.113.8", mono=50.0, now=NOW + 50).id
    script, n = actions.load_script(look, 1_514_764_800, mono=3.0, boot="boot-b")
    assert n == 2 and "203.0.113.8" in script


def test_an_action_that_really_ended_is_still_marked_by_the_look(two):
    look, _ = two
    short = add(look, 1, "203.0.113.7")
    assert actions.look(look, NOW + 90, mono=100.0, boot=BOOT) is True
    assert [a.id for a in actions.live(look, NOW + 90, mono=100.0, boot=BOOT)] == []
    assert actions.recent(look, 5, NOW + 90, mono=100.0, boot=BOOT)[0].id == short.id


def test_recent_does_not_list_an_action_added_while_it_reads(two, monkeypatch):
    look, helper = two
    add(look, 30, "203.0.113.7")
    done = {}
    real = actions.remaining

    def remaining(conn, *a, **k):
        out = real(conn, *a, **k)
        if "id" not in done:
            try:
                done["id"] = add(helper, 30, "203.0.113.8", mono=20.0, now=NOW + 20).id
            except (sqlite3.OperationalError, actions.ActionError):
                done["id"] = None
        return out
    monkeypatch.setattr(actions, "remaining", remaining)
    ids = [a.id for a in actions.recent(look, 10, NOW + 30, mono=40.0, boot=BOOT)]
    assert done["id"] not in ids


def test_two_adds_at_once_cannot_both_pass_the_duplicate_check(tmp_path):
    state = tmp_path / "state"
    db.connect(state).close()
    results, gate = [], threading.Barrier(2)

    def worker():
        conn = db.connect(state, timeout=10)
        gate.wait()
        try:
            add(conn, 30, "203.0.113.9")
            results.append("added")
        except actions.ActionError as e:
            results.append(str(e))
        finally:
            conn.close()
    threads = [threading.Thread(target=worker) for _ in range(2)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(r == "added" for r in results) == [False, True]
    assert any("already covers" in r for r in results)


def test_a_second_release_of_the_same_action_keeps_the_first_ones_time_and_actor(two):
    first, second = two
    a = add(first, 30, "203.0.113.7")
    actions.release(first, a.id, actor="alice", run=Nft(), now=NOW + 5, mono=15.0)
    with pytest.raises(actions.ActionError):
        actions.release(second, a.id, actor="bob", run=Nft(), now=NOW + 9, mono=19.0)
    row = first.execute("SELECT released_at, released_by FROM actions WHERE id = ?", (a.id,)).fetchone()
    assert tuple(row) == (NOW + 5, "alice")


def test_a_release_holds_the_write_lock_from_the_ownership_check_to_the_ledger_update(two):
    """An add of the same target that comes while the release runs waits: it cannot put its element in between the
    release's check and its delete and then lose it."""
    releasing, adding = two
    a = add(releasing, 30, "203.0.113.7")
    seen = {}

    class Probe(Nft):
        def __call__(self, argv, input=None):
            if input and "delete element" in input:
                try:
                    adding.execute("BEGIN IMMEDIATE")
                    adding.execute("ROLLBACK")
                    seen["free"] = True
                except sqlite3.OperationalError:
                    seen["free"] = False
            return super().__call__(argv, input=input)
    actions.release(releasing, a.id, actor="alice", run=Probe(), now=NOW + 5, mono=15.0)
    assert seen == {"free": False}


def test_the_reload_holds_the_write_lock_while_it_reads_and_applies(two):
    look, helper = two
    add(look, 30, "203.0.113.7")
    seen = {}

    class Probe(Nft):
        def __call__(self, argv, input=None):
            try:
                add(helper, 30, "203.0.113.8", mono=20.0, now=NOW + 20)
                seen["added"] = True
            except (sqlite3.OperationalError, actions.ActionError):
                seen["added"] = False
            return super().__call__(argv, input=input)
    assert actions.load(look, Probe(), NOW + 30, bridged=False, netdev=False, mono=40.0) == 1
    assert seen["added"] is False
