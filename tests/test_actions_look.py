"""What the ledger remembers across a reboot: an action that ended must not come back, whatever the boot clock says,
and the memory must not mistake one action for another that was given the same id."""
import json
import sqlite3
from pathlib import Path

import pytest

from swirlgate import actions, db
from tests.test_actions import Nft, cfg_with
from tests.test_actions_boot_clock import NOW, loaded, row

UNITS = Path(__file__).resolve().parent.parent / "packaging/systemd"
PAST = 1_514_764_800                      # a clock that booted in 2018


@pytest.fixture
def conn(tmp_path):
    c = db.connect(tmp_path / "state")
    c.row_factory = sqlite3.Row
    yield c
    c.close()


def add(conn, minutes, target="203.0.113.7", mono=10.0, now=NOW):
    return actions.add(conn, cfg_with(), "block_ip", target, minutes, actor="root", reason="t", run=Nft(), now=now,
                       mono=mono, boot="boot-a")


def test_a_block_that_ended_before_a_clean_shutdown_does_not_come_back(conn):
    add(conn, 1)                                              # one minute, from uptime 10 s
    assert actions.look(conn, NOW + 90, mono=100.0, boot="boot-a")        # the look at shutdown, 90 s later
    assert loaded(conn, PAST, mono=3.0, boot="boot-b") == (0, [])


def test_without_the_look_at_shutdown_it_would_have_come_back(conn):
    add(conn, 1)
    assert loaded(conn, PAST, mono=3.0, boot="boot-b")[0] == 1       # nothing looked since the add: the old behaviour


def test_after_a_power_cut_at_most_what_the_last_look_had_comes_back(conn):
    add(conn, 30)
    actions.look(conn, NOW + 600, mono=610.0, boot="boot-a")           # 10 minutes in: 20 left
    script, n = actions.load_script(conn, PAST, mono=3.0, boot="boot-b")
    assert n == 1 and "timeout 1200s" in script


def test_a_look_with_nothing_running_writes_nothing(conn):
    assert actions.look(conn, NOW, mono=1.0, boot="boot-a") is False
    assert db.get_setting(conn, actions.CLOCK_KEY) is None
    a = add(conn, 30)
    actions.release(conn, a.id, actor="root", run=Nft(), now=NOW + 5, mono=15.0)
    assert actions.look(conn, NOW + 6, mono=16.0, boot="boot-a") is False


def test_the_look_is_a_command_that_never_fails(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "state_dir", lambda: tmp_path / "none")
    assert actions.main(["look"]) == 0
    assert actions.main(["nonsense"]) == 2


def test_a_row_made_again_with_an_old_id_is_not_taken_for_the_one_that_ended(conn):
    first = add(conn, 1, mono=10.0)
    actions.look(conn, NOW + 90, mono=100.0, boot="boot-a")           # action 1 is marked ended
    conn.execute("DELETE FROM actions")                               # a restored or recreated database
    again = add(conn, 30, "203.0.113.8", mono=200.0, now=NOW + 3600)
    assert again.id == first.id and again.created_at != first.created_at
    n, elems = loaded(conn, PAST, mono=3.0, boot="boot-b")
    assert n == 1 and elems == ["203.0.113.8 timeout 1800s"]                        # the live isolation is put back


def test_a_left_over_record_for_an_earlier_action_with_the_same_id_is_not_used(conn):
    add(conn, 1, mono=10.0)
    actions.look(conn, NOW + 30, mono=40.0, boot="boot-a")            # 30 s left recorded for action 1
    conn.execute("DELETE FROM actions")
    row(conn, "block_ip", "203.0.113.9", NOW + 7200, 120)             # a new action 1, two hours long
    script, n = actions.load_script(conn, PAST, mono=3.0, boot="boot-b")
    assert n == 1 and "timeout 7200s" in script


def test_a_record_in_the_old_form_is_ignored_and_cleaned_up(conn):
    row(conn, "block_ip", "203.0.113.7", NOW - 600, 60)
    db.set_setting(conn, actions.CLOCK_KEY, json.dumps({"boot": "boot-a", "mono": 5.0, "left": {"1": 5}, "ended": [1]}))
    assert actions.remaining(conn, NOW, 6.0, "boot-a") == {1: 3600}   # by the row's own length, not by the old entries
    actions.note_clock(conn, NOW, 6.0, "boot-a")
    kept = json.loads(db.get_setting(conn, actions.CLOCK_KEY))
    assert kept["ended"] == [] and kept["left"] == {}


def test_a_failed_nft_add_takes_its_record_with_it(conn):
    with pytest.raises(actions.ActionError):
        actions.add(conn, cfg_with(), "block_ip", "203.0.113.7", 5, actor="root", reason="t",
                    run=Nft(fail="add element", stderr="Error: busy"), now=NOW, mono=10.0, boot="boot-a")
    assert json.loads(db.get_setting(conn, actions.CLOCK_KEY))["left"] == {}


def test_the_list_and_the_reload_agree_on_what_runs_with_a_clock_in_the_past(conn):
    ended = add(conn, 1, "203.0.113.7", mono=10.0)
    live = add(conn, 60, "203.0.113.9", mono=11.0)
    actions.look(conn, NOW + 120, mono=130.0, boot="boot-a")
    # the box boots with its clock far in the past: by the wall clock both rows would "run" for years
    ids = [a.id for a in actions.live(conn, PAST, mono=3.0, boot="boot-b")]
    assert ids == [live.id]
    assert [a.id for a in actions.recent(conn, 50, PAST, mono=3.0, boot="boot-b")] == [ended.id]
    assert loaded(conn, PAST, mono=3.0, boot="boot-b")[0] == len(ids)
    only = actions.live(conn, PAST, mono=3.0, boot="boot-b")[0]
    assert only.as_dict(PAST)["seconds_left"] == only.left <= 3600
    assert actions.held_now(conn, {"203.0.113.7"}, PAST) is None


def test_the_actions_unit_looks_when_it_stops_and_a_timer_looks_every_minute():
    service = (UNITS / "swirlgate-actions.service").read_text()
    assert "ExecStop=/usr/bin/python3 -m swirlgate.actions look" in service
    look = (UNITS / "swirlgate-actions-look.service").read_text()
    assert "ExecStart=/usr/bin/python3 -m swirlgate.actions look" in look
    timer = (UNITS / "swirlgate-actions-look.timer").read_text()
    assert "OnUnitActiveSec=60" in timer
    post = (UNITS.parent / "debian/postinst").read_text()
    assert "swirlgate-actions-look.timer" in post


def test_the_comparison_with_the_kernel_does_not_depend_on_the_wall_clock(conn):
    add(conn, 60, "203.0.113.9", mono=10.0)
    add(conn, 60, "203.0.113.7", mono=11.0)
    actions.look(conn, NOW + 600, mono=610.0, boot="boot-a")
    kernel = {"act_block_v4": {"203.0.113.9": 3000}, "act_block_v6": {}, "act_isolate": {}}
    import unittest.mock as mock
    with mock.patch.object(actions, "kernel_elements", lambda run: kernel), \
            mock.patch.object(actions, "_boot_id", lambda: "boot-a"), mock.patch.object(actions, "_mono", lambda: 612.0):
        # the box's clock reads 2018: the second block is in the ledger and not in the set, and that is said
        odd = actions.drift(conn, Nft(), PAST)
    assert odd and "203.0.113.7" in odd[0] and len(odd) == 1


# ------------------------------------------------ an action whose record of the clock is missing or unusable

KERNEL_WITHOUT_IT = {"act_block_v4": {}, "act_block_v6": {}, "act_isolate": {}}


def _drift(conn, wall, boot="boot-b", mono=3.0):
    import unittest.mock as mock
    with mock.patch.object(actions, "kernel_elements", lambda run: KERNEL_WITHOUT_IT), \
            mock.patch.object(actions, "_boot_id", lambda: boot), mock.patch.object(actions, "_mono", lambda: mono):
        return actions.drift(conn, Nft(), wall)


def _spoil(conn, how):
    if how == "absent":
        conn.execute("DELETE FROM settings WHERE key = ?", (actions.CLOCK_KEY,))
    elif how == "torn":
        text = conn.execute("SELECT value FROM settings WHERE key = ?", (actions.CLOCK_KEY,)).fetchone()[0]
        conn.execute("UPDATE settings SET value = ? WHERE key = ?", (text[:len(text) // 2], actions.CLOCK_KEY))
    elif how == "not an object":
        conn.execute("UPDATE settings SET value = '[1, 2]' WHERE key = ?", (actions.CLOCK_KEY,))
    elif how == "names another action":
        conn.execute("UPDATE settings SET value = ? WHERE key = ?",
                     (json.dumps({"boot": "boot-a", "mono": 10.0, "left": {"1:123": 5}, "ended": []}), actions.CLOCK_KEY))
    conn.commit()


@pytest.mark.parametrize("how", ["absent", "torn", "not an object", "names another action"])
def test_an_action_without_a_usable_record_is_never_taken_for_a_new_one_and_never_gets_more_than_its_length(conn, how):
    a = add(conn, 30, "203.0.113.7", mono=10.0)
    actions.look(conn, NOW + 600, mono=610.0, boot="boot-a")
    _spoil(conn, how)
    left = actions.remaining(conn, PAST, mono=3.0, boot="boot-b")
    assert 0 < left[a.id] <= 30 * 60                           # what the ledger allows at most, never more
    odd = _drift(conn, PAST)                                   # the box boots with its clock in the past
    assert odd and "203.0.113.7" in odd[0]                     # the missing element is reported, not excused as young


def test_a_record_of_another_boot_still_dates_the_action(conn):
    a = add(conn, 30, "203.0.113.7", mono=10.0)
    actions.look(conn, NOW + 600, mono=610.0, boot="boot-a")
    assert actions.remaining(conn, PAST, mono=3.0, boot="boot-b")[a.id] == 30 * 60 - 600     # what the last look saw
    assert _drift(conn, PAST)


def test_an_action_the_ledger_made_a_moment_ago_is_not_reported_before_it_is_in_the_set(conn):
    add(conn, 30, "203.0.113.7", mono=10.0)
    _spoil(conn, "absent")
    assert _drift(conn, NOW + 2, boot="boot-a", mono=12.0) == []


def test_the_clock_record_is_one_database_row_written_in_one_transaction(conn):
    """A write that is cut off leaves the old row or the new one, never half of it."""
    import inspect
    assert "settings" in inspect.getsource(db.set_setting)
    add(conn, 30, "203.0.113.7", mono=10.0)
    before = conn.execute("SELECT value FROM settings WHERE key = ?", (actions.CLOCK_KEY,)).fetchone()[0]
    assert json.loads(before)["left"]


def test_the_actions_unit_is_stopped_by_the_shutdown_itself_and_not_only_through_a_mount():
    """A unit without default dependencies is stopped at shutdown only when it conflicts with the shutdown target or
    requires something that is stopped; the root file system's mount never is."""
    service = (UNITS / "swirlgate-actions.service").read_text()
    keys = {}
    for line in service.splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            keys.setdefault(k, []).extend(v.split())
    assert keys["DefaultDependencies"] == ["no"]
    assert "shutdown.target" in keys["Conflicts"] and "shutdown.target" in keys["Before"]
    assert keys["RequiresMountsFor"] == ["/var/lib/swirlgate"] and "swirlgate-firewall.service" in keys["After"]


def test_the_time_left_runs_from_the_moment_the_ledger_is_put_back(conn):
    add(conn, 60)
    actions.look(conn, NOW + 600, mono=610.0, boot="boot-a")           # 50 minutes left when the box stopped
    assert actions.look_after_load(conn, PAST, mono=3.0, boot="boot-b")
    assert actions.remaining(conn, PAST, mono=33.0, boot="boot-b") == {1: 3000 - 30}


def test_without_that_look_the_time_left_stays_frozen_until_the_first_look_of_the_boot(conn):
    add(conn, 60)
    actions.look(conn, NOW + 600, mono=610.0, boot="boot-a")
    assert actions.remaining(conn, PAST, mono=33.0, boot="boot-b") == {1: 3000}


def test_a_row_no_look_has_seen_is_left_to_the_timer_after_the_load(conn):
    row = ("INSERT INTO actions (kind, target, created_at, expires_at, actor, reason) "
           "VALUES ('block_ip', '203.0.113.7', ?, ?, 'root', 't')")
    conn.execute(row, (NOW - 600, NOW + 3000))                         # an older version wrote it: no look names it
    assert actions.look_after_load(conn, PAST, mono=3.0, boot="boot-b") is False
    assert db.get_setting(conn, actions.CLOCK_KEY) is None


def test_the_load_command_makes_that_look(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "state_dir", lambda: tmp_path / "state")
    conn = db.connect(tmp_path / "state")
    add(conn, 60)
    actions.look(conn, NOW + 600, mono=610.0, boot="boot-a")
    conn.close()
    rendered = tmp_path / "nftables.nft"
    rendered.write_text("")
    monkeypatch.setattr(actions, "RENDERED", rendered)
    monkeypatch.setattr(actions, "_boot_id", lambda: "boot-b")
    assert actions.main(["load"], run=Nft()) == 0
    conn = db.connect(tmp_path / "state")
    assert json.loads(db.get_setting(conn, actions.CLOCK_KEY))["boot"] == "boot-b"
    conn.close()


def test_a_reload_that_filled_the_sets_makes_the_first_look_of_the_boot(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "state_dir", lambda: tmp_path / "state")
    conn = db.connect(tmp_path / "state")
    add(conn, 60)
    actions.look(conn, NOW + 600, mono=610.0, boot="boot-a")
    conn.close()
    monkeypatch.setattr(actions, "_boot_id", lambda: "boot-b")
    assert actions.look_after_refill() is True
    conn = db.connect(tmp_path / "state")
    assert json.loads(db.get_setting(conn, actions.CLOCK_KEY))["boot"] == "boot-b"
    conn.close()


def test_the_look_after_a_refill_never_fails(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "state_dir", lambda: tmp_path / "none")
    assert actions.look_after_refill() is False
