"""An incident's id carries the date on the brain box's own clock; ids already stored keep theirs and stay readable."""
import calendar
import json
import time

import pytest

from swirlagent import incidents
from swirlagent.signals import Signal


@pytest.fixture
def zone(monkeypatch):
    def use(name):
        monkeypatch.setenv("TZ", name)
        time.tzset()
    yield use
    monkeypatch.undo()
    time.tzset()


def sig(host="192.0.2.10"):
    return Signal("ids.severe", host, 5, {"count": 2})


def open_one(book, host, now):
    """Open an incident for `host` and return it (`add` answers every incident that wants a triage, the older ones too)."""
    book.add([sig(host)], now)
    return next(i for i in book.incidents.values() if i.host == host)


# 23:29 UTC on the 4th is 02:29 on the 5th three hours east of UTC
LATE = calendar.timegm((2031, 3, 4, 23, 29, 0))


def test_an_incident_opened_after_local_midnight_takes_the_local_date(zone):
    zone("Etc/GMT-3")                       # three hours east of UTC
    [inc] = incidents.Book().add([sig()], LATE)
    assert inc.id == "20310305-001"


def test_a_zone_west_of_utc_takes_the_earlier_date(zone):
    zone("Etc/GMT+5")
    [inc] = incidents.Book().add([sig()], calendar.timegm((2031, 3, 5, 1, 0, 0)))
    assert inc.id == "20310304-001"


def test_utc_boxes_keep_the_utc_date(zone):
    zone("UTC")
    [inc] = incidents.Book().add([sig()], LATE)
    assert inc.id == "20310304-001"


def test_counters_run_per_date_and_never_hand_a_stored_id_out_again(zone):
    zone("Etc/GMT-3")
    book = incidents.Book()
    # an incident written before the upgrade, dated by UTC, is in the book with its own counter
    [old] = book.add([sig("192.0.2.10")], LATE - 86400 * 2)
    old.id = "20310305-017"
    book.incidents = {old.id: old}
    new = open_one(book, "192.0.2.11", LATE)
    assert new.id == "20310305-018"


def test_a_book_saved_by_an_older_agent_loads_and_keeps_its_ids(zone, tmp_path):
    zone("Etc/GMT-3")
    path = tmp_path / "incidents.json"
    book = incidents.Book()
    [inc] = book.add([sig()], LATE)
    book.save(path)
    data = json.loads(path.read_text())
    assert data["seq"] == {"20310305": 1}
    old_id = "20310304-118"
    data["incidents"][0]["id"] = old_id
    data["seq"] = {"20310304": 118}
    path.write_text(json.dumps(data))
    loaded = incidents.Book.load(path)
    assert list(loaded.incidents) == [old_id]
    new = open_one(loaded, "192.0.2.11", LATE)
    assert new.id == "20310305-001"         # a new date label starts at 1; the stored id is not renumbered
    assert old_id in loaded.incidents


def test_the_counter_of_a_label_does_not_go_down_when_the_date_moves_back(zone):
    zone("Etc/GMT-3")
    book = incidents.Book()
    open_one(book, "192.0.2.10", LATE)
    open_one(book, "192.0.2.11", LATE)
    zone("UTC")                             # the box's zone changed: the label of the same instant is the day before
    a = open_one(book, "192.0.2.12", LATE)
    zone("Etc/GMT-3")
    b = open_one(book, "192.0.2.13", LATE)
    assert a.id == "20310304-001" and b.id == "20310305-003"


def test_the_firewall_accepts_the_date_of_a_zone_ahead_of_utc():
    """The firewall notes a brain's incident counter only for dates it can tell are the brain's own: today, yesterday
    and, for a brain east of UTC late in the evening, tomorrow (UTC)."""
    from swirlgate import brain_reports
    assert brain_reports._days(LATE) == ["20310304", "20310303", "20310305"]
