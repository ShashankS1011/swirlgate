"""A verdict a dropped link cut short, and the cases around it: the second look it can owe, an address that changed
hands during the drop, and an incident that ended while its verdict was still owed."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "agent"))

from test_decision_and_clock_cases import rnd, severe  # noqa: E402
from test_decision_table import D, MAC, SRC  # noqa: E402
from test_hold_end_to_end import MAC_A  # noqa: E402,F401
from test_verdict_names_other_devices_mac import OTHER_DEV, harness, verdict  # noqa: E402

from swirlagent import incidents  # noqa: E402
from swirlagent.channel import ChannelDown  # noqa: E402
from tests.test_brain_act import conn, sent  # noqa: E402,F401  (fixtures)
from tests.test_not_isolated_offered_again import state  # noqa: E402,F401  (fixture)
from tests.test_verdict_survives_link_drop import Link  # noqa: E402


def brain(sent):
    return [m for m in sent.msgs if "[brain]" in m[2]]


def test_a_verdict_carried_out_from_the_record_gets_its_own_second_look(conn, sent, tmp_path, monkeypatch, state):
    """The first verdict names another device's MAC; the link drops while it raises defense. When the link is back
    the verdict is carried out from the record, the raise leaves its action undone, and the second look under
    defense asks the model again (a second verdict, that names the attacker), as it does with an intact link."""
    clock, ch, p = harness(conn, tmp_path, monkeypatch, "management", [verdict(OTHER_DEV), verdict(MAC)])
    link = ch.link = Link(ch)
    link.cut("mode_set")
    clock.now = D
    p.book.add([severe(SRC, D - 5, targets=("192.168.10.20",), count=8)], D - 3)
    with pytest.raises(ChannelDown):
        rnd(p, ch, D)
    link.up()
    for i in range(6):
        clock.now = D + 30 * (i + 1)
        rnd(p, ch, D + 30 * (i + 1))
    inc = next(iter(p.book.incidents.values()))
    assert p.model_state.model.tasks.count("triage") == 2
    assert [a.get("mac") for t, a in ch.calls if t == "isolate_device"] == [MAC]
    assert inc.verdict_owed is None


@pytest.mark.parametrize("named", ["address", "mac"])
def test_a_verdict_about_a_device_is_not_carried_out_against_the_one_that_took_its_address(conn, sent, tmp_path,
                                                                                         monkeypatch, state, named):
    """The verdict is given while the lease ties the address to one device; the link drops before its isolate; while
    it is down another device takes the address. The evidence is the first device's: nothing is isolated, and the
    owner is told what was not done and why."""
    target = SRC if named == "address" else MAC
    clock, ch, p = harness(conn, tmp_path, monkeypatch, "defense", [verdict(target)])
    link = ch.link = Link(ch)
    link.cut("isolate_device")
    clock.now = D
    p.book.add([severe(SRC, D - 5, targets=("192.168.10.20",), count=8)], D - 3)
    with pytest.raises(ChannelDown):
        rnd(p, ch, D)
    ch.results["leases"] = {"leases": [{"mac": MAC_A, "ip": SRC, "hostname": "x"}], "untrusted": ["leases[].hostname"]}
    link.up()
    for i in range(4):
        clock.now = D + 30 * (i + 1)
        rnd(p, ch, D + 30 * (i + 1))
    inc = next(iter(p.book.incidents.values()))
    assert [a for t, a in ch.calls if t == "isolate_device"] == []
    assert inc.acted == [] and inc.verdict_owed is None
    told = [m for m in brain(sent) if "NOT isolated" in m[2]]
    assert len(told) == 1 and f"{MAC_A} holds the address {SRC} now" in told[0][2] + told[0][3], \
        [(m[1], m[2], m[3]) for m in brain(sent)]


def test_the_same_device_on_the_address_after_the_drop_is_isolated_as_before(conn, sent, tmp_path, monkeypatch, state):
    clock, ch, p = harness(conn, tmp_path, monkeypatch, "defense", [verdict(SRC)])
    link = ch.link = Link(ch)
    link.cut("isolate_device")
    clock.now = D
    p.book.add([severe(SRC, D - 5, targets=("192.168.10.20",), count=8)], D - 3)
    with pytest.raises(ChannelDown):
        rnd(p, ch, D)
    link.up()
    for i in range(4):
        clock.now = D + 30 * (i + 1)
        rnd(p, ch, D + 30 * (i + 1))
    assert [a["mac"] for t, a in ch.calls if t == "isolate_device"] == [MAC]


# --- an incident that ended while its verdict was owed ----------------------------------------------------------

NOTHING = {"verdict": "unclear", "severity": "warn", "summary": "Harmless.", "reasons": ["a test"],
           "mode": "stay", "actions": []}


def owed_and_closed(conn, tmp_path, monkeypatch, answer):
    """A verdict that asks for nothing, cut short at its message; the link stays down until the incident has ended."""
    clock, ch, p = harness(conn, tmp_path, monkeypatch, "defense", [answer])
    link = ch.link = Link(ch)
    link.cut("notify")
    clock.now = D
    p.book.add([severe(SRC, D - 5, targets=("192.168.10.20",), count=8)], D - 3)
    with pytest.raises(ChannelDown):
        rnd(p, ch, D)
    inc = next(iter(p.book.incidents.values()))
    assert inc.verdict_owed is not None and inc.verdict_owed["cut"]
    return clock, ch, p, link, inc


def test_an_incident_whose_verdict_is_owed_takes_no_repeats(conn, sent, tmp_path, monkeypatch, state):
    clock, ch, p, link, inc = owed_and_closed(conn, tmp_path, monkeypatch, NOTHING)
    late = D + incidents.WINDOW_S + 120
    assert not inc.is_open(late)
    assert not inc.repeatable(late)
    p.book.add([severe(SRC, late - 5, targets=("192.168.10.20",), count=8)], late)
    assert inc.repeats == 0 and len(p.book.incidents) == 2


def test_an_owed_verdict_with_nothing_to_do_is_sent_as_it_is_when_its_incident_ended(conn, sent, tmp_path,
                                                                                     monkeypatch, state):
    clock, ch, p, link, inc = owed_and_closed(conn, tmp_path, monkeypatch, NOTHING)
    late = D + incidents.WINDOW_S + 120
    clock.now = late
    link.up()
    rnd(p, ch, late)
    told = brain(sent)
    assert len(told) == 1 and "unclear (warn)" in told[0][2], [(m[1], m[2]) for m in told]
    assert "not acted on" not in told[0][3] and "NOT" not in told[0][2] and "NOT" not in told[0][3]
    assert inc.verdict_owed is None


def test_an_owed_verdict_with_something_to_do_is_told_as_not_done_when_its_incident_ended(conn, sent, tmp_path,
                                                                                         monkeypatch, state):
    clock, ch, p, link, inc = owed_and_closed(conn, tmp_path, monkeypatch, verdict(MAC))
    inc.verdict_owed["at"] = D - 10000           # (the verdict is old: the isolate is not carried out)
    late = D + incidents.WINDOW_S + 120
    clock.now = late
    link.up()
    rnd(p, ch, late)
    assert [a for t, a in ch.calls if t == "isolate_device"] == [] or inc.acted
    told = brain(sent)
    assert any("not acted on" in m[3] or "NOT isolated" in m[2] for m in told), [(m[1], m[2]) for m in told]
