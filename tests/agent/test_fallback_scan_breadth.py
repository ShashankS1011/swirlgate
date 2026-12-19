"""The fallback rule counts a scan over the thresholds as breadth, beside a severe alert. Addresses are invented."""
import pytest
from pipeline_fakes import MS

from swirlagent import defense, incidents
from swirlagent.incidents import Book
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Signal

NOW = 1_795_000_000.0
ATTACKER = "192.168.10.51"
MAC = "02:00:5e:00:53:51"


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))


def severe(host, **extra):
    return Signal("ids.severe", host, 5, {"sids": [2019232], "count": 3, **extra})


def scan(host=ATTACKER, **extra):
    return Signal("zeek.scan", host, 5, {"responders": 12, "ports": 12, "max_responder_ports": 1, "conns": 40, "failed": 38,
                                         "failed_pct": 95, "window_s": 600, "targets": ["192.168.10.70"], **extra})


def spread(host=ATTACKER):
    return Signal("ids.spread", host, 5, {"inside_targets": 10, "targets": ["192.168.10.70"]})


def inc_of(*sigs):
    book = Book()
    [i] = book.add(list(sigs), NOW)
    return i


def test_a_severe_alert_and_a_scan_are_enough_for_the_rule():
    assert defense.fallback_applies(inc_of(severe(ATTACKER), scan()))
    assert defense.breadth_of(inc_of(severe(ATTACKER), scan())) == "zeek.scan"


def test_the_old_pair_is_enough_as_before_and_names_the_spread():
    i = inc_of(severe(ATTACKER), spread(), scan())
    assert defense.fallback_applies(i) and defense.breadth_of(i) == "ids.spread"


@pytest.mark.parametrize("sigs", [[scan()], [severe(ATTACKER)], [spread()], [spread(), scan()],
                                  [Signal("ids.many", ATTACKER, 3, {"sids": [1], "distinct_sids": 5}), scan()]],
                         ids=["scan alone", "severe alone", "spread alone", "spread and scan", "many and scan"])
def test_a_scan_alone_or_a_severe_alert_alone_does_not_make_the_rule_act(sigs):
    assert not defense.fallback_applies(inc_of(*sigs))


def test_the_breadth_of_another_host_is_not_this_hosts():
    book = Book()
    book.add([severe(ATTACKER)], NOW)
    inc = next(iter(book.incidents.values()))
    inc.codes["zeek.scan"] = 5
    inc.signals = [severe(ATTACKER), scan("192.168.10.99")]
    assert not defense.fallback_applies(inc)


def test_after_a_restart_the_codes_are_the_incidents_own():
    i = inc_of(severe(ATTACKER), scan())
    i.signals = []
    assert defense.fallback_applies(i)
    j = inc_of(scan())
    j.signals = []
    assert not defense.fallback_applies(j)


def test_a_box_and_the_noise_incident_never_get_the_rule():
    for host in ("box", incidents.NOISE_HOST):
        assert not defense.fallback_applies(inc_of(severe(host), scan(host)))


def test_the_rule_isolates_for_a_severe_alert_and_a_scan_and_says_what_it_saw():
    """No model verdict: the same steps as for the old pair, the notice naming the scan, not a spreading pattern."""
    from pipeline_fakes import Chan as C
    book = Book()
    [i] = book.add([severe(ATTACKER), scan()], NOW)
    ch = C({"leases": {"leases": [{"mac": MAC, "ip": ATTACKER, "hostname": "x"}], "untrusted": ["leases[].hostname"]},
            "actions": {"live": []}, "isolate_device": {"id": 11}})
    out = Pipeline(MS(None, True, "notify"), book=book, save=False)._one(ch, i, "management", NOW)
    [n] = [n for n in ch.told("notify") if n["severity"] == "urgent"]
    assert "(ids.severe, zeek.scan)" in n["text"] and "a scan came from it" in n["text"] and "spreading pattern" not in n["text"]
    assert i.fallback and out != "defense"
    ch2 = C({"leases": {"leases": [{"mac": MAC, "ip": ATTACKER, "hostname": "x"}], "untrusted": ["leases[].hostname"]},
             "actions": {"live": []}, "isolate_device": {"id": 11}})
    book2 = Book()
    [j] = book2.add([severe(ATTACKER), scan()], NOW)
    assert Pipeline(MS(None, True, "act"), book=book2, save=False)._one(ch2, j, "management", NOW) == "defense"
    assert ch2.told("isolate_device") == [{"mac": MAC, "minutes": 30, "reason": f"{j.id}: no model verdict; rule ids.severe+zeek.scan"}]


def test_a_scan_that_joins_later_makes_the_incident_due_again_for_the_rule():
    """`rule_seen["fallback"]` is read from `fallback_applies`: it flips when the scan joins."""
    p = Pipeline(MS(None, True, "act"), book=Book(), save=False)
    [i] = p.book.add([severe(ATTACKER)], NOW)
    assert p._rule_view(i)["fallback"] is False
    p.book.add([scan()], NOW + 30)
    assert p._rule_view(i)["fallback"] is True
