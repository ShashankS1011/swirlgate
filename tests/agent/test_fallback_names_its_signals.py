"""The fallback rule's messages and records name the signals that made it act, never a spread that did not happen.
Addresses are invented."""
import pytest
from pipeline_fakes import MS, Chan

from swirlagent import defense, incident_report
from swirlagent.incidents import Book
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Signal

NOW = 1_795_000_000.0
HOST = "192.168.10.51"
MAC = "02:00:5e:00:53:51"


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))


SEVERE = Signal("ids.severe", HOST, 5, {"sids": [2019232], "count": 3})
SPREAD = Signal("ids.spread", HOST, 5, {"inside_targets": 10, "targets": ["192.168.10.70"]})
SCAN = Signal("zeek.scan", HOST, 5, {"responders": 12, "ports": 12, "max_responder_ports": 1, "conns": 40, "failed": 38,
                                     "failed_pct": 95, "window_s": 600, "targets": ["192.168.10.70"]})

# signals -> (the rule's name, the words after "A severe alert", the codes in brackets, a word that must not appear)
CASES = {
    "spread": ([SEVERE, SPREAD], "ids.severe+ids.spread", " and a spreading pattern came from it (ids.severe, ids.spread)", "scan"),
    "scan": ([SEVERE, SCAN], "ids.severe+zeek.scan", " and a scan came from it (ids.severe, zeek.scan)", "spread"),
    "both": ([SEVERE, SPREAD, SCAN], "ids.severe+ids.spread+zeek.scan",
             ", a spreading pattern and a scan came from it (ids.severe, ids.spread, zeek.scan)", None),
}


def run(sigs, setting):
    book = Book()
    [inc] = book.add(list(sigs), NOW)
    ch = Chan({"leases": {"leases": [{"mac": MAC, "ip": HOST, "hostname": "x"}], "untrusted": ["leases[].hostname"]},
               "actions": {"live": []}, "isolate_device": {"id": 11}})
    Pipeline(MS(None, True, setting), book=book, save=False)._one(ch, inc, "management", NOW)
    [n] = [n for n in ch.told("notify") if n["severity"] == "urgent"]
    return inc, ch, n


@pytest.mark.parametrize("case", CASES)
def test_the_acting_rule_names_its_signals_in_title_body_and_reasons(case):
    sigs, name, words, absent = CASES[case]
    inc, ch, n = run(sigs, "act")
    assert f"the rule {name} acted on {HOST}" in n["title"]
    assert f"Rule {name} for {HOST}: " in n["text"]
    assert f"A severe alert{words}" in n["text"]
    if absent:
        assert absent not in (n["title"] + n["text"]).replace("scanning", "")
    assert ch.told("isolate_device")[0]["reason"] == f"{inc.id}: no model verdict; rule {name}"
    assert any(r["reason"].endswith(f"rule {name}") for r in ch.told("mode_set"))
    report = incident_report.plain(inc, NOW)["done"]
    assert any(f"by the rule {name} " in line for line in report)


@pytest.mark.parametrize("case", CASES)
def test_the_notify_only_rule_names_the_same_signals(case):
    sigs, name, words, absent = CASES[case]
    inc, ch, n = run(sigs, "notify")
    assert f"rule {name}, no model verdict" in n["title"]
    assert f"Rule {name} for {HOST}: a person should isolate" in n["text"]
    assert f"A severe alert{words}" in n["text"]
    if absent:
        assert absent not in (n["title"] + n["text"])


@pytest.mark.parametrize("case", CASES)
def test_the_reason_helper_follows_the_incident(case):
    sigs, name, _, _ = CASES[case]
    book = Book()
    [inc] = book.add(list(sigs), NOW)
    assert defense.rule_name(inc) == name
    assert defense.fallback_reason(inc) == f"no model verdict; rule {name}"
    assert defense.fallback_reason(inc, "real, warn, no action") == f"rule {name}; the verdict took no action"
