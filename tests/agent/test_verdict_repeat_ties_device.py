"""One "NOT isolated" urgent per device: when the earlier one named the incident's address and the verdict names the
same device by its MAC, the host's lease row decides whether they are one device. Addresses and MACs are invented
(those of test_decision_table.py)."""
from __future__ import annotations

import pytest
from pipeline_fakes import Chan
from test_decision_table import MAC, NOW, OTHER_MAC, SRC

from swirlagent import defense, incidents, verdicts
from swirlagent.signals import Signal

GATED = "the mode is monitoring, not defense"
ROW = {"mac": MAC, "ip": SRC, "hostname": "a"}
VERDICT = {"verdict": "real", "severity": "urgent", "summary": "It attacks.", "reasons": ["severe alerts"],
           "mode": "stay", "actions": [{"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "x"}]}


@pytest.fixture(autouse=True)
def quiet_state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    from swirlagent import reports
    reports.reset()
    yield
    reports.reset()


def incident(told_name=SRC):
    """An incident whose earlier urgent named `told_name` (the address), at its present evidence."""
    [inc] = incidents.Book().add([Signal("ids.spread", SRC, 5, {"inside_targets": 12, "targets": ["192.168.10.131"]},
                                         at=NOW - 30)], NOW - 30)
    defense.not_isolated_told(inc, [{"kind": "isolate_device", "target": told_name, "why": GATED}])
    return inc


def entry(target=MAC):
    return {"kind": "isolate_device", "target": target, "minutes": 30, "why": GATED}


def chan(rows):
    return Chan({"leases": {"leases": rows}}, listed={"leases", "notify", "mode_get", "report"})


def sent(ch):
    return [a for t, a in ch.calls if t == "notify" and a["severity"] == "urgent"]


def test_the_lease_row_ties_the_mac_to_the_address():
    inc = incident()
    ch = chan([ROW])
    assert defense.tie_to_host(ch, inc, [entry()]) == MAC
    assert defense.not_isolated_repeat(inc, [entry()], MAC)
    assert ch.names().count("leases") == 1                  # one read


@pytest.mark.parametrize("rows", [[], [{**ROW, "mac": OTHER_MAC}], [{**ROW, "ip": "192.168.10.150"}]],
                         ids=["no row", "another MAC", "another address"])
def test_a_row_that_does_not_confirm_leaves_two_devices(rows):
    inc = incident()
    assert defense.tie_to_host(chan(rows), inc, [entry()]) is None
    assert not defense.not_isolated_repeat(inc, [entry()], None)


def test_leases_not_granted_is_no_tie_and_no_read():
    ch = Chan({"leases": {"leases": [ROW]}}, listed={"notify"})
    assert defense.tie_to_host(ch, incident(), [entry()]) is None
    assert ch.names() == []


def test_no_read_when_nothing_is_told_or_the_evidence_is_newer():
    inc = incident()
    ch = chan([ROW])
    inc.evidence_at += 60
    assert defense.tie_to_host(ch, inc, [entry()]) is None
    fresh = incidents.Incident("20990101-001", SRC, NOW - 100, NOW - 10)
    assert defense.tie_to_host(ch, fresh, [entry()]) is None
    assert ch.names() == []


def test_no_read_when_the_names_already_agree():
    inc = incident(told_name=MAC)
    ch = chan([ROW])
    assert defense.tie_to_host(ch, inc, [entry()]) is None and ch.names() == []


def test_another_devices_mac_is_never_the_hosts():
    inc = incident()
    ch = chan([ROW])
    assert defense.tie_to_host(ch, inc, [entry(OTHER_MAC)]) is None


def test_the_verdict_with_a_confirmed_tie_sends_no_second_urgent():
    inc = incident()
    ch = chan([ROW])
    verdicts.with_verdict(ch, inc, VERDICT, "monitoring", undone=[entry()])
    assert sent(ch) == []


def test_the_verdict_without_a_confirmed_tie_still_sends_its_urgent():
    inc = incident()
    ch = chan([{**ROW, "mac": OTHER_MAC}])
    verdicts.with_verdict(ch, inc, VERDICT, "monitoring", undone=[entry()])
    assert len(sent(ch)) == 1



def tie_chan(neigh):
    ch = Chan({"leases": {"leases": [ROW]},
               "neighbours": {"neighbours": [{"address": SRC, "mac": m} for m in neigh]}},
              listed={"leases", "notify", "mode_get", "report"})
    ch.listed.append({"name": "neighbours", "description": "n", "schema": {"type": "object"}})
    return ch


def test_a_second_device_on_the_address_beside_the_lease_leaves_two_devices():
    """The message about the address and the one naming the lease's MAC are one device only while nothing else
    answers for the address: the tie is the one the rules act on."""
    assert defense.tie_to_host(tie_chan((MAC,)), incident(), [entry()]) == MAC
    assert defense.tie_to_host(tie_chan((MAC, OTHER_MAC)), incident(), [entry()]) is None
