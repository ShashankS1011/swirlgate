"""An isolation the firewall itself refuses because the target is on the owner's protected list (or is a declared
tester) is headlined like every other isolation that was not done, and says that the list is working: it never
asks a person to isolate a device the owner protected. When the evidence points at the protected device itself it says
that too: looking at it is the owner's, because the brain will not touch it. A declared tester's traffic is expected,
so its words stay calm. Addresses and MACs are invented."""
from __future__ import annotations

import pytest
from pipeline_fakes import Scripted
from test_decision_table import D, DST, ISOLATE, MAC, NOW, SRC
from test_decision_and_clock_cases import owner_ms, rnd, severe
from test_firewall_spared_refusal import Box

from swirlagent import incidents, log, reports
from swirlagent.channel import ToolRefused
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Signal


@pytest.fixture(autouse=True)
def quiet(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    monkeypatch.setattr(log, "event", lambda name, **k: None)
    reports.reset()
    yield
    reports.reset()


def refused(mode, kind, model=ISOLATE):
    """The brain has not read the lists yet (the owner it knows names neither); the firewall refuses the isolate."""
    ch = Box(mode, "brain:test", NOW - 5000)
    setattr(ch, "testers" if kind == "tester" else "protected", (MAC,))
    p = Pipeline(owner_ms(Scripted(model) if model else None, protected=(DST,)), book=incidents.Book(), save=False)
    sigs = [severe(SRC, D - 5, targets=("192.168.10.20",), count=8)]
    if not model:                                   # the rule acts on severe alerts that spread
        sigs.append(Signal("ids.spread", SRC, 5, {"inside_targets": 12}, at=D - 4))
    p.book.add(sigs, D - 3)
    for k in range(3):
        rnd(p, ch, D + 30 * k)
    return [a for t, a in ch.calls if t == "notify"]


@pytest.mark.parametrize("model", [ISOLATE, None], ids=["verdict", "rule"])
@pytest.mark.parametrize("mode", ["management", "defense"])
def test_a_protected_refusal_is_headlined_not_isolated_and_says_the_list_works(mode, model):
    notes = refused(mode, "protected", model)
    first = notes[0]
    assert first["text"].startswith(f"NOT isolated {MAC}"), first["text"][:200]
    assert "protected list ([actions] protected)" in first["text"] and "refused it on purpose" in first["text"]
    assert "the list is working as set" in first["text"]
    assert "the evidence points at this protected device itself, and looking at it is up to you" in first["text"]
    assert "the brain will not touch it" in first["text"] and "nothing is asked of you" not in first["text"]
    assert first["title"].split(": ", 1)[1].startswith("NOT isolated"), first["title"]
    for n in notes:
        assert "a person should isolate" not in n["text"] + n["title"]
        assert "Suggested, not done: isolate_device" not in n["text"]


@pytest.mark.parametrize("mode", ["management", "defense"])
def test_a_tester_refusal_is_headlined_the_same_way(mode):
    notes = refused(mode, "tester")
    for n in notes:
        if "NOT isolated" in n["text"]:
            assert "declared tester ([actions] testers)" in n["text"] and "a person should isolate" not in n["text"]
            assert "not a fault; nothing is done against it and nothing is asked of you" in n["text"]
            assert "points at this protected device" not in n["text"]


def test_a_protection_that_is_only_on_trial_says_so_and_still_points_at_the_device():
    from test_firewall_spared_refusal import Box

    class OnTrial(Box):
        def call(self, tool, args=None):
            if tool == "isolate_device":
                self.calls.append((tool, args))
                raise ToolRefused("that target is protected: the firewall never lets the brain block or isolate it, "
                                  "and nothing was started (the protection is in a change that is still on trial)")
            return super().call(tool, args)
    ch = OnTrial("defense", "brain:test", NOW - 5000)
    p = Pipeline(owner_ms(Scripted(ISOLATE), protected=(DST,)), book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=("192.168.10.20",), count=8)], D - 3)
    for k in range(3):
        rnd(p, ch, D + 30 * k)
    first = [a for t, a in ch.calls if t == "notify"][0]["text"]
    assert first.startswith(f"NOT isolated {MAC}")
    assert "in a change that is applied but not confirmed yet" in first
    assert "the evidence points at this protected device itself, and looking at it is up to you" in first
    assert "the protection ends if that change is rolled back" in first and "nothing is asked of you" not in first


def known(mode, model=ISOLATE):
    """The agent already holds the owner's list (the protected device's MAC): its own check spares the device before
    the firewall is asked."""
    ch = Box(mode, "brain:test", NOW - 5000)
    p = Pipeline(owner_ms(Scripted(model), protected=(MAC,)), book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=("192.168.10.20",), count=8)], D - 3)
    for k in range(3):
        rnd(p, ch, D + 30 * k)
    return ch, [a for t, a in ch.calls if t == "notify"]


@pytest.mark.parametrize("mode", ["management", "defense"])
def test_a_protected_device_the_agent_already_knows_is_headlined_like_a_refusal(mode):
    ch, notes = known(mode)
    assert not [1 for t, a in ch.calls if t == "isolate_device"]
    first = notes[0]
    assert first["text"].startswith("NOT isolated "), first["text"][:200]
    assert "protected list ([actions] protected)" in first["text"]
    assert "the evidence points at this protected device itself, and looking at it is up to you" in first["text"]
    assert "the brain will not touch it" in first["text"]
    assert first["title"].split(": ", 1)[1].startswith("NOT isolated"), first["title"]
    for n in notes:
        assert "Suggested, not done: isolate_device" not in n["text"]
        assert "a person should isolate" not in n["text"] + n["title"]
        assert "the mode is management" not in n["text"]
        assert n["severity"] != "urgent"


@pytest.mark.parametrize("mode", ["management", "defense"])
def test_a_protected_source_the_firewall_marked_is_headlined_the_same_way(mode):
    """The firewall's mark spares the device before any isolate is asked and the agent's list lacks it."""
    ch = Box(mode, "brain:test", NOW - 5000)
    p = Pipeline(owner_ms(Scripted(ISOLATE), protected=(DST,)), book=incidents.Book(), save=False)
    sig = severe(SRC, D - 5, targets=("192.168.10.20",), count=8)
    sig.facts["protected_source"] = True
    p.book.add([sig], D - 3)
    for k in range(3):
        rnd(p, ch, D + 30 * k)
    notes = [a for t, a in ch.calls if t == "notify"]
    assert notes and notes[0]["text"].startswith("NOT isolated "), notes[0]["text"][:300]
    assert "the evidence points at this protected device itself, and looking at it is up to you" in notes[0]["text"]
    for n in notes:
        assert "Suggested, not done: isolate_device" not in n["text"] and "the mode is management" not in n["text"]
        assert n["severity"] != "urgent"
