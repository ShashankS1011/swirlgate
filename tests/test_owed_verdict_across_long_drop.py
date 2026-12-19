"""A verdict owed across a link that stays down: what happens when the link returns depends on how long it was down
and never on what the pipeline tried while it was down."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "agent"))

from test_decision_and_clock_cases import rnd, severe  # noqa: E402
from test_decision_table import D, SRC  # noqa: E402
from test_verdict_names_other_devices_mac import harness, verdict  # noqa: E402

from swirlagent.channel import ChannelDown  # noqa: E402
from tests.test_brain_act import conn, sent  # noqa: E402,F401  (fixtures)
from tests.test_not_isolated_offered_again import state  # noqa: E402,F401  (fixture)
from tests.test_verdict_survives_link_drop import Link  # noqa: E402


class DropsAfter(Link):
    """The link goes down right after the firewall's answer to `tool` was received: the call itself went through, and
    nothing after it does (its tool list included)."""

    def __init__(self, ch, tool):
        super().__init__(ch)
        self.tool = tool
        real_tools = ch.tools

        def tools():
            if self.down:
                raise ChannelDown("gone")
            return real_tools()
        ch.tools = tools

    def call(self, tool, args=None):
        out = super().call(tool, args)
        if tool == self.tool and not self.down:
            self.down = True
        return out


CUTS = ["before", "lost_answer", "answered"]


def notes(ch):
    return [a for t, a in ch.calls if t == "notify" and a.get("severity") in ("urgent", "warn")]


def run(conn, tmp_path, monkeypatch, cut, down_s, rounds_down):
    """Management mode; the model's verdict (real, urgent, defense, isolate the incident's address) raises defense;
    the link goes down at that raise and no lease or neighbour row can be read; it stays down `down_s` seconds
    over `rounds_down` rounds (the daemon keeps polling), then returns for six rounds."""
    clock, ch, p = harness(conn, tmp_path, monkeypatch, "management", [verdict(SRC), verdict(SRC)])
    if cut == "answered":
        link = ch.link = DropsAfter(ch, "mode_set")
    else:
        link = ch.link = Link(ch)
        link.cut("mode_set", 1, cut == "lost_answer")
    clock.now = D
    p.book.add([severe(SRC, D - 5, targets=("192.168.10.20",), count=8)], D - 3)
    for at in [D] + [D + down_s * (i + 1) / rounds_down for i in range(rounds_down)]:
        clock.now = at
        try:
            rnd(p, ch, at)
        except ChannelDown:
            pass
    link.up()
    for i in range(6):
        at = D + down_s + 30 * (i + 1)
        clock.now = at
        rnd(p, ch, at)
    return ch, p, next(iter(p.book.incidents.values()))


@pytest.mark.parametrize("rounds_down", [1, 6])
@pytest.mark.parametrize("cut", CUTS)
def test_a_verdict_owed_across_a_drop_longer_than_the_lapse_time_is_told_not_done_and_not_asked_again(
        conn, sent, tmp_path, monkeypatch, state, cut, rounds_down):
    ch, p, inc = run(conn, tmp_path, monkeypatch, cut, 17 * 60, rounds_down)
    assert [a for t, a in ch.calls if t in ("isolate_device", "block_ip")] == []
    assert p.model_state.model.tasks.count("triage") == 1
    told = notes(ch)
    assert len(told) == 1 and told[0]["severity"] == "urgent" and "NOT isolated" in told[0]["title"], \
        [(n["severity"], n["title"]) for n in told]
    assert "not acted on after it returned" in told[0]["text"]
    assert inc.verdict_owed is None


@pytest.mark.parametrize("rounds_down", [1, 6])
@pytest.mark.parametrize("cut", CUTS)
def test_a_verdict_owed_across_a_short_drop_is_carried_out_once_without_asking_again(
        conn, sent, tmp_path, monkeypatch, state, cut, rounds_down):
    ch, p, inc = run(conn, tmp_path, monkeypatch, cut, 5 * 60, rounds_down)
    assert len([a for t, a in ch.calls if t == "isolate_device"]) == 1
    assert p.model_state.model.tasks.count("triage") == 1
    told = notes(ch)
    assert len(told) == 1 and "Done: isolate_device" in told[0]["text"], [(n["severity"], n["title"]) for n in told]
    assert inc.verdict_owed is None


@pytest.mark.parametrize("cut", ["lost_answer", "answered"])
def test_a_mode_a_person_set_while_the_link_was_down_stands_and_nothing_is_asked_again(
        conn, sent, tmp_path, monkeypatch, state, cut):
    clock, ch, p = harness(conn, tmp_path, monkeypatch, "management", [verdict(SRC), verdict(SRC)])
    if cut == "answered":
        link = ch.link = DropsAfter(ch, "mode_set")
    else:
        link = ch.link = Link(ch)
        link.cut("mode_set", 1, cut == "lost_answer")
    clock.now = D
    p.book.add([severe(SRC, D - 5, targets=("192.168.10.20",), count=8)], D - 3)
    try:
        rnd(p, ch, D)
    except ChannelDown:
        pass
    clock.now = D + 20
    ch.set_by("management", "admin", D + 20)
    link.up()
    for i in range(6):
        at = D + 60 + 30 * i
        clock.now = at
        rnd(p, ch, at)
    assert [a for t, a in ch.calls if t in ("isolate_device", "block_ip")] == []
    assert p.model_state.model.tasks.count("triage") == 1
    told = notes(ch)
    assert len(told) == 1 and told[0]["severity"] == "warn" and "decision stands" in told[0]["text"], \
        [(n["severity"], n["text"][:200]) for n in told]
