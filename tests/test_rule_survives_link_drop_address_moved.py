"""A fixed rule (the fallback rule, the protected-host rule) that a dropped link cut before its isolation is resumed
when the link is back, and the evidence is the first device's: when another device holds the address by then,
nothing is isolated and the owner is told what was not done and why, as for a model's verdict."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "agent"))

from test_decision_and_clock_cases import rnd, severe  # noqa: E402
from test_decision_table import D, MAC, SRC  # noqa: E402
from test_hold_end_to_end import MAC_A, TARGET, rig  # noqa: E402

from swirlagent.channel import ChannelDown  # noqa: E402
from swirlagent.signals import Signal  # noqa: E402
from tests.test_brain_act import conn, sent  # noqa: E402,F401  (fixtures)
from tests.test_not_isolated_offered_again import state  # noqa: E402,F401  (fixture)
from tests.test_verdict_survives_link_drop import Link  # noqa: E402


def signals(kind):
    if kind == "protected":
        return [severe(SRC, D - 5, targets=(TARGET,), count=8)]
    return [severe(SRC, D - 5, targets=("192.168.10.20",), count=8),
            Signal("ids.spread", SRC, 5, {"inside_targets": 12}, at=D - 4)]


def rounds(clock, ch, p, n=5):
    for i in range(n):
        clock.now = D + 30 * (i + 1)
        rnd(p, ch, D + 30 * (i + 1))


@pytest.mark.parametrize("kind", ["fallback", "protected"])
@pytest.mark.parametrize("passes", [True, False])
def test_a_rule_cut_before_its_isolation_does_not_isolate_the_device_that_took_the_address(
        conn, sent, tmp_path, monkeypatch, state, kind, passes):
    cfg, clock, engine, ctx, ch, p = rig(conn, tmp_path, monkeypatch, "defense", "defense", None)
    link = ch.link = Link(ch)
    link.cut("isolate_device")
    clock.now = D
    p.book.add(signals(kind), D - 3)
    with pytest.raises(ChannelDown):
        rnd(p, ch, D)
    if passes:
        ch.results["leases"] = {"leases": [{"mac": MAC_A, "ip": SRC, "hostname": "x"}],
                                "untrusted": ["leases[].hostname"]}
    link.up()
    rounds(clock, ch, p)
    inc = next(iter(p.book.incidents.values()))
    issued = [a["mac"] for t, a in ch.calls if t == "isolate_device" and a]
    msgs = [m for m in sent.msgs if "[brain]" in m[2]]
    if passes:
        assert issued == [] and inc.acted == [] and inc.verdict_owed is None
        told = [m for m in msgs if "NOT isolated" in m[2]]
        assert len(told) == 1 and f"{MAC_A} holds the address {SRC} now" in told[0][2] + told[0][3], \
            [(m[1], m[2], m[3]) for m in msgs]
    else:
        assert issued == [MAC] and len(inc.acted) == 1
