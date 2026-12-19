"""An incident a person's mode change holds, whose look gets no model verdict (no model set, or none that answers),
tells the owner once, as a warn that names the hold: never silence, never an urgent. The firewall is the agent's usual
fake; the person lowered the mode after the evidence."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "agent"))

from pipeline_fakes import Scripted  # noqa: E402
from test_decision_and_clock_cases import owner_ms, rnd, severe  # noqa: E402
from test_decision_table import D, SRC, Fw  # noqa: E402

from swirlagent import incidents, reports  # noqa: E402
from swirlagent.pipeline import Pipeline  # noqa: E402
from swirlagent.signals import Signal  # noqa: E402


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    reports.reset()
    yield
    reports.reset()


class Mute(Scripted):
    def chat(self, *a, **k):
        raise RuntimeError("no answer")


SPREAD = [Signal("ids.spread", SRC, 5, {"inside_targets": 12}, at=D - 100)]
BOTH = [severe(SRC, D - 100), Signal("ids.spread", SRC, 5, {"inside_targets": 12}, at=D - 99)]


@pytest.mark.parametrize("sigs", [SPREAD, BOTH], ids=["score_5", "rule_codes"])
@pytest.mark.parametrize("model", [None, Mute()], ids=["no_model", "model_that_gives_no_verdict"])
def test_one_warn_names_the_hold(sigs, model):
    p = Pipeline(owner_ms(model), book=incidents.Book(), save=False)
    ch = Fw("monitoring", "admin", D)                   # a person set monitoring after the evidence
    p.book.add(list(sigs), D - 90)
    for k in range(4):
        rnd(p, ch, D + 5 + 30 * k)
    told = ch.told("notify")
    assert [n["severity"] for n in told] == ["warn"], told
    assert "a person set the mode to" in told[0]["text"] and "decision stands" in told[0]["text"]
    assert ch.told("isolate_device") == [] and ch.told("block_ip") == []
    assert next(iter(p.book.incidents.values())).told is True


def test_an_incident_nobody_holds_says_nothing_of_a_hold():
    p = Pipeline(owner_ms(None), book=incidents.Book(), save=False)
    ch = Fw("management", "brain:test", D - 5000)
    p.book.add(list(SPREAD), D - 90)
    rnd(p, ch, D + 5)
    told = ch.told("notify")
    assert [n["severity"] for n in told] == ["warn"] and "a person set the mode" not in told[0]["text"]
