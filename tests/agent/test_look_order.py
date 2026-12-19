"""Which incident the model looks at first in a round. Addresses are invented."""
import json

import pytest
from pipeline_fakes import MS, Chan, Scripted

from swirlagent import incidents, reports
from swirlagent.incidents import Book
from swirlagent.pipeline import LOOK_WAIT_S, Pipeline
from swirlagent.signals import Poll, Signal

NOW = 1_795_000_000.0
MIN = 60
ATTACKER, LOGINS, QUIET = "192.168.10.51", "192.168.10.52", "192.168.10.53"
MAC = "02:00:5e:00:53:51"
FALSE = {"verdict": "false_alarm", "severity": "info", "summary": "Noise.", "reasons": ["x"], "mode": "stay",
         "actions": []}
WARN = {"verdict": "real", "severity": "warn", "summary": "It attacks.", "reasons": ["x"], "mode": "stay", "actions": []}


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    reports.reset()
    yield
    reports.reset()


class Ordered(Scripted):
    """Answers every triage and remembers whose incident it was, in order."""

    def __init__(self, answer):
        super().__init__(answer)
        self.hosts = []

    def chat(self, messages, tools, **kw):
        body = messages[1]["text"].split("The packet (JSON):\n", 1)[1]
        self.hosts.append(json.loads(body)["incident"]["host"])
        return super().chat(messages, tools, **kw)


def severe(host, **extra):
    return Signal("ids.severe", host, 5, {"sids": [2019232], "count": 3, **extra})


def chan():
    return Chan({"leases": {"leases": [{"mac": MAC, "ip": ATTACKER, "hostname": "x"}], "untrusted": ["leases[].hostname"]},
                 "actions": {"live": [], "recent": []}})


def round_at(p, ch, at):
    p.on_poll(ch, Poll(at - 10, "management", {}, frozenset()), Poll(at, "management", {}, frozenset()))


def relook_setup(model):
    """Three incidents due together, the oldest a look again at a false alarm: its score grew by 3 since."""
    p = Pipeline(MS(model, True), book=Book(), save=False)
    [old] = p.book.add([Signal("ids.many", QUIET, 3, {"sids": [1, 2, 3, 4, 5], "distinct_sids": 5})], NOW)
    p.book.mark_triaged(old.id, FALSE, NOW + 5)
    p.book.add([Signal("ids.spread", QUIET, 5, {"inside_targets": 10, "targets": []})], NOW + 10)
    p.book.add([Signal("login.failures", LOGINS, 3, {"count": 12})], NOW + 20)
    p.book.add([severe(ATTACKER)], NOW + 30)
    assert [i.host for i in p.book.incidents.values()] == [QUIET, LOGINS, ATTACKER]
    return p, old


def test_a_fresh_attack_is_looked_at_before_an_older_look_again_at_a_false_alarm():
    model = Ordered(FALSE)
    p, old = relook_setup(model)
    round_at(p, chan(), NOW + 60)
    assert model.hosts == [ATTACKER, LOGINS, QUIET]


def test_a_look_again_at_a_real_verdict_goes_after_a_fresh_attack_and_keeps_its_place_among_the_rest():
    model = Ordered(FALSE)
    p, old = relook_setup(model)
    p.book.incidents[old.id].verdict = {"verdict": "real", "severity": "warn"}
    round_at(p, chan(), NOW + 60)
    assert model.hosts == [ATTACKER, QUIET, LOGINS]


def test_the_order_inside_a_rank_is_the_rounds_own():
    model = Ordered(FALSE)
    p = Pipeline(MS(model, True), book=Book(), save=False)
    for k, host in enumerate(("192.168.10.61", "192.168.10.62", "192.168.10.63")):
        p.book.add([severe(host)], NOW + k)
    round_at(p, chan(), NOW + 60)
    assert model.hosts == ["192.168.10.61", "192.168.10.62", "192.168.10.63"]


def test_with_the_hourly_limit_nearly_spent_the_attack_gets_the_model_and_the_look_again_does_not():
    model = Ordered(FALSE)
    p, old = relook_setup(model)
    allowed = iter([True, False, False])
    p.guard.allow = lambda now: next(allowed, False)
    round_at(p, chan(), NOW + 60)
    assert model.hosts == [ATTACKER]
    assert p.book.incidents[old.id].verdict == {"no_model": True}


def test_rank_table():
    p = Pipeline(MS(Scripted(FALSE), True), book=Book(), save=False)
    def inc(codes, verdict=None):
        i = incidents.Incident("x", "h", NOW, NOW, dict(codes))
        i.verdict = verdict
        return i
    rank = lambda i: p._look_rank(i, NOW)           # noqa: E731
    assert rank(inc({"ids.severe": 5})) == 0 and rank(inc({"zeek.scan": 5})) == 0
    assert rank(inc({"ids.severe": 5}, {"no_model": True})) == 0                 # no verdict yet: still a first look
    assert rank(inc({"login.failures": 3})) == 1 and rank(inc({"ids.many": 3})) == 1
    assert rank(inc({"ids.severe": 5}, {"verdict": "real", "severity": "urgent"})) == 1
    assert rank(inc({"ids.severe": 5}, {"verdict": "unclear", "severity": "warn"})) == 1
    assert rank(inc({"ids.severe": 5}, {"verdict": "false_alarm", "severity": "info"})) == 2
    assert rank(inc({"ids.severe": 5}, {"verdict": "unclear", "severity": "info"})) == 2


def test_a_look_again_that_has_waited_goes_with_the_first_ones():
    model = Ordered(FALSE)
    p, old = relook_setup(model)
    p._due_since[old.id] = NOW + 60 - LOOK_WAIT_S               # due since the round LOOK_WAIT_S ago
    round_at(p, chan(), NOW + 60)
    assert model.hosts == [QUIET, ATTACKER, LOGINS]


def test_one_that_waited_less_is_not_promoted():
    model = Ordered(FALSE)
    p, old = relook_setup(model)
    p._due_since[old.id] = NOW + 60 - LOOK_WAIT_S + 1
    round_at(p, chan(), NOW + 60)
    assert model.hosts == [ATTACKER, LOGINS, QUIET]


def test_the_wait_is_counted_from_the_first_round_it_was_due_and_forgotten_once_looked_at():
    model = Ordered(FALSE)
    p, old = relook_setup(model)
    ch = chan()
    p.guard.allow = lambda now: False                           # the limit spares the model: each is settled by the rules
    round_at(p, ch, NOW + 60)
    assert set(p._due_since.values()) == {NOW + 60}
    round_at(p, ch, NOW + 90)
    assert p._due_since == {}


def test_the_models_own_timing_lines_do_not_count_the_order(tmp_path):
    """Waiting behind another incident in the round is not waiting for the model slot: a run's `wait_seconds` is the slot's."""
    from swirlagent import loop
    model = Ordered(FALSE)
    p, old = relook_setup(model)
    round_at(p, chan(), NOW + 60)
    rows = [json.loads(l) for l in loop.runs_file().read_text().splitlines()]
    assert len(rows) == 3 and all(r["wait_seconds"] < 1 and r["run_seconds"] <= r["seconds"] for r in rows)
