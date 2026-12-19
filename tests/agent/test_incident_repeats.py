"""The same evidence again after an incident closed: it joins the closed incident (its verdict stands, the model is not
asked again) unless it brings something new, and the bounds that keep a real attack from being muted. Addresses are
invented."""
from __future__ import annotations

from pathlib import Path

import pytest
from pipeline_fakes import MS, Chan, Scripted, alerts, poll

from swirlagent import digest, incidents, reports
from swirlagent.incidents import (REPEAT_GROWTH, REPEAT_MAX, REPEAT_MORE, REPEAT_S, WINDOW_S, Book, judged_of)
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Signal

T0 = 1_800_000_000.0
MIN = 60
HOST, OTHER = "192.168.10.50", "192.168.10.60"
FALSE = {"verdict": "false_alarm", "severity": "info", "summary": "Noise.", "reasons": ["x"], "mode": "stay",
         "actions": []}
UNCLEAR = {**FALSE, "verdict": "unclear"}
REAL = {"verdict": "real", "severity": "warn", "summary": "It attacks.", "reasons": ["x"], "mode": "stay",
        "actions": []}


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    reports.reset()
    yield
    reports.reset()


def severe(host=HOST, sids=(2014939,), count=1, targets=(), protected=()):
    facts = {"sids": list(sids), "count": count}
    if targets:
        facts["targets"] = list(targets)
    if protected:
        facts["protected_targets"] = list(protected)
    return Signal("ids.severe", host, 5, facts)


def judged_book(verdict=FALSE, sig=None, host=HOST, **changes):
    """A book whose one incident (opened at T0) got `verdict` on the evidence of `sig` and has closed."""
    b = Book()
    sig = sig or severe(host)
    [inc] = b.add([sig], T0)
    b.mark_triaged(inc.id, verdict, T0 + MIN)
    inc.judged = judged_of([sig])
    for k, v in changes.items():
        setattr(inc, k, v)
    return b, inc


LATER = T0 + WINDOW_S + 20 * MIN         # the incident has closed


def test_the_same_evidence_after_the_close_opens_no_incident_and_asks_nothing():
    b, inc = judged_book()
    due = b.add([severe()], LATER)
    assert due == [] and list(b.incidents) == [inc.id]
    assert (inc.repeats, inc.repeat_first, inc.repeat_at) == (1, LATER, LATER) and b.repeated == [inc.id]
    assert inc.verdict["verdict"] == "false_alarm" and inc.last_at == T0
    assert "The same evidence again (1)" in inc.log[-1]["what"]


def test_every_repeat_is_counted_and_the_last_time_kept():
    b, inc = judged_book(UNCLEAR)
    for k in range(3):
        b.add([severe()], LATER + k * 30 * MIN)
    assert inc.repeats == 3 and inc.repeat_at == LATER + 60 * MIN and inc.repeat_first == LATER


def test_a_hit_inside_the_window_joins_the_open_incident_as_before():
    b, inc = judged_book()
    b.add([severe()], T0 + 10 * MIN)
    assert inc.repeats == 0 and inc.last_at == T0 + 10 * MIN and len(b.incidents) == 1


def test_a_real_verdict_takes_no_repeats():
    b, inc = judged_book(REAL)
    due = b.add([severe()], LATER)
    assert len(b.incidents) == 2 and len(due) == 1 and inc.repeats == 0


def test_a_book_without_the_shape_takes_no_repeats():
    """An incident written by an agent that did not keep what the verdict saw cannot be compared with."""
    b, inc = judged_book()
    inc.judged = {}
    due = b.add([severe()], LATER)
    assert len(b.incidents) == 2 and len(due) == 1


def test_a_verdict_that_did_something_takes_no_repeats():
    for change in ({"acted": [{"id": 1}]}, {"not_done": [{"kind": "isolate_device"}]}, {"defense": True},
                   {"fallback": True}, {"protected_rule": True}, {"urgent_told": True}, {"told": True}):
        b, inc = judged_book(**change)
        b.add([severe()], LATER)
        assert len(b.incidents) == 2, change


def test_no_verdict_is_not_a_verdict():
    b, inc = judged_book(None)
    b.add([severe()], LATER)
    assert len(b.incidents) == 2


@pytest.mark.parametrize("new", [
    severe(sids=(2014939, 2014940)),                                # another rule
    severe(targets=("192.0.2.77",)),                                # a destination it did not name
    severe(protected=("192.0.2.30",)),                              # a protected host is always news
    Signal("ids.spread", HOST, 5, {"inside_targets": 12, "targets": []}),   # a code its verdict did not see
    Signal("login.failures", HOST, 3, {"count": 12}),               # a code whose repeats cannot be told apart
], ids=["sid", "target", "protected", "code", "other-code"])
def test_anything_new_opens_an_incident_as_before(new):
    b, inc = judged_book()
    due = b.add([new], LATER)
    assert len(b.incidents) == 2 and len(due) == 1 and inc.repeats == 0 and b.repeated == []


def test_a_batch_with_one_new_signal_is_all_new():
    b, inc = judged_book()
    b.add([severe(), Signal("ids.spread", HOST, 5, {"inside_targets": 12, "targets": []})], LATER)
    assert len(b.incidents) == 2 and inc.repeats == 0


def test_a_jump_in_volume_is_new_evidence_a_small_rise_is_not():
    b, inc = judged_book(sig=severe(count=2))
    top = 2
    # at least REPEAT_GROWTH times as many and REPEAT_MORE above it
    n_new = max(REPEAT_GROWTH * top, top + REPEAT_MORE)
    assert incidents.new_evidence(inc, [severe(count=n_new - 1)]) is False
    assert incidents.new_evidence(inc, [severe(count=n_new)]) is True
    assert incidents.new_evidence(inc, [severe(count=top)]) is False


def test_the_time_bound_ends_the_chain():
    b, inc = judged_book()
    b.add([severe()], T0 + REPEAT_S)                    # the last moment
    assert inc.repeats == 1
    due = b.add([severe()], T0 + REPEAT_S + 1)
    assert len(b.incidents) == 2 and len(due) == 1 and inc.repeats == 1


def test_the_count_bound_ends_the_chain():
    b, inc = judged_book()
    for k in range(REPEAT_MAX):
        assert b.add([severe()], LATER + k * 20 * MIN) == []
    assert inc.repeats == REPEAT_MAX
    due = b.add([severe()], LATER + REPEAT_MAX * 20 * MIN)
    assert len(b.incidents) == 2 and len(due) == 1


def test_the_new_incident_after_the_bound_is_judged_again_and_takes_repeats_of_its_own():
    b, inc = judged_book()
    for k in range(REPEAT_MAX):
        b.add([severe()], LATER + k * 20 * MIN)
    [second] = b.add([severe()], LATER + REPEAT_MAX * 20 * MIN)
    b.mark_triaged(second.id, UNCLEAR, T0 + REPEAT_S + 3 * MIN)
    second.judged = judged_of(second.signals)
    b.add([severe()], second.last_at + WINDOW_S + MIN)
    assert second.repeats == 1 and inc.repeats == REPEAT_MAX


def test_only_the_hosts_latest_incident_is_asked():
    b, first = judged_book()
    [second] = b.add([severe(sids=(1,))], LATER)                # new evidence: a second incident, never judged
    assert len(b.incidents) == 2
    b.add([severe()], LATER + WINDOW_S + MIN)
    assert len(b.incidents) == 3 and first.repeats == 0 and second.repeats == 0


def test_the_box_and_noise_never_take_repeats():
    for host in ("box", incidents.NOISE_HOST):
        b, inc = judged_book(host=host)
        b.add([Signal("ids.severe", host, 5, {"sids": [2014939], "count": 1})], LATER)
        assert len(b.incidents) == 2


def test_another_host_is_not_a_repeat():
    b, inc = judged_book()
    b.add([severe(OTHER)], LATER)
    assert len(b.incidents) == 2 and inc.repeats == 0


def test_evidence_that_is_not_fresh_opens_nothing_and_counts_nothing():
    b, inc = judged_book()
    b.add([Signal("ids.severe", HOST, 5, {"sids": [2014939], "count": 1}, fresh=False)], LATER)
    assert len(b.incidents) == 1 and inc.repeats == 0


def test_repeats_keep_the_quiet_clock_running_as_a_new_incident_did():
    b, inc = judged_book()
    b.add([severe()], LATER)
    assert b.quiet_since(LATER + MIN) == LATER


def test_the_record_round_trips_and_a_book_without_it_loads(tmp_path):
    b, inc = judged_book()
    b.add([severe()], LATER)
    path = tmp_path / "incidents.json"
    b.save(path)
    again = Book.load(path).incidents[inc.id]
    assert again.judged == inc.judged and (again.repeats, again.repeat_at) == (1, LATER)
    import json
    data = json.loads(path.read_text())
    for k in ("judged", "repeats", "repeat_first", "repeat_at"):
        del data["incidents"][0][k]
    path.write_text(json.dumps(data))
    old = Book.load(path).incidents[inc.id]
    assert old.judged == {} and old.repeats == 0 and old.repeat_at is None and not old.repeatable(LATER)


def test_a_damaged_shape_is_dropped_not_fatal(tmp_path):
    import json
    b, inc = judged_book()
    path = tmp_path / "incidents.json"
    b.save(path)
    data = json.loads(path.read_text())
    data["incidents"][0].update(judged={"ids.severe": {"keys": "x", "max": True}, "evil": {}, "ids.many": 5},
                                repeats="many", repeat_at="soon")
    path.write_text(json.dumps(data))
    got = Book.load(path).incidents[inc.id]
    assert got.judged == {} and got.repeats == 0 and got.repeat_at is None


def test_the_shape_names_only_what_the_rules_wrote():
    sig = Signal("ids.severe", HOST, 5, {"sids": [7, "x" * 200], "count": 4, "targets": ["192.0.2.1"],
                                         "note": "ignored"})
    keys, n = incidents.shape_of(sig)
    assert n == 4 and "sid:7" in keys and "to:192.0.2.1" in keys and len(max(keys, key=len)) <= 80


# --- the pipeline: what the owner reads, and what the model is asked ---------------------------------------------

DAY = T0 + 86400 * 3


def hit(p, ch, at, rows, prev_rows=()):
    prev = poll(at - 30, alerts_result=alerts(prev_rows))
    p.on_poll(ch, prev, poll(at, alerts_result=alerts(rows)))


def run(answer, hits, **kw):
    """One host sends the same severity-1 rule at each of `hits` (minutes after the first); the model is Scripted."""
    model = Scripted(answer)
    p = Pipeline(MS(model, True), book=Book(), save=False)
    ch = Chan({}, listed=("alerts", "leases", "actions", "report", "notify", "mode_set"))
    ch.results.update({"leases": {"leases": []}, "actions": {"live": [], "recent": []}, "alerts": alerts([])})
    rows = [(2014939, 1, HOST, "203.0.113.8")]
    for m in hits:
        hit(p, ch, DAY + m * MIN, kw.get("rows", rows))
        hit(p, ch, DAY + m * MIN + 40, [])                 # the alert leaves the window
    return model, p, ch


def test_four_hits_in_two_hours_ask_the_model_once_and_the_verdict_stands():
    model, p, ch = run(FALSE, [0, 54, 90, 107])
    assert model.calls == 1 and len(p.book.incidents) == 1
    [inc] = p.book.incidents.values()
    assert inc.verdict["verdict"] == "false_alarm" and inc.repeats == 3 and not inc.defense


def test_the_owner_reads_the_first_repeat_and_each_doubling():
    model, p, ch = run(FALSE, [0, 40, 80, 120, 160])
    iid = next(iter(p.book.incidents))
    titles = [r["title"] for r in ch.told("report") if "repeated" in r["title"]]
    assert titles == [f"Incident {iid}: repeated {n} times, {HOST}" for n in (1, 2, 4)]
    body = next(r["body"] for r in ch.told("report") if "repeated 1 times" in r["title"])
    assert "was not asked again" in body and "(false_alarm)" in body


def test_a_second_rule_in_the_chain_is_judged_again():
    model, p, ch = run(FALSE, [0, 40])
    assert model.calls == 1
    hit(p, ch, DAY + 100 * MIN, [(2014939, 1, HOST, "203.0.113.8"), (2024792, 1, HOST, "203.0.113.9")])
    assert model.calls == 2 and len(p.book.incidents) == 2


def test_a_real_attack_that_looks_like_its_false_alarm_is_judged_when_it_goes_beyond_the_bounds():
    """The same rule, the same words as the false alarm, for hours: after REPEAT_MAX repeats the model is asked again."""
    model, p, ch = run(FALSE, [k * 40 for k in range(REPEAT_MAX + 3)])
    assert model.calls == 2 and len(p.book.incidents) == 2
    assert sum(i.repeats for i in p.book.incidents.values()) == REPEAT_MAX + 1


def test_a_verdict_of_real_is_asked_again_for_a_repeat():
    model, p, ch = run(REAL, [0, 40, 80])
    assert model.calls == 3 and len(p.book.incidents) == 3


def test_the_digest_packet_names_the_repeats():
    model, p, ch = run(UNCLEAR, [0, 40, 80])
    [row] = digest.repeat_lines(DAY + 90 * MIN, p.book)
    assert row["host"] == HOST and row["repeats"] == 2 and row["verdict"] == "unclear" and row["last_seen"]
    assert digest.repeat_lines(DAY + 90 * MIN + 2 * 86400, p.book) == []
    text = (Path(digest.__file__).parent / "prompts" / "digest.md").read_text()
    assert "`repeats`" in text and "verdict stands" in text


def test_a_restart_in_between_keeps_the_chain(tmp_path):
    model, p, ch = run(FALSE, [0, 40])
    path = tmp_path / "book.json"
    p.book.save(path)
    again = Pipeline(MS(model, True), book=Book.load(path), save=False)
    hit(again, ch, DAY + 100 * MIN, [(2014939, 1, HOST, "203.0.113.8")])
    assert model.calls == 1 and next(iter(again.book.incidents.values())).repeats == 2


def test_evidence_added_after_the_verdict_was_not_judged_so_its_repeat_is_new():
    """The shape is what the model was shown: a SID that joined the open incident afterwards is not in it."""
    b, inc = judged_book()
    b.add([severe(sids=(2014939, 99))], T0 + 5 * MIN)           # joins the open incident, after the verdict
    assert inc.judged["ids.severe"]["keys"] == ["sid:2014939"]
    b.add([severe(sids=(99,))], LATER)
    assert len(b.incidents) == 2
