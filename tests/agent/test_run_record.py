"""A run's line in runs.jsonl says how long the task waited for the model slot apart from how long it ran."""
import json

import pytest
from test_loop import GOOD, FakeChannel, ScriptedModel, call, reply

from swirlagent import loop


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    return tmp_path


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


class SlowModel(ScriptedModel):
    """Each call takes `took` seconds on the clock."""

    def __init__(self, clock, took, *script):
        super().__init__(*script)
        self.clock, self.took = clock, took

    def chat(self, *a, **kw):
        self.clock.now += self.took
        return super().chat(*a, **kw)


def lines(state):
    return [json.loads(x) for x in (state / "runs.jsonl").read_text().splitlines()]


def slot_after(monkeypatch, clock, seconds):
    """The model slot comes to the task `seconds` after it asked."""
    real = [0.0]

    def acquire(urgent=False, timeout=None):
        real[0] += seconds
        clock.now += seconds
        return True
    monkeypatch.setattr(loop._LOCK, "acquire", acquire)
    monkeypatch.setattr(loop, "_mono", lambda: real[0])


def test_a_task_that_waited_for_the_slot_says_how_long_apart_from_its_own_time(state, monkeypatch):
    clock = Clock()
    slot_after(monkeypatch, clock, 106)
    out = loop.run("checkup", {"findings": []}, channel=FakeChannel(), clock=clock,
                   model=SlowModel(clock, 128, reply(call("finish", GOOD))),
                   budget=loop.Budget(12, 600))
    [line] = lines(state)
    assert line["seconds"] == 234.0 and line["wait_seconds"] == 106.0 and line["run_seconds"] == 128.0
    assert out.seconds == 234.0 and out.waited == 106.0


def test_a_task_that_never_got_the_slot_ran_for_no_time(state, monkeypatch):
    clock = Clock()
    real = [0.0]
    monkeypatch.setattr(loop._LOCK, "acquire",
                        lambda urgent=False, timeout=None: (real.__setitem__(0, 5.0), setattr(clock, "now", clock.now + 5), False)[2])
    monkeypatch.setattr(loop, "_mono", lambda: real[0])
    out = loop.run("checkup", {"findings": []}, channel=FakeChannel(), clock=clock, model=ScriptedModel())
    [line] = lines(state)
    assert out.why == "busy" and (line["seconds"], line["wait_seconds"], line["run_seconds"]) == (5.0, 5.0, 0.0)


def test_a_task_with_no_wait_has_all_its_time_as_its_own(state):
    clock = Clock()
    loop.run("checkup", {"findings": []}, channel=FakeChannel(), clock=clock,
             model=SlowModel(clock, 3, reply(call("finish", GOOD))))
    [line] = lines(state)
    assert (line["seconds"], line["wait_seconds"], line["run_seconds"]) == (3.0, 0.0, 3.0)


def test_the_time_a_task_gives_way_to_a_triage_counts_as_waiting(state, monkeypatch):
    clock = Clock()
    monkeypatch.setattr(loop._LOCK, "give_way", lambda timeout: (setattr(clock, "now", clock.now + 40), 40.0)[1])
    model = SlowModel(clock, 2, reply(call("status")), reply(call("finish", GOOD)))
    loop.run("checkup", {"findings": []}, channel=FakeChannel(), clock=clock, model=model)
    [line] = lines(state)
    assert line["wait_seconds"] == 40.0 and line["run_seconds"] == 4.0 and line["seconds"] == 44.0


def test_an_older_line_without_the_parts_is_still_one_line_of_json(state):
    (state / "runs.jsonl").write_text(json.dumps({"at": 1, "task": "digest", "ok": True, "seconds": 180.0}) + "\n")
    clock = Clock()
    loop.run("checkup", {"findings": []}, channel=FakeChannel(), clock=clock,
             model=SlowModel(clock, 1, reply(call("finish", GOOD))))
    old, new = lines(state)
    assert "wait_seconds" not in old and old["seconds"] == 180.0 and new["run_seconds"] == 1.0


def test_the_budget_counts_the_tasks_own_time_not_its_wait_for_the_slot(state, monkeypatch):
    """A report that waited longer than its whole budget for the slot still gets its own time: the run's line says
    both, and the answer is not cut off as "time"."""
    clock = Clock()
    slot_after(monkeypatch, clock, 400)
    out = loop.run("checkup", {"findings": []}, channel=FakeChannel(), clock=clock,
                   model=SlowModel(clock, 100, reply(call("status")), reply(call("finish", GOOD))),
                   budget=loop.Budget(12, 600))
    assert out.ok and out.waited == 400.0
    [line] = lines(state)
    assert (line["wait_seconds"], line["run_seconds"], line["seconds"]) == (400.0, 200.0, 600.0)


def test_a_task_that_runs_past_its_budget_is_still_stopped_by_its_own_time(state, monkeypatch):
    clock = Clock()
    slot_after(monkeypatch, clock, 400)
    out = loop.run("checkup", {"findings": []}, channel=FakeChannel(), clock=clock,
                   model=SlowModel(clock, 400, reply(call("status")), reply(call("status")), reply(call("finish", GOOD))),
                   budget=loop.Budget(12, 600))
    assert not out.ok and out.why == "time"
