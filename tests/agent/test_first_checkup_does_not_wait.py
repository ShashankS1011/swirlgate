"""The first checkup does not wait for the model: its findings need none. It goes out after the model's first try, plain,
and when the model answers within the same online period it runs once more for its words, only if the plain one lacked
them."""
from test_agent_daemon import Clock, on, recorder, run_threads

from swirlagent import daemon, modelcfg


def jobs_for(calls, clock, settle, again):
    return [daemon.Job("model", 60, recorder(calls, clock, "model"), background=True, start=True, settle=settle),
            daemon.Job("checkup", 3600, recorder(calls, clock, "checkup"), after_beat=True, background=True, start=True,
                       eager=True, again=again),
            daemon.Job("digest", 3600, recorder(calls, clock, "digest"), after_beat=True, background=True, start=True)]


def test_an_eager_checkup_runs_after_the_models_first_try_not_after_the_wait(tmp_path):
    calls, clock = [], Clock()
    run_threads(tmp_path, lambda t: on(), daemon.SETTLE_S + 60, jobs_for(calls, clock, lambda: False, lambda: False),
                clock=clock)
    checkups = [t for n, t in calls if n == "checkup"]
    assert len(checkups) == 1 and checkups[0] < 60
    digests = [t for n, t in calls if n == "digest"]
    assert len(digests) == 1 and daemon.SETTLE_S <= digests[0] <= daemon.SETTLE_S + 20     # the digest still waits for the model




def test_the_checkup_runs_again_once_the_model_answers_when_it_owes_words(tmp_path):
    calls, clock, ok = [], Clock(), {"v": False}

    def model(ch):
        calls.append(("model", clock.now))
        ok["v"] = clock.now >= 45
    jobs = jobs_for(calls, clock, lambda: ok["v"], lambda: True)
    jobs[0] = daemon.Job("model", 60, model, background=True, start=True, settle=lambda: ok["v"])
    run_threads(tmp_path, lambda t: on(), 120, jobs, clock=clock)
    checkups = [t for n, t in calls if n == "checkup"]
    assert len(checkups) == 2 and checkups[0] < 45 <= checkups[1]


def test_a_checkup_that_owes_nothing_does_not_run_again(tmp_path):
    calls, clock, ok = [], Clock(), {"v": False}

    def model(ch):
        calls.append(("model", clock.now))
        ok["v"] = clock.now >= 45
    jobs = jobs_for(calls, clock, lambda: ok["v"], lambda: False)
    jobs[0] = daemon.Job("model", 60, model, background=True, start=True, settle=lambda: ok["v"])
    run_threads(tmp_path, lambda t: on(), 120, jobs, clock=clock)
    assert len([n for n, _ in calls if n == "checkup"]) == 1


def test_a_model_that_answers_at_once_leaves_the_order_as_it_was(tmp_path):
    calls, clock = [], Clock()
    run_threads(tmp_path, lambda t: on(), 60, jobs_for(calls, clock, lambda: True, lambda: True), clock=clock)
    assert [n for n, _ in calls][:3] == ["model", "checkup", "digest"]
    assert len([n for n, _ in calls if n == "checkup"]) == 1


def test_the_default_checkup_job_is_eager_and_owes_words_only_with_a_model_that_is_down():
    st = modelcfg.ModelState()
    [plain] = daemon.default_jobs(None)
    assert not plain.eager
    [job] = [j for j in daemon.default_jobs(st) if j.name == "checkup"]
    assert job.eager and job.again() is False


def test_the_real_job_owes_words_only_for_a_plain_checkup_with_something_to_explain(tmp_path, monkeypatch):
    import copy
    import json
    from pathlib import Path

    from agent_fakes import FakeTools

    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    healthy = json.loads((Path(__file__).parent / "fixtures/healthy.json").read_text())
    warn = copy.deepcopy(healthy)
    warn["updates"]["reboot_required"] = True
    st = modelcfg.ModelState()
    st.model, st.model_ok, st._fetched = object(), False, 1
    [job] = [j for j in daemon.default_jobs(st) if j.name == "checkup"]
    job.run(FakeTools(warn))
    assert job.again() is True                          # a warning, the model is down: the words are owed
    job.run(FakeTools(healthy))
    assert job.again() is False                         # nothing to explain
    st.model_ok = True
    job.run(FakeTools(warn))
    assert job.again() is False                         # the model answered: nothing owed
