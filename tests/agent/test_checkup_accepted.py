"""A doctor warning the owner accepted reaches the brain as accepted: not a finding, not "do this first", not a
notification, listed once in the daily digest; one that stopped being accepted is new again; a firewall that sends
no `accepted` field is read as it always was."""
from test_checkup_rules import found, results
from agent_fakes import FakeTools
from swirlagent import checkup, digest

WHEN = 1_800_000_000


def warn(name="ssh", **extra):
    return {"name": name, "level": "warn", "detail": "root login allowed", "fix": "edit sshd_config",
            "key": "k1", **extra}


def doctor_with(*checks):
    return lambda d: d.update(checks=list(checks))


ACCEPTED = {"by": "owner-example", "at": WHEN, "reason": "test machine"}


def test_an_accepted_warning_is_no_finding_and_is_kept_apart():
    c = checkup.run(FakeTools(results(doctor=doctor_with(warn(accepted=ACCEPTED)))))
    assert c.findings == [] and c.exit_code() == 0 and c.as_packet()["worst"] == "none"
    assert [f.code for f in c.accepted] == ["doctor.ssh"] and c.accepted[0].accepted["by"] == "owner-example"


def test_an_accepted_warning_is_not_in_what_the_model_reads():
    c = checkup.run(FakeTools(results(doctor=doctor_with(warn(accepted=ACCEPTED), warn("sysctl")))))
    packet = c.as_packet()
    assert [f["code"] for f in packet["findings"]] == ["doctor.sysctl"]
    assert "owner-example" not in str(packet) and "accepted" not in str(packet)


def test_an_accepted_warning_is_not_notified_and_not_counted_in_the_report():
    c = checkup.run(FakeTools(results(doctor=doctor_with(warn(accepted=ACCEPTED)))))
    d = checkup.compare(c, None)
    assert d.new == [] and checkup.notify_args(d) is None
    assert checkup.report_args(c, d)["title"] == "Checkup: nothing found"


def test_a_warning_that_was_open_and_is_accepted_now_is_not_called_resolved(tmp_path):
    p = tmp_path / "checkup.json"
    checkup.save_known(checkup.run(FakeTools(results(doctor=doctor_with(warn())))), p)
    c = checkup.run(FakeTools(results(doctor=doctor_with(warn(accepted=ACCEPTED)))))
    d = checkup.compare(c, checkup.load_known(p))
    assert d.resolved == [] and d.new == []


def test_a_warning_that_stopped_being_accepted_is_new_again(tmp_path):
    p = tmp_path / "checkup.json"
    first = checkup.run(FakeTools(results(doctor=doctor_with(warn(accepted=ACCEPTED)))))
    checkup.save_known(first, p)
    d = checkup.compare(checkup.run(FakeTools(results(doctor=doctor_with(warn())))), checkup.load_known(p))
    assert [f.code for f in d.new] == ["doctor.ssh"] and d.new[0].severity == "warn"
    assert checkup.notify_args(d) is not None


def test_a_firewall_without_the_field_behaves_as_before():
    f = found(doctor=doctor_with(warn()))
    assert f["doctor.ssh"].severity == "warn" and f["doctor.ssh"].accepted is None


def test_a_failing_check_is_never_accepted_whatever_the_field_says():
    f = found(doctor=doctor_with({**warn(), "level": "fail", "accepted": ACCEPTED}))
    assert f["doctor.ssh"].severity == "urgent"


def test_a_malformed_accepted_field_leaves_the_warning_a_warning():
    for bad in ("yes", True, {"by": "x"}, {"at": 5}, {"by": 7, "at": 5}, {"by": "x", "at": "1"}, []):
        f = found(doctor=doctor_with(warn(accepted=bad)))
        assert f["doctor.ssh"].severity == "warn", bad


def test_the_daily_digest_lists_accepted_warnings_once_with_who_and_when(monkeypatch):
    monkeypatch.setenv("TZ", "UTC")
    import time
    time.tzset()
    ch = FakeTools({"doctor": {"checks": [warn(accepted=ACCEPTED), warn("sysctl"),
                                          {**warn("ufw"), "level": "ok", "accepted": ACCEPTED}]}})
    rows = digest.accepted_warnings(ch)
    assert rows == [{"check": "ssh", "by": "owner-example", "since": time.strftime("%Y-%m-%d %H:%M", time.gmtime(WHEN)),
                     "reason": "test machine"}]


def test_the_digest_has_no_accepted_rows_for_an_old_firewall_or_an_unreadable_doctor():
    from swirlagent.channel import ToolRefused
    assert digest.accepted_warnings(FakeTools({"doctor": {"checks": [warn()]}})) == []
    assert digest.accepted_warnings(FakeTools({"doctor": ToolRefused("no")})) == []
    assert digest.accepted_warnings(FakeTools({"doctor": {"checks": 7}})) == []
