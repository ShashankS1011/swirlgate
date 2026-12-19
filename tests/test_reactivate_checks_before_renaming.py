"""A box that runs a boot fallback must not lose its network to the step that ends the fallback: the checks of every
file come before a NIC is taken down or renamed, and the marker stays until the activation worked."""
import json
import subprocess

import pytest

from swirlgate import apply, configcheck
from tests.test_lifeline import LAN_MAC, WAN_MAC, box, doc, nics


class Runner:
    def __init__(self, refuse_nft=False):
        self.refuse_nft = refuse_nft
        self.calls = []

    def __call__(self, argv):
        self.calls.append(list(argv))
        if self.refuse_nft and argv[:2] == ["nft", "-c"]:
            return subprocess.CompletedProcess(argv, 1, "", "Error: junk")
        return subprocess.CompletedProcess(argv, 0, "", "")

    def ran(self, prefix):
        return any(c[:len(prefix)] == prefix for c in self.calls)


def on_a_fallback(tmp_path):
    """/etc holds a readable config; the boot ran the management network, whose NICs carry the names m0 and m1."""
    p = box(tmp_path, doc())
    nics(tmp_path, m0=LAN_MAC, m1=WAN_MAC)
    apply._write_state(p, state="idle", boot_fallback={"used": None, "why": "x", "lifeline": {"source": "s", "where": "w"}})
    return p


def test_a_refused_check_leaves_the_nics_and_the_marker_alone(tmp_path):
    p = on_a_fallback(tmp_path)
    run = Runner(refuse_nft=True)
    with pytest.raises(apply.ApplyError) as e:
        apply.reactivate(p, run)
    assert "nft refused" in str(e.value) and "still runs its boot fallback" in str(e.value)
    assert not run.ran(["ip", "link"]) and not run.ran(["networkctl"])
    assert apply.read_state(p)["boot_fallback"] and not (p.root / "run/systemd/network").exists()


def test_the_next_run_still_aligns_the_names_and_ends_the_fallback(tmp_path):
    p = on_a_fallback(tmp_path)
    with pytest.raises(apply.ApplyError):
        apply.reactivate(p, Runner(refuse_nft=True))
    run = Runner()
    out = apply.reactivate(p, run)
    assert out["state"] == "idle" and "boot_fallback" not in apply.read_state(p)
    assert run.ran(["ip", "link", "set", "dev", "m0", "down"]) and run.ran(["ip", "link", "set", "dev", "swgtmp0", "name", "lan1"])
    assert run.calls.index(["ip", "link", "set", "dev", "m0", "down"]) < run.calls.index(["networkctl", "reload"])


def test_an_activation_that_fails_after_the_rename_puts_the_names_back_and_keeps_the_marker(tmp_path, monkeypatch):
    p = on_a_fallback(tmp_path)
    monkeypatch.setattr(apply, "activate", lambda *a, **k: (_ for _ in ()).throw(OSError("read-only file system")))
    run = Runner()
    with pytest.raises(apply.ApplyError) as e:
        apply.reactivate(p, run)
    assert "read-only" in str(e.value) and "given back their names" in str(e.value)
    assert run.ran(["ip", "link", "set", "dev", "swgtmp0", "name", "m0"])
    assert run.ran(["ip", "link", "set", "dev", "m0", "up"])
    assert run.calls.index(["ip", "link", "set", "dev", "m0", "up"]) > run.calls.index(["ip", "link", "set", "dev", "lan1", "down"])
    assert apply.read_state(p)["boot_fallback"]


def test_a_box_on_no_fallback_is_activated_as_before(tmp_path):
    p = box(tmp_path, doc())
    nics(tmp_path, lan1=LAN_MAC, wan1=WAN_MAC)
    run = Runner()
    out = apply.reactivate(p, run)
    assert out["state"] == "idle" and not run.ran(["ip", "link"]) and run.ran(["networkctl", "reload"])


def test_a_box_on_no_fallback_whose_check_refuses_raises_the_refusal_alone(tmp_path):
    p = box(tmp_path, doc())
    with pytest.raises(apply.ApplyError) as e:
        apply.reactivate(p, Runner(refuse_nft=True))
    assert "still runs its boot fallback" not in str(e.value)


def test_a_repair_says_the_box_still_runs_its_fallback_when_the_activation_is_refused(tmp_path):
    p = on_a_fallback(tmp_path)
    out = configcheck.repair(p, run=Runner(refuse_nft=True))
    assert out["activated"] is False and "still runs its boot fallback" in out["activation_refused"]
    assert apply.read_state(p)["boot_fallback"]


def test_the_config_verb_exits_2_and_says_the_box_still_runs_its_fallback(monkeypatch, capsys):
    from swirlgate import cli
    monkeypatch.setattr("os.geteuid", lambda: 0)
    monkeypatch.setattr(configcheck, "repair", lambda *a, **k: {
        "state": "ok", "notes": [], "problems": [], "activated": False,
        "activation_refused": "nft refused the ruleset\nnothing was changed: the box still runs its boot fallback"})
    assert cli.main(["config", "repair"]) == 2
    out = capsys.readouterr().out
    assert "still runs its boot fallback" in out and "nft refused" in out


def test_a_refused_reactivation_keeps_its_reason_in_the_fallback_record(tmp_path):
    p = on_a_fallback(tmp_path)
    with pytest.raises(apply.ApplyError):
        apply.reactivate(p, Runner(refuse_nft=True))
    assert "nft refused" in apply.read_state(p)["boot_fallback"]["reactivate_refused"]


def test_the_doctor_shows_the_last_refusal_and_does_not_promise_what_the_install_did_not_do(tmp_path):
    from swirlgate import doctor
    state = tmp_path / "var/lib/swirlgate/state.json"
    state.parent.mkdir(parents=True)
    rec = {"used": "20251101-100000.toml", "why": "unknown key"}
    state.write_text(json.dumps({"state": "idle", "boot_fallback": rec}))
    plain = doctor.check_boot_config(tmp_path)
    assert "ends the fallback by itself" not in plain.fix and "only when" in plain.fix
    state.write_text(json.dumps({"state": "idle", "boot_fallback": {**rec, "reactivate_refused": "nft refused the ruleset"}}))
    c = doctor.check_boot_config(tmp_path)
    assert "nft refused the ruleset" in c.detail + c.fix and "ends the fallback by itself" not in c.fix


POSTINST = __import__("pathlib").Path(__file__).resolve().parent.parent / "packaging/debian/postinst"


def _postinst_step(tmp_path, answer, status):
    """The postinst's own reactivate step, run by sh with a helper that answers `answer` and exits `status`."""
    import re
    import subprocess
    m = re.search(r"^ *reactivate_step\(\) \{.*?^ *\}\n", POSTINST.read_text(), re.S | re.M)
    assert m, "the postinst has no reactivate_step function"
    helper = tmp_path / "priv"
    helper.write_text(f"#!/bin/sh\ncat <<'EOT'\n{answer}\nEOT\nexit {status}\n")
    helper.chmod(0o755)
    logged = tmp_path / "logged"
    (tmp_path / "logger").write_text(f"#!/bin/sh\necho \"$@\" >> {logged}\n")
    (tmp_path / "logger").chmod(0o755)
    body = m.group(0).replace("/usr/sbin/swirlgate-priv", str(helper)).replace("logger ", f"{tmp_path}/logger ")
    r = subprocess.run(["sh", "-c", body + "\nreactivate_step"], capture_output=True, text=True)
    return r, logged.read_text() if logged.exists() else ""


def test_the_postinst_prints_and_logs_why_the_reactivation_refused(tmp_path):
    error = ("nft refused the ruleset.\nNothing was changed: the box still runs its boot fallback, and this is tried "
             "again by the next upgrade or `swirlgate config repair`")
    r, logged = _postinst_step(tmp_path, json.dumps({"error": error}), 2)
    flat = "nft refused the ruleset. Nothing was changed: the box still runs its boot fallback"
    assert flat in r.stderr and "sudo swirlgate doctor" in r.stderr
    assert flat in logged
    assert r.stderr.count("\n") == 1 and logged.count("\n") == 1        # one line printed, one journal entry


def test_the_postinst_says_why_a_fallback_stays_after_a_clean_run(tmp_path):
    r, logged = _postinst_step(tmp_path, json.dumps({"state": "idle", "failures": [], "fallback_kept": "still unreadable: line 3"}), 0)
    assert "still unreadable: line 3" in r.stderr and "still unreadable: line 3" in logged


def test_the_postinst_is_silent_when_the_reactivation_worked(tmp_path):
    r, logged = _postinst_step(tmp_path, json.dumps({"state": "idle", "failures": []}), 0)
    assert r.stderr == "" and logged == ""


def test_ending_the_fallback_clears_the_failed_state_of_the_boot_units(tmp_path):
    p = on_a_fallback(tmp_path)
    run = Runner()
    apply.reactivate(p, run)
    for unit in ("swirlgate-boot-state.service", "swirlgate-render.service", "swirlgate-firewall.service"):
        assert run.ran(["systemctl", "reset-failed", unit])


def test_a_refused_ending_leaves_the_failed_units_as_they_are(tmp_path):
    p = on_a_fallback(tmp_path)
    run = Runner(refuse_nft=True)
    with pytest.raises(apply.ApplyError):
        apply.reactivate(p, run)
    assert not run.ran(["systemctl", "reset-failed"])


def test_a_box_that_ran_no_fallback_clears_nothing(tmp_path):
    p = box(tmp_path, doc())
    run = Runner()
    apply.reactivate(p, run)
    assert not run.ran(["systemctl", "reset-failed"])


def test_a_refusal_ends_with_a_full_stop_before_the_sentence_that_nothing_was_changed(tmp_path):
    p = on_a_fallback(tmp_path)
    with pytest.raises(apply.ApplyError) as e:
        apply.reactivate(p, Runner(refuse_nft=True))
    reason, rest = str(e.value).split("\nNothing was changed: ", 1)
    assert reason.endswith(".") and not reason.endswith("..") and "nft refused" in reason
    assert rest.startswith("the box still runs its boot fallback")
