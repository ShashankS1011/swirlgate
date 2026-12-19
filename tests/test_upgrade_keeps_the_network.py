"""A box whose running config an earlier release accepted must come up with its network after the upgrade and the
reboot that follows it. Everything runs with this version's real validation and every real module against a temp
root, with the earlier release's forms (test_config_upgrade_forms.FORMS) in /etc and in two history entries."""
import json
import shutil
import subprocess

import pytest
import tomli_w

from swirlgate import apply, config, configcheck, doctor, notify
from swirlgate.apply import Paths
from swirlgate.modules import firewall
from tests.test_config_upgrade_forms import FORMS, KEY, doc
from tests.web_util import env  # noqa: F401


class Runner:
    def __init__(self):
        self.calls = []

    def __call__(self, argv):
        self.calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")


@pytest.fixture
def sent(monkeypatch):
    out = []
    monkeypatch.setattr(notify, "emit", lambda *a, **k: out.append(a) or True)
    return out


def box(tmp_path, text, history=()):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(text)
    for entry in history:
        apply.write_history(p, entry)
    return p


def rendered(p) -> list[str]:
    return sorted(str(x.relative_to(p.root)) for x in (p.root / "run").rglob("*") if x.is_file())


def contents(p) -> dict:
    return {f: (p.root / f).read_text() for f in rendered(p)}


def reboot(p):
    notes: list[str] = []
    failures = apply.boot(p, None, run=Runner(), notes=notes)
    return notes, failures + apply.boot_state(p, Runner(), None)


@pytest.mark.parametrize("name,edits", [(f[0], f[1]) for f in FORMS], ids=[f[0] for f in FORMS])
def test_each_form_boots_with_the_full_config_before_and_after_the_upgrade_step(tmp_path, sent, name, edits):
    text = tomli_w.dumps(doc(*edits))
    p = box(tmp_path, text, (text, text))
    notes, failures = reboot(p)
    assert notes == [] and failures == [], (notes, failures)
    assert "boot_fallback" not in apply.read_state(p)
    before = contents(p)
    assert len(before) > 5                                # the whole config, not a part of it
    out = configcheck.upgrade_check(p)
    assert out["state"] == "normalised" and out["notes"], out
    again, errors = config.load(p.running)
    assert errors == [] and again.normalised == []
    assert config.dumps(again) == p.running.read_text()
    names = apply.history_names(p)
    assert len(names) == 4 and (p.history / names[2]).read_text() == text    # the old file, kept
    assert (p.history / names[3]).read_text() == p.running.read_text()       # the newest entry is what runs
    assert configcheck.upgrade_check(p)["state"] == "ok"
    shutil.rmtree(p.root / "run")
    reboot(p)
    assert contents(p) == before                          # the plain file renders what the old form did
    assert sent == []


def test_the_reviewers_sequence_a_key_with_its_line_break(tmp_path, sent):
    text = tomli_w.dumps(doc(((("ssh_key", 0, "key")), KEY + "\n")))
    p = box(tmp_path, text, (text, text))
    notes, failures = reboot(p)
    assert notes == [] and failures == [] and "run/swirlgate/ssh/admin.keys" in rendered(p)
    assert (p.root / "run/swirlgate/ssh/admin.keys").read_text().splitlines()[-1] == KEY


def test_a_config_that_cannot_be_read_plain_is_recorded_notified_and_named(tmp_path, sent):
    bad = tomli_w.dumps(doc((("network", 1, "address"), 5)))
    good = tomli_w.dumps(doc())
    p = box(tmp_path, bad, (good, bad, bad))
    out = configcheck.upgrade_check(p)
    assert out["state"] == "refused" and out["history"] == apply.history_names(p)[0]
    (first,) = out["problems"][:1]
    assert "network[1].address" in first and "line " in first and "the value is 5" in first
    assert "sudo swirlgate config repair" in out["fix"]
    state = apply.read_state(p)
    assert state["config_refused"]["problems"] == out["problems"]
    assert sent and sent[0][1] == "urgent" and "network[1].address" in sent[0][3]
    assert p.running.read_text() == bad                    # nothing was guessed or written


def test_that_box_boots_on_the_history_and_the_doctor_fails_with_the_key(tmp_path, sent):
    bad = tomli_w.dumps(doc((("network", 1, "address"), 5)))
    good = tomli_w.dumps(doc())
    p = box(tmp_path, bad, (good, bad, bad))
    configcheck.upgrade_check(p)
    notes, failures = reboot(p)
    assert notes and any("instead" in f for f in failures)
    fb = apply.read_state(p)["boot_fallback"]
    assert fb["used"] == apply.history_names(p)[0] and rendered(p)
    check = doctor.check_boot_config(tmp_path)
    assert check.level == "fail" and "network[1].address" in check.detail and "line " in check.detail
    assert "swirlgate config repair" in check.fix
    assert apply.read_state(p)["config_refused"]


def test_with_no_history_that_renders_a_management_network_comes_up(tmp_path, sent):
    bad = tomli_w.dumps(doc((("rule", 0, "name"), "a\tb")))
    p = box(tmp_path, bad, (bad, bad))
    notes, failures = reboot(p)
    fb = apply.read_state(p)["boot_fallback"]
    assert fb["used"] is None and fb["lifeline"]["source"] and "192.168" in fb["lifeline"]["where"]
    files = rendered(p)
    nets = [f for f in files if f.startswith("run/systemd/network/") and f.endswith(".network")]
    assert any("-mgmt.network" in n for n in nets) and not any(x in n for n in nets for x in ("wan", "iot", "home", "srv"))
    nft = (p.root / "run/swirlgate/nftables.nft").read_text()
    assert "masquerade" not in nft
    assert any("management network only" in f for f in failures) and sent[0][1] == "urgent"
    assert doctor.check_boot_config(tmp_path).level == "fail"


def test_with_no_network_named_anywhere_the_box_stays_without_one_and_says_so(tmp_path, sent):
    data = doc((("rule", 0, "name"), "a\tb"))
    for net in data["network"]:
        net["zone"] = "wan"                               # nothing names a zone that lets the console in
    data["zone"] = [z for z in data["zone"] if z["name"] != "wan"] + [
        {"name": "wan", "input": "drop", "forward": "drop", "masquerade": True}]
    text = tomli_w.dumps(data)
    p = box(tmp_path, text, (text,))
    notes, failures = reboot(p)
    fb = apply.read_state(p)["boot_fallback"]
    assert fb["used"] is None and "lifeline" not in fb
    # the locked ruleset, and nothing that brings a network up (the boot's wait for an uplink is turned off)
    assert rendered(p) == ["run/swirlgate/nftables.nft",
                           "run/systemd/system/systemd-networkd-wait-online.service.d/60-swirlgate-no-uplink.conf"]
    assert (p.root / "run/swirlgate/nftables.nft").read_text() == firewall.LOCKED
    assert any("no network configuration" in f for f in failures)


def test_a_repaired_file_ends_the_marker_and_the_fallback(tmp_path, sent):
    bad = tomli_w.dumps(doc((("network", 1, "address"), 5)))
    p = box(tmp_path, bad, (tomli_w.dumps(doc()), bad))
    configcheck.upgrade_check(p)
    reboot(p)
    p.running.write_text(tomli_w.dumps(doc((("ssh_key", 0, "key"), KEY + "\n"))))     # the owner corrected the value
    out = configcheck.repair(p, run=Runner())
    assert out["state"] == "normalised"
    state = apply.read_state(p)
    assert "config_refused" not in state and "boot_fallback" not in state


def test_a_change_on_trial_is_not_overwritten_by_the_upgrade_step(tmp_path, sent):
    text = tomli_w.dumps(doc((("ssh_key", 0, "key"), KEY + "\n")))
    p = box(tmp_path, text, (text,))
    apply._write_state(p, state="pending")
    out = configcheck.upgrade_check(p)
    assert out["state"] == "waiting" and p.running.read_text() == text


def test_repair_check_writes_nothing(tmp_path, sent):
    text = tomli_w.dumps(doc((("ssh_key", 0, "key"), KEY + "\n")))
    p = box(tmp_path, text, (text,))
    out = configcheck.repair(p, check_only=True)
    assert out["state"] == "normalised" and p.running.read_text() == text and len(apply.history_names(p)) == 1


def test_the_line_of_a_key_is_found_in_the_file():
    text = '[system]\nhostname = "gw"\n\n[[port]]\nname = "a"\nmac = "02:00:00:00:00:01"\n\n[[port]]\nname = "b"\nmac = "x"\n'
    assert configcheck.locate(text, "port[1].mac") == 10
    assert configcheck.locate(text, "port[0].name") == 5
    assert configcheck.locate(text, "system.hostname") == 2
    assert configcheck.locate(text, "dns.allow[1]") is None


def test_the_banner_names_a_refused_config(env, real_tr=None):
    client, _, _, _, running = env
    state = running.parent.parent / "var/lib/swirlgate/state.json"
    state.parent.mkdir(parents=True, exist_ok=True)
    state.write_text(json.dumps({"state": "idle", "config_refused": {"problems": ["x"], "fix": "y"}}))
    assert "will not load at the next boot" in client.get("/").text


def test_postinst_checks_the_config_in_isolated_mode_before_the_rerender():
    from pathlib import Path
    text = (Path(__file__).resolve().parent.parent / "packaging/debian/postinst").read_text()
    assert "python3 -I -m swirlgate.configcheck upgrade" in text
    assert text.index("swirlgate.configcheck upgrade") < text.index("swirlgate-priv reactivate")
    assert text.index("systemctl restart swirlgate-web.service") < text.index("swirlgate.configcheck upgrade")


def test_a_confirm_writes_the_plain_form_of_a_config_applied_with_an_old_form(tmp_path, sent):
    text = tomli_w.dumps(doc((("ssh_key", 0, "key"), KEY + "\n")))
    p = box(tmp_path, tomli_w.dumps(doc()), (tomli_w.dumps(doc()),))
    apply.boot(p, None, run=Runner())
    out = apply.apply(text, p, Runner(), window=30)
    assert out["state"] == "pending" and KEY + "\\n" not in p.pending.read_text()
    apply.confirm(p, Runner())
    again, errors = config.load(p.running)
    assert errors == [] and again.normalised == [] and again.ssh_keys[0].key == KEY


def test_what_the_upgrade_rewrote_is_left_for_the_record_of_the_run(tmp_path, sent):
    text = tomli_w.dumps(doc(((("ssh_key", 0, "key")), KEY + "\n")))
    p = box(tmp_path, text, (text,))
    out = configcheck.upgrade_check(p)
    note = json.loads((p.state_dir / configcheck.REWRITTEN).read_text())
    assert out["state"] == "normalised" and note["notes"] == out["notes"] and note["history"] == out["history"]
    assert isinstance(note["at"], int)
