"""`apply` looks at the hardware: a config none of whose ports is a NIC of this machine is refused (a file made for
another box), one with some ports missing is applied with a warning per port, and the boot path never asks."""
import json
from pathlib import Path

import pytest

from swirlgate import apply, config
from swirlgate.apply import ApplyError, Paths
from tests.test_apply import GOOD, FakeModule, Runner

TWO_PORTS = GOOD + '''
[[port]]
name = "spare"
mac = "02:00:00:00:00:02"
'''
MAC_LAN, MAC_SPARE = "02:00:00:00:00:01", "02:00:00:00:00:02"


def fit_nic(root: Path, name: str, mac: str, driver: str = "igc") -> None:
    """A wired NIC in the fake sysfs."""
    d = root / "sys/class/net" / name
    (d / "device").mkdir(parents=True)
    (d / "address").write_text(mac + "\n")
    (d / "carrier").write_text("1\n")


@pytest.fixture
def box(tmp_path):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(GOOD)
    apply.record_confirmed(p, GOOD)
    return p


def tree(root: Path) -> set[str]:
    """Every file, but the lock file any apply leaves (a refusal under the lock included)."""
    return {str(f.relative_to(root)) for f in root.rglob("*") if f.is_file() and f.name != "apply.lock"}


def test_a_config_none_of_whose_ports_is_here_is_refused_and_nothing_is_touched(box):
    fit_nic(box.root, "enp1s0", "02:00:00:bb:00:09")
    before, run = tree(box.root), Runner()
    with pytest.raises(apply.NoPortMatches) as e:
        apply.apply(TWO_PORTS, box, run, modules=[FakeModule()])
    text = str(e.value)
    assert "no port of this configuration matches a wired network card of this machine" in text
    assert f"lan1  {MAC_LAN}" in text and f"spare  {MAC_SPARE}" in text           # the config's ports
    assert "enp1s0  02:00:00:bb:00:09" in text                                      # this machine's NICs
    assert "swirlgate apply --allow-unmatched-ports" in text
    assert [p["name"] for p in e.value.ports] == ["lan1", "spare"] and e.value.nics[0]["nic"] == "enp1s0"
    assert isinstance(e.value, ApplyError)
    assert tree(box.root) == before and run.calls == []
    assert apply.read_state(box)["state"] == "idle" and not box.pending.exists()


def test_a_machine_with_no_wired_nic_refuses_too(box):
    (box.root / "sys/class/net").mkdir(parents=True)
    with pytest.raises(apply.NoPortMatches) as e:
        apply.apply(GOOD, box, Runner(), modules=[FakeModule()])
    assert "no wired network card" in str(e.value)


def test_the_override_applies_it_anyway(box):
    fit_nic(box.root, "enp1s0", "02:00:00:bb:00:09")
    out = apply.apply(TWO_PORTS, box, Runner(), modules=[FakeModule()], allow_unmatched_ports=True)
    assert out["state"] == "pending"
    assert {p["name"] for p in out["port_warnings"]} == {"lan1", "spare"}


def test_some_ports_here_applies_with_one_warning_per_missing_port(box):
    fit_nic(box.root, "enp1s0", MAC_LAN)
    out = apply.apply(TWO_PORTS, box, Runner(), modules=[FakeModule()])
    assert out["state"] == "pending"
    assert out["port_warnings"] == [{"name": "spare", "mac": MAC_SPARE}]
    assert apply.read_state(box)["ports_missing"] == [{"name": "spare", "mac": MAC_SPARE}]


def test_the_warning_is_gone_from_the_state_once_the_change_is_kept(box):
    fit_nic(box.root, "enp1s0", MAC_LAN)
    apply.apply(TWO_PORTS, box, Runner(), modules=[FakeModule()])
    apply.confirm(box, Runner())
    assert "ports_missing" not in apply.read_state(box)


def test_every_port_here_is_silent(box):
    fit_nic(box.root, "enp1s0", MAC_LAN)
    fit_nic(box.root, "enp2s0", MAC_SPARE)
    out = apply.apply(TWO_PORTS, box, Runner(), modules=[FakeModule()])
    assert "port_warnings" not in out and "ports_missing" not in apply.read_state(box)


def test_a_nic_presenting_the_clone_is_found_by_its_permanent_address(box, monkeypatch):
    from swirlgate import status
    fit_nic(box.root, "enp1s0", "02:00:00:cc:00:01")                         # what the wire sees: the clone
    monkeypatch.setattr(status, "permanent_mac", lambda root, name, current: MAC_LAN)   # what is burnt in
    text = GOOD.replace('mac = "02:00:00:00:00:01"', 'mac = "02:00:00:00:00:01"\nclone_mac = "02:00:00:cc:00:01"')
    assert "port_warnings" not in apply.apply(text, box, Runner(), modules=[FakeModule()])


def test_a_machine_whose_hardware_cannot_be_read_is_not_asked(box):
    """No sysfs at all (a container, a test root): nothing to compare with, so nothing is refused."""
    assert apply.apply(TWO_PORTS, box, Runner(), modules=[FakeModule()])["state"] == "pending"


def test_a_config_without_ports_is_not_refused(box):
    fit_nic(box.root, "enp1s0", "02:00:00:bb:00:09")
    assert apply.apply("[system]\nhostname = \"x\"\n", box, Runner(), modules=[FakeModule()])["state"] == "pending"


def test_the_boot_path_renders_a_config_whose_nics_are_gone(box):
    """A box must come up with whatever it has: a NIC that died does not stop the boot."""
    fit_nic(box.root, "enp1s0", "02:00:00:bb:00:09")
    box.running.write_text(TWO_PORTS)
    apply.boot(box, [FakeModule()])
    assert (box.root / "run/swirlgate/lan.conf").is_file()


def test_reactivate_and_rollback_do_not_look_at_the_hardware(box):
    fit_nic(box.root, "enp1s0", "02:00:00:bb:00:09")
    box.running.write_text(TWO_PORTS)
    apply.record_confirmed(box, TWO_PORTS)
    assert apply.reactivate(box, Runner(), [FakeModule()])["skipped"] is False
    assert apply.rollback(box, Runner(), [FakeModule()])["state"] == "idle"
    assert (box.root / "run/swirlgate/lan.conf").is_file()


def test_the_priv_helper_hands_the_console_the_lists(box, capsys):
    from swirlgate import priv
    fit_nic(box.root, "enp1s0", "02:00:00:bb:00:09")
    staged = box.root / "staged.toml"
    staged.write_text(TWO_PORTS)
    assert priv.main(["apply"], box, Runner(), staged=staged) == 2
    out = json.loads(capsys.readouterr().out)
    assert "no port of this configuration matches" in out["error"]
    assert [p["name"] for p in out["unmatched"]["ports"]] == ["lan1", "spare"]
    assert out["unmatched"]["nics"][0]["mac"] == "02:00:00:bb:00:09"


@pytest.fixture
def shell(box, monkeypatch, tmp_path):
    """`swirlgate apply FILE` as root on the fake machine `box`, with the modules faked."""
    from swirlgate import cli
    monkeypatch.setattr("os.geteuid", lambda: 0)
    monkeypatch.setattr(cli, "_audit_change", lambda *a, **k: None)
    real = apply.apply
    monkeypatch.setattr(apply, "Paths", lambda: box)
    monkeypatch.setattr(apply, "apply", lambda text, paths, **k: real(text, paths, Runner(), modules=[FakeModule()], **k))
    f = tmp_path / "new.toml"
    f.write_text(TWO_PORTS)
    return cli, f


def test_the_command_line_refuses_with_exit_2_and_names_the_way_on(shell, box, capsys):
    cli, f = shell
    fit_nic(box.root, "enp1s0", "02:00:00:bb:00:09")
    assert cli.main(["apply", str(f)]) == 2
    err = capsys.readouterr().err
    assert "no port of this configuration matches" in err and "--allow-unmatched-ports" in err
    assert apply.read_state(box)["state"] == "idle"


def test_the_command_line_override_goes_on(shell, box, capsys):
    cli, f = shell
    fit_nic(box.root, "enp1s0", "02:00:00:bb:00:09")
    assert cli.main(["apply", str(f), "--allow-unmatched-ports"]) == 0
    out = capsys.readouterr()
    assert "applied; confirm within" in out.out
    assert out.err.count("warning: port ") == 2


def test_the_command_line_warns_per_missing_port_and_goes_on(shell, box, capsys):
    cli, f = shell
    fit_nic(box.root, "enp1s0", MAC_LAN)
    assert cli.main(["apply", str(f)]) == 0
    out = capsys.readouterr()
    assert out.err.splitlines() == [f"warning: port spare: no NIC with MAC {MAC_SPARE} on this machine, so it does "
                                    "nothing until that NIC is fitted (`swirlgate ports` lists this machine's NICs)"]
    assert "applied; confirm within" in out.out


def test_a_clone_address_does_not_identify_hardware(box):
    """The port presents its clone on the wire; the NIC is the one whose permanent address the port names."""
    from swirlgate import factory, status
    cfg, _ = config.loads(TWO_PORTS.replace('mac = "02:00:00:00:00:02"', 'mac = "02:00:00:00:00:02"\nclone_mac = "02:00:00:dd:00:01"'))
    nics = [status.Nic("enp1s0", "02:00:00:dd:00:01", "igc", True, 1000)]
    assert [p.name for p in factory.unmatched_ports(cfg, nics)] == ["lan1", "spare"]
    fit_nic(box.root, "enp1s0", "02:00:00:dd:00:01")
    with pytest.raises(apply.NoPortMatches):
        apply.check_ports_against_hardware(cfg, box)


def test_ports_validate_and_apply_agree_on_which_port_is_missing(box):
    from swirlgate import factory, status
    cfg, _ = config.loads(TWO_PORTS.replace('mac = "02:00:00:00:00:02"', 'mac = "02:00:00:00:00:02"\nclone_mac = "02:00:00:dd:00:01"'))
    for macs in ([MAC_LAN], [MAC_LAN, MAC_SPARE], ["02:00:00:dd:00:01"], []):
        nics = [status.Nic(f"e{i}", m, "igc", True, 1000) for i, m in enumerate(macs)]
        rows = status.nic_rows(box.root, cfg, nics)
        listed_missing = sorted(r["port"] for r in rows if not r["present"])
        assert listed_missing == sorted(p.name for p in factory.unmatched_ports(cfg, nics))


# --- the console ------------------------------------------------------------------------------------------

from swirlgate.web.staging import NO_PORT_MATCHES  # noqa: E402
from tests.test_web_changes_moved import stage_port  # noqa: E402
from tests.test_web_i18n import real_tr  # noqa: E402,F401
from tests.web_util import env  # noqa: E402,F401

UNMATCHED = {"ports": [{"name": "lan1", "mac": MAC_LAN}],
             "nics": [{"nic": "enp1s0", "mac": "02:00:00:bb:00:09", "link": "1000 Mb/s", "driver": "igc"}]}


def test_the_console_shows_the_refusal_with_both_lists(env):
    client, csrf, stage, priv, running = env
    stage_port(client, csrf)
    priv.apply_answer = (2, {"error": "english text for the shell", "unmatched": UNMATCHED})
    r = client.post("/changes/apply", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 400
    assert NO_PORT_MATCHES.split(".")[0] in r.text and "--allow-unmatched-ports" in r.text
    assert MAC_LAN in r.text and "enp1s0" in r.text and "02:00:00:bb:00:09" in r.text and "igc" in r.text
    assert stage.staged_path.exists()                      # the staged copy is kept
    assert "refused: english text for the shell" in client.get("/audit").text


def test_the_console_refusal_is_in_turkish_for_a_turkish_account(env, real_tr):
    client, csrf, stage, priv, running = env
    client.post("/account/language", data={"csrf": csrf, "language": "tr"})
    stage_port(client, csrf)
    priv.apply_answer = (2, {"error": "x", "unmatched": UNMATCHED})
    r = client.post("/changes/apply", data={"csrf": csrf}, follow_redirects=False)
    assert "hiçbir portu" in r.text and "kablolu ağ kartları" in r.text


def test_the_pending_page_names_the_ports_that_match_nothing(env):
    client, csrf, stage, priv, running = env
    priv.state = {"state": "pending", "deadline": 10**10, "started": 1, "ports_missing": [{"name": "spare", "mac": MAC_SPARE}]}
    r = client.get("/changes/pending")
    assert "match no network card of this machine" in r.text and "spare" in r.text and MAC_SPARE in r.text


def test_the_pending_page_is_quiet_when_every_port_is_here(env):
    client, csrf, stage, priv, running = env
    priv.state = {"state": "pending", "deadline": 10**10, "started": 1}
    assert "match no network card" not in client.get("/changes/pending").text
