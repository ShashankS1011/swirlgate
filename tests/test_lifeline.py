"""The last-resort management network: where it is taken from, what its ports are called, and that the NICs carry
those names on the very boot it is built."""
import json
import subprocess
from pathlib import Path

import tomli_w

from swirlgate import apply, config, lifeline
from swirlgate.apply import Paths

LAN_MAC = "02:00:00:00:10:01"
WAN_MAC = "02:00:00:00:10:02"


def doc(address="192.0.2.1/24", proto="static") -> dict:
    lan = {"name": "lan", "ports": ["lan1"], "zone": "lan", "proto": proto}
    if proto == "static":
        lan["address"] = address
    return {"port": [{"name": "lan1", "mac": LAN_MAC}, {"name": "wan1", "mac": WAN_MAC}],
            "zone": [{"name": "lan", "input": "accept", "output": "accept", "forward": "accept"},
                     {"name": "wan", "input": "drop", "output": "accept", "forward": "drop", "masquerade": True}],
            "network": [lan, {"name": "wan", "ports": ["wan1"], "zone": "wan", "proto": "dhcp"}]}


def box(tmp_path: Path, running: dict | None, history: tuple[dict, ...] = ()) -> Paths:
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    if running is not None:
        p.running.write_text(tomli_w.dumps(running))
    for d in history:
        apply.write_history(p, tomli_w.dumps(d))
    return p


def nics(tmp_path: Path, **named: str) -> Path:
    """A fake sysfs: {name: MAC}, each with a `device` entry like a physical NIC (a bridge has none)."""
    sysfs = tmp_path / "sys"
    for name, mac in named.items():
        d = sysfs / "class/net" / name
        (d / "device").mkdir(parents=True)
        (d / "address").write_text(mac + "\n")
    bridge = sysfs / "class/net/br0"
    bridge.mkdir(parents=True)
    (bridge / "address").write_text(LAN_MAC + "\n")
    return sysfs


def test_the_ports_carry_the_names_their_nics_have_now(tmp_path):
    sysfs = nics(tmp_path, ens18=LAN_MAC, ens19=WAN_MAC)
    assert lifeline.current_names(sysfs) == {LAN_MAC: "ens18", WAN_MAC: "ens19"}
    p = box(tmp_path, doc())
    text, source, where = lifeline.derive(p, sysfs)
    cfg, errors = config.loads(text)
    assert errors == [] and [x.name for x in cfg.ports] == ["ens18"] and source == "swirlgate.toml"
    assert where == "ens18 at 192.0.2.1/24"


def test_a_nic_name_the_config_cannot_hold_gets_a_short_name_and_the_boot_renames_it(tmp_path):
    sysfs = nics(tmp_path, **{"enx02000000100a1b2": LAN_MAC})
    p = box(tmp_path, doc())
    text, _, _ = lifeline.derive(p, sysfs)
    cfg, _ = config.loads(text)
    assert [x.name for x in cfg.ports] == ["m0"]
    calls = []
    run = lambda argv: calls.append(argv) or subprocess.CompletedProcess(argv, 0, "", "")        # noqa: E731
    assert apply.align_port_names(cfg, Paths(tmp_path), run) == []
    assert calls[0] == ["ip", "link", "set", "dev", "enx02000000100a1b2", "down"]
    assert calls[-1] == ["ip", "link", "set", "dev", "swgtmp0", "name", "m0"]


def test_a_nic_that_already_has_its_name_is_not_touched_and_two_that_swap_go_through_a_temporary_name(tmp_path):
    cfg, _ = config.loads(tomli_w.dumps(doc()))
    calls = []
    run = lambda argv: calls.append(argv) or subprocess.CompletedProcess(argv, 0, "", "")        # noqa: E731
    nics(tmp_path, lan1=LAN_MAC, wan1=WAN_MAC)
    assert apply.align_port_names(cfg, Paths(tmp_path), run) == [] and calls == []
    import shutil
    shutil.rmtree(tmp_path / "sys")
    nics(tmp_path, wan1=LAN_MAC, lan1=WAN_MAC)
    apply.align_port_names(cfg, Paths(tmp_path), run)
    renames = [c[-1] for c in calls if "name" in c]
    assert renames == ["swgtmp0", "swgtmp1", "lan1", "wan1"]


def test_a_fallback_boot_renames_the_nics_before_it_activates_the_config(tmp_path, monkeypatch):
    good = doc()
    bad = doc()
    bad["network"][0]["address"] = 5
    p = box(tmp_path, bad, (good,))
    nics(tmp_path, nic0=LAN_MAC, nic1=WAN_MAC)
    p.boot_failed.parent.mkdir(parents=True, exist_ok=True)
    p.boot_failed.write_text("the running config is invalid\n")
    order = []

    def run(argv):
        order.append(argv[:2])
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(apply, "activate", lambda *a, **k: order.append("activate") or [])
    apply.boot_state(p, run, [])
    assert ["ip", "link"] in order and order.index(["ip", "link"]) < order.index("activate")


def test_when_the_address_cannot_be_read_the_record_of_the_last_confirm_is_used(tmp_path):
    p = box(tmp_path, doc(address=5))
    lifeline.remember(p, tomli_w.dumps(doc()))
    assert json.loads((p.state_dir / lifeline.RECORD).read_text())["address"] == "192.0.2.1/24"
    text, source, where = lifeline.derive(p, nics(tmp_path, ens18=LAN_MAC))
    assert "record" in source and where == "ens18 at 192.0.2.1/24"
    assert "dhcp" not in text


def test_a_readable_document_wins_over_the_record(tmp_path):
    p = box(tmp_path, doc(address="198.51.100.1/24"))
    lifeline.remember(p, tomli_w.dumps(doc()))
    _, source, where = lifeline.derive(p, nics(tmp_path, ens18=LAN_MAC))
    assert source == "swirlgate.toml" and "198.51.100.1" in where


def test_with_no_record_the_port_of_the_unreadable_network_runs_a_dhcp_client(tmp_path):
    p = box(tmp_path, doc(address=5))
    text, source, where = lifeline.derive(p, nics(tmp_path, ens18=LAN_MAC))
    cfg, errors = config.loads(text)
    assert errors == [] and cfg.networks[0].proto == "dhcp" and "DHCP client" in source and "DHCP" in where
    assert [x.mac for x in cfg.ports] == [LAN_MAC]


def test_a_record_whose_address_cannot_be_read_either_is_not_used(tmp_path):
    p = box(tmp_path, None)
    lifeline.remember(p, tomli_w.dumps(doc()))
    (p.state_dir / lifeline.RECORD).write_text(json.dumps({"proto": "static", "address": 5, "ports": [{"mac": LAN_MAC}]}))
    assert lifeline.derive(p, nics(tmp_path, ens18=LAN_MAC)) is None


def test_with_nothing_that_names_a_management_port_there_is_no_network(tmp_path):
    data = doc(address=5)
    data["network"][0]["gateway"] = "192.0.2.254"            # an uplink, not a management network
    assert lifeline.derive(box(tmp_path, data), nics(tmp_path, ens18=LAN_MAC)) is None


def test_a_confirm_keeps_the_record_and_one_without_a_management_network_forgets_it(tmp_path):
    p = box(tmp_path, None)
    lifeline.remember(p, tomli_w.dumps(doc()))
    assert (p.state_dir / lifeline.RECORD).exists()
    lifeline.remember(p, tomli_w.dumps({"port": [], "zone": [], "network": []}))
    assert not (p.state_dir / lifeline.RECORD).exists()


def test_a_repair_on_a_box_that_runs_the_last_resort_activates_the_config_and_names_the_nics_first(tmp_path):
    from swirlgate import configcheck
    p = box(tmp_path, doc())
    nics(tmp_path, m0=LAN_MAC, m1=WAN_MAC)
    apply._write_state(p, state="idle", boot_fallback={"used": None, "why": "x", "lifeline": {"source": "s", "where": "w"}})
    calls = []

    def run(argv):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")

    out = configcheck.repair(p, run=run)
    assert out["state"] == "ok" and out["activated"] is True
    renames = [c for c in calls if c[:3] == ["ip", "link", "set"] and "name" in c]
    assert renames and renames[-1][-1] == "wan1" and any(c[-1] == "lan1" for c in renames)
    assert calls.index(renames[0]) < calls.index(["networkctl", "reload"])
    assert "boot_fallback" not in apply.read_state(p)


def test_a_repair_on_a_box_that_never_fell_back_changes_no_nic(tmp_path):
    from swirlgate import configcheck
    p = box(tmp_path, doc())
    nics(tmp_path, m0=LAN_MAC)
    calls = []
    out = configcheck.repair(p, run=lambda argv: calls.append(argv) or subprocess.CompletedProcess(argv, 0, "", ""))
    assert "activated" not in out and calls == []


def _fallback_config(tmp_path, running):
    p = box(tmp_path, running)
    nics(tmp_path, nic0=LAN_MAC)
    p.boot_failed.parent.mkdir(parents=True, exist_ok=True)
    p.boot_failed.write_text("the running config is invalid\n")
    record, cfg = apply._pick_fallback(p, [])
    assert record.get("lifeline") and cfg is not None
    return cfg


def _network_file(cfg) -> str:
    files, _ = apply.render(cfg)
    return "\n".join(v for k, v in files.items() if str(k).endswith(".network") and f"Name={cfg.networks[0].device}" in v)


def test_the_last_resort_dhcp_client_takes_no_router_from_the_server(tmp_path):
    cfg = _fallback_config(tmp_path, doc(address=5))
    assert cfg.networks[0].proto == "dhcp"
    unit = _network_file(cfg)
    assert "DHCP=ipv4" in unit and "[DHCPv4]\nUseRoutes=false\nUseGateway=false" in unit


def test_a_dhcp_network_of_a_normal_config_still_takes_its_router(tmp_path):
    cfg, errors = config.loads(tomli_w.dumps(doc(proto="dhcp")))
    assert errors == []
    assert "UseGateway" not in _network_file(cfg)


# ------------------------------------------------ a boot with no uplink does not wait for one

def _boot(tmp_path, running, history=()):
    p = box(tmp_path, running, history)
    nics(tmp_path, nic0=LAN_MAC, nic1=WAN_MAC)
    p.boot_failed.parent.mkdir(parents=True, exist_ok=True)
    p.boot_failed.write_text("the running config is invalid\n")
    calls = []

    def run(argv):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")

    import unittest.mock as mock
    with mock.patch.object(apply, "activate", lambda *a, **k: []):
        apply.boot_state(p, run, [])
    drop = p.real(apply.NO_UPLINK_WAIT)
    return calls, drop


def test_the_last_resort_boot_stops_waiting_for_an_uplink(tmp_path):
    calls, drop = _boot(tmp_path, doc(address=5))
    assert drop.is_file() and "ExecStart=\nExecStart=/bin/true" in drop.read_text()
    assert calls.index(["systemctl", "daemon-reload"]) < calls.index(
        ["systemctl", "try-restart", "--no-block", "systemd-networkd-wait-online.service"])


def test_a_boot_with_no_network_configuration_stops_waiting_for_an_uplink_too(tmp_path):
    calls, drop = _boot(tmp_path, {"network": "x"})     # nothing in the documents names a management network
    assert drop.is_file()


def test_a_boot_on_an_earlier_confirmed_configuration_keeps_waiting_for_its_uplink(tmp_path):
    bad = doc()
    bad["network"][0]["address"] = 5
    calls, drop = _boot(tmp_path, bad, (doc(),))
    assert not drop.exists() and ["systemctl", "daemon-reload"] not in calls


def test_the_next_apply_sweeps_the_drop_in(tmp_path):
    p = box(tmp_path, doc())
    drop = p.real(apply.NO_UPLINK_WAIT)
    drop.parent.mkdir(parents=True)
    drop.write_text("[Service]\nExecStart=\nExecStart=/bin/true\n")
    assert drop in p.managed()


CLONE_MAC = "02:00:00:00:10:77"


def test_a_nic_that_kept_a_cloned_address_is_found_by_the_address_it_was_made_with(tmp_path):
    sysfs = nics(tmp_path, ens18=CLONE_MAC, ens19=WAN_MAC)
    made_with = {"ens18": LAN_MAC, "ens19": WAN_MAC}.get
    assert LAN_MAC not in lifeline.current_names(sysfs)
    names = lifeline.current_names(sysfs, made_with)
    assert names[LAN_MAC] == "ens18" and names[CLONE_MAC] == "ens18" and names[WAN_MAC] == "ens19"
    text, _, where = lifeline.derive(box(tmp_path, doc()), sysfs, made_with)
    cfg, errors = config.loads(text)
    assert errors == [] and [x.name for x in cfg.ports] == ["ens18"] and where == "ens18 at 192.0.2.1/24"


def test_an_address_a_nic_was_made_with_wins_over_the_same_address_carried_by_another(tmp_path):
    sysfs = nics(tmp_path, ens18=WAN_MAC, ens19=WAN_MAC)
    names = lifeline.current_names(sysfs, {"ens18": "02:00:00:00:10:aa", "ens19": WAN_MAC}.get)
    assert names[WAN_MAC] == "ens19"


def test_the_kernels_permanent_address_is_read_only_for_the_real_sysfs(tmp_path, monkeypatch):
    sysfs = nics(tmp_path, ens18=LAN_MAC)
    monkeypatch.setattr(lifeline, "_permanent_address", lambda name: (_ for _ in ()).throw(AssertionError(name)))
    assert lifeline.current_names(sysfs) == {LAN_MAC: "ens18"}


def test_a_permanent_address_that_cannot_be_read_is_none():
    assert lifeline._permanent_address("lo") is None              # all zeros
    assert lifeline._permanent_address("swgnosuchnic0") is None
