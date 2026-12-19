"""`swirlgate ports` is what a new box is asked for first: it prints every NIC with its MAC address and works with no
valid config, which is exactly when the [[port]] entries are being written."""
from pathlib import Path

from swirlgate import cli, config, status
from tests.conftest import EXAMPLE

NICS = [status.Nic("enp1s0", "02:00:00:aa:00:01", "r8169", True, 1000),
        status.Nic("enp2s0", "02:00:00:aa:00:02", "igc", False, None)]


def sysfs(root: Path):
    for nic in NICS:
        d = root / "sys/class/net" / nic.name
        (d / "device").mkdir(parents=True)
        (d / "address").write_text(nic.mac + "\n")
        (d / "carrier").write_text("1\n" if nic.carrier else "0\n")
    (root / "sys/class/net/lo").mkdir(parents=True)          # virtual: no `device`


def test_the_nic_rows_have_the_mac_and_no_config_is_needed(tmp_path):
    sysfs(tmp_path)
    rows = status.nic_rows(tmp_path, None)
    assert [(r["nic"], r["mac"], r["port"]) for r in rows] == [("enp1s0", "02:00:00:aa:00:01", None),
                                                               ("enp2s0", "02:00:00:aa:00:02", None)]


def test_a_configured_port_is_matched_by_mac_and_a_missing_one_is_listed(tmp_path):
    sysfs(tmp_path)
    cfg, _ = config.loads(EXAMPLE.read_text())
    rows = status.nic_rows(tmp_path, cfg)
    assert {r["mac"] for r in rows if r["port"]} == {p.mac.lower() for p in cfg.ports}
    assert all(r["nic"] is None and not r["present"] for r in rows if r["port"] and r["nic"] is None)


def run(monkeypatch, capsys, path, nics=NICS):
    monkeypatch.setattr(config, "DEFAULT_PATH", path)
    monkeypatch.setattr(status, "physical", lambda root: nics)
    code = cli.main(["ports"])
    return code, capsys.readouterr()


def test_without_a_config_it_prints_each_nic_with_its_mac_and_exits_0(tmp_path, monkeypatch, capsys):
    code, out = run(monkeypatch, capsys, tmp_path / "none.toml")
    assert code == 0 and out.err == ""
    assert "02:00:00:aa:00:01" in out.out and "enp1s0" in out.out and "1000 Mb/s" in out.out
    assert "02:00:00:aa:00:02" in out.out and "no link" in out.out


def test_with_a_config_that_is_not_valid_it_says_so_and_still_lists_the_nics(tmp_path, monkeypatch, capsys):
    bad = tmp_path / "swirlgate.toml"
    bad.write_text('[[zone]]\nname = ["dmz"]\n')
    code, out = run(monkeypatch, capsys, bad)
    assert code == 0 and "not a valid config" in out.err and "02:00:00:aa:00:01" in out.out


def test_with_a_config_it_adds_the_port_network_and_zone(tmp_path, monkeypatch, capsys):
    cfg, _ = config.loads(EXAMPLE.read_text())
    mac = cfg.ports[0].mac
    path = tmp_path / "swirlgate.toml"
    path.write_text(EXAMPLE.read_text())
    code, out = run(monkeypatch, capsys, path, [status.Nic("nic0", mac, "igc", True, 2500)])
    assert code == 0
    line = next(ln for ln in out.out.splitlines() if mac in ln)
    assert cfg.ports[0].name in line and "2500 Mb/s" in line


def test_without_a_config_it_says_so_in_one_line_and_gives_the_factory_names(tmp_path, monkeypatch, capsys):
    code, out = run(monkeypatch, capsys, tmp_path / "none.toml")
    assert code == 0
    assert "No config names these NICs yet" in out.out and "swirlgate factory-config" in out.out
    first = next(ln for ln in out.out.splitlines() if "enp1s0" in ln)
    assert "nic0" in first
    assert "nic1" in next(ln for ln in out.out.splitlines() if "enp2s0" in ln)
    assert "None" not in out.out


def test_the_listing_never_prints_the_word_none_for_an_unknown_speed(tmp_path, monkeypatch, capsys):
    cfg, _ = config.loads(EXAMPLE.read_text())
    path = tmp_path / "swirlgate.toml"
    path.write_text(EXAMPLE.read_text())
    code, out = run(monkeypatch, capsys, path, [status.Nic("enp1s0", cfg.ports[0].mac, "igc", True, None)])
    assert code == 0 and "None" not in out.out
    assert " up " in next(ln for ln in out.out.splitlines() if cfg.ports[0].mac in ln)


def test_with_a_config_the_configured_ports_come_first_then_the_nics_it_does_not_name(tmp_path, monkeypatch, capsys):
    cfg, _ = config.loads(EXAMPLE.read_text())
    path = tmp_path / "swirlgate.toml"
    path.write_text(EXAMPLE.read_text())
    stray = status.Nic("enp9s0", "02:00:00:aa:00:09", "e1000e", False, None)
    code, out = run(monkeypatch, capsys, path, [status.Nic("enp1s0", cfg.ports[0].mac, "igc", True, 1000), stray])
    lines = out.out.splitlines()
    assert code == 0
    marker = lines.index("Not in the config:")
    assert any(cfg.ports[0].name in ln and "1000 Mb/s" in ln for ln in lines[:marker])
    assert any(cfg.ports[1].name in ln and "missing" in ln for ln in lines[:marker])
    tail = "\n".join(lines[marker:])
    assert "enp9s0" in tail and "02:00:00:aa:00:09" in tail and "no link" in tail
    assert cfg.ports[0].mac not in tail


def test_json_has_the_same_two_sides(tmp_path, monkeypatch, capsys):
    import json
    cfg, _ = config.loads(EXAMPLE.read_text())
    path = tmp_path / "swirlgate.toml"
    path.write_text(EXAMPLE.read_text())
    monkeypatch.setattr(config, "DEFAULT_PATH", path)
    monkeypatch.setattr(status, "physical", lambda root: [status.Nic("enp1s0", cfg.ports[0].mac, "igc", True, 1000),
                                                         status.Nic("enp9s0", "02:00:00:aa:00:09", "igc", False, None)])
    assert cli.main(["ports", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["config"] is True
    assert [p["port"] for p in doc["ports"]] == [p.name for p in cfg.ports]
    assert [u["nic"] for u in doc["unassigned"]] == ["enp9s0"]


def test_json_without_a_config_lists_the_nics_as_unassigned(tmp_path, monkeypatch, capsys):
    import json
    monkeypatch.setattr(config, "DEFAULT_PATH", tmp_path / "none.toml")
    monkeypatch.setattr(status, "physical", lambda root: NICS)
    assert cli.main(["ports", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["config"] is False and doc["ports"] == [] and [u["position"] for u in doc["unassigned"]] == [0, 1]


def test_wifi_and_virtual_interfaces_are_not_listed(tmp_path, monkeypatch, capsys):
    from tests.test_discovery import nic
    from tests.test_status import fake_iface
    nic(tmp_path, "enp1s0", "02:00:00:aa:00:01")
    w = nic(tmp_path, "wlp2s0", "02:00:00:aa:00:02", driver="iwlwifi")
    (w / "wireless").mkdir()
    fake_iface(tmp_path, "br0", address="02:00:00:aa:00:03")
    from swirlgate import factory
    real = factory.wired
    monkeypatch.setattr(factory, "wired", lambda root: real(tmp_path))
    monkeypatch.setattr(config, "DEFAULT_PATH", tmp_path / "none.toml")
    assert cli.main(["ports"]) == 0
    out = capsys.readouterr().out
    assert "enp1s0" in out and "wlp2s0" not in out and "br0" not in out


def test_the_mac_shown_is_the_one_the_permanent_address_reads_as(tmp_path, monkeypatch):
    """On the live system the driver's permanent address is shown, not the cloned one in use."""
    sysfs(tmp_path)
    assert status.permanent_mac(tmp_path, "enp1s0", "02:00:00:aa:00:01") == "02:00:00:aa:00:01"
    assert status.permanent_mac(Path("/"), "no-such-nic0", "02:00:00:aa:00:07") == "02:00:00:aa:00:07"


def test_validate_warns_for_a_port_no_nic_here_carries_and_still_exits_0(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(status, "physical", lambda root: [])
    code = cli.main(["validate", str(EXAMPLE)])
    err = capsys.readouterr().err
    cfg, _ = config.loads(EXAMPLE.read_text())
    assert code == 0
    for p in cfg.ports:
        assert f"warning: port {p.name}: no NIC with MAC {p.mac.lower()} on this machine" in err
    assert "swirlgate ports" in err


def test_validate_is_quiet_when_every_port_has_its_nic(tmp_path, monkeypatch, capsys):
    cfg, _ = config.loads(EXAMPLE.read_text())
    monkeypatch.setattr(status, "physical", lambda root: [status.Nic(f"enp{i}s0", p.mac, "igc", True, 1000)
                                                         for i, p in enumerate(cfg.ports)])
    assert cli.main(["validate", str(EXAMPLE)]) == 0
    assert "no NIC with MAC" not in capsys.readouterr().err


def test_validate_does_not_warn_about_ports_when_the_file_is_refused(tmp_path, monkeypatch, capsys):
    bad = tmp_path / "bad.toml"
    bad.write_text('[[zone]]\nname = ["dmz"]\n')
    monkeypatch.setattr(status, "physical", lambda root: [])
    assert cli.main(["validate", str(bad)]) == 2
    assert "no NIC with MAC" not in capsys.readouterr().err
