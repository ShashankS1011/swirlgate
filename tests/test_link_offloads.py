"""Which ports get TSO/GSO forced off in their .link: by the driver the kernel reports for the NIC."""
import json
from pathlib import Path

import pytest

from swirlgate import config
from swirlgate.modules import network

LINKS = Path("/etc/systemd/network")
OFF = "TCPSegmentationOffload=false\nTCP6SegmentationOffload=false\nGenericSegmentationOffload=false\n"

BASE = """
[[port]]
name = "lan1"
mac = "02:00:00:00:00:01"

[[port]]
name = "wan1"
mac = "02:00:00:00:00:02"

[[zone]]
name = "lan"

[[zone]]
name = "wan"

[[network]]
name = "lan"
ports = ["lan1"]
zone = "lan"
address = "192.0.2.1/24"

[[network]]
name = "up"
ports = ["wan1"]
zone = "wan"
proto = "dhcp"
"""


def _nic(root: Path, name: str, mac: str, driver: str | None) -> None:
    d = root / name
    d.mkdir(parents=True)
    (d / "address").write_text(mac + "\n")
    if driver is not None:
        (d / "device").mkdir()
        drivers = root.parent / "drivers"
        (drivers / driver).mkdir(parents=True, exist_ok=True)
        (d / "device" / "driver").symlink_to(drivers / driver)


@pytest.fixture
def sysnet(tmp_path, monkeypatch):
    root = tmp_path / "sys" / "class" / "net"
    root.mkdir(parents=True)
    monkeypatch.setattr(network, "SYS_NET", root)
    return root


def _links(text: str = BASE) -> dict[str, str]:
    cfg, errors = config.loads(text)
    assert errors == []
    out = network.MODULE.render(cfg)
    return {p.name: t for p, t in out.items() if p.suffix == ".link"}


def test_a_virtio_port_keeps_the_nics_own_offloads(sysnet):
    _nic(sysnet, "ens18", "02:00:00:00:00:01", "virtio_net")
    link = _links()["10-swirlgate-lan1.link"]
    assert "SegmentationOffload" not in link
    assert link.endswith("[Link]\nName=lan1\n")


def test_the_port_with_the_hanging_driver_stays_off(sysnet):
    _nic(sysnet, "enp1s0", "02:00:00:00:00:01", "e1000e")
    assert _links()["10-swirlgate-lan1.link"].endswith("[Link]\nName=lan1\n" + OFF)


def test_each_port_is_decided_by_its_own_nic(sysnet):
    _nic(sysnet, "ens18", "02:00:00:00:00:01", "virtio_net")
    _nic(sysnet, "enp2s0", "02:00:00:00:00:02", "igc")
    links = _links()
    assert "SegmentationOffload" not in links["10-swirlgate-lan1.link"]
    assert OFF in links["10-swirlgate-wan1.link"]


def test_a_nic_that_cannot_be_found_stays_off(sysnet):
    assert all(OFF in t for t in _links().values())


def test_an_unreadable_sysfs_stays_off(tmp_path, monkeypatch):
    monkeypatch.setattr(network, "SYS_NET", tmp_path / "missing")
    assert all(OFF in t for t in _links().values())


def test_a_device_without_a_driver_link_stays_off(sysnet):
    _nic(sysnet, "ens18", "02:00:00:00:00:01", None)
    (sysnet / "ens18" / "device").mkdir()
    assert OFF in _links()["10-swirlgate-lan1.link"]


def test_a_virtual_interface_with_the_same_address_is_not_a_nic(sysnet):
    _nic(sysnet, "br0", "02:00:00:00:00:01", None)
    assert OFF in _links()["10-swirlgate-lan1.link"]


def test_the_address_match_ignores_case(sysnet):
    _nic(sysnet, "ens18", "02:00:00:00:00:AB", "virtio_net")
    text = BASE.replace("02:00:00:00:00:01", "02:00:00:00:00:ab")
    assert "SegmentationOffload" not in _links(text)["10-swirlgate-lan1.link"]


def test_a_cloned_address_on_the_wire_still_finds_the_nic(sysnet):
    _nic(sysnet, "ens18", "02:00:00:00:aa:01", "virtio_net")
    text = BASE.replace('mac = "02:00:00:00:00:01"', 'mac = "02:00:00:00:00:01"\nclone_mac = "02:00:00:00:aa:01"')
    link = _links(text)["10-swirlgate-lan1.link"]
    assert "MACAddress=02:00:00:00:aa:01\n" in link and "SegmentationOffload" not in link


@pytest.mark.parametrize("addon", ["suricata", "zeek"])
def test_a_capturing_add_on_keeps_every_port_off(sysnet, addon):
    _nic(sysnet, "ens18", "02:00:00:00:00:01", "virtio_net")
    link = _links(BASE + f"\n[{addon}]\nenabled = true\n")["10-swirlgate-lan1.link"]
    assert OFF in link


def test_a_disabled_capturing_add_on_does_not_count(sysnet):
    _nic(sysnet, "ens18", "02:00:00:00:00:01", "virtio_net")
    link = _links(BASE + "\n[suricata]\nenabled = false\n")["10-swirlgate-lan1.link"]
    assert "SegmentationOffload" not in link


# --- the decision must not flip with the moment of the render -----------------------------------------------
# swirlgate-render runs before udev's coldplug: a NIC whose driver is a module may not be bound yet, so sysfs does not
# show it, while a later apply sees it. The driver seen once is remembered per MAC and used while sysfs shows nothing.

@pytest.fixture
def remembered(tmp_path, monkeypatch):
    f = tmp_path / "etc" / "swirlgate" / "port-drivers.json"
    monkeypatch.setattr(network, "DRIVERS_FILE", f)
    return f


def _cfg(text: str = BASE):
    cfg, errors = config.loads(text)
    assert errors == []
    return cfg


def test_a_driver_seen_once_is_used_when_the_nic_is_not_bound_yet(sysnet, remembered):
    _nic(sysnet, "ens18", "02:00:00:00:00:01", "virtio_net")
    assert network.remember_drivers(_cfg(), remembered) is True
    first = _links()["10-swirlgate-lan1.link"]
    assert "SegmentationOffload" not in first
    import shutil
    shutil.rmtree(sysnet / "ens18")                         # the next boot's early render: the module is not loaded yet
    assert _links()["10-swirlgate-lan1.link"] == first       # the same file, so the digest and the initramfs stand still


def test_both_orders_end_on_the_same_file(sysnet, remembered):
    early = _links()["10-swirlgate-lan1.link"]               # nothing seen, nothing remembered: the cautious setting
    assert "TCPSegmentationOffload=false" in early
    _nic(sysnet, "ens18", "02:00:00:00:00:01", "virtio_net")
    network.remember_drivers(_cfg(), remembered)
    later = _links()["10-swirlgate-lan1.link"]
    assert "SegmentationOffload" not in later
    import shutil
    shutil.rmtree(sysnet / "ens18")
    assert _links()["10-swirlgate-lan1.link"] == later


def test_what_sysfs_shows_wins_over_what_was_remembered(sysnet, remembered):
    _nic(sysnet, "ens18", "02:00:00:00:00:01", "virtio_net")
    network.remember_drivers(_cfg(), remembered)
    import shutil
    shutil.rmtree(sysnet / "ens18")
    _nic(sysnet, "eth0", "02:00:00:00:00:01", "e1000e")      # another card carries that address now
    assert "TCPSegmentationOffload=false" in _links()["10-swirlgate-lan1.link"]
    assert network.remember_drivers(_cfg(), remembered) is True
    assert json.loads(remembered.read_text())["02:00:00:00:00:01"] == "e1000e"


def test_a_port_that_is_gone_from_the_config_is_forgotten_and_a_missing_nic_is_kept(sysnet, remembered):
    _nic(sysnet, "ens18", "02:00:00:00:00:01", "virtio_net")
    _nic(sysnet, "ens19", "02:00:00:00:00:02", "virtio_net")
    network.remember_drivers(_cfg(), remembered)
    import shutil
    shutil.rmtree(sysnet / "ens19")
    network.remember_drivers(_cfg(), remembered)                          # ens19 is not visible: its entry stays
    assert set(json.loads(remembered.read_text())) == {"02:00:00:00:00:01", "02:00:00:00:00:02"}
    network.remember_drivers(_cfg(BASE.replace('name = "wan1"\nmac = "02:00:00:00:00:02"', 'name = "wan1"\nmac = "02:00:00:00:00:09"')), remembered)
    assert "02:00:00:00:00:02" not in json.loads(remembered.read_text())


def test_an_unreadable_or_odd_memory_is_no_memory(sysnet, remembered):
    remembered.parent.mkdir(parents=True)
    for text in ("{broken", "[]", '{"02:00:00:00:00:01": 5}', '{"02:00:00:00:00:01": "../../x"}'):
        remembered.write_text(text)
        assert "TCPSegmentationOffload=false" in _links()["10-swirlgate-lan1.link"], text


def test_an_activation_remembers_what_it_sees(sysnet, remembered, tmp_path):
    from swirlgate import apply
    from tests.test_apply import Runner
    _nic(sysnet, "ens18", "02:00:00:00:00:01", "virtio_net")
    paths = apply.Paths(tmp_path / "root")
    paths.running.parent.mkdir(parents=True)
    apply.activate(_cfg(), paths, Runner(), [network.MODULE])
    assert json.loads(paths.real(network.DRIVERS_FILE).read_text()) == {"02:00:00:00:00:01": "virtio_net"}
