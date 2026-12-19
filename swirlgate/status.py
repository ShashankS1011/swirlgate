"""What the running system looks like: link state of each port, DHCP leases.

Everything is read through a `root` prefix (normally "/"), so tests use a fake sysfs.
"""
from __future__ import annotations

import ctypes
import ipaddress
from dataclasses import dataclass
from pathlib import Path

from swirlgate.config import Config

LEASE_FILE = "var/lib/swirlgate/dnsmasq.leases"


@dataclass(frozen=True)
class Iface:
    name: str
    present: bool
    mac: str | None = None
    up: bool = False
    carrier: bool = False
    speed: int | None = None
    mtu: int | None = None
    rx_bytes: int = 0
    tx_bytes: int = 0
    rx_errors: int = 0
    tx_errors: int = 0


@dataclass(frozen=True)
class Nic:
    """A physical NIC the kernel knows about, whether or not the config does."""
    name: str
    mac: str | None = None
    driver: str | None = None
    carrier: bool = False
    speed: int | None = None


@dataclass(frozen=True)
class Lease:
    expires: int | None
    mac: str
    ip: str
    hostname: str | None
    network: str | None
    client_id: str | None = None      # the DHCP client identifier (a DUID for many clients); device-chosen


@dataclass(frozen=True)
class Port:
    port: str
    network: str | None
    zone: str | None
    iface: Iface


def _read(d: Path, name: str) -> str | None:
    try:
        return (d / name).read_text().strip()
    except OSError:          # missing, or EINVAL (speed without carrier on some drivers)
        return None


def _int(d: Path, name: str) -> int | None:
    v = _read(d, name)
    try:
        return int(v) if v is not None else None
    except ValueError:
        return None


def interfaces(root: Path, names: list[str]) -> list[Iface]:
    out = []
    for name in names:
        d = root / "sys/class/net" / name
        if not d.is_dir():
            out.append(Iface(name=name, present=False))
            continue
        speed = _int(d, "speed")
        out.append(Iface(
            name=name, present=True, mac=_read(d, "address"),
            up=_read(d, "operstate") == "up", carrier=_read(d, "carrier") == "1",
            speed=speed if speed and speed > 0 else None, mtu=_int(d, "mtu"),
            rx_bytes=_int(d, "statistics/rx_bytes") or 0, tx_bytes=_int(d, "statistics/tx_bytes") or 0,
            rx_errors=_int(d, "statistics/rx_errors") or 0, tx_errors=_int(d, "statistics/tx_errors") or 0,
        ))
    return out


def operstate(root: Path, name: str) -> str | None:
    """The kernel's operstate of an interface, None when it is missing."""
    return _read(root / "sys/class/net" / name, "operstate")


def device_up(root: Path, proto: str, name: str) -> bool:
    """Is a network's device up. A ppp device never reports `up`: its operstate is `unknown` for as long as the
    session is established, and the device exists only then; so for PPPoE a present device in `unknown` is up."""
    state = operstate(root, name)
    return state == "up" or (proto == "pppoe" and state == "unknown")


def permanent_mac(root: Path, name: str, current: str | None) -> str | None:
    """The address burnt into a NIC, which is what a `[[port]] mac` carries and what the port's `.link` file matches.
    sysfs shows only the address in use (a cloned one, once applied), so on the live system the driver is asked
    (ETHTOOL_GPERMADDR); anywhere else, or when it cannot say, the address in use stands."""
    if root != Path("/"):
        return current
    import fcntl
    import socket
    import struct
    try:
        buf = bytearray(8 + 32)
        struct.pack_into("II", buf, 0, 0x20, 32)                      # ETHTOOL_GPERMADDR, room for 32 bytes
        arr = (ctypes.c_char * len(buf)).from_buffer(buf)
        ifreq = struct.pack("16sP", name.encode(), ctypes.addressof(arr)).ljust(40, b"\0")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            fcntl.ioctl(s.fileno(), 0x8946, ifreq)                    # SIOCETHTOOL
        size = struct.unpack_from("I", buf, 4)[0]
        raw = bytes(buf[8:8 + size])
    except (OSError, ValueError, struct.error):
        return current
    if size != 6 or not any(raw):
        return current
    return ":".join(f"{b:02x}" for b in raw)


def physical(root: Path) -> list[Nic]:
    """Every physical NIC in sysfs: an entry of /sys/class/net with a `device` link."""
    base = root / "sys/class/net"
    try:
        entries = sorted(base.iterdir(), key=lambda p: p.name)
    except OSError:
        return []
    out = []
    for d in entries:
        if not (d / "device").exists():
            continue          # virtual: bridge, bond, vlan, lo
        driver = d / "device" / "driver"
        speed = _int(d, "speed")
        out.append(Nic(name=d.name, mac=permanent_mac(root, d.name, _read(d, "address")),
                       driver=driver.resolve().name if driver.exists() else None,
                       carrier=_read(d, "carrier") == "1",
                       speed=speed if speed and speed > 0 else None))
    return out


def unmatched_ports(cfg: Config, nics: list[Nic]) -> list:
    """The ports of `cfg` that none of `nics` is: a port names its hardware by `mac`, the address burnt into the NIC
    (`Nic.mac` is the permanent one). A `clone_mac` is only what the port presents on the wire, so it identifies
    nothing: a file whose clone address is another machine's NIC would otherwise pass for one made for this box.
    The one rule `validate`, `ports` and `apply` share."""
    have = {(n.mac or "").lower() for n in nics}
    return [p for p in cfg.ports if p.mac.lower() not in have]


def nic_rows(root: Path, cfg: Config | None, nics: list[Nic] | None = None) -> list[dict]:
    """Every NIC in `nics` (default: every physical one) with its MAC and link, and, when there is a config, the port
    that MAC is configured as and its network and zone (matched by MAC, as the port is found at boot). Then one row
    for each configured port whose MAC no NIC has (`present` False). `cfg` None: the NICs only, which is all a box
    that is not set up yet can say. `position` is the NIC's place in `nics`, the order `factory-config` names
    them `nic0`, `nic1` ... in when `nics` is the wired list."""
    by_mac = {p.mac.lower(): p for p in cfg.ports} if cfg is not None else {}
    nics = physical(root) if nics is None else nics
    gone = {p.name for p in unmatched_ports(cfg, nics)} if cfg is not None else set()
    rows = []
    for i, nic in enumerate(nics):
        mac = (nic.mac or "").lower()
        p = by_mac.get(mac)
        net = next((n for n in cfg.networks if p is not None and p.name in n.ports), None) if cfg is not None else None
        rows.append({"nic": nic.name, "mac": mac or None, "driver": nic.driver, "carrier": nic.carrier,
                     "speed": nic.speed, "present": True, "port": p.name if p else None, "position": i,
                     "network": net.name if net else None, "zone": net.zone if net else None})
    for mac, p in by_mac.items():
        if p.name in gone:
            net = next((n for n in cfg.networks if p.name in n.ports), None)
            rows.append({"nic": None, "mac": mac, "driver": None, "carrier": False, "speed": None, "present": False,
                         "port": p.name, "position": None, "network": net.name if net else None,
                         "zone": net.zone if net else None})
    return rows


def link_text(row: dict) -> str:
    """One word or figure for a row's link: `missing`, `no link`, `up` (carrier, speed unknown) or `1000 Mb/s`."""
    if not row["present"]:
        return "missing"
    if not row["carrier"]:
        return "no link"
    return f"{row['speed']} Mb/s" if row["speed"] else "up"


def unconfigured(root: Path, cfg: Config) -> list[Nic]:
    """Physical NICs whose MAC no configured port has — matched by MAC, not by name."""
    known = {p.mac.lower() for p in cfg.ports}
    return [n for n in physical(root) if (n.mac or "").lower() not in known]


def pending_renames(root: Path, cfg: Config) -> list[tuple[str, str]]:
    """Ports whose configured name is not yet the kernel's name of that NIC.

    A rename lives in the port's .link file, which systemd-udevd applies at the next boot, so until
    then sysfs still shows the old name. Returns (kernel_name, configured_name) pairs, in config
    order. A configured port with no physical NIC is not a rename — it is just missing.
    """
    by_mac: dict[str, str] = {}
    for nic in physical(root):
        if nic.mac:
            by_mac.setdefault(nic.mac.lower(), nic.name)
    out = []
    for port in cfg.ports:
        kernel_name = by_mac.get(port.mac.lower())
        if kernel_name is not None and kernel_name != port.name:
            out.append((kernel_name, port.name))
    return out


def _network_of(cfg: Config, ip: ipaddress.IPv4Address) -> str | None:
    for n in cfg.networks:
        if n.proto == "static" and n.address:
            try:
                if ip in n.interface.network:
                    return n.name
            except ValueError:
                continue
    return None


def leases(root: Path, cfg: Config) -> list[Lease]:
    try:
        lines = (root / LEASE_FILE).read_text().splitlines()
    except OSError:
        return []
    out = []
    for line in lines:
        f = line.split()
        if len(f) != 5:
            continue
        try:
            expires = int(f[0])
            ip = ipaddress.IPv4Address(f[2])
        except ValueError:
            continue
        cid = f[4].lower()
        out.append(Lease(expires=expires or None, mac=f[1].lower(), ip=str(ip),
                         hostname=None if f[3] == "*" else f[3], network=_network_of(cfg, ip),
                         client_id=cid if cid != "*" and len(cid) <= 128 and all(c in "0123456789abcdef:" for c in cid)
                         else None))
    return out


def ports(root: Path, cfg: Config) -> list[Port]:
    ifaces = {i.name: i for i in interfaces(root, [p.name for p in cfg.ports])}
    out = []
    for p in cfg.ports:
        net = next((n for n in cfg.networks if p.name in n.ports), None)
        out.append(Port(port=p.name, network=net.name if net else None,
                        zone=net.zone if net else None, iface=ifaces[p.name]))
    return out
