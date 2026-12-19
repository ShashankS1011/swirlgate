"""A way back in when no confirmed config can be rendered at boot.

The boot fallback (swirlgate/apply.py) runs the newest config of the history that this code renders. When none
renders, the box would come up with no network and its owner would need a keyboard and a screen. The documents
are still readable as TOML even when this code refuses them, so this finds in them the network the owner reached
the box by (a network in a zone that lets the console in, with a fixed address and no gateway, or a DHCP client) and
builds the smallest config that brings it up again: that network and its ports, one zone that accepts input
and forwards nothing. No routing, no uplink, no DHCP or DNS service, no add-on: the owner can sign in to the
console and SSH, and repair the config from there.

Where to take the network from, in this order, each used only when the one before gives nothing:

  1. the documents (the running file, then the history, newest first) when one names the network with a fixed
     address or a DHCP client;
  2. the record the last confirm left (`management.json` in the state directory): the address and ports of the
     management network of the configuration that was confirmed last, kept because /run, where the network files
     of a render live, is gone after a reboot;
  3. a DHCP client on the ports of the network the documents still describe as the management network when only its
     address cannot be read. A client never serves addresses, so it is safe on any network the port may face.

The ports are named for what the NICs carry now, not renamed: a `.link` file written during this boot comes after
udev has named the NICs. It is for that boot only and is never written to /etc or the history. Where nothing names
such a network, there is nothing safe to build: starting the factory config instead would put a DHCP server on a NIC
that may face somebody else's network, so the box then stays without a network and says so on its screen."""
from __future__ import annotations

import array
import fcntl
import ipaddress
import json
import socket
import struct
import tomllib
from collections.abc import Callable
from pathlib import Path

import tomli_w

from swirlgate import apply, config, fsio

RECORD = "management.json"          # in the state directory: what the last confirm knew of the management network
SYSFS = Path("/sys")
SIOCETHTOOL = 0x8946
ETHTOOL_GPERMADDR = 0x20


def _static(value) -> bool:
    try:
        return isinstance(value, str) and ipaddress.IPv4Interface(value).version == 4
    except ValueError:
        return False


def _networks(data: dict):
    """(network, its port documents) for every network a console could be reached on: its zone lets input in and is no
    uplink, it has ports, no gateway, and every port is described. Whether its address can be read is not asked."""
    zones = {z["name"]: z for z in data.get("zone", []) if isinstance(z, dict) and isinstance(z.get("name"), str)}
    ports = {p["name"]: p for p in data.get("port", [])
             if isinstance(p, dict) and isinstance(p.get("name"), str) and isinstance(p.get("mac"), str)}
    for net in data.get("network", []):
        if not isinstance(net, dict) or not isinstance(net.get("ports"), list) or not net["ports"]:
            continue
        zone = zones.get(net.get("zone"))
        if zone is None or zone.get("input") != "accept" or zone.get("masquerade") is True:
            continue                       # a zone that keeps the console out, or an uplink
        if net.get("proto", "static") not in ("static", "dhcp") or net.get("gateway"):
            continue
        if any(not isinstance(n, str) or n not in ports for n in net["ports"]):
            continue                       # a VLAN or a port the document does not describe
        yield net, [ports[n] for n in net["ports"]]


def management(data: dict) -> dict | None:
    """The network the owner most likely reached the box by, as `{"proto", "address", "ports": [...]}`, or None.
    A fixed address has to be readable; a network that is a DHCP client needs none."""
    for net, ports in _networks(data):
        proto = net.get("proto", "static")
        if proto == "static" and not _static(net.get("address")):
            continue
        return {"proto": proto, "address": net.get("address") if proto == "static" else None, "ports": ports}
    return None


def unaddressed(data: dict) -> dict | None:
    """The ports of a network the documents describe as a fixed-address management network whose address cannot be
    read, to be run as a DHCP client, or None."""
    for net, ports in _networks(data):
        if net.get("proto", "static") == "static" and not _static(net.get("address")):
            return {"proto": "dhcp", "address": None, "ports": ports}
    return None


def _permanent_address(name: str) -> str | None:
    """The address a NIC was made with, in lower case, or None. The kernel keeps it next to the address the NIC carries
    now (the one a clone or a driver's reset changed); only the ethtool interface returns it, sysfs has no file."""
    try:
        buf = array.array("B", struct.pack("II", ETHTOOL_GPERMADDR, 32) + bytes(32))
        ifr = struct.pack("16sP16x", name.encode(), buf.buffer_info()[0])
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            fcntl.ioctl(sock.fileno(), SIOCETHTOOL, ifr)
        size = struct.unpack_from("II", buf, 0)[1]
        if not 0 < size <= 32:
            return None
        text = ":".join(f"{b:02x}" for b in buf[8:8 + size])
    except (OSError, ValueError, struct.error, OverflowError):
        return None
    return text if config.MAC_RE.match(text) and set(text) != {"0", ":"} else None


def current_names(sysfs: Path = SYSFS, permanent_of: Callable[[str], str | None] | None = None) -> dict[str, str]:
    """{MAC address in lower case: the name its NIC carries now} for the physical NICs (a bridge, a VLAN or a tunnel
    has no `device` entry and often shares a MAC). A NIC is found by the address it was made with and by the one it
    carries now: a warm reboot can leave a cloned address on it, and the config names a port by its permanent one.
    Where the two differ, a permanent address wins over another NIC's current one. `permanent_of`: how a NIC's permanent
    address is read (by name); by default the kernel's, and only for the real /sys: a directory made up for a test
    names NICs that are none of this machine's."""
    if permanent_of is None and sysfs == SYSFS:
        permanent_of = _permanent_address
    permanent: dict[str, str] = {}
    carried: dict[str, str] = {}
    base = sysfs / "class" / "net"
    try:
        entries = sorted(base.iterdir())
    except OSError:
        return {}
    for nic in entries:
        try:
            if not (nic / "device").exists():
                continue
            mac = (nic / "address").read_text().strip().lower()
        except OSError:
            continue
        carried.setdefault(mac, nic.name)
        if permanent_of is not None and (perm := permanent_of(nic.name)) is not None:
            permanent.setdefault(perm, nic.name)
    return {**carried, **permanent}


def _port_names(macs: list[str], names: dict[str, str]) -> list[str]:
    """The name each port gets: the one its NIC carries now when this config can use it, else `m<i>` (the boot then
    renames the NIC, see apply.align_port_names)."""
    chosen: list[str] = []
    for i, mac in enumerate(macs):
        want = names.get(mac.lower())
        chosen.append(want if want and config.NAME_RE.match(want) and want not in chosen and want != "mgmt" else f"m{i}")
    if len(set(chosen)) != len(chosen):
        return [f"m{i}" for i in range(len(macs))]
    return chosen


def build(found: dict, names: dict[str, str] | None = None) -> str | None:
    """The management-only config for what `management` (or `unaddressed`) found, as TOML, or None when the result
    does not pass this code's own checks."""
    macs = [p["mac"] for p in found["ports"]]
    given = _port_names(macs, names or {})
    doc: dict = {"port": [{"name": n, "mac": m} for n, m in zip(given, macs)],
                 "zone": [{"name": "mgmt", "input": "accept", "output": "accept", "forward": "reject"}],
                 "network": [{"name": "mgmt", "ports": given, "zone": "mgmt", "proto": found["proto"]}]}
    if found["proto"] == "static":
        doc["network"][0]["address"] = found["address"]
    text = tomli_w.dumps(doc)
    cfg, errors = config.loads(text)
    if errors:
        return None
    try:
        apply.render(cfg)
    except Exception:                      # noqa: BLE001 — not buildable here: the next source
        return None
    return text


def remember(paths: apply.Paths, text: str) -> None:
    """Keep what the management network of the confirmed configuration `text` was, for the boot that cannot read the
    documents. Never raises: a confirm does not depend on it."""
    try:
        found = management(tomllib.loads(text))
        record = {"proto": found["proto"], "address": found["address"],
                  "ports": [{"mac": p["mac"]} for p in found["ports"]]} if found else None
        target = paths.state_dir / RECORD
        if record is None:
            target.unlink(missing_ok=True)
        else:
            fsio.atomic_write(target, json.dumps(record), mode=0o644)
    except (OSError, ValueError, KeyError, TypeError):
        pass


def _recorded(paths: apply.Paths) -> dict | None:
    try:
        data = json.loads((paths.state_dir / RECORD).read_text())
        ports = [{"mac": p["mac"]} for p in data["ports"]]
        if (not ports or any(not isinstance(p["mac"], str) for p in ports) or data["proto"] not in ("static", "dhcp")
                or (data["proto"] == "static" and not _static(data.get("address")))):
            return None
        return {"proto": data["proto"], "address": data.get("address"), "ports": ports}
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _where(text: str) -> str:
    cfg, _ = config.loads(text)
    net = cfg.networks[0]
    return f"{', '.join(net.ports)} at {net.address}" if net.proto == "static" else f"{', '.join(net.ports)}, an address from DHCP"


def derive(paths: apply.Paths, sysfs: Path = SYSFS,
           permanent_of: Callable[[str], str | None] | None = None) -> tuple[str, str, str] | None:
    """(config text, where it came from, a one-line description) for the last resort, taken from the first source
    that gives one (see the module text); None when none does."""
    names = current_names(sysfs, permanent_of)
    documents: list[tuple[str, dict]] = []
    sources: list[tuple[str, Path]] = []
    if paths.running.is_file():
        sources.append(("swirlgate.toml", paths.running))
    sources += [(n, paths.history / n) for n in reversed(apply.history_names(paths))]
    for name, path in sources:
        try:
            documents.append((name, tomllib.loads(path.read_text())))
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
            continue
    for name, data in documents:
        found = management(data)
        if found and (text := build(found, names)):
            return text, name, _where(text)
    recorded = _recorded(paths)
    if recorded and (text := build(recorded, names)):
        return text, "the record of the last confirmed configuration", _where(text)
    for name, data in documents:
        found = unaddressed(data)
        if found and (text := build(found, names)):
            return text, f"{name} (its management address cannot be read: a DHCP client on its port)", _where(text)
    return None
