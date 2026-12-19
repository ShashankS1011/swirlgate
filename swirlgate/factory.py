"""The factory config: what a freshly installed swirlgate box runs before its owner configures it.

Written once by the installer (`swirlgate factory-config [--keymap LAYOUT]`), never again. The shape is
the one people know from home routers:

- Every wired NIC becomes a port pinned by MAC, named by its place on the bus: `nic0` is the NIC with the
  lowest PCI address, then `nic1`, `nic2` ... USB NICs come after every PCI one, so a dongle plugged in
  for the install never takes the WAN's name. The same box always gets the same names.
- `nic0` is the WAN: a DHCP client in zone `wan` (input and forward dropped, masquerade). It takes
  everything the upstream DHCP server offers, the DNS servers included (uplink_dns).
- `nic1` is the LAN: 192.168.2.1/24 in zone `lan` (input accepted; forwarded to `wan` by the one
  `lan → wan` forwarding), DHCP .100–.250 for 12 h; the box is the gateway and the DNS server. The console
  and SSH are reached from here, never from the WAN. The zone's `forward` is `reject`: in swirlgate it is
  the verdict for traffic to *every* zone no forwarding or rule covers (OpenWrt's means within the zone),
  so `accept` would open the LAN to each zone added later.
- Every other port is named but in no network: down until the owner assigns it.
- A box with one NIC cannot be a router yet: that NIC is a DHCP client in a `mgmt` zone, where the console
  answers, and nothing is routed.

Without this file swirlgate renders no firewall at all."""
from __future__ import annotations

import re
from pathlib import Path

from swirlgate import config, status

LAN_ADDRESS = "192.168.2.1/24"


class FactoryError(Exception):
    pass


def bus_key(root: Path, name: str) -> tuple[int, str]:
    """Where a NIC sits: (0, PCI address) for a PCI device, (1, its sysfs path) for anything else
    (USB). The PCI address of the NIC itself (0000:02:00.0), not the path to it, so a NIC behind a
    bridge sorts by its own bus number — the "lowest number" an owner reads in lspci."""
    try:
        dev = (root / "sys/class/net" / name / "device").resolve()
    except OSError:
        return (2, name)
    parts = dev.parts
    if "usb" not in " ".join(parts) and len(dev.name.split(":")) == 3:
        return (0, dev.name)
    return (1, str(dev))


def wired(root: Path) -> list[status.Nic]:
    """Physical Ethernet NICs, in bus order (`bus_key`): not Wi-Fi (a `wireless` or `phy80211`
    entry), ARPHRD_ETHER only."""
    out = []
    for nic in status.physical(root):
        d = root / "sys/class/net" / nic.name
        if (d / "wireless").exists() or (d / "phy80211").exists():
            continue
        try:
            if (d / "type").read_text().strip() not in ("", "1"):
                continue
        except OSError:
            pass
        if nic.mac:
            out.append(nic)
    return sorted(out, key=lambda n: bus_key(root, n.name))


def unmatched_ports(cfg: config.Config, nics: list[status.Nic]) -> list[config.Port]:
    """The ports of `cfg` that none of `nics` is, by permanent MAC (see `status.unmatched_ports`)."""
    return status.unmatched_ports(cfg, nics)


def describe(nics: list[status.Nic]) -> str:
    """The wired NICs, one per line, with the name `factory_config` gives each."""
    return "\n".join(f"  nic{i}  {n.name}  {n.mac.lower()}" + (f"  {n.driver}" if n.driver else "")
                     for i, n in enumerate(nics))


def pick(nics: list[status.Nic], ref: str) -> status.Nic:
    """The NIC `ref` means: its current kernel name, its MAC address, or its place in `nics` (bus order) as
    `nic0` or `0`, so `nic0` is the NIC that will be called that. When `ref` is the current name of one NIC and
    the place of another (a box whose NICs already carry another config's names), it is refused, not guessed."""
    ref = ref.strip()
    by_name = next((n for n in nics if n.name == ref), None)
    m = re.fullmatch(r"(?:nic)?(\d+)", ref)
    by_place = nics[int(m.group(1))] if m and int(m.group(1)) < len(nics) else None
    by_mac = next((n for n in nics if n.mac.lower() == ref.lower()), None)
    if by_name is not None and by_place is not None and by_name is not by_place:
        raise FactoryError(f"{ref} is ambiguous: it is the kernel's name of {by_name.name} ({by_name.mac.lower()}), "
                           f"and the name factory-config gives the NIC at that place, {by_place.name} "
                           f"({by_place.mac.lower()}). Pass the MAC address instead:\n{describe(nics)}")
    found = by_name or by_place or by_mac
    if found is None:
        raise FactoryError(f"{ref} is not a wired NIC of this box. "
                           + ("Its wired NICs, in the order factory-config names them:\n" + describe(nics)
                              + "\nPass one by its current name, its MAC address or its nicN name, "
                                "for example --mgmt " + nics[0].name if nics else "It has none."))
    return found


def factory_config(nics: list[status.Nic], mgmt: str | None = None, hostname: str = "swirlgate",
                   keymap: str | None = None) -> str:
    """`nics` in bus order (what `wired` returns). `mgmt` (the NIC the installer used, named as `pick` reads it)
    is only checked: it must be one of them. The names and roles follow the bus order alone."""
    if not nics:
        raise FactoryError("this box has no wired NIC")
    if mgmt is not None:
        pick(nics, mgmt)
    router = len(nics) >= 2
    lines = ["# swirlgate factory config, written by the installer. Change it on the console.",
             ("# nic0 is the WAN (DHCP client): plug it into your modem or upstream network. nic1 is the LAN,\n"
              f"# {LAN_ADDRESS.split('/')[0]}: plug your computer in there; the console is https://{LAN_ADDRESS.split('/')[0]}:{config.CONSOLE_PORT}."
              if router else
              "# One NIC: nic0 is a DHCP client and the console answers there. Nothing is routed."),
             "", "[system]", f'hostname = "{hostname}"']
    if keymap:                        # the layout the password was typed on; the box keeps it
        lines.append(f'keymap = "{keymap}"')
    lines.append("")
    for i, nic in enumerate(nics):
        lines += ["[[port]]", f'name = "nic{i}"', f'mac = "{nic.mac.lower()}"',
                  f"# was {nic.name}" + (f", {nic.driver}" if nic.driver else ""), ""]
    if not router:
        lines += ["[[zone]]", 'name = "mgmt"', 'input = "accept"', 'output = "accept"', 'forward = "reject"', "",
                  "[[network]]", 'name = "mgmt"', 'ports = ["nic0"]', 'proto = "dhcp"', 'zone = "mgmt"', ""]
    else:
        lines += ["[[zone]]", 'name = "wan"', 'input = "drop"', 'forward = "drop"', "masquerade = true", "",
                  "[[zone]]", 'name = "lan"', 'input = "accept"', 'forward = "reject"', "",
                  "[[forwarding]]", 'src = "lan"', 'dest = "wan"', "",
                  "[[network]]", 'name = "wan"', 'ports = ["nic0"]', 'proto = "dhcp"', 'zone = "wan"', "",
                  "[[network]]", 'name = "lan"', 'ports = ["nic1"]', f'address = "{LAN_ADDRESS}"', 'zone = "lan"', "",
                  "[dhcp.lan]", "start = 100", "limit = 151", 'lease = "12h"', ""]
    text = "\n".join(lines)
    _, errors = config.loads(text)
    if errors:                      # a bug here, not the owner's: refuse rather than install it
        raise FactoryError("; ".join(str(e) for e in errors))
    return text
