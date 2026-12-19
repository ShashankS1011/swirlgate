"""Leases of a network that is no longer configured.

dnsmasq keeps its lease table in memory and writes every change to `/var/lib/swirlgate/dnsmasq.leases`; it reads
the file only when it starts. A lease whose network left the configuration (or was renumbered) is therefore
answered, name and address, until it expires, and a restart alone brings it back from the file. Dropping it
takes the file edited while dnsmasq is stopped: a running one rewrites the file from its own table.

Called when a change is confirmed, never when it is applied: a change on trial can still be rolled back, and the
network it removed then comes back with its leases. The same reason keeps the secrets of a removed section until
the confirm (apply.prune_secrets).

What stays, always: a lease inside any configured network's address range, whatever its age or whether that
network still serves DHCP (which covers a `[[host]]` reservation); every line that is not an IPv4 lease. The file also
holds the DHCPv6 server's `duid` line and IPv6 leases: this box runs no DHCPv6 server, and those lines are not
this module's to judge, so they are copied through untouched.
"""
from __future__ import annotations

import ipaddress
import os
from collections.abc import Callable
from pathlib import Path

from swirlgate import fsio, status
from swirlgate.config import Config

UNIT = "swirlgate-dnsmasq.service"


def kept_networks(cfg: Config) -> list[ipaddress.IPv4Network]:
    """The IPv4 networks a lease may belong to: every configured network's own. (A `[[host]]` must lie inside a
    network that has DHCP, so its address is covered.)"""
    return [n.interface.network for n in cfg.networks if n.interface is not None]


def _stale(line: str, nets: list[ipaddress.IPv4Network]) -> bool:
    """`<expiry> <mac> <ipv4> <name> <client id>`: true when the address is in none of `nets`. Anything else (the
    duid line, an IPv6 lease, a line that does not parse) is not judged."""
    f = line.split()
    if len(f) != 5 or not f[0].isdigit():
        return False
    try:
        ip = ipaddress.IPv4Address(f[2])
    except ValueError:
        return False
    return not any(ip in n for n in nets)


def split(text: str, cfg: Config) -> tuple[str, list[str]]:
    """(the file without the leases of no configured network, the lines dropped)."""
    nets = kept_networks(cfg)
    keep, dropped = [], []
    for line in text.splitlines(keepends=True):
        (dropped if _stale(line, nets) else keep).append(line)
    return "".join(keep), [d.strip() for d in dropped]


def prune(cfg: Config, root: Path, run: Callable) -> tuple[list[str], list[str]]:
    """Drop the stale leases from the file under `root`. Returns (leases dropped, failures). dnsmasq, when it runs,
    is stopped around the edit and started again; when it cannot be stopped nothing is edited (it would write the
    old table back)."""
    path = root / status.LEASE_FILE
    try:
        text = path.read_text()
    except OSError:
        return [], []
    new, dropped = split(text, cfg)
    if not dropped:
        return [], []
    running = run(["systemctl", "is-active", "--quiet", UNIT]).returncode == 0
    if running:
        r = run(["systemctl", "stop", UNIT])
        if r.returncode != 0:
            return [], [f"stopping {UNIT} to drop the leases of a removed network: {(r.stderr or r.stdout).strip()}"]
    failures = []
    try:
        st = path.stat()

        def own(tmp: Path) -> None:
            try:
                os.chown(tmp, st.st_uid, st.st_gid)
            except OSError:
                pass                                 # not root (a test), or the file's owner is already ours
        fsio.atomic_write(path, new, mode=st.st_mode & 0o777, prepare=own)
    except OSError as e:
        failures.append(f"the leases of a removed network could not be dropped: {e.strerror or e}")
        dropped = []
    if running:
        r = run(["systemctl", "start", UNIT])
        if r.returncode != 0:
            failures.append(f"starting {UNIT} again: {(r.stderr or r.stdout).strip()}")
    return dropped, failures
