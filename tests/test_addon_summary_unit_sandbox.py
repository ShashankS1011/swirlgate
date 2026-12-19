"""The unit that writes the Status page's add-on counters runs as root every minute over files an attacker on
the wire can shape (Suricata's and Zeek's logs): it has the sandbox the root helper's read-only requests have,
with the one state directory it writes."""
from pathlib import Path

UNITS = Path(__file__).resolve().parent.parent / "packaging" / "systemd"


def settings(unit: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for line in (UNITS / unit).read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out.setdefault(k, []).append(v)
    return out


def test_the_summary_unit_is_sandboxed_like_the_read_only_helper():
    s, ro = settings("swirlgate-addon-summary.service"), settings("swirlgate-priv-ro@.service")
    for key in ("ProtectSystem", "ProtectHome", "PrivateTmp", "NoNewPrivileges", "RestrictSUIDSGID",
                "ProtectKernelTunables", "ProtectKernelModules", "ProtectKernelLogs", "ProtectControlGroups",
                "ProtectClock", "ProtectHostname", "LockPersonality", "RestrictRealtime", "RestrictNamespaces",
                "SystemCallArchitectures"):
        assert s.get(key) == ro[key], key


def test_the_summary_unit_may_write_only_what_the_summary_writes():
    from swirlgate import addon_summary
    paths = " ".join(settings("swirlgate-addon-summary.service")["ReadWritePaths"]).split()
    state = str(addon_summary.SUMMARY.parent)
    assert state in paths
    assert all(p.lstrip("-") in (state, "/run/swirlgate", "/var/lib/crowdsec/data") for p in paths)
    for written in (addon_summary.SUMMARY, addon_summary.CURSOR, addon_summary.SCANS):
        assert str(written.parent) in paths
