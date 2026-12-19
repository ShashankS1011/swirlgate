"""packaging/debian/postinst places the SSH hardening (keys only, no root) only when it cannot lock the owner out:
every account that can become root has a key, or the box came from the installer, or the file is already there.
The SSH step runs here on a fake root with getent, sshd, systemctl and install stubbed."""
from tests.test_remove_keeps_network_up import REPO, Box, stub

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample alice@laptop\n"


def ssh_step():
    text = (REPO / "packaging/debian/postinst").read_text()
    return "#!/bin/sh\nset -e\n" + text[text.index("    # SSH: keys only, no root."):
                                       text.index("    if ! systemctl is-enabled systemd-networkd")]


def box(tmp_path, groups: dict[str, str], homes: dict[str, str] | None = None, appliance=False, present=False):
    b = Box(tmp_path)
    (b.root / "etc/ssh/sshd_config.d").mkdir(parents=True)
    if appliance:
        (b.root / "etc/swirlgate/appliance").write_text("")
    if present:
        (b.root / "etc/ssh/sshd_config.d/10-swirlgate.conf").write_text("x")
    homes = homes or {}
    cases = "".join(f'    group:{g}) echo "{g}:x:27:{m}";;\n' for g, m in groups.items())
    users = "".join(f'    passwd:{u}) echo "{u}:x:1000:1000::{h}:/bin/sh";;\n' for u, h in homes.items())
    stub(b.bin, "getent", f'case "$1:$2" in\n{cases}{users}    *) exit 2;;\nesac\n')
    stub(b.bin, "sshd", "exit 0\n")
    stub(b.bin, "install", f'echo "install $*" >> {b.log}\n')
    return b


def give_key(b, user, where="home"):
    home = b.root / "home" / user
    if where == "home":
        (home / ".ssh").mkdir(parents=True, exist_ok=True)
        (home / ".ssh/authorized_keys").write_text(KEY)
    else:
        (b.root / "run/swirlgate/ssh").mkdir(parents=True, exist_ok=True)
        (b.root / "run/swirlgate/ssh" / f"{user}.keys").write_text(KEY)
    return str(home)


def run(b):
    out = b.run("postinst-ssh", text=ssh_step())
    return [c for c in out if c.startswith("install -m 644")], b


def placed(b):
    return bool(run(b)[0])


def test_one_administrator_with_a_key_among_two_does_not_harden(tmp_path):
    b = box(tmp_path, {"sudo": "alice,bob"}, {"alice": str(tmp_path / "root/home/alice"), "bob": str(tmp_path / "root/home/bob")})
    give_key(b, "alice")
    assert not placed(b)


def test_every_administrator_with_a_key_hardens(tmp_path):
    b = box(tmp_path, {"sudo": "alice,bob"}, {"alice": str(tmp_path / "root/home/alice"), "bob": str(tmp_path / "root/home/bob")})
    give_key(b, "alice")
    give_key(b, "bob")
    assert placed(b)


def test_a_key_from_the_console_counts_for_its_account(tmp_path):
    b = box(tmp_path, {"sudo": "alice"}, {"alice": str(tmp_path / "root/home/alice")})
    give_key(b, "alice", "console")
    assert placed(b)


def test_a_key_in_an_ordinary_users_home_does_not_harden(tmp_path):
    b = box(tmp_path, {"sudo": "alice"}, {"alice": str(tmp_path / "root/home/alice"), "carol": str(tmp_path / "root/home/carol")})
    give_key(b, "carol")
    assert not placed(b)


def test_no_account_that_can_become_root_means_no_hardening(tmp_path):
    b = box(tmp_path, {}, {"carol": str(tmp_path / "root/home/carol")})
    give_key(b, "carol")
    assert not placed(b)


def test_every_admin_group_counts_and_root_does_not(tmp_path):
    homes = {u: str(tmp_path / "root/home" / u) for u in ("alice", "dave")}
    b = box(tmp_path, {"sudo": "root,alice", "wheel": "dave"}, homes)
    give_key(b, "alice")
    assert not placed(b)                    # dave, in wheel, has none
    give_key(b, "dave")
    assert placed(b)


def test_an_installer_box_is_hardened_without_any_key(tmp_path):
    assert placed(box(tmp_path, {"sudo": "swirlgateadmin"}, {"swirlgateadmin": str(tmp_path / "root/home/s")}, appliance=True))


def test_a_box_that_already_has_the_file_keeps_it(tmp_path):
    assert placed(box(tmp_path, {"sudo": "alice"}, {"alice": str(tmp_path / "root/home/alice")}, present=True))


def test_the_message_names_the_account_without_a_key(tmp_path):
    b = box(tmp_path, {"sudo": "alice,bob"}, {"alice": str(tmp_path / "root/home/alice"), "bob": str(tmp_path / "root/home/bob")})
    give_key(b, "alice")
    import subprocess
    import os
    out = b.script("postinst-ssh", ssh_step())
    r = subprocess.run(["sh", str(out)], env={**os.environ, "PATH": f"{b.bin}:/usr/bin:/bin"}, capture_output=True, text=True)
    assert "no SSH key yet for bob" in r.stdout and "alice" not in r.stdout.split("for bob")[0].split("accepts passwords")[-1]
