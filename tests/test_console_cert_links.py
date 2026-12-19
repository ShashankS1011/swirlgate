"""The console's directory belongs to the console's user. Root, which makes and restores the certificate pair
there, must never read through a link planted in it, write into a name that user can swap, or trust a copy of the
saved pair that user could have replaced."""
import os
import subprocess
from pathlib import Path

import pytest

from swirlgate import console_cert, safefs


def real(argv):
    return subprocess.run(argv, capture_output=True, text=True)


def make_pair(d: Path, name: str, cn: str = "gw.example.net", mode: int = 0o600) -> tuple[Path, Path]:
    d.mkdir(parents=True, exist_ok=True)
    crt, key = d / f"{name}.crt", d / f"{name}.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-days", "30", "-subj", f"/CN={cn}", "-addext", f"subjectAltName=DNS:{cn}",
                    "-keyout", str(key), "-out", str(crt)], check=True, capture_output=True)
    key.chmod(mode)
    return crt, key


@pytest.fixture
def box(tmp_path):
    root = tmp_path / "root"
    secret_crt, secret_key = make_pair(root / "etc/swirlgate/pki", "ca", cn="vpn-ca")
    console = root / console_cert.CONSOLE_DIR
    console.mkdir(parents=True)
    return root, console, secret_crt, secret_key


def test_links_in_the_old_saved_pair_place_do_not_copy_a_root_only_key(box):
    root, console, secret_crt, secret_key = box
    (console / "selfsigned.key").symlink_to(secret_key)
    (console / "selfsigned.crt").symlink_to(secret_crt)
    (console / "tls.key").write_text("garbage")
    (console / "tls.crt").write_text("garbage")
    out = console_cert.ensure(root, real, host="gw.example.net")
    assert out["made"] == "new"
    assert (console / "tls.key").read_bytes() != secret_key.read_bytes()
    assert not (console / "tls.key").is_symlink()
    assert not any(p.read_bytes() == secret_key.read_bytes() for p in console.iterdir() if not p.is_symlink())


def test_the_daily_deploy_in_self_signed_mode_does_not_copy_a_linked_key(box):
    root, console, secret_crt, secret_key = box
    make_pair(console, "tls", cn="gw.example.net")
    before = (console / "tls.key").read_bytes()
    (console / "selfsigned.key").symlink_to(secret_key)
    (console / "selfsigned.crt").symlink_to(secret_crt)
    out = console_cert.deploy(root, real)
    assert out == {"changed": False, "error": None}
    assert (console / "tls.key").read_bytes() == before


def test_a_linked_served_pair_is_replaced_and_what_it_pointed_at_is_untouched(box):
    root, console, secret_crt, secret_key = box
    want = secret_key.read_bytes(), secret_key.stat().st_mode
    (console / "tls.key").symlink_to(secret_key)
    (console / "tls.crt").symlink_to(secret_crt)
    out = console_cert.ensure(root, real, host="gw.example.net")
    assert out["made"] == "new" and "plain file" in out["why"]
    assert (secret_key.read_bytes(), secret_key.stat().st_mode) == want
    assert not (console / "tls.key").is_symlink() and not (console / "tls.crt").is_symlink()


def test_the_saved_pair_in_the_root_only_directory_comes_back(box):
    root, console, *_ = box
    crt, key = console_cert._selfsigned_of(root)
    make_pair(crt.parent, "selfsigned")
    out = console_cert.ensure(root, real)
    assert out["made"] == "restored" and (console / "tls.key").read_bytes() == key.read_bytes()
    assert oct(crt.parent.stat().st_mode & 0o777) == "0o700"


def test_a_saved_pair_in_the_old_place_moves_when_it_is_self_signed_for_this_box(box):
    root, console, *_ = box
    make_pair(console, "selfsigned", cn="gw.example.net")
    old = (console / "selfsigned.key").read_bytes()
    out = console_cert.ensure(root, real, host="gw.example.net")
    crt, key = console_cert._selfsigned_of(root)
    assert out["made"] == "restored" and out["key_changed"] is False
    assert key.read_bytes() == old and (console / "tls.key").read_bytes() == old
    assert not (console / "selfsigned.key").exists() and not (console / "selfsigned.crt").exists()
    assert oct(key.stat().st_mode & 0o777) == "0o600"


@pytest.mark.parametrize("cn", ["another.example.net"])
def test_a_saved_pair_for_another_name_is_not_moved_and_not_used(box, cn):
    root, console, *_ = box
    make_pair(console, "selfsigned", cn=cn)
    out = console_cert.ensure(root, real, host="gw.example.net")
    assert out["made"] == "new"
    assert not console_cert._selfsigned_of(root)[1].exists()
    assert (console / "selfsigned.key").exists()


def test_a_saved_pair_that_is_not_self_signed_is_not_moved(box, tmp_path):
    root, console, *_ = box
    ca_crt, ca_key = make_pair(tmp_path / "ca", "ca", cn="ca.example.net")
    key = console / "selfsigned.key"
    subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key)], check=True,
                   capture_output=True)
    csr = tmp_path / "x.csr"
    subprocess.run(["openssl", "req", "-new", "-key", str(key), "-subj", "/CN=gw.example.net", "-out", str(csr)],
                   check=True, capture_output=True)
    subprocess.run(["openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
                    "-CAcreateserial", "-days", "30", "-out", str(console / "selfsigned.crt")], check=True,
                   capture_output=True)
    assert console_cert.ensure(root, real, host="gw.example.net")["made"] == "new"
    assert not console_cert._selfsigned_of(root)[1].exists()


def test_a_second_name_for_the_saved_key_is_refused(box, tmp_path):
    root, console, *_ = box
    make_pair(console, "selfsigned")
    os.link(console / "selfsigned.key", tmp_path / "other-name")
    assert console_cert.ensure(root, real, host="gw.example.net")["made"] == "new"
    assert not console_cert._selfsigned_of(root)[1].exists()


def test_a_link_swapped_in_between_the_steps_is_replaced_not_followed(box, monkeypatch):
    root, console, secret_crt, secret_key = box
    want = secret_key.read_bytes()
    real_install = safefs.install

    def swap_then_install(dst, name, data, mode, owner=None):
        if name in ("tls.key", "tls.crt"):
            target = console / name
            target.unlink(missing_ok=True)
            target.symlink_to(secret_key if name == "tls.key" else secret_crt)
        real_install(dst, name, data, mode, owner)

    monkeypatch.setattr(safefs, "install", swap_then_install)
    console_cert.ensure(root, real, host="gw.example.net")
    assert secret_key.read_bytes() == want
    assert not (console / "tls.key").is_symlink()
    assert console_cert.check_pair(console / "tls.crt", console / "tls.key") is None


def test_the_new_key_is_never_made_inside_the_console_directory(box):
    root, console, *_ = box
    seen = []

    def run(argv):
        seen.append(sorted(p.name for p in console.iterdir()))
        assert not any(str(console) + "/" in a for a in argv), argv
        return real(argv)

    console_cert.ensure(root, run, host="gw.example.net")
    assert seen == [[]]


def test_a_link_where_the_directory_should_be_is_refused(tmp_path):
    root = tmp_path / "root"
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (root / "var/lib/swirlgate").mkdir(parents=True)
    (root / console_cert.CONSOLE_DIR).symlink_to(elsewhere)
    with pytest.raises(OSError):
        console_cert.ensure(root, real, host="gw.example.net")
    assert list(elsewhere.iterdir()) == []


def test_acme_with_a_linked_served_key_does_not_issue_or_copy_it(box):
    root, console, secret_crt, secret_key = box
    (console / "tls.key").symlink_to(secret_key)
    (console / "tls.crt").symlink_to(secret_crt)
    import json
    from swirlgate import acme_secret
    p = root / str(console_cert.SETTINGS).lstrip("/")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"tls": "acme", "name": "gw.example.net", "provider": "cloudflare", "staging": False,
                             "email": None}))
    acme_secret.write(root, "cloudflare", "tok-1234567890")
    calls = []

    def run(argv):
        calls.append(argv[0])
        if argv[0] == "dpkg-query":
            return subprocess.CompletedProcess(argv, 0, "install ok installed", "")
        return real(argv)

    out = console_cert.renew(root, run)
    assert out["ok"] is False and "certbot" not in calls
    assert not any(secret_key.read_bytes() == p.read_bytes() for p in console.iterdir() if p.is_file() and not p.is_symlink())
