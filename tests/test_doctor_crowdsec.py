"""doctor's `crowdsec` check: the add-on, the bouncer's unit, its registration and its key."""
import json
import subprocess

import pytest

from swirlgate import apply, doctor
from swirlgate import crowdsec_sync as cs
from tests.conftest import EXAMPLE

KEY = "k3yFromTheLocalApi0123456789abcdefghijklmnop="


def runner(state="active", bouncers=(cs.BOUNCER_NAME,), list_rc=0):
    def run(argv):
        if argv[:2] == ["systemctl", "is-active"]:
            return subprocess.CompletedProcess(argv, 0 if state == "active" else 3, state + "\n", "")
        if argv[:3] == ["cscli", "bouncers", "list"]:
            return subprocess.CompletedProcess(argv, list_rc, json.dumps([{"name": n} for n in bouncers]), "")
        raise AssertionError(argv)
    return run


def box(tmp_path, key=KEY, section="\n[crowdsec]\n"):
    paths = apply.Paths(root=tmp_path)
    paths.running.parent.mkdir(parents=True)
    paths.running.write_text(EXAMPLE.read_text() + section)
    yaml = tmp_path / cs.BOUNCER_YAML.relative_to("/")
    yaml.parent.mkdir(parents=True)
    yaml.write_text("api_url: http://127.0.0.1:8080/\n" + (f"api_key: {key}\n" if key is not None else ""))
    return paths


def check(tmp_path, run=None, is_root=True):
    return doctor.check_crowdsec(tmp_path, run or runner(), is_root=is_root)


def test_the_good_state_is_quiet(tmp_path):
    box(tmp_path)
    c = check(tmp_path)
    assert (c.name, c.level) == ("crowdsec", "ok") and "registered" in c.detail


def test_nothing_to_check_without_a_config_or_a_crowdsec_section(tmp_path):
    assert check(tmp_path).level == "skip"
    box(tmp_path, section="")
    assert check(tmp_path).level == "skip"


@pytest.mark.parametrize("key", [None, "", "${API_KEY}", "<API_KEY>", "'<API_KEY>'"])
def test_a_placeholder_key_warns_with_the_way_out(tmp_path, key):
    box(tmp_path, key=key if key is not None else None)
    if key is not None:
        (tmp_path / cs.BOUNCER_YAML.relative_to("/")).write_text(f"api_key: {key}\n")
    c = check(tmp_path)
    assert c.level == "warn" and "no API key" in c.detail
    assert c.fix.startswith("Apply [crowdsec] again") and f"cscli bouncers add {cs.BOUNCER_NAME} -o raw" in c.fix
    assert "systemctl restart crowdsec-firewall-bouncer.service" in c.fix


def test_an_unregistered_bouncer_warns(tmp_path):
    box(tmp_path)
    c = check(tmp_path, runner(bouncers=()))
    assert c.level == "warn" and "no bouncer registered" in c.detail and c.fix.startswith("Apply [crowdsec] again")


def test_a_vendor_named_registration_with_a_real_key_and_an_active_unit_is_quiet(tmp_path):
    box(tmp_path)
    c = check(tmp_path, runner(bouncers=("cs-firewall-bouncer-1766000000",)))
    assert c.level == "ok"


def test_no_bouncer_registered_at_all_warns(tmp_path):
    box(tmp_path)
    assert check(tmp_path, runner(bouncers=("",)[:0])).level == "warn"


def test_a_bouncer_list_that_cannot_be_read_warns(tmp_path):
    box(tmp_path)
    assert check(tmp_path, runner(list_rc=1)).level == "warn"


@pytest.mark.parametrize("state", ["inactive", "failed", "activating"])
def test_a_bouncer_unit_that_is_not_active_warns(tmp_path, state):
    box(tmp_path)
    c = check(tmp_path, runner(state=state))
    assert c.level == "warn" and state in c.detail and c.fix.startswith("Apply [crowdsec] again")


def test_a_half_configured_package_warns_with_the_finish_command(tmp_path, monkeypatch):
    box(tmp_path)
    status = tmp_path / "var/lib/dpkg/status"
    status.parent.mkdir(parents=True)
    status.write_text("Package: crowdsec\nStatus: install ok half-configured\nVersion: 1\n\n")
    from swirlgate.addons import needs
    # the test fixture answers "installed" for every add-on; the real answer also looks at dpkg's file
    monkeypatch.setattr(needs, "installed", lambda name, root=tmp_path: not needs.unfinished(name, root))
    c = check(tmp_path)
    assert c.level == "warn" and "not fully installed" in c.detail and "dpkg --configure -a" in c.fix


def test_a_missing_add_on_names_the_install_command(tmp_path, addon_files):
    box(tmp_path)
    addon_files.missing = {"crowdsec"}
    c = check(tmp_path)
    assert c.level == "warn" and "addon-install crowdsec" in c.fix


def test_without_root_only_the_unit_is_judged(tmp_path):
    box(tmp_path, key="${API_KEY}")
    assert check(tmp_path, is_root=False).level == "ok"
    assert check(tmp_path, runner(state="failed"), is_root=False).level == "warn"


def test_the_check_is_listed_in_run_all_and_never_fails(tmp_path):
    box(tmp_path, key="${API_KEY}")
    assert check(tmp_path).level != "fail"
    assert "check_crowdsec(root, run, is_root)" in open(doctor.__file__).read()
