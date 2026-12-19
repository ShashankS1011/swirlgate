"""A boot that falls back to an earlier config refills the timed actions' sets in the activation of that config: the
early-boot unit that loads them is skipped for such a boot, so this is what keeps an isolation or a block in force."""
import pytest

from swirlgate import apply, notify
from swirlgate.modules import firewall
from tests.test_boot_fallback import NEWER, box
from tests.test_apply import GOOD, Runner


@pytest.fixture(autouse=True)
def quiet(monkeypatch):
    monkeypatch.setattr(notify, "emit", lambda *a, **k: True)


def test_the_fallback_activation_reloads_the_firewall_with_the_ledgers_refill(tmp_path):
    p = box(tmp_path, NEWER, {"20251201-100000.toml": GOOD})
    apply.boot(p, [firewall.MODULE])
    run = Runner()
    apply.boot_state(p, run, [firewall.MODULE])
    assert apply.read_state(p)["boot_fallback"]["used"] == "20251201-100000.toml"
    assert ["python3", "-m", "swirlgate.egress", "reload"] in run.calls


def test_the_refill_reads_the_actions_ledger():
    from swirlgate import actions, egress
    assert ("actions", actions.current_script) == egress._set_scripts()[1][:2]


def test_ending_the_fallback_reloads_the_firewall_when_the_ruleset_differs(tmp_path):
    from tests.test_apply import OTHER
    p = box(tmp_path, NEWER, {"20251201-100000.toml": GOOD})
    apply.boot(p, [firewall.MODULE])
    apply.boot_state(p, Runner(), [firewall.MODULE])
    p.running.write_text(OTHER)                     # the owner fixed the file: a different config than the fallback's
    run = Runner()
    out = apply.reactivate(p, run, [firewall.MODULE])
    assert out["state"] == "idle" and not apply.read_state(p).get("boot_fallback")
    assert ["python3", "-m", "swirlgate.egress", "reload"] in run.calls
