"""The upgrade check that ends a refusal records the confirmed config the way every other path does."""
import pytest

from swirlgate import apply, configcheck, notify
from tests.test_apply import GOOD
from tests.test_confirmed_basis import make


@pytest.fixture(autouse=True)
def sent(monkeypatch):
    out = []
    monkeypatch.setattr(notify, "emit", lambda *a, **k: out.append(a) or True)
    return out


def test_an_owner_mended_config_enters_the_history_before_it_becomes_the_confirmed_copy(tmp_path):
    mended = GOOD.replace("192.168.10.1/24", "192.168.30.1/24")
    p = make(tmp_path, mended, history=[GOOD], copy=GOOD)
    apply._write_state(p, **{**apply.read_state(p), "config_refused": {"at": 1, "problems": ["x"], "history": None, "fix": "y"}})
    configcheck.upgrade_check(p, notify_fn=lambda *a, **k: True)
    assert p.confirmed.read_text() == mended and apply.newest_history(p) == mended


