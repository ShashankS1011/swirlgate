"""A configuration the sweep cannot read says nothing about which records exist: the sweep then removes nothing."""
import pytest

from swirlgate import pending_secrets
from swirlgate.apply import Paths

GOOD = ('[[notify]]\nname = "phone"\nkind = "telegram"\nchat = "100200300"\n')


@pytest.fixture
def box(tmp_path):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    secret = tmp_path / "etc/swirlgate/notify/phone.secret"
    secret.parent.mkdir(parents=True)
    secret.write_text("TOKEN\n")
    pending_secrets._write(tmp_path, [(pending_secrets.NOTIFY, "phone")])
    return p, secret


@pytest.mark.parametrize("which", ["running", "pending", "staged"])
@pytest.mark.parametrize("text", ["[[notify]\nname = ", '[[notify]]\nname = "phone"\nflux = 1\n', "\x00\x00"])
def test_an_unreadable_config_makes_the_sweep_do_nothing(box, which, text):
    p, secret = box
    staged = p.state_dir / "console" / "staged.toml"
    target = {"running": p.running, "pending": p.pending, "staged": staged}[which]
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)
    if which != "running":
        p.running.write_text("")                           # a running config without the record: it would go
    assert pending_secrets.sweep(p, staged=staged) == []
    assert secret.is_file() and pending_secrets.pending(p.root) == [(pending_secrets.NOTIFY, "phone")]


def test_a_missing_config_is_no_records_as_before(box):
    p, secret = box
    assert len(pending_secrets.sweep(p)) == 1 and not secret.exists()


def test_a_readable_config_that_has_the_record_keeps_the_secret_and_drops_the_entry(box):
    p, secret = box
    p.running.write_text(GOOD)
    assert pending_secrets.sweep(p) == [] and secret.is_file() and pending_secrets.pending(p.root) == []
