"""The sender in the first minutes of a boot: a send that fails only because the host has no route yet is tried
again a few times, bounded, and a failure after that is one line, never a failed unit."""
import errno
import time
import urllib.error

from swirlgate import notify
from tests.test_notify import Box, hook

REAL_SEND = notify.send


def unreachable():
    return urllib.error.URLError(OSError(errno.ENETUNREACH, "Network is unreachable"))


def box_with_a_message(tmp_path):
    b = Box(tmp_path, hook())
    b.emit("system", "urgent", "Booted with a management network only", "text", now=time.time())
    return b


def run(b, monkeypatch, sleeps, uptime=10.0, net_up_after=None):
    """send_after_boot with the box's fake network: it comes up after `net_up_after` failed requests."""
    def fake_send(cfg):
        if net_up_after is not None and len(b.net.reqs) >= net_up_after:
            b.net.fail = None
        return REAL_SEND(cfg, b.net, spool=b.spool, state=b.state, secrets_dir=b.secrets, host="gw-test")
    monkeypatch.setattr(notify, "send", fake_send)
    return notify.send_after_boot(b.cfg, sleep=sleeps.append, uptime=lambda: uptime)


def test_a_message_goes_out_in_the_same_run_once_the_address_arrives(tmp_path, monkeypatch):
    b = box_with_a_message(tmp_path)
    b.net.fail = unreachable()
    sleeps = []
    run(b, monkeypatch, sleeps, net_up_after=2)
    assert len(b.net.reqs) == 3 and sleeps == [notify.RETRY_GAP] * 2
    assert b.waiting() == []


def test_the_retries_are_bounded_and_end_with_one_line(tmp_path, monkeypatch, capsys):
    b = box_with_a_message(tmp_path)
    b.net.fail = unreachable()
    sleeps = []
    run(b, monkeypatch, sleeps)
    assert len(b.net.reqs) == notify.RETRY_TRIES + 1 and len(sleeps) == notify.RETRY_TRIES
    assert sum(sleeps) <= 30
    err = capsys.readouterr().err.strip().splitlines()
    assert len(err) == 1 and "Traceback" not in err[0]
    assert len(b.waiting()) == 1                       # still queued for the timer


def test_a_timer_run_long_after_boot_does_not_wait_or_retry(tmp_path, monkeypatch, capsys):
    b = box_with_a_message(tmp_path)
    b.net.fail = unreachable()
    sleeps = []
    run(b, monkeypatch, sleeps, uptime=notify.RETRY_BOOT_WINDOW + 1)
    assert len(b.net.reqs) == 1 and sleeps == [] and capsys.readouterr().err == ""


def test_another_failure_is_not_retried(tmp_path, monkeypatch):
    b = box_with_a_message(tmp_path)
    b.net.fail = urllib.error.HTTPError("https://hooks.example.net/h", 500, "boom", {}, None)
    sleeps = []
    run(b, monkeypatch, sleeps)
    assert len(b.net.reqs) == 1 and sleeps == []


def test_an_unreachable_network_leaves_the_unit_green(tmp_path, monkeypatch, capsys):
    b = box_with_a_message(tmp_path)
    b.net.fail = unreachable()
    monkeypatch.setattr(notify, "sender_config", lambda root=None: (b.cfg, "the configuration"))
    monkeypatch.setattr(notify, "send", lambda cfg: REAL_SEND(cfg, b.net, spool=b.spool, state=b.state,
                                                               secrets_dir=b.secrets, host="gw-test"))
    monkeypatch.setattr(notify, "_uptime", lambda: 400.0)
    monkeypatch.setattr(notify.time, "sleep", lambda s: None)
    assert notify.main(["send"]) == 0
    assert "Traceback" not in capsys.readouterr().err


def test_the_sender_does_not_wait_for_the_uplink():
    """A boot starts the sender without blocking; ordering it after network-online.target holds a message back for as
    long as the uplink takes to come up, or to time out, although the destination may be reachable on the LAN. The
    retry above covers a destination that is not reachable yet."""
    from pathlib import Path
    unit = (Path(__file__).resolve().parent.parent / "packaging/systemd/swirlgate-notify.service").read_text()
    assert "network-online.target" not in unit
    assert "After=network.target" in unit.splitlines()
