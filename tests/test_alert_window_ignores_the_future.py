"""A box whose clock was set back reads eve.json lines stamped after its "now": they are from a clock that was ahead
and are not the last minutes' alerts. The window never counts them, so they open no incidents."""
import json
import time
from datetime import datetime, timezone

from swirlgate.addons import suricata_alerts

SRC, DST = "198.51.100.9", "192.0.2.20"


def line(at, sid=2019232):
    return json.dumps({"timestamp": datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f%z"),
                       "event_type": "alert", "src_ip": SRC, "src_port": 40000, "dest_ip": DST, "dest_port": 80,
                       "proto": "TCP", "alert": {"signature": "x", "signature_id": sid, "severity": 1,
                                                 "category": "c", "action": "allowed"}}, separators=(",", ":"))


def test_alerts_stamped_after_now_are_not_in_the_window(tmp_path):
    now = time.time()
    eve = tmp_path / "eve.json"
    eve.write_text("\n".join([line(now - 30), line(now + 365 * 86400), line(now + 3600, 2019233)]) + "\n")
    out = suricata_alerts.window(5, None, eve=eve, now=now, index=None)
    assert [(r["signature_id"], r["count"]) for r in out["rows"]] == [(2019232, 1)]


def test_a_few_seconds_ahead_is_still_now(tmp_path):
    now = time.time()
    eve = tmp_path / "eve.json"
    eve.write_text(line(now + 5) + "\n")
    assert len(suricata_alerts.window(5, None, eve=eve, now=now, index=None)["rows"]) == 1
