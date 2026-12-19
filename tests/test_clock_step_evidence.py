"""A firewall whose clock was set back must not hand out evidence stamped after its own now as "recent": not from the
alert window or its severe index, not from the brain's alert tool, not from the scan summary's minutes."""
import json
import time
from datetime import datetime, timezone

from swirlgate import addon_summary as A
from swirlgate.addons import suricata_alerts
from tests.test_addon_summary import SCANNER, NOW, conn_rec, origin, run_scans, zeek_logs
from tests.test_mcp_tools import Priv, alert, call, ctx, rows

YEAR = 365 * 86400
SRC, DST = "198.51.100.9", "192.0.2.20"


def eve_line(at, sid=2019232, src=SRC):
    return json.dumps({"timestamp": datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f%z"),
                       "event_type": "alert", "src_ip": src, "src_port": 40000, "dest_ip": DST, "dest_port": 80,
                       "proto": "TCP", "alert": {"signature": "x", "signature_id": sid, "severity": 1,
                                                 "category": "c", "action": "allowed"}}, separators=(",", ":"))


def test_the_severe_index_does_not_bring_rows_dated_after_now_into_the_window(tmp_path):
    """The index remembers the severity-1 alerts of the last hours; after a step back every one of them is dated
    later than the box's now."""
    real = time.time()
    eve, index = tmp_path / "eve.json", tmp_path / "index.json"
    eve.write_text("".join(eve_line(real - 60 - i, src=f"198.51.100.{i + 1}") + "\n" for i in range(40)))
    here = suricata_alerts.window(10, None, eve=eve, now=real, index=index)
    assert len(here["rows"]) == 40
    back = suricata_alerts.window(10, None, eve=eve, now=real - YEAR, index=index)
    assert back["rows"] == [] and back["severe_sources"] == []
    again = suricata_alerts.window(10, None, eve=eve, now=real, index=index)       # the clock is corrected
    assert len(again["rows"]) == 40


def test_the_alerts_tool_drops_a_row_dated_after_now(tmp_path):
    alerts = [alert(2001, 60, severity=1), alert(2002, -3600, severity=1, src="198.51.100.8"),
              alert(2003, -365 * 86400, severity=1, src="198.51.100.9")]
    priv = Priv(suricata_window=(0, rows(alerts)), crowdsec_status=(2, {}), zeek_status=(2, {}))
    s = call("alerts", ctx(tmp_path, priv))["suricata"]
    assert [r["sid"] for r in s["by_sid"]] == [2001]
    assert [x["src"] for x in s["sources"]] == ["198.51.100.7"]
    assert s["alerts"] == 1


def test_scan_minutes_of_a_clock_that_was_ahead_are_not_the_last_ten_minutes(tmp_path):
    zeek_logs(tmp_path, "".join(conn_rec(SCANNER, f"192.0.2.{i}", 443, "S0", t=NOW) for i in range(1, 30)))
    assert origin(run_scans(tmp_path, NOW), SCANNER)["responders"] == 29
    assert run_scans(tmp_path, NOW - YEAR)["origins"] == []                  # the clock is set back a year
    assert run_scans(tmp_path, NOW)["origins"] == []                         # and corrected: minutes of the wrong period are gone


def test_a_scan_minute_a_few_seconds_ahead_still_counts(tmp_path):
    zeek_logs(tmp_path, conn_rec(SCANNER, "192.0.2.10", 443, "S0", t=NOW) * 3)
    run_scans(tmp_path, NOW)
    assert origin(run_scans(tmp_path, NOW - 30), SCANNER) is not None


def test_a_state_with_minutes_in_the_future_is_trimmed():
    scan = {SCANNER: {str(int(NOW // 60) + 10_000): {"c": 5, "f": 5, "sf": 5, "n": 1, "r": {}, "x": False, "v": 3},
                      str(int(NOW // 60)): {"c": 1, "f": 1, "sf": 1, "n": 0, "r": {}, "x": False, "v": 3}}}
    kept = A._scan_trim(scan, NOW)[SCANNER]
    assert list(kept) == [str(int(NOW // 60))]


def test_the_row_cap_never_evicts_the_real_rows_for_rows_dated_after_now(tmp_path, monkeypatch):
    """After a step back the index holds rows of the clock that was ahead; they are dated after now and are the
    last to be of use. The cap takes them out first, and the real rows are not what the index is "incomplete" for."""
    monkeypatch.setattr(suricata_alerts, "INDEX_ROWS", 3)
    real = time.time()
    eve, index = tmp_path / "eve.json", tmp_path / "idx.json"
    eve.write_text("".join(eve_line(real - 300 + 60 * i, src=f"198.51.100.{i + 1}") + "\n" for i in range(3))
                   + "".join(eve_line(real + YEAR + 60 * i, src=f"198.51.100.{i + 20}") + "\n" for i in range(5)))
    suricata_alerts.window(10, None, eve=eve, now=real, index=index)
    held = json.loads(index.read_text())
    sources = sorted(r["key"][2] for r in held["rows"].values())
    assert sources == ["198.51.100.1", "198.51.100.2", "198.51.100.3"]
    assert held["dropped_to"] is None or held["dropped_to"] < real
    assert len(suricata_alerts.window(10, None, eve=eve, now=real, index=index)["rows"]) == 3


def zeek_state_run(tmp_path, state, now, text):
    zeek_logs(tmp_path, text)
    return A.zeek(state, now, tmp_path / "zeek", tmp_path)


def test_hosts_an_origin_reached_under_a_clock_that_was_ahead_count_as_first_reached_after_the_correction(tmp_path):
    state: dict = {}
    zeek_state_run(tmp_path, state, NOW + YEAR, conn_rec(SCANNER, "192.0.2.10", 443, "S0", t=NOW + YEAR))
    zeek_state_run(tmp_path, state, NOW, conn_rec(SCANNER, "192.0.2.10", 443, "S0", t=NOW))
    assert state["scan"][SCANNER][str(int(NOW // 60))]["n"] == 1
    assert max(state["scan"][SCANNER][A.SEEN].values()) <= int(NOW // 60)


def test_a_device_seen_by_a_clock_that_was_ahead_is_not_seen_in_the_future(tmp_path):
    state: dict = {}
    zeek_state_run(tmp_path, state, NOW + YEAR, conn_rec(SCANNER, "192.0.2.10", 443, "S0", t=NOW + YEAR))
    assert state["seen"][SCANNER] <= NOW + YEAR
    zeek_state_run(tmp_path, state, NOW, "")
    assert state["seen"][SCANNER] <= NOW
