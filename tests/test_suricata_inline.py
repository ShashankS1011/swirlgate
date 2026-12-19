"""The inline counters of Suricata's stats record (ips mode): what the minute timer keeps of them."""
import json

from swirlgate import addon_summary as A

T0 = 1795600000.0


def stamp(t):
    import datetime
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000000+0000")


def stats(t, uptime, accepted, blocked, rejected=0, replaced=0, inline=True, reasons=None):
    s = {"uptime": uptime, "detect": {"engines": [{"rules_loaded": 100}]}}
    if inline:
        s["ips"] = {"accepted": accepted, "blocked": blocked, "rejected": rejected, "replaced": replaced}
        if reasons is not None:
            s["ips"]["drop_reason"] = reasons
    return json.dumps({"timestamp": stamp(t), "event_type": "stats", "stats": s}) + "\n"


def alert(t, action):
    return json.dumps({"timestamp": stamp(t), "event_type": "alert", "src_ip": "192.0.2.5",
                       "alert": {"severity": 2, "signature": "TEST rule", "signature_id": 1000001,
                                 "action": action}}) + "\n"


def run(tmp_path, state, text, now, append=True):
    eve = tmp_path / "eve.json"
    with eve.open("a" if append else "w") as w:
        w.write(text)
    return A.suricata(state, now, eve, tmp_path)


def test_the_newest_stats_record_gives_the_counters_since_start(tmp_path):
    out = run(tmp_path, {}, stats(T0, 600, 9000, 40, 3, 2) + stats(T0 + 60, 660, 9900, 45, 3, 2), T0 + 61)
    inline = out["inline"]
    assert (inline["accepted"], inline["blocked"], inline["rejected"], inline["replaced"]) == (9900, 45, 3, 2)
    assert inline["uptime_s"] == 660 and inline["at"] == int(T0 + 60)
    assert inline["restarted"] is False


def test_the_interval_is_the_change_since_the_previous_run(tmp_path):
    st: dict = {}
    run(tmp_path, st, stats(T0, 600, 9000, 40), T0 + 1)
    out = run(tmp_path, st, stats(T0 + 60, 660, 9900, 45), T0 + 61)["inline"]
    assert out["interval_s"] == 60
    assert out["interval"] == {"accepted": 900, "blocked": 5, "rejected": 0, "replaced": 0}


def test_the_first_sample_has_no_interval(tmp_path):
    out = run(tmp_path, {}, stats(T0, 86400, 9000, 40), T0 + 1)["inline"]
    assert out["interval"] is None and out["interval_s"] is None and out["blocked"] == 40


def test_a_run_without_a_new_stats_record_keeps_the_last_numbers(tmp_path):
    st: dict = {}
    run(tmp_path, st, stats(T0, 600, 9000, 40), T0 + 1)
    first = run(tmp_path, st, stats(T0 + 60, 660, 9900, 45), T0 + 61)["inline"]
    again = run(tmp_path, st, alert(T0 + 70, "allowed"), T0 + 90)["inline"]
    assert again == first


def test_counters_that_go_down_are_a_restart_and_count_from_zero(tmp_path):
    st: dict = {}
    run(tmp_path, st, stats(T0, 6000, 900000, 5000), T0 + 1)
    out = run(tmp_path, st, stats(T0 + 120, 40, 800, 3), T0 + 121)["inline"]
    assert out["restarted"] is True
    assert out["interval"]["accepted"] == 800 and out["interval"]["blocked"] == 3
    assert out["interval_s"] == 40


def test_a_restart_is_found_from_the_uptime_when_the_counters_are_already_larger(tmp_path):
    st: dict = {}
    run(tmp_path, st, stats(T0, 60, 10, 1), T0 + 1)
    out = run(tmp_path, st, stats(T0 + 600, 55, 5000, 80), T0 + 601)["inline"]
    assert out["restarted"] is True and out["interval"]["blocked"] == 80


def test_blocked_alerts_are_counted_apart_since_start_and_in_the_interval(tmp_path):
    st: dict = {}
    run(tmp_path, st, stats(T0, 600, 9000, 40), T0 + 1)
    text = (alert(T0 + 10, "blocked") + alert(T0 + 20, "allowed") + alert(T0 + 30, "blocked")
            + stats(T0 + 60, 660, 9900, 45))
    out = run(tmp_path, st, text, T0 + 61)["inline"]
    assert out["interval_rule_blocked"] == 2 and out["rule_blocked"] == 2
    out = run(tmp_path, st, alert(T0 + 70, "blocked") + stats(T0 + 120, 720, 9950, 46), T0 + 121)["inline"]
    assert out["interval_rule_blocked"] == 1 and out["rule_blocked"] == 3


def test_blocked_alerts_before_the_start_of_this_suricata_are_not_counted(tmp_path):
    text = alert(T0 - 5000, "blocked") + alert(T0 - 10, "blocked") + stats(T0, 30, 100, 1)
    out = run(tmp_path, {}, text, T0 + 1)["inline"]
    assert out["rule_blocked"] == 1


def test_stats_without_the_inline_block_show_nothing_rather_than_zeros(tmp_path):
    st: dict = {}
    out = run(tmp_path, st, stats(T0, 600, 9000, 40, inline=False), T0 + 1)
    assert "inline" not in out
    assert A.inline_view(out, T0 + 1) is None


def test_going_back_to_ids_drops_the_old_numbers(tmp_path):
    st: dict = {}
    assert "inline" in run(tmp_path, st, stats(T0, 600, 9000, 40), T0 + 1)
    out = run(tmp_path, st, stats(T0 + 60, 5, 0, 0, inline=False), T0 + 61)
    assert "inline" not in out


def test_a_log_with_no_stats_at_all_has_no_inline_section(tmp_path):
    assert "inline" not in run(tmp_path, {}, alert(T0, "allowed"), T0 + 1)


def test_garbage_counters_are_ignored(tmp_path):
    line = json.dumps({"timestamp": stamp(T0), "event_type": "stats",
                       "stats": {"uptime": 5, "ips": {"accepted": "many", "blocked": -1}}}) + "\n"
    assert "inline" not in run(tmp_path, {}, line, T0 + 1)


def test_the_view_gives_shares_and_leaves_out_the_rule_drops(tmp_path):
    st: dict = {}
    run(tmp_path, st, stats(T0, 600, 9000, 40), T0 + 1)
    text = alert(T0 + 10, "blocked") * 5 + stats(T0 + 60, 660, 18900, 140)
    sur = run(tmp_path, st, text, T0 + 61)
    v = A.inline_view(sur, T0 + 62)
    assert v["interval_total"] == 10000 and v["interval_pct"] == 1.0
    assert v["unexplained_pct"] == 0.95
    assert v["since_pct"] == round(100 * 140 / 19040, 2)


def test_a_sample_too_old_is_not_shown(tmp_path):
    sur = run(tmp_path, {}, stats(T0, 600, 9000, 40), T0 + 1)
    assert A.inline_view(sur, T0 + A.INLINE_FRESH + 5) is None


def test_the_read_stays_bounded_by_the_cursor(tmp_path):
    """Only the bytes appended since the last run are read: the inline counters add no second pass."""
    st: dict = {}
    eve = tmp_path / "eve.json"
    eve.write_text(stats(T0, 600, 9000, 40))
    A.suricata(st, T0 + 1, eve, tmp_path)
    off = st["cur"]["off"]
    A.suricata(st, T0 + 2, eve, tmp_path)
    assert st["cur"]["off"] == off


# --- why packets were dropped: the per-reason counters of the same record --------------------------

REASONS = {"decode_error": 0, "defrag_error": 0, "defrag_memcap": 0, "flow_memcap": 0, "flow_drop": 0,
           "applayer_error": 0, "applayer_memcap": 0, "rules": 0, "threshold_detection_filter": 0,
           "stream_error": 0, "stream_memcap": 0, "stream_midstream": 0, "stream_reassembly": 0,
           "stream_urgent": 0, "nfq_error": 0, "tunnel_packet_drop": 0}


def reasons(**over):
    return REASONS | over


def view_of(tmp_path, first, second):
    """The view after two stats records, the second a minute after the first."""
    st: dict = {}
    run(tmp_path, st, first, T0 + 1)
    return A.inline_view(run(tmp_path, st, second, T0 + 61), T0 + 62)


def test_the_reasons_are_kept_since_start_and_for_the_interval(tmp_path):
    st: dict = {}
    run(tmp_path, st, stats(T0, 600, 9000, 10, reasons=reasons(rules=1, flow_drop=9)), T0 + 1)
    out = run(tmp_path, st, stats(T0 + 60, 660, 9900, 14, reasons=reasons(rules=1, flow_drop=13)), T0 + 61)["inline"]
    assert out["drop_reasons"]["flow_drop"] == 13
    assert out["interval_drop_reasons"]["flow_drop"] == 4 and out["interval_drop_reasons"]["rules"] == 0


def test_a_flow_a_rule_dropped_is_not_dropped_without_a_rule(tmp_path):
    """One rule hit, then the rest of the flow dropped silently: 8 packets, one blocked alert."""
    v = view_of(tmp_path, stats(T0, 600, 9000, 0, reasons=reasons()),
                alert(T0 + 10, "blocked") + stats(T0 + 60, 660, 9000 + 992, 8, reasons=reasons(rules=1, flow_drop=7)))
    assert v["interval_breakdown"] == {"rule": 1, "rule_flow": 7, "midstream": 0, "invalid": 0, "memory": 0, "other": 0}
    assert v["unexplained_pct"] == 0.0 and v["unexplained_estimate"] is False


def test_a_restart_that_drops_open_flows_is_midstream(tmp_path):
    v = view_of(tmp_path, stats(T0, 6000, 900000, 5000, reasons=reasons(rules=5000)),
                stats(T0 + 60, 92, 0, 1213, reasons=reasons(flow_drop=1059, stream_midstream=154)))
    assert v["restarted"] is True
    assert v["interval_breakdown"]["midstream"] == 1213 and v["interval_breakdown"]["rule_flow"] == 0
    assert v["unexplained_pct"] == 100.0


def test_the_rest_of_flows_is_shared_among_what_started_them(tmp_path):
    v = view_of(tmp_path, stats(T0, 600, 9000, 0, reasons=reasons()),
                stats(T0 + 60, 660, 18000, 100, reasons=reasons(rules=10, stream_midstream=10, flow_drop=80)))
    b = v["interval_breakdown"]
    assert (b["rule"], b["rule_flow"], b["midstream"]) == (10, 40, 50)
    assert sum(b.values()) == 100
    assert v["unexplained_pct"] == round(100.0 * 50 / 9100, 2)


def test_other_reasons_are_grouped_in_plain_words(tmp_path):
    v = view_of(tmp_path, stats(T0, 600, 9000, 0, reasons=reasons()),
                stats(T0 + 60, 660, 18000, 31, reasons=reasons(
                    decode_error=1, stream_error=2, defrag_memcap=4, stream_memcap=8, applayer_error=16)))
    assert v["interval_breakdown"] == {"rule": 0, "rule_flow": 0, "midstream": 0, "invalid": 3, "memory": 12, "other": 16}


def test_blocked_packets_no_reason_names_are_other(tmp_path):
    v = view_of(tmp_path, stats(T0, 600, 9000, 0, reasons=reasons()),
                stats(T0 + 60, 660, 18000, 10, reasons=reasons(rules=4)))
    assert v["interval_breakdown"]["rule"] == 4 and v["interval_breakdown"]["other"] == 6


def test_without_the_reasons_the_estimate_stays_and_is_labelled(tmp_path):
    v = view_of(tmp_path, stats(T0, 600, 9000, 40), alert(T0 + 10, "blocked") * 5 + stats(T0 + 60, 660, 18900, 140))
    assert v["unexplained_pct"] == 0.95 and v["unexplained_estimate"] is True
    assert "interval_breakdown" not in v and "breakdown" not in v


def test_reasons_that_are_not_counters_are_ignored(tmp_path):
    junk = {"rules": 3, "x" * 80: 1, "Bad Name": 2, "stream_error": -1, "flow_drop": "many"}
    junk.update({f"k{i}": 1 for i in range(100)})
    out = run(tmp_path, {}, stats(T0, 600, 9000, 3, reasons=junk), T0 + 1)["inline"]
    assert out["drop_reasons"]["rules"] == 3 and len(out["drop_reasons"]) <= A.REASONS_MAX
    assert "stream_error" not in out["drop_reasons"] and "flow_drop" not in out["drop_reasons"]


def test_a_record_with_reasons_after_one_without_has_no_interval_breakdown(tmp_path):
    v = view_of(tmp_path, stats(T0, 600, 9000, 40), stats(T0 + 60, 660, 9900, 45, reasons=reasons(rules=45)))
    assert v["unexplained_estimate"] is True and "interval_breakdown" not in v
    assert v["breakdown"]["rule"] == 45
