"""What the firewall reports of failed console sign-ins: a try the rate limit refused is an audit row
(`login.limited`, bounded), and a failed sign-in for a name that is no account is marked for the brain."""
import json

import pytest

from swirlgate import audit, db, mcp, users
from swirlgate.mcp_tokens import Client
from swirlgate.web.app import FAIL_LIMIT
from tests.conftest import EXAMPLE
from tests.web_util import env  # noqa: F401


def rows(running, *actions):
    conn = db.connect(running.parent.parent / "console")
    try:
        return [(r["actor"], r["action"], r["detail"]) for r in
                conn.execute("SELECT actor, action, detail FROM audit WHERE action IN (%s) ORDER BY id"
                             % ",".join("?" * len(actions)), actions)]
    finally:
        conn.close()


def attempt(client, name="nobody"):
    return client.post("/login", data={"username": name, "password": "wrong password"}, follow_redirects=False)


def sign_out_first(client):
    client.cookies.clear()


def test_tries_the_limit_refused_are_audit_rows_and_the_failures_stay_as_they_were(env):
    client, csrf, stage, priv, running = env
    sign_out_first(client)
    codes = [attempt(client).status_code for _ in range(FAIL_LIMIT + 3)]
    assert codes == [401] * FAIL_LIMIT + [429] * 3
    got = rows(running, "login.fail", "login.limited")
    assert [a for _, a, _ in got] == ["login.fail"] * FAIL_LIMIT + ["login.limited"] * 3
    assert {d for _, _, d in got} == {"testclient name: nobody"}      # the client address, then the typed name


def test_a_flood_past_the_limit_writes_no_more_rows_than_the_limit_allows(env):
    client, csrf, stage, priv, running = env
    sign_out_first(client)
    for _ in range(FAIL_LIMIT + 40):
        attempt(client)
    assert len(rows(running, "login.limited")) == FAIL_LIMIT


def test_the_name_of_a_refused_try_is_cut_to_a_user_names_characters(env):
    client, csrf, stage, priv, running = env
    sign_out_first(client)
    for _ in range(FAIL_LIMIT):
        attempt(client)
    attempt(client, "root src=192.0.2.9\nlogin ok " + "x" * 200)
    [(actor, action, detail)] = rows(running, "login.limited")
    assert action == "login.limited" and actor == audit.NOT_SIGNED_IN
    typed = detail.split(" name: ", 1)[1]
    assert typed.isprintable() and len(typed) <= 64 and "\n" not in detail


# --- what the brain reads ------------------------------------------------------------------------------------

def ctx(tmp_path, conn):
    root = tmp_path / "root"
    (root / "var/lib/swirlgate").mkdir(parents=True)
    text = EXAMPLE.read_text()
    return mcp.Context(running_text=lambda: text, priv=lambda *a, **k: (1, {}), sys_root=root, conn=conn,
                       client=Client(1, "test", "brain", kind="mcp", mode="management",
                                     groups=frozenset({"brain", "alerts"})))


def events(c):
    got = next(t for t in mcp.TOOLS if t.name == "events").run(c, {"since_id": 0})["events"]
    return [e for e in got if e["action"].startswith("login.")]


def test_a_failed_sign_in_for_a_name_that_is_no_account_is_marked(tmp_path):
    conn = db.connect(tmp_path)
    users.create_first_admin(conn, "alice", "a long enough passphrase")
    for action, name in (("login.fail", "alice"), ("login.fail", "nobody"), ("login.fail", "sshd"),
                         ("login.limited", "nobody"), ("login.limited", "alice"), ("login.limited", "")):
        audit.record(conn, audit.NOT_SIGNED_IN, action, audit.login_detail("192.0.2.50", name))
    audit.record(conn, "nobody", "login.ok", "192.0.2.50")
    audit.record(conn, "sshd", "login.fail", "192.0.2.51")                # sshd's own row: never marked
    got = [(e["action"], e.get("unknown_user")) for e in events(ctx(tmp_path, conn))]
    assert got == [("login.fail", None), ("login.fail", True), ("login.fail", True), ("login.limited", True),
                   ("login.limited", None), ("login.limited", True), ("login.ok", None), ("login.fail", None)]
    conn.close()


def test_rows_with_no_unknown_name_are_as_before(tmp_path):
    conn = db.connect(tmp_path)
    users.create_first_admin(conn, "alice", "a long enough passphrase")
    audit.record(conn, audit.NOT_SIGNED_IN, "login.fail", audit.login_detail("192.0.2.50", "alice"))
    [row] = events(ctx(tmp_path, conn))
    assert set(row) == {"id", "time", "local_time", "actor", "action", "detail"}
    conn.close()


def test_the_events_answer_holds_no_typed_name(tmp_path):
    conn = db.connect(tmp_path)
    audit.record(conn, audit.NOT_SIGNED_IN, "login.fail", audit.login_detail("192.0.2.50", "nobody"))
    [row] = events(ctx(tmp_path, conn))
    assert row["unknown_user"] is True
    assert json.dumps(row).count("nobody") == 0
    conn.close()


def signal_after(env, tmp_path, names):
    """The `login.failures` signal the agent raises after the console answered one sign-in try per name."""
    from swirlagent.signals import Poll, SignalState, evaluate
    client, csrf, stage, priv, running = env
    sign_out_first(client)
    for name in names:
        attempt(client, name)
    conn = db.connect(running.parent.parent / "console")
    answer = next(t for t in mcp.TOOLS if t.name == "events").run(ctx(tmp_path, conn), {"since_id": 0})
    conn.close()
    found = evaluate(None, Poll(0.0, "monitoring", {"events": answer}), SignalState())
    return [x for x in found if x.code == "login.failures"]


def test_five_unknown_names_and_three_refused_tries_for_it_reach_the_agent_as_a_signal(env, tmp_path):
    """The whole path: the console's answers, the audit rows, the `events` tool, the agent's rules."""
    [s] = signal_after(env, tmp_path, ["nobody"] * (FAIL_LIMIT + 3))
    assert s.facts["count"] == FAIL_LIMIT and s.facts["unknown_user"] == FAIL_LIMIT + 3 and s.facts["rate_limited"] == 3


@pytest.mark.parametrize("names", [["admin"] * (FAIL_LIMIT + 5),              # own name, then refused tries
                                   ["admn"] + ["admin"] * 7])                  # a typo in the name, then own-name tries
def test_an_account_holder_hammering_the_sign_in_is_no_signal(env, tmp_path, names):
    assert signal_after(env, tmp_path, names) == []


def test_a_name_that_sanitises_to_nothing_is_no_account(env, tmp_path):
    [s] = signal_after(env, tmp_path, ["***"] * (FAIL_LIMIT + 3))
    assert s.facts["rate_limited"] == 3 and s.facts["unknown_user"] == FAIL_LIMIT + 3


def test_ten_failures_of_a_real_account_are_the_ordinary_signal(tmp_path):
    from swirlagent.signals import Poll, SignalState, evaluate
    conn = db.connect(tmp_path)
    users.create_first_admin(conn, "alice", "a long enough passphrase")
    for _ in range(10):
        audit.record(conn, "alice", "login.fail", "192.0.2.50")
    answer = next(t for t in mcp.TOOLS if t.name == "events").run(ctx(tmp_path, conn), {"since_id": 0})
    conn.close()
    [s] = [x for x in evaluate(None, Poll(0.0, "monitoring", {"events": answer}), SignalState())
           if x.code == "login.failures"]
    assert s.facts == {"count": 10, "addresses": 1}


def test_an_older_firewalls_rows_are_as_before(tmp_path):
    from swirlagent.signals import Poll, SignalState, evaluate
    answer = {"events": [{"id": i, "time": 1, "actor": "nobody", "action": "login.fail", "detail": "192.0.2.50"}
                         for i in range(1, 9)], "last_id": 8, "truncated": False, "untrusted": []}
    assert [x for x in evaluate(None, Poll(0.0, "monitoring", {"events": answer}), SignalState())
            if x.code == "login.failures"] == []
