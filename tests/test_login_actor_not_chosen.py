"""A failed or refused console sign-in is written under a fixed actor that means "not signed in"; the name typed
into the form is only detail, bounded and free of control characters, and the brain's `events` never presents it
as an identity."""
from swirlgate import audit, db, mcp
from swirlgate.mcp_tokens import Client
from swirlgate.web.app import FAIL_LIMIT
from tests.conftest import EXAMPLE
from tests.web_util import env  # noqa: F401


def rows(running, *names):
    conn = db.connect(running.parent.parent / "console")
    try:
        return [(r["actor"], r["action"], r["detail"]) for r in
                conn.execute("SELECT actor, action, detail FROM audit WHERE action IN (%s) ORDER BY id"
                             % ",".join("?" * len(names)), names)]
    finally:
        conn.close()


def attempt(client, name):
    return client.post("/login", data={"username": name, "password": "wrong password"}, follow_redirects=False)


def test_a_typed_name_never_becomes_the_actor_of_a_failed_sign_in(env):
    client, csrf, stage, priv, running = env
    client.cookies.clear()
    for name in ("root", "brain:defender", "mcp:x", "admin"):
        attempt(client, name)
    got = rows(running, "login.fail")
    assert {a for a, _, _ in got} == {audit.NOT_SIGNED_IN}
    assert [d.split(" name: ", 1)[1] for _, _, d in got] == ["root", "brain:defender", "mcp:x", "admin"]
    assert all(d.startswith("testclient name: ") for _, _, d in got)


def test_the_typed_name_in_the_detail_is_bounded_and_has_no_control_characters(env):
    client, csrf, stage, priv, running = env
    client.cookies.clear()
    attempt(client, "a\r\nb\x00c\x1b[31m" + "x" * 300)
    [(_, _, detail)] = rows(running, "login.fail")
    name = detail.split(" name: ", 1)[1]
    assert len(name) <= 64 and name.isprintable() and "\n" not in detail


def test_a_refused_try_has_the_same_fixed_actor(env):
    client, csrf, stage, priv, running = env
    client.cookies.clear()
    for _ in range(FAIL_LIMIT + 1):
        attempt(client, "root")
    assert {a for a, _, _ in rows(running, "login.fail", "login.limited")} == {audit.NOT_SIGNED_IN}
    [(_, _, detail)] = rows(running, "login.limited")
    assert detail == "testclient name: root"


def events(conn, tmp_path):
    ctx = mcp.Context(running_text=lambda: EXAMPLE.read_text(), priv=lambda *a, **k: (1, {}), sys_root=tmp_path,
                      conn=conn, client=Client(1, "t", "brain", kind="mcp", mode="management",
                                               groups=frozenset({"brain", "alerts"})))
    got = next(t for t in mcp.TOOLS if t.name == "events").run(ctx, {"since_id": 0})["events"]
    return [e for e in got if e["action"].startswith("login.")]


def test_the_events_tool_gives_the_address_alone_and_never_a_typed_name_as_actor(tmp_path):
    conn = db.connect(tmp_path)
    audit.record(conn, audit.NOT_SIGNED_IN, "login.fail", "192.0.2.9 name: nobody")
    audit.record(conn, "brain:old", "login.fail", "192.0.2.10")            # a row an older version wrote
    audit.record(conn, "sshd", "login.fail", "192.0.2.11 ×3")
    got = [(e["actor"], e["detail"], e.get("unknown_user")) for e in events(conn, tmp_path)]
    assert got == [(audit.NOT_SIGNED_IN, "192.0.2.9", True), (audit.NOT_SIGNED_IN, "192.0.2.10", True),
                   ("sshd", "192.0.2.11 ×3", None)]


def test_a_real_account_name_in_the_detail_is_not_marked_unknown(tmp_path):
    from swirlgate import users
    conn = db.connect(tmp_path)
    users.create_first_admin(conn, "alice", "a long enough password")
    audit.record(conn, audit.NOT_SIGNED_IN, "login.fail", "192.0.2.9 name: alice")
    audit.record(conn, "alice", "login.fail", "192.0.2.9")                    # the older shape
    assert [e.get("unknown_user") for e in events(conn, tmp_path)] == [None, None]
