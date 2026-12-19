"""`status` says a PPPoE network is up while its ppp device is up, whatever word the kernel uses for it."""
import pytest

from swirlgate import mcp
from tests.conftest import EXAMPLE


def pppoe_ctx(tmp_path, operstate):
    text = EXAMPLE.read_text().replace('address = "100.64.0.2/30"\ngateway = "100.64.0.1"\nzone = "wan"',
                                       'proto = "pppoe"\nusername = "user@example.net"\nzone = "wan"')
    assert 'proto = "pppoe"' in text
    if operstate is not None:
        d = tmp_path / "sys/class/net/ppp-wan"
        d.mkdir(parents=True)
        (d / "operstate").write_text(operstate + "\n")
    return mcp.Context(running_text=lambda: text, priv=lambda *a, **k: (0, {}), sys_root=tmp_path)


def wan(c):
    tool = next(t for t in mcp.TOOLS if t.name == "status")
    return next(n for n in tool.run(c, {})["networks"] if n["network"] == "wan")


@pytest.mark.parametrize("operstate, up, present", [("up", True, True), ("unknown", True, True),
                                                    ("down", False, True), (None, False, False)])
def test_pppoe_up_follows_the_ppp_device(tmp_path, operstate, up, present):
    row = wan(pppoe_ctx(tmp_path, operstate))
    assert (row["up"], row["present"]) == (up, present)


def test_unknown_is_not_up_for_a_static_network(tmp_path):
    d = tmp_path / "sys/class/net/lan1"
    d.mkdir(parents=True)
    (d / "operstate").write_text("unknown\n")
    c = mcp.Context(running_text=lambda: EXAMPLE.read_text(), priv=lambda *a, **k: (0, {}), sys_root=tmp_path)
    assert wan(c)["up"] is False


@pytest.mark.parametrize("operstate, session", [("unknown", True), ("up", True), ("down", False), (None, False)])
def test_uplink_reads_the_session_from_the_helper_and_the_link_from_the_port(tmp_path, operstate, session):
    """`uplink` does not read the ppp device's operstate at all: the session is the helper's answer, the link is the
    port under it."""
    c = pppoe_ctx(tmp_path, operstate)
    c.priv = lambda *a, **k: (0, {"up": session, "password_set": True, "address": "198.51.100.2" if session else None})
    tool = next(t for t in mcp.TOOLS if t.name == "uplink")
    row = next(r for r in tool.run(c, {})["uplinks"] if r["network"] == "wan")
    assert row["pppoe"]["session_up"] is session
    assert row["link_present"] is False and row["link_up"] is False
