"""The console tests' fake root helper refuses what the real one refuses: a call the socket would not take, a verb it
has no answer for, a secret with no input, a record that is in neither configuration, an action request the helper
would not run."""
import json

import pytest

from tests.web_util import FakePriv, env  # noqa: F401  (the fixture)


def test_a_call_the_socket_would_refuse_fails_the_test():
    priv = FakePriv()
    with pytest.raises(AssertionError, match="would refuse"):
        priv("not-a-verb")
    with pytest.raises(AssertionError, match="would refuse"):
        priv("counters", "extra")                       # the wrong number of arguments
    with pytest.raises(AssertionError, match="would refuse"):
        priv("addon-data", "-x")                        # an argument that is an option
    with pytest.raises(AssertionError, match="would refuse"):
        priv("wg-psk", "wg0", "peer")                   # a verb that is not the console's
    assert priv.calls == []


def test_a_test_that_sends_hostile_input_gets_the_sockets_own_answer():
    priv = FakePriv()
    priv.refusals_ok = True
    code, out = priv("addon-data", "")
    assert code == 2 and out["error"].startswith("swirlgate-priv: refused: ")


def test_a_verb_the_fake_does_not_answer_fails_unless_the_test_lists_it():
    priv = FakePriv()
    with pytest.raises(AssertionError, match="no answer for 'doctor-accept'"):
        priv("doctor-accept", input="{}")
    priv.unanswered.add("doctor-accept")
    assert priv("doctor-accept", input="{}") == (2, {"error": "?"})


@pytest.mark.parametrize("verb,args", [("pppoe-password", ()), ("brain-model-key", ()), ("ipsec-psk", ("office",)),
                                       ("acme-secret", ("cloudflare",))])
def test_a_secret_verb_with_no_input_changes_nothing(verb, args):
    priv = FakePriv()
    code, out = priv(verb, *args, input=None)
    assert code == 2 and "got no input" in out["error"] and "nothing was changed" in out["error"]
    assert priv.pppoe["password_set"] is False


def test_an_empty_line_clears_only_where_the_table_says_so():
    priv = FakePriv()
    assert "cannot be stored" in priv("pppoe-password", input="\n")[1]["error"]
    assert "cannot be stored" in priv("ipsec-psk", "office", input="\n")[1]["error"]
    assert priv("acme-secret", "cloudflare", input="\n")[0] == 0
    assert priv("brain-model-key", input="\n")[1] == {"set": False}


def test_a_secret_for_a_record_in_neither_configuration_is_refused(env):
    client, csrf, stage, priv, running = env
    code, out = priv("ipsec-psk", "ghost", input="a-long-enough-pre-shared-key-2026\n")
    assert code == 2 and "no tunnel named 'ghost' in the running or the staged config" in out["error"]
    code, out = priv("brain-model-key", input="sk-test-key\n")
    assert code == 2 and "no [brain.model]" in out["error"]
    code, out = priv("acme-secret", "no-such-provider", input="\n")
    assert code == 2 and out["error"].startswith("provider: ")


def test_the_password_is_checked_as_the_helper_checks_it():
    priv = FakePriv()
    assert priv("pppoe-password", input='a"b\n')[0] == 2
    assert priv("pppoe-password", input="plain-password\n") == (0, {"set": True, "restarted": False})


def test_addon_remove_data_notes_who_asked_and_knows_the_builtin_one():
    priv = FakePriv()
    code, out = priv("addon-remove-data", "ai", input="alice\n")
    assert code == 2 and "no data of its own" in out["error"]
    priv("addon-remove-data", "suricata", input="alice\n")
    assert priv.actors == [("addon-remove-data", "alice"), ("addon-remove-data", "alice")]
    assert priv("addon-remove-data", "nothing", input="alice\n")[0] == 2
    priv.data_blocked = "the running configuration still has [openvpn]"
    assert priv("addon-remove-data", "openvpn", input="alice\n")[0] == 2


def request(**over):
    return json.dumps({"kind": "block_ip", "target": "203.0.113.9", "minutes": 30, "reason": "t", "actor": "admin",
                       **over})


def test_an_action_request_is_validated_as_the_helper_validates_it():
    priv = FakePriv()
    assert priv("action-add", input=request())[0] == 0
    for bad, why in ((request(minutes=0), "minutes"), (request(minutes=True), "request is"),
                     (request(kind="drop"), "unknown kind"), (request(target="not-an-address"), ""),
                     (request(reason="a\nb"), "reason"), (json.dumps({"kind": "block_ip"}), "request is"),
                     (json.dumps({"kind": "block_ip", "target": "203.0.113.9", "other": 1}), "request is"),
                     ("{", "not one JSON object")):
        code, out = priv("action-add", input=bad)
        assert code == 2 and why in out["error"], (bad, out)


def test_force_in_an_action_request_is_what_the_socket_refuses_for_the_console():
    priv = FakePriv()
    with pytest.raises(AssertionError, match="force"):
        priv("action-add", input=request(force=True))
    assert priv("action-add", input=request(force=False))[0] == 0
