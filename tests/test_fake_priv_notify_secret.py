"""The fake root helper takes a notification secret for the same names the real one does."""
from tests.web_util import FakePriv


def fake(running=(), staged=()):
    priv = FakePriv()
    priv.nt = {"channels": {n: {"secret": False} for n in running}, "spool_dropped": 0, "spool": 0}
    priv.nt_staged = set(staged)
    return priv


def test_a_running_channel_takes_a_secret():
    priv = fake(running=["phone"])
    assert priv("notify-secret", "phone", input="token\n") == (0, {"set": True, "channel": "phone"})
    assert priv.nt["channels"]["phone"]["secret"] is True and priv.nt_secrets == {"phone"}


def test_a_channel_only_the_staged_configuration_has_takes_a_secret_too():
    priv = fake(staged=["hook"])
    assert priv("notify-secret", "hook", input="token\n")[0] == 0
    assert priv.nt_secrets == {"hook"} and "hook" not in priv.nt["channels"]
    assert priv("notify-secret", "hook", input="\n") == (0, {"set": False, "channel": "hook"})
    assert priv.nt_secrets == set()


def test_a_name_in_neither_is_refused_with_the_helpers_words():
    code, out = fake(running=["phone"], staged=["hook"])("notify-secret", "ghost", input="token\n")
    assert code == 2 and out["error"] == "no notification channel 'ghost' in the applied or the staged configuration"
