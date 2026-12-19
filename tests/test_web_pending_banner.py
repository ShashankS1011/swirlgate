"""The banner above every page says what the Pending page says: a trial that can be confirmed shows the countdown
sentence, one that cannot be kept or that nothing will roll back says that instead."""
from swirlgate import apply

from tests.test_web_i18n import real_tr, set_language  # noqa: F401
from tests.web_util import env  # noqa: F401

COUNTDOWN = "Confirm it</a> before the countdown ends"


def _banner(client):
    return client.get("/").text.split('<div class="banner pending"', 1)[1].split("</div>", 1)[0]


def test_a_trial_that_can_be_confirmed_keeps_the_countdown_sentence(env):
    client, _, _, priv, _ = env
    priv.state = {"state": "pending", "deadline": 10 ** 10, "started": 1}
    assert COUNTDOWN in _banner(client)


def test_a_trial_that_cannot_be_kept_does_not_promise_a_countdown(env):
    client, _, _, priv, _ = env
    priv.state = {"state": "pending", "deadline": 10 ** 10, "started": 1, "unsettled": {"why": "x", "at": 1}}
    banner = _banner(client)
    assert COUNTDOWN not in banner and "rolls itself back" not in banner
    assert apply.NOT_CONFIRMABLE in banner.replace("&#39;", "'") and 'href="/changes/pending"' in banner


def test_a_trial_nothing_will_roll_back_says_so_in_the_banner(env):
    client, _, _, priv, _ = env
    priv.state = {"state": "pending", "deadline": 10 ** 10, "started": 1, "no_timer": "x"}
    banner = _banner(client)
    assert COUNTDOWN not in banner and "Nothing will roll this change back by itself" in banner


def test_the_banner_of_a_blocked_trial_is_in_turkish(env, real_tr):
    client, csrf, _, priv, _ = env
    set_language(client, csrf, "tr")
    priv.state = {"state": "pending", "deadline": 10 ** 10, "started": 1, "no_timer": "x"}
    banner = _banner(client)
    assert "kendiliğinden geri alacak hiçbir şey kalmadı" in banner
    assert "Nothing will roll" not in banner and "countdown" not in banner and "geri sayım" not in banner
