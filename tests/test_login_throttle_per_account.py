"""A successful sign-in clears the failures recorded for its own account name only: a viewer who signs in between
guesses at an administrator's password does not reset the count of those guesses."""
from tests.web_util import PASSWORD, env  # noqa: F401
from swirlgate.web.app import FAIL_LIMIT


def try_login(client, name, password):
    return client.post("/login", data={"username": name, "password": password}, follow_redirects=False).status_code


def test_a_viewers_success_does_not_reset_the_guesses_at_the_admin(env):
    client, csrf, *_ = env
    client.post("/users", data={"csrf": csrf, "username": "eve", "password": PASSWORD, "role": "viewer"})
    client.cookies.clear()
    for _ in range(FAIL_LIMIT):
        assert try_login(client, "admin", "wrong guess") == 401
        client.cookies.clear()
        assert try_login(client, "eve", PASSWORD) in (303, 429)      # the viewer's own success in between
        client.cookies.clear()
    assert try_login(client, "admin", "wrong guess") == 429          # the five guesses still count


def test_a_success_clears_the_same_names_failures(env):
    client, csrf, *_ = env
    client.cookies.clear()
    for _ in range(FAIL_LIMIT - 1):
        assert try_login(client, "admin", "wrong guess") == 401
    assert try_login(client, "admin", PASSWORD) == 303
    client.cookies.clear()
    for _ in range(FAIL_LIMIT):
        assert try_login(client, "admin", "wrong guess") == 401      # a fresh count: not locked out by the earlier four


def test_two_people_behind_one_address_are_not_locked_out_by_each_others_success(env):
    client, csrf, *_ = env
    client.post("/users", data={"csrf": csrf, "username": "eve", "password": PASSWORD, "role": "viewer"})
    client.cookies.clear()
    for _ in range(2):
        assert try_login(client, "eve", "wrong guess") == 401
    assert try_login(client, "eve", PASSWORD) == 303            # eve's own two mistypes are forgotten
    client.cookies.clear()
    for _ in range(FAIL_LIMIT):
        assert try_login(client, "admin", "wrong guess") == 401
