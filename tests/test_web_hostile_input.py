"""No state-changing route answers a hostile form value with a server error.

The routes come from the app's own routing table, so a route added later is covered without touching this file. Every
value below is something a person (or a program signed in as an admin) can send: text outside ASCII, a name that only
lower-cases to ASCII, an integer too large for a C long, bytes that are not UTF-8, the same field twice, nothing at
all. The page's own refusal (a 4xx, or a redirect) is the right answer; a 500 is a defect."""
import urllib.parse

import pytest
from fastapi.routing import APIRoute

from swirlgate import config
from tests.conftest import EXAMPLE
from tests.web_util import env  # noqa: F401  (the signed-in console)

WRITES = {"POST", "PUT", "PATCH", "DELETE"}
SKIP = {"/logout"}            # ends the session the rest of the run needs

HOSTILE = {
    "non-ascii": urllib.parse.quote("ğüşıöç€日本語İı"),
    "kelvin": urllib.parse.quote("Kſﬁ"),
    "empty": "",
    "long": "a" * 20000,
    "huge-int": "9" * 400,
    "negative": "-1",
    "float": "1e999",
    "not-utf8": "%ff%fe%ed%a0%80",
    "nul": "a%00b",
    "markup": urllib.parse.quote("<script>{{7*7}}{%x%}</script>"),
    "traversal": urllib.parse.quote("../../etc/passwd"),
    "newline": "a%0d%0ab",
    "percent": "%zz%",
}


def _routes(app):
    return [r for r in app.routes if isinstance(r, APIRoute) and r.methods & WRITES and r.path not in SKIP]


def _names_in_config() -> list[str]:
    cfg, _ = config.loads(EXAMPLE.read_text())
    out: list[str] = []
    for value in vars(cfg).values():
        for item in value if isinstance(value, list) else []:
            n = getattr(item, "name", None)
            if isinstance(n, str) and n not in out:
                out.append(n)
    return out


def _send(client, route, csrf, fields: dict[str, str | list[str]], params: dict[str, str]):
    path = route.path
    for k, v in params.items():
        path = path.replace("{" + k + "}", v)
    parts = []
    for k, v in {"csrf": csrf, **fields}.items():
        for one in v if isinstance(v, list) else [v]:
            parts.append(f"{k}={one}")
    method = sorted(route.methods & WRITES)[0]
    return client.request(method, path, content="&".join(parts),
                          headers={"content-type": "application/x-www-form-urlencoded"}, follow_redirects=False)


def test_the_route_table_is_not_empty(env):
    client, *_ = env
    assert len(_routes(client.app)) > 100


@pytest.mark.parametrize("label", HOSTILE)
def test_no_state_changing_route_answers_hostile_input_with_a_server_error(env, label):
    client, csrf, stage, priv, *_ = env
    # Hostile input reaches the root helper's socket, which refuses what it should: the fake answers as the socket does,
    # and has no answer for the verbs of the CrowdSec and Security forms (an error is what these routes see).
    priv.refusals_ok = True
    priv.unanswered |= {"crowdsec-enroll", "crowdsec-reload", "doctor-accept", "doctor-withdraw"}
    value = HOSTILE[label]
    names = _names_in_config()
    failures = []
    for route in _routes(client.app):
        if route.path == "/login":
            continue                      # throttled after a few tries, by design; it has its own tests
        fields = [p.name for p in route.dependant.body_params if p.name != "csrf"]
        path_params = [p.name for p in route.dependant.path_params]
        attempts = [({f: value for f in fields}, {p: value for p in path_params}),
                    ({f: [value, "x"] for f in fields}, {p: "x" for p in path_params}),      # the same field twice
                    ({}, {p: value for p in path_params})]                                    # nothing at all
        if len(fields) > 1:
            attempts.append(({f: (value if i == 0 else "x") for i, f in enumerate(fields)}, {p: "x" for p in path_params}))
        if "was" in fields and path_params:
            # an edit of a record that exists, with a hostile record token
            attempts += [({"was": value}, {p: n for p in path_params}) for n in names]
        for form, params in attempts:
            try:
                r = _send(client, route, csrf, form, params)
            except Exception as e:           # an unhandled exception is the same defect as a 500
                failures.append(f"{route.path}: {type(e).__name__}: {e}"[:200])
                continue
            if r.status_code >= 500:
                failures.append(f"{route.path} -> {r.status_code}")
    assert not failures, "\n".join(sorted(set(failures))[:40])
