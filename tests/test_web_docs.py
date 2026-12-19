"""/docs: the documentation site, served by the console to a signed-in user, with its own CSP.

The console's pages allow no inline script or style; the docs allow 'self' plus the hashes of the
inline scripts and styles the build listed (tools/docs_csp.py), and nothing else.
"""
import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from swirlgate import setup_code  # noqa: E402
from swirlgate.web.app import PUBLIC_DOCS, SECURITY_HEADERS, create_app, docs_csp, safe_next  # noqa: E402
from swirlgate.web.staging import Staging  # noqa: E402
from tests.web_util import PASSWORD, FakePriv, env  # noqa: E402,F401


def site(tmp_path):
    d = tmp_path / "docs"
    (d / "guides" / "uplink").mkdir(parents=True)
    (d / "index.html").write_text("<!doctype html><title>swirlgate</title><p>Docs home</p>")
    (d / "guides" / "uplink" / "index.html").write_text("<p>Internet uplink</p>")
    (d / "csp-hashes.txt").write_text("sha256-AAAA\nsha256-BBBB\n")
    (d / "csp-style-hashes.txt").write_text("sha256-CCCC\n")
    return d


def client(tmp_path, docs_dir, config_text="", account=True):
    """The console app over `docs_dir`; with `account` the first administrator exists, not yet signed in."""
    running = tmp_path / "etc/swirlgate.toml"
    running.parent.mkdir(exist_ok=True)
    running.write_text(config_text)
    app = create_app(tmp_path / "console", Staging(tmp_path / "console", running=running, priv=FakePriv()),
                     sys_root=tmp_path, docs_dir=docs_dir)
    c = TestClient(app, base_url="https://swirlgate.test", follow_redirects=False)
    if account:
        code = setup_code.ensure(tmp_path / "console")
        r = c.post("/setup", data={"code": code, "username": "admin", "password": PASSWORD,
                                   "password2": PASSWORD})
        assert r.status_code == 303
        c.post("/logout", data={"csrf": c.get("/").text.split('name="csrf" value="')[1].split('"')[0]})
        c.cookies.clear()
    return c


def sign_in(c, username="admin", **extra):
    return c.post("/login", data={"username": username, "password": PASSWORD, **extra})


def test_without_a_session_the_docs_go_to_the_sign_in_and_serve_nothing(tmp_path):
    c = client(tmp_path, site(tmp_path))
    for path in ("/docs", "/docs/", "/docs/guides/uplink/", "/docs/csp-hashes.txt"):
        r = c.get(path)
        assert r.status_code == 303 and r.headers["location"].startswith("/login?next=%2Fdocs"), path
        assert "Docs home" not in r.text and "Internet uplink" not in r.text
    assert c.get("/docs/guides/uplink/").headers["location"] == "/login?next=%2Fdocs%2Fguides%2Fuplink%2F"
    assert c.get("/docs/?q=a").headers["location"] == "/login?next=%2Fdocs%2F%3Fq%3Da"


def test_a_bearer_token_is_not_a_console_session(tmp_path):
    """An MCP token and the brain's token open the MCP and brain routes only."""
    c = client(tmp_path, site(tmp_path))
    r = c.get("/docs/", headers={"authorization": "Bearer swirlgate_mcp_0123456789abcdef"})
    assert r.status_code == 303 and r.headers["location"].startswith("/login")
    r = c.get("/docs/", headers={"authorization": "Bearer swirlgate_brain_0123456789abcdef"})
    assert r.status_code == 303 and "Docs home" not in r.text


def test_the_sign_in_lands_on_the_page_that_was_asked_for(tmp_path):
    c = client(tmp_path, site(tmp_path))
    to = c.get("/docs/guides/uplink/").headers["location"]
    form = c.get(to)
    assert form.status_code == 200 and 'name="next" value="/docs/guides/uplink/"' in form.text
    r = sign_in(c, next="/docs/guides/uplink/")
    assert r.status_code == 303 and r.headers["location"] == "/docs/guides/uplink/"
    r = c.get("/docs/guides/uplink/")
    assert r.status_code == 200 and "Internet uplink" in r.text


def test_a_wrong_password_keeps_the_page_that_was_asked_for(tmp_path):
    c = client(tmp_path, site(tmp_path))
    r = c.post("/login", data={"username": "admin", "password": "wrong", "next": "/docs/guides/uplink/"})
    assert r.status_code == 401 and 'name="next" value="/docs/guides/uplink/"' in r.text


def test_a_signed_in_user_gets_the_docs_with_their_own_policy(tmp_path):
    c = client(tmp_path, site(tmp_path))
    sign_in(c)
    r = c.get("/docs/")
    assert r.status_code == 200 and "Docs home" in r.text
    assert "Internet uplink" in c.get("/docs/guides/uplink/").text
    csp = r.headers["content-security-policy"]
    assert "script-src 'self' 'sha256-AAAA' 'sha256-BBBB';" in csp and "style-src 'self' 'sha256-CCCC';" in csp
    assert c.get("/docs/csp-hashes.txt").status_code == 200


def test_a_viewer_reads_the_docs_too(tmp_path):
    c = client(tmp_path, site(tmp_path))
    sign_in(c)
    csrf = c.get("/").text.split('name="csrf" value="')[1].split('"')[0]
    c.post("/users", data={"csrf": csrf, "username": "eve", "password": PASSWORD, "role": "viewer"})
    c.post("/logout", data={"csrf": csrf})
    sign_in(c, "eve")
    assert c.get("/docs/").status_code == 200


def test_a_session_that_ended_is_a_sign_in_again(tmp_path):
    c = client(tmp_path, site(tmp_path))
    sign_in(c)
    csrf = c.get("/").text.split('name="csrf" value="')[1].split('"')[0]
    c.post("/logout", data={"csrf": csrf})
    assert c.get("/docs/").status_code == 303


def test_before_the_first_account_the_docs_go_to_the_setup_page(tmp_path):
    c = client(tmp_path, site(tmp_path), account=False)
    r = c.get("/docs/")
    assert r.status_code == 303 and r.headers["location"] == "/setup"


def test_docs_public_serves_the_docs_to_everybody(tmp_path):
    c = client(tmp_path, site(tmp_path), "[console]\ndocs_public = true\n")
    r = c.get("/docs/")
    assert r.status_code == 200 and "Docs home" in r.text
    assert "script-src 'self' 'sha256-AAAA'" in r.headers["content-security-policy"]


def test_docs_public_follows_the_running_config_without_a_restart(tmp_path):
    c = client(tmp_path, site(tmp_path))
    assert c.get("/docs/").status_code == 303
    (tmp_path / "etc/swirlgate.toml").write_text("[console]\ndocs_public = true\nxx = 1\n")
    assert c.get("/docs/").status_code == 200
    (tmp_path / "etc/swirlgate.toml").write_text("")
    assert c.get("/docs/").status_code == 303


def test_a_config_that_names_it_false_or_not_at_all_keeps_the_sign_in(tmp_path):
    for i, text in enumerate(("", "[console]\ntls = \"self-signed\"\n", "[console]\ndocs_public = false\n")):
        where = tmp_path / str(i)
        c = client(where, site(where), text)
        assert c.get("/docs/").status_code == 303, text


def test_the_pages_before_sign_in_link_to_the_public_docs_and_show_no_version(tmp_path):
    from swirlgate import __version__
    fresh = client(tmp_path / "a", site(tmp_path / "a"), account=False)
    setup = fresh.get("/setup")
    assert f'<a href="{PUBLIC_DOCS}/docs/"' in setup.text and __version__ not in setup.text
    assert 'href="/docs/"' not in setup.text
    c = client(tmp_path / "b", site(tmp_path / "b"))
    login = c.get("/login")
    assert f'<a href="{PUBLIC_DOCS}/docs/"' in login.text and __version__ not in login.text
    assert PUBLIC_DOCS == "https://swirlgate.org"


def test_inside_the_console_the_links_stay_local_and_the_version_shows(tmp_path):
    from swirlgate import __version__
    c = client(tmp_path, site(tmp_path))
    sign_in(c)
    page = c.get("/firewall").text
    assert f"swirlgate {__version__}" in page and '<a href="/docs/"' in page
    assert 'class="docs-link" href="/docs/guides/firewall/"' in page and "swirlgate.org" not in page


def test_with_docs_public_the_pages_before_sign_in_link_to_the_local_docs(tmp_path):
    c = client(tmp_path, site(tmp_path), "[console]\ndocs_public = true\n")
    assert '<a href="/docs/"' in c.get("/login").text


def test_next_takes_a_page_of_the_docs_and_nothing_else():
    for ok in ("/docs/", "/docs", "/docs/guides/uplink/", "/docs/guides/x/?q=a#b"):
        assert safe_next(ok) == ok
    for bad in ("", None, "https://evil.example/docs/", "//evil.example/docs/", "/\\evil.example", "/docs/\\x",
                "///docs/", "/", "/login", "/docs/\r\nLocation: x", "/docs/\tx", "javascript:alert(1)",
                "/docsx", "docs/", "/static/x", "/docs/" + "a" * 2000, "http:/docs/", "/%2fdocs/", "/\x00docs/"):
        assert safe_next(bad) == "", bad


def test_a_foreign_next_is_ignored_by_the_sign_in(tmp_path):
    c = client(tmp_path, site(tmp_path))
    for bad in ("https://evil.example/", "//evil.example/docs/", "/login", "/\\evil.example"):
        assert 'name="next"' not in c.get("/login", params={"next": bad}).text, bad
        r = sign_in(c, next=bad)
        assert r.status_code == 303 and r.headers["location"] == "/", bad
        c.cookies.clear()


def test_the_body_guard_still_refuses_a_nul_in_a_docs_path_before_the_gate(tmp_path):
    c = client(tmp_path, site(tmp_path))
    assert c.get("/docs/%00x").status_code == 400


def test_docs_get_their_own_csp_with_exactly_the_listed_hashes(tmp_path):
    c = client(tmp_path, site(tmp_path), "[console]\ndocs_public = true\n")
    csp = c.get("/docs/").headers["content-security-policy"]
    assert "script-src 'self' 'sha256-AAAA' 'sha256-BBBB';" in csp
    assert "style-src 'self' 'sha256-CCCC';" in csp
    assert "unsafe-inline" not in csp and "frame-ancestors 'none'" in csp


def test_the_console_pages_keep_the_strict_policy(tmp_path):
    c = client(tmp_path, site(tmp_path))
    r = c.get("/login")
    assert r.headers["content-security-policy"] == SECURITY_HEADERS["Content-Security-Policy"]
    assert "script-src" not in r.headers["content-security-policy"]


def test_no_path_outside_the_docs_is_served(tmp_path):
    d = site(tmp_path)
    (tmp_path / "secret.txt").write_text("nope")
    c = client(tmp_path, d, "[console]\ndocs_public = true\n")
    r = c.get("/docs/../secret.txt")
    assert "nope" not in r.text


def test_a_box_without_docs_says_so(tmp_path):
    c = client(tmp_path, tmp_path / "missing", "[console]\ndocs_public = true\n")
    r = c.get("/docs/")
    assert r.status_code == 404 and "not installed" in r.text


def test_a_missing_hash_file_means_no_inline_script(tmp_path):
    csp = docs_csp(tmp_path / "nowhere")
    assert "script-src 'self';" in csp and "style-src 'self';" in csp


# --- the setting itself ---------------------------------------------------------------------------

def test_docs_public_is_a_boolean_and_a_default_stays_out_of_the_file():
    from swirlgate import config
    cfg, errors = config.loads('[console]\ndocs_public = true\n')
    assert not errors and cfg.console.docs_public is True
    assert "docs_public = true" in config.dumps(cfg)
    for text in ('[console]\ndocs_public = "yes"\n', "[console]\ndocs_public = 2\n"):
        assert any(e.path == "console.docs_public" for e in config.loads(text)[1]), text
    off, errors = config.loads('[console]\ndocs_public = false\n')
    assert not errors and "docs_public" not in config.dumps(off)
    assert config.loads("")[0].console is None             # a config written by 0.0.60 loads as it did


def test_the_certificate_page_does_not_drop_the_setting(env):
    from tests.web_util import csrf_of
    client, csrf, stage, priv, running = env
    running.write_text(running.read_text() + "\n[console]\ndocs_public = true\n")
    for form in ({"tls": "self-signed", "name": ""}, {"tls": "self-signed", "name": "fw.example.net"}):
        r = client.post("/certificate/settings", data={"csrf": csrf_of(client), **form}, follow_redirects=False)
        assert r.status_code == 303, r.text[:300]
        assert stage.load()[0].console.docs_public is True


# --- a console database that cannot be read -------------------------------------------------------

def test_a_locked_database_is_the_sign_in_redirect_and_never_a_500(tmp_path, monkeypatch):
    import sqlite3

    c = client(tmp_path, site(tmp_path))
    sign_in(c)
    assert c.get("/docs/").status_code == 200

    def locked(*a, **k):
        raise sqlite3.OperationalError("database is locked")
    monkeypatch.setattr(sqlite3, "connect", locked)
    r = c.get("/docs/guides/uplink/")
    assert r.status_code == 303 and r.headers["location"] == "/login?next=%2Fdocs%2Fguides%2Fuplink%2F"


def test_an_unreadable_database_file_is_the_redirect_too(tmp_path):
    c = client(tmp_path, site(tmp_path))
    sign_in(c)
    (tmp_path / "console/swirlgate.db").rename(tmp_path / "console/gone.db")
    assert c.get("/docs/").status_code == 303


def test_the_docs_check_writes_nothing_and_still_serves_a_signed_in_user(tmp_path):
    c = client(tmp_path, site(tmp_path))
    sign_in(c)
    db_file = tmp_path / "console/swirlgate.db"
    before = db_file.stat().st_mtime_ns
    r = c.get("/docs/")
    assert r.status_code == 200 and "script-src 'self'" in r.headers["content-security-policy"]
    assert db_file.stat().st_mtime_ns == before
