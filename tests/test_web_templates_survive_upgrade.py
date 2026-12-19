"""A console that keeps running while its package is replaced must keep rendering the pages it started with: the
new templates on disk need variables only the new code supplies."""
import os

from swirlgate.web import app as webapp
from tests.web_util import env  # noqa: F401


def test_every_template_is_compiled_at_start_and_the_disk_is_no_longer_watched(env):
    e = webapp.TEMPLATES.env
    assert e.auto_reload is False
    cached = {key[1] for key in e.cache}
    assert set(e.list_templates()) <= cached


def test_a_template_that_changes_on_disk_is_not_read_again(env):
    e = webapp.TEMPLATES.env
    path = webapp.HERE / "templates" / "base.html"
    before = e.get_template("base.html")
    stat = path.stat()
    try:
        os.utime(path, (stat.st_atime, stat.st_mtime + 60))
        assert e.get_template("base.html") is before
    finally:
        os.utime(path, (stat.st_atime, stat.st_mtime))


# What the shared render step supplies to every page that an earlier console did not. A console that is still running
# the previous version's code renders the new templates with a context lacking these; add a name here when render()
# starts supplying one.
SHARED_SINCE_PREVIOUS = ("docs_home",)


def _pages(app):
    from fastapi.routing import APIRoute
    return sorted(r.path for r in app.routes
                  if isinstance(r, APIRoute) and "GET" in r.methods and "{" not in r.path
                  and r.path not in ("/logout", "/docs", "/openapi.json"))


def test_every_page_renders_under_a_context_without_the_newest_shared_variables(env, monkeypatch):
    client, *_ = env
    paths = _pages(client.app)
    assert len(paths) > 20
    normal = {p: client.get(p, follow_redirects=False).status_code for p in paths}
    real = webapp.TEMPLATES.TemplateResponse

    def older(request, name, context=None, *a, **kw):
        return real(request, name, {k: v for k, v in (context or {}).items() if k not in SHARED_SINCE_PREVIOUS},
                    *a, **kw)

    monkeypatch.setattr(webapp.TEMPLATES, "TemplateResponse", older)
    worse = {p: client.get(p, follow_redirects=False).status_code for p in paths}
    assert {p: s for p, s in worse.items() if s != normal[p]} == {}



def test_every_language_catalogue_is_read_at_start(monkeypatch):
    from swirlgate import users
    monkeypatch.setattr(webapp, "_catalogs", {})
    monkeypatch.setattr(webapp, "_preloaded", False)
    webapp.preload_templates()
    assert {lang for lang in users.LANGUAGES if lang != "en"} <= set(webapp._catalogs)
