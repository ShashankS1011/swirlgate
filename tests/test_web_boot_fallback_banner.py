"""Every page of the console says when the box started on an earlier configuration (state.json `boot_fallback`)."""
import json

from tests.test_web_i18n import real_tr, set_language  # noqa: F401
from tests.web_util import env  # noqa: F401


def record(running, value):
    state = running.parent.parent / "var/lib/swirlgate/state.json"
    state.parent.mkdir(parents=True, exist_ok=True)
    state.write_text(json.dumps({"state": "idle", "boot_fallback": value}))


def test_no_record_no_banner(env):
    client, *_ = env
    assert "started on an earlier configuration" not in client.get("/").text


def test_the_banner_names_the_file_that_runs(env):
    client, _, _, _, running = env
    record(running, {"used": "20251201-100000.toml", "why": "x", "at": 1})
    page = client.get("/").text
    assert "started on an earlier configuration" in page and "20251201-100000.toml" in page
    assert "without a configuration" not in page


def test_the_banner_when_nothing_could_be_rendered(env):
    client, _, _, _, running = env
    record(running, {"used": None, "why": "x", "at": 1})
    page = client.get("/").text
    assert "started without a configuration" in page and "earlier configuration" not in page


def test_the_banner_is_in_turkish_for_a_turkish_user(env, real_tr):
    client, csrf, _, _, running = env
    set_language(client, csrf, "tr")
    record(running, {"used": "20251201-100000.toml", "why": "x", "at": 1})
    page = client.get("/").text
    assert "önceki bir yapılandırmayla açıldı" in page and "20251201-100000.toml" in page
    record(running, {"used": None, "why": "x", "at": 1})
    assert "yapılandırmasız açıldı" in client.get("/").text
