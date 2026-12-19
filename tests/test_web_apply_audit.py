"""What the audit row of an Apply says: pending only when the timer is armed."""
import pytest

from swirlgate.web.staging import apply_audit_detail, apply_failed
from tests.test_web_changes_moved import stage_port
from tests.web_util import env  # noqa: F401

DOWN = (1, {"error": "the root helper is not reachable (/run/swirlgate/priv.sock): connection refused"})


@pytest.mark.parametrize("code, out, detail", [
    (0, {"state": "pending", "failures": []}, "pending"),
    (1, {"state": "pending", "failures": ["nft: a step failed"]}, "pending"),      # armed, one step failed
    (2, {"error": "the ruleset is invalid"}, "refused: the ruleset is invalid"),
    (124, {"error": "no answer within 90 s"}, "timeout: no answer within 90 s"),
    (*DOWN, "failed: the root helper is not reachable (/run/swirlgate/priv.sock): connection refused"),
    (1, {}, "failed: exit 1"),
])
def test_the_detail_tells_the_outcomes_apart(code, out, detail):
    assert apply_audit_detail(code, out) == detail
    assert apply_failed(code, out) is detail.startswith("failed")


def test_an_unreachable_helper_leaves_a_failed_row_and_the_error_on_the_page(env):
    client, csrf, stage, priv, running = env
    stage_port(client, csrf)
    priv.apply_answer = DOWN
    r = client.post("/changes/apply", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 502 and "not reachable" in r.text
    audit = client.get("/audit").text
    assert "failed: the root helper is not reachable" in audit and "changes.apply" in audit
    assert stage.staged_path.exists()                    # nothing was lost
