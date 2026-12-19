"""The refusal of a rollback with nothing on trial says only what is true of the box it is asked on."""
from swirlgate import apply, cli
from tests.test_apply import GOOD
from tests.test_confirmed_basis import UNKNOWN_KEY, make, unreadable

CLAIM = "is the last confirmed config and a confirmed change stays"


def test_with_a_copy_that_reads_the_file_is_the_last_confirmed_config(tmp_path):
    p = make(tmp_path, GOOD, history=[GOOD], copy=GOOD)
    assert CLAIM in cli.nothing_to_roll_back(p)


def test_with_no_copy_it_says_the_box_keeps_none_and_what_counts(tmp_path):
    p = make(tmp_path, GOOD, history=[GOOD])
    text = cli.nothing_to_roll_back(p)
    assert CLAIM not in text and "keeps no copy" in text


def test_with_a_copy_that_cannot_be_read_it_does_not_claim_the_file_is_confirmed(tmp_path, monkeypatch):
    p = make(tmp_path, GOOD, history=[GOOD], copy=GOOD)
    unreadable(monkeypatch, p.confirmed)
    text = cli.nothing_to_roll_back(p)
    assert CLAIM not in text and "cannot be told" in text and "could not be read" in text


def test_with_a_copy_this_version_does_not_load_it_does_not_claim_it_either(tmp_path):
    p = make(tmp_path, GOOD, history=[GOOD], copy=UNKNOWN_KEY)
    text = cli.nothing_to_roll_back(p)
    assert CLAIM not in text and "not a config this version of swirlgate accepts" in text


def test_on_a_boot_fallback_or_a_refused_config_the_file_is_not_called_confirmed(tmp_path):
    for key, value in (("boot_fallback", {"used": "20250101-000000.toml", "why": "x"}),
                       ("config_refused", {"at": 1, "problems": ["x"], "history": None, "fix": "y"})):
        p = make(tmp_path / key, GOOD, history=[GOOD], copy=GOOD)
        apply._write_state(p, state="idle", **{key: value})
        text = cli.nothing_to_roll_back(p)
        assert CLAIM not in text and "config repair" in text
