"""The checkup's words agree with its title: the packet carries the title's counts, a summary that states another
count of warnings or failures gives way to the title's own line (the model's first step is kept), and the same set of
findings gets the same first step."""
import json

import pytest
from agent_fakes import FakeTools
from test_checkup_rules import results

from swirlagent import checkup


def trouble():
    return results(
        storage=lambda d: d["filesystems"][0].update(used_pct=97.0),
        updates=lambda d: d.update(pending=4, security=1, reboot_required=True),
        backup={"configured": False})


def provider(*answers):
    """A `words` provider that gives each answer in turn (the last repeated)."""
    queue = list(answers)

    def words(channel, run):
        return queue.pop(0) if len(queue) > 1 else queue[0]
    return words


def said(summary, step="Free space on / first."):
    return {"summary": summary, "first_step": step}


def title_of(ch):
    [report] = ch.told("report")
    return report["title"], report["body"]


def test_the_packet_carries_the_titles_counts():
    c = checkup.run(FakeTools(trouble()))
    packet = c.as_packet()
    assert packet["report_title_counts"] == "1 urgent, 3 warnings, 1 note"
    assert checkup.report_args(c, checkup.Delta([], [], False))["title"] == "Checkup: " + packet["report_title_counts"]
    from pathlib import Path
    assert "report_title_counts" in (Path(checkup.__file__).parent / "prompts" / "checkup.md").read_text()


@pytest.mark.parametrize("text,bad", [
    ("The box has 3 warnings and 1 urgent finding.", False),
    ("The box has three warnings and one failure.", False),
    ("Warnings: 3. Urgent: 1.", False),
    ("The box has 5 warnings, mostly updates.", True),
    ("The box has two new warnings.", False),                          # the new ones are some of them, not the total
    ("One failure and three warnings.", False),
    ("Two failures need attention.", True),
    ("Warnings (4)", True),
    ("No warnings at all.", True),
    ("The disk is nearly full and a backup is missing.", False),     # no count stated
    ("Checked 3 filesystems and 2 services.", False),                # numbers not next to the words
    ("", False),
])
def test_a_contradicting_summary_is_found_by_a_number_next_to_the_words(text, bad):
    c = checkup.run(FakeTools(trouble()))
    assert checkup.contradicts(text, c.findings) is bad


@pytest.mark.parametrize("text,bad", [
    # a number that is the head of another noun phrase is not a count of findings
    ("Three warnings. The 10 failed logins from lan are old.", False),
    ("Two warnings. The 10 failed logins from lan are old.", True),
    ("There are 3 failed backups last week.", False),
    ("Seven failed attempts were blocked.", False),
    ("The 1 urgent matter is the disk; 3 warnings remain.", False),
    # a number about some of them, or a count that says "no" of one part
    ("No warnings about updates, 3 warnings total", False),
    ("No warnings about updates, 2 warnings total", True),
    ("No warnings in the storage section.", False),
    ("Three warnings about updates and backups.", False),
    ("Three warnings in total.", False),
    ("Two warnings in total.", True),
    # not an exact count
    ("At least 5 warnings.", False),
    ("More than 4 warnings and fewer than 3 failures.", False),
    ("About 7 warnings.", False),
    # a count that is about all of them
    ("1 urgent finding, 3 warnings.", False),
    ("2 urgent findings, 3 warnings.", True),
    ("There is one urgent issue and three warnings.", False),
    ("There are no urgent items and three warnings.", True),
    ("No failures this time, but 3 warnings.", True),
    ("Five warnings are open.", True),
    ("It has 3 warnings total.", False),
    ("It has 4 warnings total.", True),
    ("Warnings: 3. Failures: 1.", False),
    ("Warnings: 2. Failures: 1.", True),
    ("Backups failed: 3", False),                                       # about backups, not a count of failures
    ("Failed logins: 12 in the last hour; warnings (3)", False),
    ("1 failed.", False),
    ("2 failed.", True),
])
def test_a_number_counts_only_when_it_is_about_all_findings_of_a_kind(text, bad):
    c = checkup.run(FakeTools(trouble()))
    assert [f.severity for f in c.findings].count("warn") == 3 and [f.severity for f in c.findings].count("urgent") == 1
    assert checkup.contradicts(text, c.findings) is bad


def test_a_matching_summary_stays_the_models(tmp_path):
    ch = FakeTools(trouble())
    checkup.cycle(ch, state_path=tmp_path / "checkup.json", words=provider(said("It has 3 warnings and 1 failure.")))
    title, body = title_of(ch)
    assert title == "Checkup: 1 urgent, 3 warnings, 1 note"
    assert 'Summary: "It has 3 warnings and 1 failure."' in body and "own count" not in body


def test_a_contradicting_summary_gives_way_to_the_titles_line_and_keeps_the_first_step(tmp_path):
    ch = FakeTools(trouble())
    checkup.cycle(ch, state_path=tmp_path / "checkup.json", words=provider(said("It has 7 warnings.", "Free space on / first.")))
    title, body = title_of(ch)
    assert title == "Checkup: 1 urgent, 3 warnings, 1 note"
    assert "Summary (the report's own count): 1 urgent, 3 warnings, 1 note." in body
    assert "7 warnings" not in body and 'Do this first: "Free space on / first."' in body
    [n] = ch.told("notify")
    assert "7 warnings" not in n["text"] and n["title"].startswith("Checkup: 1 urgent, 3 warnings, 1 note")


def test_the_same_findings_give_the_same_first_step(tmp_path):
    p = tmp_path / "checkup.json"
    checkup.cycle(FakeTools(trouble()), state_path=p, words=provider(said("It has 3 warnings.", "Free space on / first.")))
    ch = FakeTools(trouble())
    checkup.cycle(ch, state_path=p, words=provider(said("Three warnings.", "Install the new update first.")))
    _, body = title_of(ch)
    assert 'Do this first: "Free space on / first."' in body and "new update" not in body


def test_other_findings_get_their_own_first_step(tmp_path):
    p = tmp_path / "checkup.json"
    checkup.cycle(FakeTools(trouble()), state_path=p, words=provider(said("x", "Free space on / first.")))
    ch = FakeTools(results(updates=lambda d: d.update(pending=4, security=1, reboot_required=True)))
    checkup.cycle(ch, state_path=p, words=provider(said("x", "Install the security update first.")))
    _, body = title_of(ch)
    assert "Install the security update first." in body
    assert json.loads(p.read_text())["first_step"]["text"] == "Install the security update first."


def test_a_run_without_the_models_words_keeps_the_kept_first_step(tmp_path):
    p = tmp_path / "checkup.json"
    checkup.cycle(FakeTools(trouble()), state_path=p, words=provider(said("x", "Free space on / first.")))
    checkup.cycle(FakeTools(trouble()), state_path=p, words=provider(False))
    assert json.loads(p.read_text())["first_step"]["text"] == "Free space on / first."


def test_a_file_an_earlier_version_wrote_loads_and_a_later_one_reads_the_new(tmp_path):
    p = tmp_path / "checkup.json"
    p.write_text(json.dumps({"at": 1, "findings": {"backup.none": {"severity": "warn", "title": "No backup"}}}))
    assert checkup.load_first_step(p) is None and checkup.load_known(p) is not None
    ch = FakeTools(trouble())
    checkup.cycle(ch, state_path=p, words=provider(said("x", "Free space on / first.")))
    again = json.loads(p.read_text())
    assert set(again) == {"at", "findings", "first_step"} and checkup.load_known(p) is not None


@pytest.mark.parametrize("junk", [None, "text", {"key": 1, "text": "x"}, {"key": "k", "text": ""}, {"key": "k"}])
def test_a_damaged_kept_first_step_is_ignored(tmp_path, junk):
    p = tmp_path / "checkup.json"
    p.write_text(json.dumps({"at": 1, "findings": {}, "first_step": junk}))
    assert checkup.load_first_step(p) is None


def warn_ssh(detail, key=None):
    def edit(d):
        check = {"name": "ssh", "level": "warn", "detail": detail, "fix": ""}
        if key is not None:
            check["key"] = key
        d["checks"] = [check]
    return results(doctor=edit)


@pytest.mark.parametrize("first, second, same", [
    (("root login allowed",), ("root login allowed",), True),
    (("root login allowed",), ("password login allowed",), False),
    (("root login allowed", "k1"), ("root login allowed, reworded", "k1"), True),
    (("root login allowed", "k1"), ("root login allowed", "k2"), False),
], ids=["same detail", "other detail", "same key reworded", "other key"])
def test_the_first_step_is_kept_only_for_the_same_finding_not_the_same_code(tmp_path, first, second, same):
    p = tmp_path / "checkup.json"
    checkup.cycle(FakeTools(warn_ssh(*first)), state_path=p, words=provider(said("x", "First answer.")))
    ch = FakeTools(warn_ssh(*second))
    checkup.cycle(ch, state_path=p, words=provider(said("x", "Second answer.")))
    _, body = title_of(ch)
    assert ('Do this first: "First answer."' in body) is same and ('Do this first: "Second answer."' in body) is not same


def test_a_file_written_before_the_key_held_the_detail_is_asked_again_once(tmp_path):
    """The key of 0.0.60's file does not match: the model is asked again and the new key is kept."""
    import json
    p = tmp_path / "checkup.json"
    checkup.cycle(FakeTools(warn_ssh("root login allowed")), state_path=p, words=provider(said("x", "First answer.")))
    body = json.loads(p.read_text())
    body["first_step"]["key"] = "0" * 32
    p.write_text(json.dumps(body))
    ch = FakeTools(warn_ssh("root login allowed"))
    checkup.cycle(ch, state_path=p, words=provider(said("x", "Second answer.")))
    assert 'Do this first: "Second answer."' in title_of(ch)[1]
    ch = FakeTools(warn_ssh("root login allowed"))
    checkup.cycle(ch, state_path=p, words=provider(said("x", "Third answer.")))
    assert 'Do this first: "Second answer."' in title_of(ch)[1]
