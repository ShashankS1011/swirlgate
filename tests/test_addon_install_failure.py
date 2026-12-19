"""A failed add-on install says why: the last lines apt and dpkg printed (bounded, no control characters), and
a package left half-configured with the command that finishes it."""
import json
import subprocess

import pytest

from swirlgate import priv, updates
from swirlgate.addons import install
from swirlgate.apply import Paths
from swirlgate.addons.install import AddonError

APT_INSTALL = "apt-get -q -y -o DPkg::Lock::Timeout=120 install"

POSTINST = (
    "Setting up crowdsec (1.8.2) ...\n"
    "\x1b[31mINFO\x1b[0m hub update\r"
    "Error: cscli hub update: 403 Forbidden from the content network\x07\n"
    "dpkg: error processing package crowdsec (--configure):\n"
    " installed crowdsec package post-installation script subprocess returned error exit status 1\n"
    + "x" * 5000 + "\n")


class FakeApt:
    """apt whose package fails in its post-install step: the packages stay half-configured."""

    def __init__(self, out=POSTINST, err="E: Sub-process /usr/bin/dpkg returned an error code (1)\n", stuck="iF  crowdsec 1.8.2\n"):
        self.out, self.err, self.stuck, self.calls = out, err, stuck, []

    def __call__(self, argv):
        self.calls.append(argv)
        joined = " ".join(argv)
        if APT_INSTALL in joined:
            return subprocess.CompletedProcess(argv, 100, self.out, self.err)
        if argv == updates.UNFINISHED_CMD:
            return subprocess.CompletedProcess(argv, 0, self.stuck, "")
        if argv[:2] == ["gpg", "--batch"] and "--show-keys" in argv:
            return subprocess.CompletedProcess(argv, 0, "fpr:::::::::6A89E3C2303A901A889971D3376ED5326E93CD0C:\n", "")
        return subprocess.CompletedProcess(argv, 0, "", "")


def fail(run=None) -> str:
    run = run or FakeApt()
    with pytest.raises(AddonError) as e:
        install.install("openvpn", run)
    return str(e.value)


def test_the_message_carries_what_apt_and_dpkg_printed():
    text = fail()
    assert text.startswith("apt-get install failed:")
    assert "403 Forbidden" in text and "post-installation script subprocess returned error" in text
    assert "E: Sub-process /usr/bin/dpkg returned an error code (1)" in text


def test_the_tail_is_bounded_and_clean():
    text = fail()
    tail = text.split("\n", 1)[1]
    assert len(text.encode()) <= install.TAIL_BYTES + 400
    assert all(len(line) <= install.TAIL_LINE_CHARS + 20 for line in text.split("\n"))
    assert len(tail.split("\n")) <= install.TAIL_LINES + 1
    assert not any(ord(c) < 32 and c != "\n" or 0x7f <= ord(c) <= 0x9f for c in text)
    assert "\x1b" not in text and "\x07" not in text


def test_many_lines_keep_the_last_ones():
    out = "".join(f"line {i}\n" for i in range(200))
    text = fail(FakeApt(out=out, err="E: last\n", stuck=""))
    assert "line 199" in text and "line 0\n" not in text and text.rstrip().endswith("E: last")
    assert len(text.split("\n")) <= install.TAIL_LINES + 1


def test_secrets_in_the_output_are_not_shown():
    text = fail(FakeApt(out="fetch https://user:hunter2@example.invalid/x\n", stuck=""))
    assert "hunter2" not in text


def test_a_half_configured_package_is_named_with_the_way_out():
    text = fail()
    assert "dpkg has not finished: crowdsec 1.8.2 (half-configured)" in text
    assert updates.FINISH_CMD == "sudo dpkg --configure -a" and text.rstrip().endswith(updates.FINISH_CMD)


def test_nothing_unfinished_adds_no_note():
    text = fail(FakeApt(stuck=""))
    assert "dpkg has not finished" not in text


def test_a_dpkg_query_that_fails_does_not_hide_the_reason():
    class Broken(FakeApt):
        def __call__(self, argv):
            if argv == updates.UNFINISHED_CMD:
                return subprocess.CompletedProcess(argv, 2, "", "dpkg-query: boom")
            return super().__call__(argv)
    text = fail(Broken())
    assert "403 Forbidden" in text and "dpkg has not finished" not in text


def test_the_root_helper_answers_with_the_same_text(tmp_path, capsys):
    assert priv.main(["addon-install", "openvpn"], Paths(tmp_path), FakeApt()) == 2
    err = json.loads(capsys.readouterr().out)["error"]
    assert "403 Forbidden" in err and err.rstrip().endswith(updates.FINISH_CMD)


def test_the_first_line_alone_when_there_is_one():
    text = fail(FakeApt(out="", err="E: oops\n", stuck=""))
    assert text == "apt-get install failed: E: oops"


HUB_403 = ("Setting up crowdsec (1.8.2) ...\n"
           "time=\"x\" level=fatal msg=\"failed to download index: https://hub-cdn.crowdsec.net/v1/.index.json: "
           "403 Forbidden\"\n"
           "dpkg: error processing package crowdsec (--configure):\n")


def test_a_hub_refusal_is_named_with_what_to_do():
    text = fail(FakeApt(out=HUB_403))
    assert text.startswith("apt-get install failed:")                  # the first line is the one it always was
    assert "CrowdSec's hub refused this line (HTTP 403)" in text
    assert "wait a while" in text and "install again" in text and "sudo dpkg --configure -a" in text
    assert "403 Forbidden" in text                                     # the lines apt printed are still there


def test_the_hub_cause_comes_before_the_unfinished_note_and_the_text_stays_bounded():
    text = fail(FakeApt(out=HUB_403))
    assert text.index("hub refused") < text.index("dpkg has not finished")
    assert len(text.split("\n")) <= install.TAIL_LINES + 4 and len(text.encode()) <= install.TAIL_BYTES + 800


def test_the_hub_cause_is_recognised_without_apt_listing_it_last():
    text = fail(FakeApt(out=HUB_403 + "".join(f"later line {i}\n" for i in range(40)), stuck=""))
    assert "hub refused this line" in text and "later line 39" in text


def test_a_403_that_is_not_the_hub_is_not_called_one():
    text = fail(FakeApt(out="Err:1 http://deb.example.invalid/debian trixie InRelease 403 Forbidden\n", stuck=""))
    assert "hub refused" not in text and "403 Forbidden" in text


def test_an_unrelated_failure_carries_its_own_last_lines_and_no_cause():
    out = "".join(f"unpacking {i}\n" for i in range(30)) + "dpkg: error: something else broke\n"
    text = fail(FakeApt(out=out, err="E: Sub-process /usr/bin/dpkg returned an error code (1)\n", stuck=""))
    assert "something else broke" in text and "unpacking 29" in text and "unpacking 0\n" not in text
    assert "hub refused" not in text and "wait a while" not in text


def test_a_secret_in_a_hub_failure_is_still_filtered():
    text = fail(FakeApt(out=HUB_403 + "fetch https://user:hunter2@hub.example.invalid/x\n", stuck=""))
    assert "hunter2" not in text and "hub refused" in text


def test_the_hub_line_as_cscli_prints_it_is_recognised():
    line = ("\x1b[31mError:\x1b[0m cscli hub update: failed to update hub: bad HTTP code 403 for "
            "https://cdn-hub.crowdsec.net/crowdsecurity/master/.index.json\n")
    text = fail(FakeApt(out="Setting up crowdsec (1.8.3) ...\n" + line, stuck=""))
    assert "CrowdSec's hub refused this line (HTTP 403)" in text and "\x1b" not in text
