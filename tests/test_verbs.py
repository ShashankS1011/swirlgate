"""The one verb table: swirlgate-priv, the socket and the docs all
follow it, so a new verb is one row — and a row nobody handles fails here, not on the box."""
import re
from pathlib import Path

from swirlgate import priv, privsock, verbs

PRIV_SRC = Path(priv.__file__).read_text()


def test_every_verb_is_documented_in_swirlgate_priv():
    documented = set(re.findall(r"^  swirlgate-priv ([a-z0-9-]+)", priv.__doc__, re.M)) - {"serve", "serve-ro"}
    assert documented == set(verbs.VERBS)


def usage_rows(text: str) -> dict[str, tuple[list[str], str]]:
    """The usage text's verb lines: name -> (argument names, description)."""
    out = {}
    for m in re.finditer(r"^  swirlgate-priv (\S+)((?: [A-Z]+)*)\s{2,}(\S.*)$", text, re.M):
        out[m[1]] = (m[2].split(), m[3])
    return out


def test_the_usage_text_is_the_table_and_cannot_drift_from_it():
    rows = usage_rows(priv.USAGE)
    served = {n: ([], d) for n, d in verbs.SERVE}
    assert rows == {n: (list(v.argnames), v.desc) for n, v in verbs.VERBS.items()} | served
    assert priv.__doc__ == priv.USAGE and "{verbs}" not in priv.USAGE


def test_every_row_says_what_it_does_and_names_its_arguments():
    for n, v in verbs.VERBS.items():
        assert v.desc.strip() == v.desc and len(v.desc) > 8 and "\n" not in v.desc, n
        assert all(re.fullmatch(r"[A-Z]+", a) for a in v.argnames), n
        assert v.args == len(v.argnames)


def test_the_usage_column_is_aligned_and_has_no_internal_labels():
    lines = [line for line in verbs.usage().splitlines()]
    starts = {len(re.match(r"^  swirlgate-priv \S+(?: [A-Z]+)*\s+", line)[0]) for line in lines}
    assert len(starts) == 1
    assert not re.search(r"\b[A-Z]\d\b|0\.0\.\d+|TODO|FIXME", priv.USAGE)


def test_a_wrong_argument_count_prints_the_usage(capsys):
    assert priv.main(["wg-psk", "wg0"]) == 2
    assert "swirlgate-priv wg-psk IFACE PEER" in capsys.readouterr().err


def test_every_verb_has_a_branch_in_swirlgate_priv():
    body = PRIV_SRC[PRIV_SRC.index("def main("):]
    # "state" is the fall-through at the end of main
    unhandled = [n for n in verbs.VERBS if n != "state" and f'"{n}"' not in body
                 and n not in priv.ROLLBACK_VERBS]
    assert unhandled == []


def test_argument_counts_come_from_the_table():
    assert priv.main(["confirm", "extra"]) == 2
    assert priv.main(["wg-psk", "wg0"]) == 2
    assert priv.main(["no-such-verb"]) == 2


def test_the_socket_follows_the_table():
    assert privsock.CONSOLE_VERBS == verbs.CONSOLE_VERBS
    assert privsock.NAMED_VERBS == {n for n in verbs.CONSOLE_VERBS if verbs.VERBS[n].args == 1}
    for n in ("boot", "boot-state", "reactivate", "rollback-due", "wg-psk", "suricata-source-secret",
              "addon-keys", "logs-tune"):
        assert n not in privsock.CONSOLE_VERBS


def test_read_only_verbs_are_console_reads():
    # nothing that changes the box may be marked read-only: these run in a narrower sandbox
    for n in verbs.READ_ONLY_VERBS:
        v = verbs.VERBS[n]
        assert v.console and v.quiet and v.args <= 3
    for n in ("apply", "confirm", "rollback", "pppoe-password", "ipsec-psk", "openvpn-profile",
              "crowdsec-unban", "blocklist-update", "blockfeed-update", "updates-run", "reboot"):
        assert n not in verbs.READ_ONLY_VERBS


def test_quiet_and_timeouts_per_verb():
    assert all(privsock.quiet(n) for n in verbs.VERBS if n.endswith("-status"))
    assert not privsock.quiet("apply") and not privsock.quiet("pppoe-password")
    assert privsock.timeout_for("addon-install") == 900
    assert privsock.timeout_for("blocklist-update") == 400
    assert privsock.timeout_for("updates-refresh") == 150
    assert privsock.timeout_for("apply") == 120
