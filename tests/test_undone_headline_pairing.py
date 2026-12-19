"""The host's address goes next to a MAC in a "NOT isolated" headline only when that MAC may be the host's: a MAC
the verdict named and the incident never saw is another device's, and the host's address beside it sends the owner
to the wrong device."""
from swirlagent import defense, incidents

HOST = "192.0.2.50"
OTHER_MAC = "02:00:5e:00:00:0b"
SEEN_MAC = "02:00:5e:00:00:0a"


def incident(known_mac=None):
    inc = incidents.Incident("20251118-001", HOST, 1000, 1000)
    inc.device_mac = known_mac
    return inc


def not_seen(target):
    return {"kind": "isolate_device", "target": target, "why": defense.NOT_SEEN + " (its MAC is not in the signals)"}


def test_a_mac_the_incident_never_saw_has_no_address_beside_it_whatever_is_known_of_the_host():
    for known in (None, SEEN_MAC):
        head = defense.undone_headline(incident(known), not_seen(OTHER_MAC), alone=True)
        assert OTHER_MAC in head and HOST not in head, head


def test_the_same_holds_for_a_rule_and_for_a_message_naming_one_mac():
    head = defense.undone_headline(incident(None), not_seen(OTHER_MAC), rule=True, alone=True)
    assert HOST not in head


def test_the_hosts_own_mac_keeps_its_address():
    own = {"kind": "isolate_device", "target": SEEN_MAC, "why": "x"}
    assert f"{SEEN_MAC} (address {HOST})" in defense.undone_headline(incident(SEEN_MAC), own)


def test_an_unknown_host_mac_with_one_mac_named_for_another_reason_still_pairs():
    other = {"kind": "isolate_device", "target": OTHER_MAC, "why": "the mode is monitoring, not defense"}
    assert f"{OTHER_MAC} (address {HOST})" in defense.undone_headline(incident(None), other, alone=True)
