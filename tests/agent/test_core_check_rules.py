"""`defense._check` is an ordered list of named rules; the list and its order are pinned here by name.

The adjacent pairs (`test_core_check_order.py`) say which of two rules answers when both trip. This file pins the list
itself: the names, their order, that `_check` walks exactly that list and stops at the first reason, and that each
rule answers only for the kind it is about.

Addresses and MACs are invented (documentation ranges, locally administered MACs).
"""
import pytest

from swirlagent import defense

HOST = "192.0.2.10"
MAC = "02:00:5e:00:53:10"
ALL = {"block_ip", "isolate_device"}


def test_the_rules_in_the_order_they_answer():
    assert [name for name, _ in defense.CHECK_RULES] == [
        "not_granted", "limit", "minutes", "held", "conflict", "not_seen", "not_an_address", "covered"]


def test_a_rule_name_is_used_once_and_every_rule_is_a_function():
    names = [name for name, _ in defense.CHECK_RULES]
    assert len(set(names)) == len(names)
    assert all(callable(rule) for _, rule in defense.CHECK_RULES)


def test_check_walks_the_list_in_order_and_stops_at_the_first_reason(monkeypatch):
    seen = []

    def spy(name, answer):
        def rule(c):
            seen.append(name)
            return answer if name == "held" else None
        return name, rule

    monkeypatch.setattr(defense, "CHECK_RULES", tuple(spy(n, "x") for n, _ in defense.CHECK_RULES))
    p = defense.Proposal("isolate_device", MAC, 30, "r")
    assert defense._check(p, ALL, set(), {HOST}, {MAC}, 0) == "x"
    assert seen == ["not_granted", "limit", "minutes", "held"]
    seen.clear()
    monkeypatch.setattr(defense, "CHECK_RULES", tuple(spy(n, "x") for n, _ in defense.CHECK_RULES if n != "held"))
    assert defense._check(p, ALL, set(), {HOST}, {MAC}, 0) is None
    assert seen == ["not_granted", "limit", "minutes", "conflict", "not_seen", "not_an_address", "covered"]


@pytest.mark.parametrize("kind, target, tripped", [
    ("isolate_device", MAC, {"not_granted", "held", "not_seen", "covered"}),
    ("block_ip", "198.51.100.7", {"not_granted", "not_an_address", "covered"}),
])
def test_a_rule_answers_only_for_its_kind(kind, target, tripped):
    """Nothing is granted or seen and the target is covered and held: every rule that can trip does, and the rules of
    the other kind do not (`conflict` needs an address the incident names, so it stays quiet here)."""
    p = defense.Proposal(kind, target, 30, "r")
    c = defense.Check(p, set(), {target}, set(), set(), 0, None, {target})
    assert {name for name, rule in defense.CHECK_RULES if rule(c) is not None} == tripped
