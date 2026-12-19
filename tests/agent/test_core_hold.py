"""The readers of "is the device held" live in `swirlagent.hold`; `defense` still answers to every name it had.

The ledger readers are the same objects behind the old names, the one dict `REFUSED_HELD` is shared by the pipeline
(which pops from it) and the hold readers (which write to it), and the module can be the first one imported (it must
not need `defense` to be half-built).
"""
import subprocess
import sys
from pathlib import Path

import pytest

from swirlagent import defense, hold, loop

ROOT = Path(__file__).resolve().parents[2]

MOVED = ("lease_mac_usable", "running_targets", "held_isolate", "held_line", "untell_if_held", "forget_held_no_mac",
         "note_hold", "still_running", "isolating", "released_by_person", "HELD_TAIL", "REFUSED_HELD")


@pytest.mark.parametrize("name", MOVED)
def test_a_moved_name_is_the_same_object_in_defense(name):
    assert getattr(defense, name) is getattr(hold, name)


def test_the_functions_are_defined_in_hold():
    for name in MOVED:
        obj = getattr(defense, name)
        if callable(obj):
            assert obj.__module__ == "swirlagent.hold", name


def test_when_text_is_the_loops_one_and_defense_hands_it_on():
    assert defense.when_text is loop.when_text
    assert loop.when_text(0).count("-") == 2


@pytest.mark.parametrize("module", ["device", "hold", "defense", "verdicts", "pipeline"])
def test_each_module_can_be_the_first_one_imported(module):
    out = subprocess.run([sys.executable, "-c", f"import swirlagent.{module}"], cwd=ROOT, capture_output=True, text=True)
    assert out.returncode == 0, out.stderr


def test_forgetting_a_held_device_writes_the_dict_the_pipeline_pops_from():
    from pipeline_fakes import incident
    from swirlagent.signals import Signal
    _, inc = incident(Signal("ids.severe", "192.0.2.10", 5, {"targets": ["198.51.100.7"]}), host="192.0.2.10")
    defense.REFUSED_HELD.pop(inc.id, None)
    hold.forget_held_no_mac(inc)
    assert defense.REFUSED_HELD[inc.id] is None and inc.id in hold.REFUSED_HELD
    assert hold.REFUSED_HELD is defense.REFUSED_HELD
    defense.REFUSED_HELD.pop(inc.id, None)
