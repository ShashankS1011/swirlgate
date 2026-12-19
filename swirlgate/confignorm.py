"""Forms of a value that mean one thing and that the strict checks of `swirlgate.config` would otherwise refuse.

A config written by an earlier release can hold them: a key pasted into the console with its line break, a number
written with a decimal point, a yes/no key written as 0 or 1. Refusing them would leave a box that was running
without a config it can boot, so they are rewritten once, when the document is read, and the next write of the
config carries the plain form. Only forms with one obvious meaning are rewritten; anything else is left as it is
and the checks name it.
"""
from __future__ import annotations

import re
import unicodedata

# Free-text keys where a tab inside the value is only layout. Every other key takes its value as it is: a tab in a
# name or an address stays an error the checks name.
FREE_TEXT = frozenset({"quarantine.note"})


def control(ch: str) -> bool:
    return unicodedata.category(ch) in ("Cc", "Zl", "Zp")


def _trimmed(text: str) -> str:
    """`text` without the white space around it, when that white space holds a control character (a line break, a
    tab). Plain spaces are left alone: the checks accept them and a value that was valid keeps its bytes."""
    stripped = text.strip()
    if stripped == text:
        return text
    cut = text[:len(text) - len(text.lstrip())] + text[len(text.rstrip()):]
    return stripped if any(control(c) for c in cut) else text


def _plain(key: str) -> str:
    return re.sub(r"\[\d+\]", "", key)


def _string(text: str, path: str, notes: list[str]) -> str:
    out = _trimmed(text)
    if out != text:
        notes.append(f"{path}: the line break or tab around the value was removed")
    if _plain(path) in FREE_TEXT and "\t" in out:
        out = out.replace("\t", " ")
        notes.append(f"{path}: a tab inside the text became a space")
    return out


def strings(value, path: str, notes: list[str]):
    """`value` with every string (and every table key) of the document in its plain form."""
    if isinstance(value, str):
        return _string(value, path, notes)
    if isinstance(value, list):
        return [strings(v, f"{path}[{i}]", notes) for i, v in enumerate(value)]
    if isinstance(value, dict):
        out: dict = {}
        for k, v in value.items():
            where = f"{path}.{k}" if path else str(k)
            new = _trimmed(k) if isinstance(k, str) else k
            if new != k and new not in value and new not in out:
                notes.append(f"{where}: the line break or tab around the name was removed")
                out[new] = strings(v, f"{path}.{new}" if path else new, notes)
            else:
                out[k] = strings(v, where, notes)
        return out
    return value


def dns_fallback(data: dict, notes: list[str]) -> None:
    """`dns.doh_fallback` means something only with `[[dns.doh]]` servers; without them the key was never read, so
    whatever it holds is dropped instead of judged."""
    dns = data.get("dns")
    if isinstance(dns, dict) and "doh_fallback" in dns and not dns.get("doh") \
            and dns["doh_fallback"] not in ("none", "plain"):
        del dns["doh_fallback"]
        notes.append("dns.doh_fallback: removed (it takes effect only with [[dns.doh]] servers)")


def normalise(data: dict) -> tuple[dict, list[str]]:
    """A copy of the decoded document in its plain form, and one line for each thing that was rewritten."""
    notes: list[str] = []
    out = strings(data, "", notes)
    if isinstance(out, dict):
        dns_fallback(out, notes)
    return out, notes


def number(annotation: str, value, path: str, notes: list[str]):
    """A whole number or a yes/no that an earlier release took in another form. `annotation` is the field's type as
    written in the dataclass. A value that is not one of those forms comes back as it is."""
    base = annotation.split("#")[0].strip().removesuffix("| None").strip()
    if base == "int":
        if isinstance(value, float) and value.is_integer():
            notes.append(f"{path}: {value!r} is written as the whole number {int(value)}")
            return int(value)
        if isinstance(value, bool) and re.fullmatch(r"dhcp\.[^.]+\.(start|limit)", path):
            # the one place the earlier release took true or false for a number, and read it as 1 or 0
            notes.append(f"{path}: {value!r} is written as the whole number {int(value)}")
            return int(value)
    elif base == "bool" and isinstance(value, int) and not isinstance(value, bool) and value in (0, 1):
        notes.append(f"{path}: {value} is written as {'true' if value else 'false'}")
        return bool(value)
    return value
