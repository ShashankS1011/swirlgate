"""The box's own clocks for durations inside one boot, which no change of the date and time touches, and the id that
tells one boot from the next. Two clocks, for two different questions; the caller names the one it means.

- `monotonic()` stops while the box is suspended. The kernel's timeouts (a set element's, a timer's) are counted in
  jiffies, which stop with it, so what has to agree with the kernel (how long a timed action has left) is counted on
  this clock: the two cannot drift apart over a suspend.
- `boottime()` also runs while the box is suspended. A message's age is the time that passed in the world, so it
  counts on this one.

Across boots neither is of use: only the wall clock is left, and it is used for nothing but carrying a stamp over,
and for the time the box was off, which may only be read from a wall clock that `synchronised` vouches for."""
from __future__ import annotations

import ctypes
import time
from pathlib import Path

BOOT_ID = Path("/proc/sys/kernel/random/boot_id")


def monotonic() -> float:
    """Seconds on CLOCK_MONOTONIC: the clock the kernel's timeouts follow."""
    return time.monotonic()


def boottime() -> float:
    """Seconds on CLOCK_BOOTTIME: CLOCK_MONOTONIC plus the time the box spent suspended."""
    try:
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    except (AttributeError, OSError):
        return time.monotonic()


def boot_id() -> str:
    try:
        return BOOT_ID.read_text().strip()
    except OSError:
        return ""


TIME_ERROR, STA_UNSYNC = 5, 0x0040


class _Timex(ctypes.Structure):
    """The kernel's `struct timex` (64-bit layout), which `adjtimex` fills in."""
    _fields_ = [("modes", ctypes.c_uint), ("offset", ctypes.c_long), ("freq", ctypes.c_long),
                ("maxerror", ctypes.c_long), ("esterror", ctypes.c_long), ("status", ctypes.c_int),
                ("constant", ctypes.c_long), ("precision", ctypes.c_long), ("tolerance", ctypes.c_long),
                ("time_sec", ctypes.c_long), ("time_usec", ctypes.c_long), ("tick", ctypes.c_long),
                ("ppsfreq", ctypes.c_long), ("jitter", ctypes.c_long), ("shift", ctypes.c_int),
                ("stabil", ctypes.c_long), ("jitcnt", ctypes.c_long), ("calcnt", ctypes.c_long),
                ("errcnt", ctypes.c_long), ("stbcnt", ctypes.c_long), ("tai", ctypes.c_int),
                ("pad", ctypes.c_int * 11)]


def synchronised() -> bool:
    """Has the system clock been set by a time source (chrony clears the kernel's unsynchronised flag once it has
    one) and not lost it since? The kernel's own answer, read without changing anything, which is also what
    `timedatectl` reports as `NTPSynchronized`. Any doubt (a platform without `adjtimex`, an error) is False: a clock
    that is not known to be right measures nothing."""
    try:
        tx = _Timex()
        state = ctypes.CDLL(None, use_errno=True).adjtimex(ctypes.byref(tx))
    except (OSError, AttributeError, TypeError, ValueError):
        return False
    return state != -1 and state != TIME_ERROR and not tx.status & STA_UNSYNC
