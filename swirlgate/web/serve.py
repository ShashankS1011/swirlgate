"""Start the console: uvicorn, with a connection that has to make progress or is closed.

uvicorn closes a connection that stays idle between two requests, but it waits without limit for a request that
never arrives or never ends: a client that opens a connection and sends nothing, sends half a header, or declares
a body and stops. Each such connection is an open file of the console, held for as long as the client likes.

The protocol below adds two limits to uvicorn's own:

- the head of a request (its request line and headers) has to arrive within HEAD_SECONDS of the connection
  opening, or of the first byte of a later request on it;
- while a request's body is still coming, no more than BODY_IDLE_SECONDS may pass between two pieces of it. A slow
  upload is fine as long as it moves.

A connection over a limit is closed without an answer. Nothing here limits the answer: a long download or an event
stream is the console sending, not the client.

Memory. Every open connection costs the process some tens of kilobytes (the TLS state and its buffers). When a few
thousand connections close, Python frees that memory, but the C library keeps the freed pages inside its heap and
the process stays as large as its busiest moment, a little larger after every such moment. So the protocol also
starts a watch: every WATCH_SECONDS it reads the process's size, and while that is GROWTH_BYTES above what the
process is known to need, it asks the C library to hand its free pages back (`malloc_trim`). What the process needs
is its size at a moment when it has few files open: a size measured while a crowd holds it is not taken for it, or
the release would come once, in the middle of the crowd, and never again. Open files, not uvicorn's own list of
connections, because a connection that has not finished its TLS handshake is not on that list yet.

`python3 -m swirlgate.web.serve ARGS` takes uvicorn's own arguments.
"""
from __future__ import annotations

import asyncio
import ctypes
import gc
import os
import sys

from uvicorn import config as uvicorn_config
from uvicorn.main import main as uvicorn_main
from uvicorn.protocols.http.h11_impl import H11Protocol

HEAD_SECONDS = 20.0
BODY_IDLE_SECONDS = 30.0
NAME = "h11"                 # the name uvicorn's --http knows; main() points it at Protocol
WATCH_SECONDS = 30.0
GROWTH_BYTES = 32 * 1024 * 1024
QUIET_FILES = 128            # with no more files open than this, the process's size is its own

_watched: asyncio.AbstractEventLoop | None = None      # the loop the watch runs on
_floor = 0                                             # what the process needs with few files open, in bytes


def resident() -> int:
    """The memory the process holds, in bytes; 0 where /proc does not say."""
    try:
        with open("/proc/self/statm") as f:
            return int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError, IndexError):
        return 0


def open_files() -> int:
    """How many files (connections among them) the process has open; 0 where /proc does not say."""
    try:
        return len(os.listdir("/proc/self/fd"))
    except OSError:
        return 0


def release() -> None:
    """Free what only a full collection frees, then ask the C library to give its free pages back to the system.
    A C library without the call: the collection alone."""
    gc.collect()
    try:
        ctypes.CDLL(None).malloc_trim(0)
    except (OSError, AttributeError):
        pass


def _look(loop: asyncio.AbstractEventLoop) -> None:
    global _floor
    loop.call_later(WATCH_SECONDS, _look, loop)        # first: whatever goes wrong below, the watch goes on
    size = resident()
    if size - _floor >= GROWTH_BYTES:
        release()
        if open_files() <= QUIET_FILES:
            _floor = resident()
    elif size < _floor:
        _floor = size


def watch(loop: asyncio.AbstractEventLoop) -> None:
    """Start the memory watch on this loop, once."""
    global _watched, _floor
    if _watched is loop:
        return
    _watched, _floor = loop, resident()
    loop.call_later(WATCH_SECONDS, _look, loop)


class Protocol(H11Protocol):
    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._progress: asyncio.TimerHandle | None = None
        watch(self.loop)                   # made when a connection is accepted, before its TLS handshake
        self._in_body = False

    def _arm(self, seconds: float) -> None:
        self._disarm()
        self._progress = self.loop.call_later(seconds, self._overdue)

    def _disarm(self) -> None:
        if self._progress is not None:
            self._progress.cancel()
            self._progress = None

    def _overdue(self) -> None:
        self._progress = None
        if self.transport is None or self.transport.is_closing():
            return
        if self._in_body and self.flow.read_paused:
            # The console itself is not reading (it has enough buffered and is busy with it): not the client's delay
            self._arm(BODY_IDLE_SECONDS)
            return
        self.transport.abort()

    def _receiving_body(self) -> bool:
        cycle = self.cycle
        return cycle is not None and not cycle.response_complete and cycle.more_body

    def _answering(self) -> bool:
        cycle = self.cycle
        return cycle is not None and not cycle.response_complete and not cycle.more_body

    def connection_made(self, transport) -> None:
        super().connection_made(transport)
        self._arm(HEAD_SECONDS)

    def connection_lost(self, exc) -> None:
        self._disarm()
        super().connection_lost(exc)

    def data_received(self, data: bytes) -> None:
        was_in_body = self._in_body
        super().data_received(data)
        if self._receiving_body():
            self._in_body = True
            self._arm(BODY_IDLE_SECONDS)             # every piece of the body buys the next one its time
        elif self._answering():
            self._in_body = False
            self._disarm()                           # the whole request is here; what follows is the console's turn
        else:
            # Between requests, or inside a head that is not complete yet. A head gets one deadline from its
            # first byte, and more bytes of it do not extend it.
            self._in_body = False
            if self._progress is None or was_in_body:
                self._arm(HEAD_SECONDS)

    def on_response_complete(self) -> None:
        # An answer sent before the body ended (a refusal) closes the connection in uvicorn; one after a whole
        # request leaves the connection to uvicorn's own keep-alive timer.
        self._in_body = False
        self._disarm()
        super().on_response_complete()


def main(argv: list[str] | None = None) -> None:
    uvicorn_config.HTTP_PROTOCOLS[NAME] = f"{__name__ if __name__ != '__main__' else 'swirlgate.web.serve'}:Protocol"
    uvicorn_main.main(args=[*(sys.argv[1:] if argv is None else argv), "--http", NAME], prog_name="uvicorn")


if __name__ == "__main__":
    main()
