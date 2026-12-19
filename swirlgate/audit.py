"""Who did what, when. Every change to users and settings is written here.

The table is pruned from `record()` itself, at most once a day, so nothing has to run just for
that: rows older than KEEP_DAYS go, and the newest MAX_ROWS stay."""
import sqlite3
import time

from swirlgate import db

KEEP_DAYS = 180
MAX_ROWS = 100_000
PRUNE_EVERY = 86400            # the day gate: a busy router must not run a DELETE per request
PRUNED_AT = "audit_pruned_at"  # settings key holding the time of the last prune


# The actor of a failed or refused console sign-in. Nobody is signed in, so the name typed into the form is
# not an identity: it goes into the row's detail (`<address> name: <typed>`), and no account can be called this
# (user names are lower-case letters, digits and `_.-`).
NOT_SIGNED_IN = "(not signed in)"
TYPED_NAME_MAX = 64
_NAME_MARK = " name: "


def login_detail(address: str, typed: str) -> str:
    """The detail of a `login.fail` / `login.limited` row: the client address, then the typed name with its
    control characters taken out and cut to TYPED_NAME_MAX."""
    name = "".join(c for c in typed.strip() if c.isprintable())[:TYPED_NAME_MAX]
    return f"{address}{_NAME_MARK}{name or '?'}"


def login_address(detail: str) -> str:
    """The client address of a login row, whatever follows it (the typed name, or sshd's `\u00d7<n>`)."""
    return str(detail or "").split(" ", 1)[0]


def login_typed_name(actor: str, detail: str) -> str | None:
    """The name typed in a console sign-in row: the detail's, or, in a row an older version wrote, the actor.
    None for a row that is no console sign-in (sshd's)."""
    if actor == NOT_SIGNED_IN:
        head, mark, name = str(detail or "").partition(_NAME_MARK)
        return name if mark else "?"
    return None if actor == "sshd" else actor


def record(conn: sqlite3.Connection, actor: str, action: str, detail: str = "") -> None:
    now = int(time.time())
    conn.execute("INSERT INTO audit (at, actor, action, detail) VALUES (?, ?, ?, ?)",
                 (now, actor, action, detail))
    last = db.get_setting(conn, PRUNED_AT)
    if last is None or not last.isdigit() or now - int(last) >= PRUNE_EVERY:
        # After the insert, so the row just recorded is inside the newest MAX_ROWS and younger
        # than any cut-off: prune can never take it.
        prune(conn, now)
        db.set_setting(conn, PRUNED_AT, str(now))


def prune(conn: sqlite3.Connection, now: int | None = None) -> int:
    """Delete rows older than KEEP_DAYS, then all but the newest MAX_ROWS. Returns how many went."""
    now = int(time.time()) if now is None else now
    cur = conn.execute("DELETE FROM audit WHERE at < ?", (now - KEEP_DAYS * 86400,))
    deleted = cur.rowcount
    cur = conn.execute("DELETE FROM audit WHERE id NOT IN (SELECT id FROM audit ORDER BY id DESC LIMIT ?)",
                       (MAX_ROWS,))
    return deleted + cur.rowcount


def recent(conn: sqlite3.Connection, limit: int = 200) -> list[sqlite3.Row]:
    return conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
