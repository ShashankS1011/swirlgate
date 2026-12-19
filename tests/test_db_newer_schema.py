"""A console database written by a newer version opens, with a warning in the log."""
import logging

from swirlgate import db


def test_newer_database_opens_and_warns(tmp_path, caplog):
    conn = db.connect(tmp_path)
    conn.execute(f"PRAGMA user_version = {len(db.MIGRATIONS) + 3}")
    conn.close()
    with caplog.at_level(logging.WARNING, logger="swirlgate.db"):
        conn = db.connect(tmp_path)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == len(db.MIGRATIONS) + 3
    assert any("newer" in r.getMessage() for r in caplog.records)


def test_current_database_is_silent(tmp_path, caplog):
    db.connect(tmp_path).close()
    with caplog.at_level(logging.WARNING, logger="swirlgate.db"):
        db.connect(tmp_path).close()
    assert not caplog.records
