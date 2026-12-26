"""SQLite-only backup and offline restore with pre-restore safety copy."""

import os
import sqlite3
import tempfile
from pathlib import Path

MAX_BACKUP = 1024 * 1024 * 1024


def open_read(path):
    return sqlite3.connect(
        Path(path).resolve().as_uri() + "?mode=ro", uri=True, timeout=10
    )


def schema(conn):
    return list(
        conn.execute(
            "SELECT type,name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name"
        )
    )


def validate(conn):
    conn.execute("PRAGMA trusted_schema=OFF")
    if conn.execute("PRAGMA quick_check").fetchone()[0] != "ok":
        raise ValueError("SQLite integrity check failed")
    if any(
        t != "table" or "VIRTUAL TABLE" in (sql or "").upper()
        for t, n, sql in schema(conn)
    ):
        raise ValueError("Unexpected SQLite schema objects")


def snapshot(source, destination):
    source, destination = Path(source), Path(destination)
    if (
        not source.is_file()
        or source.resolve() == destination.resolve()
        or destination.exists()
    ):
        raise ValueError("Use an existing source and a new backup filename")
    fd = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    try:
        with open_read(source) as old, sqlite3.connect(destination) as new:
            old.backup(new)
            validate(new)
    except BaseException:
        destination.unlink(missing_ok=True)
        raise


def restore(source, destination):
    source, destination = Path(source), Path(destination)
    if (
        not source.is_file()
        or source.stat().st_size > MAX_BACKUP
        or not destination.is_file()
        or source.resolve() == destination.resolve()
    ):
        raise ValueError("Select a trusted backup and an existing workspace database")
    with open_read(source) as src, open_read(destination) as current:
        validate(src)
        if schema(src) != schema(current):
            raise ValueError(
                "Backup schema differs; restore only a backup from the same workspace version"
            )
    if any(
        Path(str(destination) + suffix).exists()
        for suffix in ("-wal", "-shm", "-journal")
    ):
        raise ValueError(
            "Database sidecar exists; stop the server cleanly before restoring"
        )
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        staged = Path(temp) / "restored.sqlite3"
        snapshot(source, staged)
        with sqlite3.connect(staged) as c:
            c.execute(
                "UPDATE schedules SET status='cancelled',error='Restored backup; reschedule explicitly' WHERE status='pending'"
            )
            c.execute("UPDATE integrity_files SET enabled=0 WHERE enabled=1")
        safety = destination.with_name(destination.name + ".pre-restore")
        snapshot(destination, safety)
        os.replace(staged, destination)
    return safety
