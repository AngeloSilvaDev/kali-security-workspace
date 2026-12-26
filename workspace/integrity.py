"""Opt-in, bounded integrity checks of enrolled files in a dedicated local directory."""

import hashlib
import os
import re
import stat
import threading
from pathlib import Path

from pydantic import BaseModel, Field

from .soc import now

MAX_FILE = 8 * 1024 * 1024


class WatchRequest(BaseModel):
    model_config = {"extra": "forbid"}
    name: str = Field(min_length=1, max_length=128)
    authorized: bool = False


class Integrity:
    def __init__(self, store, soc):
        self.store, self.soc = store, soc
        self.root = Path(store.path).parent / "watch"
        self.root.mkdir(mode=0o700, exist_ok=True)
        if self.root.is_symlink() or not self.root.is_dir():
            raise ValueError("Watch directory must be a regular directory")
        self.lock = threading.Lock()
        with store.connect() as c:
            c.execute(
                "CREATE TABLE IF NOT EXISTS integrity_files (name TEXT PRIMARY KEY,baseline TEXT NOT NULL,current TEXT,status TEXT NOT NULL,checked TEXT NOT NULL,enabled INTEGER NOT NULL)"
            )
            c.execute(
                "CREATE TABLE IF NOT EXISTS integrity_events (id INTEGER PRIMARY KEY,name TEXT NOT NULL,created TEXT NOT NULL,status TEXT NOT NULL)"
            )

    def digest(self, name):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_. -]{0,127}", name) or name in (
            ".",
            "..",
        ):
            raise ValueError("Enter a filename only, not a path")
        dirfd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fd = os.open(
                name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dirfd
            )
            with os.fdopen(fd, "rb") as f:
                before = os.fstat(f.fileno())
                if (
                    not stat.S_ISREG(before.st_mode)
                    or before.st_size > MAX_FILE
                    or before.st_nlink != 1
                ):
                    raise ValueError(
                        "Only regular single-link files up to 8 MiB may be monitored"
                    )
                b = f.read(MAX_FILE + 1)
                after = os.fstat(f.fileno())
                if (
                    len(b) > MAX_FILE
                    or before.st_mtime_ns != after.st_mtime_ns
                    or before.st_size != after.st_size
                ):
                    raise ValueError("File changed during measurement")
                return hashlib.sha256(b).hexdigest()
        finally:
            os.close(dirfd)

    def enroll(self, req):
        if not req.authorized:
            raise ValueError("Confirm permission to monitor this file")
        with self.lock:
            try:
                digest = self.digest(req.name)
            except OSError:
                raise ValueError(
                    "File unavailable in dedicated watch directory"
                ) from None
            with self.store.connect() as c:
                if c.execute(
                    "SELECT 1 FROM integrity_files WHERE name=?", (req.name,)
                ).fetchone():
                    raise ValueError("File already enrolled; baseline retained")
                if (
                    c.execute("SELECT count(*) FROM integrity_files").fetchone()[0]
                    >= 30
                ):
                    raise ValueError("Watch limit reached")
                c.execute(
                    "INSERT INTO integrity_files VALUES (?,?,?,'unchanged',?,1)",
                    (req.name, digest, digest, now()),
                )

    def list(self):
        with self.store.connect() as c:
            return {
                "directory": str(self.root),
                "files": [
                    dict(r)
                    for r in c.execute("SELECT * FROM integrity_files ORDER BY name")
                ],
                "events": [
                    dict(r)
                    for r in c.execute(
                        "SELECT * FROM integrity_events ORDER BY id DESC LIMIT 100"
                    )
                ],
            }

    def disable(self, name):
        with self.lock, self.store.connect() as c:
            return (
                c.execute(
                    "UPDATE integrity_files SET enabled=0 WHERE name=? AND enabled=1",
                    (name,),
                ).rowcount
                == 1
            )

    def enable(self, req):
        if not req.authorized:
            raise ValueError("Confirm permission to resume monitoring")
        with self.lock, self.store.connect() as c:
            if (
                c.execute(
                    "UPDATE integrity_files SET enabled=1 WHERE name=? AND enabled=0",
                    (req.name,),
                ).rowcount
                != 1
            ):
                raise ValueError("File is not paused")

    def check(self):
        with self.lock:
            with self.store.connect() as c:
                rows = [
                    dict(r)
                    for r in c.execute("SELECT * FROM integrity_files WHERE enabled=1")
                ]
            for r in rows:
                try:
                    current = self.digest(r["name"])
                    status = "unchanged" if current == r["baseline"] else "changed"
                except FileNotFoundError:
                    current, status = None, "missing"
                except (OSError, ValueError):
                    current, status = None, "unavailable"
                with self.store.connect() as c:
                    c.execute(
                        "UPDATE integrity_files SET current=?,status=?,checked=? WHERE name=?",
                        (current, status, now(), r["name"]),
                    )
                    if status != r["status"] or current != r["current"]:
                        cur = c.execute(
                            "INSERT INTO integrity_events(name,created,status) VALUES (?,?,?)",
                            (r["name"], now(), status),
                        )
                        self.soc.notify(
                            "fim-" + str(cur.lastrowid),
                            "integrity",
                            "Monitored file " + r["name"] + ": " + status,
                            c,
                        )
                        c.execute(
                            "DELETE FROM integrity_events WHERE id NOT IN (SELECT id FROM integrity_events ORDER BY id DESC LIMIT 500)"
                        )
