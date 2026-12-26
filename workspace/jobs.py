"""Persistent, bounded and cancellable native jobs."""

import fcntl
import json
import logging
import os
import signal
import sqlite3
import subprocess
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, suppress
from datetime import UTC, datetime
from pathlib import Path
from xml.etree.ElementTree import ParseError

from defusedxml.common import DefusedXmlException

from .plugins import parse_nmap
from .sandbox import sandbox_command

ACTIVE = ("queued", "running", "cancelling")
MAX_OUTPUT = 2_000_000


class JobStore:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.database_lock = (self.path.parent / (self.path.name + ".lock")).open("a")
        try:
            fcntl.flock(self.database_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self.database_lock.close()
            raise RuntimeError("Database already in use by another workspace") from None
        self.target_provider = None
        self.pool = ThreadPoolExecutor(max_workers=2)
        self.lock = threading.Lock()
        self.events = {}
        with self.connect() as c:
            c.execute(
                "CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, created TEXT NOT NULL, target TEXT NOT NULL, profile TEXT NOT NULL, status TEXT NOT NULL, command TEXT NOT NULL, result TEXT, error TEXT)"
            )
            c.execute(
                "UPDATE jobs SET status='interrupted',error='Workspace restarted' WHERE status IN ('queued','running','cancelling')"
            )
        self.path.chmod(0o600)

    @contextmanager
    def connect(self):
        c = sqlite3.connect(self.path, timeout=10)
        c.row_factory = sqlite3.Row
        try:
            with c:
                yield c
        finally:
            c.close()

    def update(self, id, status, result=None, error=None):
        with self.connect() as c:
            c.execute(
                "UPDATE jobs SET status=?,result=?,error=? WHERE id=?",
                (status, json.dumps(result) if result is not None else None, error, id),
            )

    def create(self, req, argv):
        return self.submit(req.target, req.profile, argv, parse_nmap, sandbox=True)

    def submit(
        self,
        target,
        profile,
        argv,
        parser,
        cleanup=None,
        display_argv=None,
        success_codes=(0,),
        sandbox=False,
        input_path=None,
    ):
        with self.lock:
            with self.connect() as c:
                if (
                    c.execute(
                        "SELECT count(*) FROM jobs WHERE status IN ('queued','running','cancelling')"
                    ).fetchone()[0]
                    >= 4
                ):
                    raise ValueError("Job queue is full")
                id = uuid.uuid4().hex
                c.execute(
                    "INSERT INTO jobs VALUES (?,?,?,?,?,?,NULL,NULL)",
                    (
                        id,
                        datetime.now(UTC).isoformat(),
                        target,
                        profile,
                        "queued",
                        json.dumps(display_argv or argv),
                    ),
                )
                c.execute(
                    "DELETE FROM jobs WHERE status NOT IN ('queued','running','cancelling') AND id NOT IN (SELECT id FROM jobs ORDER BY created DESC LIMIT 200)"
                )
            event = threading.Event()
            self.events[id] = event
            try:
                self.pool.submit(
                    self.run,
                    id,
                    argv,
                    parser,
                    event,
                    cleanup,
                    success_codes,
                    target,
                    profile,
                    sandbox,
                    input_path,
                )
            except RuntimeError:
                self.events.pop(id, None)
                self.update(id, "failed", error="Worker pool unavailable")
                raise
        return id

    def cancel(self, id):
        with self.lock:
            event = self.events.get(id)
            if event is None:
                return False
            event.set()
            self.update(id, "cancelling")
            return True

    def shutdown(self):
        with self.lock:
            for id, event in self.events.items():
                event.set()
                self.update(id, "cancelling")
        self.pool.shutdown(wait=True)
        if not self.database_lock.closed:
            self.database_lock.close()

    @staticmethod
    def stop_process(proc):
        with suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()

    def verify_scope(self, target, profile):
        if (
            self.target_provider is not None
            and profile
            in {"discovery", "quick", "custom", "services", "whatweb", "sslscan"}
            and target.split(":")[0].strip()
            not in {str(a) for a in self.target_provider()}
        ):
            raise ValueError("Target authorization is no longer enabled")

    def run(
        self,
        id,
        argv,
        parser,
        event,
        cleanup=None,
        success_codes=(0,),
        target="",
        profile="",
        sandbox=False,
        input_path=None,
    ):
        result = None
        error = None
        try:
            with self.lock:
                if not event.is_set():
                    self.update(id, "running")
            if not event.is_set():
                self.verify_scope(target, profile)
                with (
                    tempfile.TemporaryFile() as stdout,
                    tempfile.TemporaryFile() as stderr,
                    tempfile.TemporaryDirectory(prefix="ksw-tool-home-") as home,
                ):
                    env = {
                        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin",
                        "LANG": "C.UTF-8",
                        "LC_ALL": "C.UTF-8",
                        "HOME": home,
                    }
                    actual = (
                        sandbox_command(argv, profile, input_path) if sandbox else argv
                    )
                    proc = subprocess.Popen(
                        actual,
                        stdin=subprocess.DEVNULL,
                        stdout=stdout,
                        stderr=stderr,
                        env=env,
                        start_new_session=True,
                    )
                    duration = 60 if profile == "malware" else 30
                    deadline = time.monotonic() + duration
                    next_scope_check = time.monotonic() + 0.5
                    try:
                        while proc.poll() is None:
                            if event.wait(0.08):
                                break
                            if time.monotonic() >= next_scope_check:
                                self.verify_scope(target, profile)
                                next_scope_check = time.monotonic() + 0.5
                            if time.monotonic() >= deadline:
                                raise TimeoutError(
                                    f"Tool exceeded {duration}-second timeout"
                                )
                            if (
                                os.fstat(stdout.fileno()).st_size > MAX_OUTPUT
                                or os.fstat(stderr.fileno()).st_size > MAX_OUTPUT
                            ):
                                raise RuntimeError("Tool output exceeded storage limit")
                        if not event.is_set():
                            if (
                                os.fstat(stdout.fileno()).st_size > MAX_OUTPUT
                                or os.fstat(stderr.fileno()).st_size > MAX_OUTPUT
                            ):
                                raise RuntimeError("Tool output exceeded storage limit")
                            if proc.wait() not in success_codes:
                                stderr.seek(0)
                                raise RuntimeError(
                                    stderr.read(1000).decode(errors="replace")
                                    or f"Tool exited {proc.returncode}"
                                )
                            stdout.seek(0)
                            raw = stdout.read(MAX_OUTPUT)
                            if profile == "msfconsole":
                                stderr.seek(0)
                                raw += stderr.read(MAX_OUTPUT)
                            result = parser(raw)
                            if (
                                not isinstance(result, dict)
                                or len(json.dumps(result).encode()) > MAX_OUTPUT * 2
                            ):
                                raise ValueError("Invalid structured result")
                    finally:
                        self.stop_process(proc)
        except (
            OSError,
            subprocess.SubprocessError,
            RuntimeError,
            ValueError,
            KeyError,
            TypeError,
            ParseError,
            DefusedXmlException,
        ) as exc:
            error = (
                str(exc)[:1000]
                if cleanup is None
                and target not in {"Local Kali host", "Metasploit lab"}
                else "Local diagnostic failed; verify tool availability and permissions"
                if target == "Local Kali host"
                else "Offline analysis failed; verify the file format and tool availability"
            )
        except Exception:  # noqa: BLE001 - worker boundary must finalize unexpected failures
            logging.getLogger(__name__).error("Unexpected native job failure")
            error = "Unexpected analysis failure"
        finally:
            if cleanup is not None:
                try:
                    cleanup()
                except OSError:
                    error = "Temporary file cleanup failed"
            with self.lock:
                if event.is_set():
                    self.update(id, "cancelled", error="Cancelled by operator")
                elif error is not None:
                    self.update(id, "failed", error=error)
                else:
                    self.update(id, "completed", result)
                self.events.pop(id, None)

    def status_snapshot(self):
        with self.connect() as c:
            counts = dict(c.execute("SELECT status,count(*) FROM jobs GROUP BY status"))
            rows = [
                dict(r)
                for r in c.execute(
                    "SELECT id,status FROM jobs ORDER BY created DESC LIMIT 20"
                )
            ]
        return {
            "counts": {
                status: counts.get(status, 0)
                for status in (
                    *ACTIVE,
                    "completed",
                    "failed",
                    "cancelled",
                    "interrupted",
                )
            },
            "jobs": rows,
        }

    def metadata(self):
        with self.connect() as c:
            rows = [
                dict(r)
                for r in c.execute(
                    "SELECT id,created,target,profile,status,command FROM jobs ORDER BY created DESC LIMIT 200"
                )
            ]
        for row in rows:
            row["command"] = json.loads(row["command"])
            row["has_hosts"] = row["status"] == "completed" and row["profile"] in {
                "discovery",
                "quick",
                "custom",
                "services",
            }
        return rows

    def get(self, id=None):
        with self.connect() as c:
            rows = (
                c.execute("SELECT * FROM jobs WHERE id=?", (id,)).fetchall()
                if id is not None
                else c.execute(
                    "SELECT * FROM jobs ORDER BY created DESC LIMIT 200"
                ).fetchall()
            )
        data = []
        for row in rows:
            d = dict(row)
            for key in ("command", "result"):
                if d[key] is not None:
                    d[key] = json.loads(d[key])
            data.append(d)
        return (data[0] if data else None) if id is not None else data
