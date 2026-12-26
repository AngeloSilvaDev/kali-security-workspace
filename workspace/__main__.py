import argparse
import fcntl
import getpass
import os
import socket
import tempfile
from pathlib import Path

import uvicorn

from .backup import restore, snapshot
from .encrypted_backup import decrypt_file, encrypted_snapshot


def main():
    parser = argparse.ArgumentParser(description="Kali Security Workspace")
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--backup", type=Path, help="Create SQLite backup at new filename"
    )
    group.add_argument(
        "--restore", type=Path, help="Restore trusted same-version backup while stopped"
    )
    group.add_argument(
        "--backup-encrypted", type=Path, help="Create an authenticated encrypted backup"
    )
    group.add_argument(
        "--restore-encrypted",
        type=Path,
        help="Restore an encrypted backup while stopped",
    )
    parser.add_argument(
        "--confirm", action="store_true", help="Confirm offline restore"
    )
    args = parser.parse_args()
    db = (
        Path(
            os.getenv("KSW_DATA_DIR", str(Path(__file__).resolve().parents[1] / "data"))
        )
        / "jobs.sqlite3"
    )
    db.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if args.backup:
        snapshot(db, args.backup)
        print("Backup created:", args.backup)
        return
    if args.backup_encrypted:
        password = getpass.getpass("Backup passphrase: ")
        if password != getpass.getpass("Confirm passphrase: "):
            parser.error("Passphrases do not match")
        encrypted_snapshot(db, args.backup_encrypted, password)
        print("Encrypted backup created:", args.backup_encrypted)
        return
    with (db.parent / ".workspace.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            parser.error(
                "Workspace already running; stop it before restoring or starting another instance"
            )
        if args.restore or args.restore_encrypted:
            if not args.confirm:
                parser.error("Restore requires --confirm after stopping the server")
            with socket.socket() as sock:
                try:
                    sock.bind(("127.0.0.1", 8765))
                except OSError:
                    parser.error("Port 8765 is in use; stop the workspace first")
                with (db.parent / (db.name + ".lock")).open("a") as db_lock:
                    try:
                        fcntl.flock(db_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        parser.error("Database is in use; stop the workspace")
                    if args.restore_encrypted:
                        with tempfile.TemporaryDirectory() as directory:
                            plain = Path(directory) / "authenticated.sqlite3"
                            decrypt_file(
                                args.restore_encrypted,
                                plain,
                                getpass.getpass("Backup passphrase: "),
                            )
                            safety = restore(plain, db)
                    else:
                        safety = restore(args.restore, db)
            print("Restored; original database saved to", safety)
            return
        uvicorn.run(
            "workspace.app:create_app",
            factory=True,
            host="127.0.0.1",
            port=8765,
            access_log=False,
        )


if __name__ == "__main__":
    main()
