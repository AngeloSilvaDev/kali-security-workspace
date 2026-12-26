"""Operator-managed private lab asset inventory."""

import ipaddress
from datetime import UTC, datetime

from pydantic import BaseModel, Field

from .plugins import allowed_targets


class AssetRequest(BaseModel):
    model_config = {"extra": "forbid"}
    address: str = Field(min_length=1, max_length=45)
    name: str = Field(min_length=1, max_length=100)
    notes: str = Field(default="", max_length=1000)
    authorized: bool = False


class AssetState(BaseModel):
    model_config = {"extra": "forbid"}
    enabled: bool
    authorized: bool = False


def private_address(value):
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        raise ValueError("Enter a single private IPv4 address") from None
    if addr.version != 4 or not (
        addr.is_loopback
        or any(
            addr in ipaddress.ip_network(n)
            for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
        )
    ):
        raise ValueError("Only private IPv4 lab targets are supported")
    return addr


class Assets:
    def __init__(self, store):
        self.store = store
        with store.connect() as c:
            c.execute(
                "CREATE TABLE IF NOT EXISTS assets (address TEXT PRIMARY KEY,name TEXT NOT NULL,notes TEXT NOT NULL,enabled INTEGER NOT NULL)"
            )

            c.execute(
                "CREATE TABLE IF NOT EXISTS asset_events (id INTEGER PRIMARY KEY, address TEXT NOT NULL, action TEXT NOT NULL, created TEXT NOT NULL)"
            )

    @staticmethod
    def record(c, address, action):
        c.execute(
            "INSERT INTO asset_events(address,action,created) VALUES (?,?,?)",
            (address, action, datetime.now(UTC).isoformat()),
        )
        c.execute(
            "DELETE FROM asset_events WHERE id NOT IN (SELECT id FROM asset_events ORDER BY id DESC LIMIT 1000)"
        )

    def history(self):
        with self.store.connect() as c:
            return [
                dict(r)
                for r in c.execute(
                    "SELECT * FROM asset_events ORDER BY id DESC LIMIT 200"
                )
            ]

    def targets(self):
        with self.store.connect() as c:
            rows = c.execute("SELECT address FROM assets WHERE enabled=1").fetchall()
        return allowed_targets() | {private_address(x[0]) for x in rows}

    def list(self):
        with self.store.connect() as c:
            result = [
                dict(x) for x in c.execute("SELECT * FROM assets ORDER BY address")
            ]
        env = {str(a) for a in allowed_targets()}
        result = [
            {
                **x,
                "enabled": bool(x["enabled"]) or x["address"] in env,
                "source": "configured" if x["address"] in env else "registered",
            }
            for x in result
        ]
        known = {x["address"] for x in result}
        result.extend(
            {
                "address": a,
                "name": "Localhost" if a == "127.0.0.1" else "Environment target",
                "notes": "",
                "enabled": True,
                "source": "configured",
            }
            for a in sorted(env - known)
        )
        return result

    def save(self, req):
        if not req.authorized:
            raise ValueError("Confirm permission to assess this lab asset")
        addr = str(private_address(req.address))
        if not req.name.strip():
            raise ValueError("Asset name is required")
        with self.store.connect() as c:
            if (
                c.execute("SELECT count(*) FROM assets").fetchone()[0] >= 100
                and not c.execute(
                    "SELECT 1 FROM assets WHERE address=?", (addr,)
                ).fetchone()
            ):
                raise ValueError("Asset inventory limit reached")
            old = c.execute(
                "SELECT name,notes,enabled FROM assets WHERE address=?", (addr,)
            ).fetchone()
            c.execute(
                "INSERT INTO assets VALUES (?,?,?,1) ON CONFLICT(address) DO UPDATE SET name=excluded.name,notes=excluded.notes,enabled=1",
                (addr, req.name.strip(), req.notes),
            )
            if not old or (old["name"], old["notes"], old["enabled"]) != (
                req.name.strip(),
                req.notes,
                1,
            ):
                self.record(c, addr, "registered" if not old else "updated")
        return addr

    def state(self, address, req):
        addr = str(private_address(address))
        if addr in {str(a) for a in allowed_targets()}:
            raise ValueError("Environment-configured targets cannot be disabled here")
        if req.enabled and not req.authorized:
            raise ValueError("Confirm authorization to enable the asset")
        with self.store.connect() as c:
            old = c.execute(
                "SELECT enabled FROM assets WHERE address=?", (addr,)
            ).fetchone()
            if not old:
                raise ValueError("Asset not found")
            c.execute(
                "UPDATE assets SET enabled=? WHERE address=?", (int(req.enabled), addr)
            )

            if bool(old["enabled"]) != req.enabled:
                self.record(c, addr, "enabled" if req.enabled else "disabled")
