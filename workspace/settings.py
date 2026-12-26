"""Persistent non-secret model configuration."""

from pydantic import BaseModel, Field

from .ai import local_base


class AISettings(BaseModel):
    model_config = {"extra": "forbid"}
    lmstudio_url: str = Field(default="", max_length=300)
    lmstudio_model: str = Field(
        default="", max_length=160, pattern=r"^[A-Za-z0-9_.:/@+\-]*$"
    )
    openrouter_model: str = Field(
        default="", max_length=160, pattern=r"^[A-Za-z0-9_.:/@+\-]*$"
    )


class Settings:
    def __init__(self, store):
        self.store = store
        with store.connect() as c:
            c.execute(
                "CREATE TABLE IF NOT EXISTS settings (id INTEGER PRIMARY KEY CHECK(id=1), data TEXT NOT NULL)"
            )

    def get(self):
        with self.store.connect() as c:
            row = c.execute("SELECT data FROM settings WHERE id=1").fetchone()
        return (
            AISettings.model_validate_json(row[0]).model_dump()
            if row
            else AISettings().model_dump()
        )

    def save(self, req):
        if req.lmstudio_url:
            local_base(req.lmstudio_url)
        with self.store.connect() as c:
            c.execute(
                "INSERT INTO settings VALUES(1,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data",
                (req.model_dump_json(),),
            )
