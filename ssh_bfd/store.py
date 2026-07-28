from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from .models import AuthEvent


class Store:
    def __init__(self, path: str):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self._initialize()

    @contextmanager
    def connection(self):
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _initialize(self) -> None:
        with self.connection() as db:
            db.executescript(
                """
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS attempts (
                  id INTEGER PRIMARY KEY, timestamp REAL NOT NULL,
                  source_ip TEXT NOT NULL, username TEXT NOT NULL,
                  result TEXT NOT NULL, raw TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_attempt_ip_time
                  ON attempts(source_ip, timestamp);
                CREATE TABLE IF NOT EXISTS file_state (
                  path TEXT PRIMARY KEY, file_id TEXT NOT NULL, offset INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS actions (
                  id INTEGER PRIMARY KEY, timestamp REAL NOT NULL,
                  source_ip TEXT NOT NULL, stage TEXT NOT NULL,
                  detail TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_action_ip_stage
                  ON actions(source_ip, stage, timestamp);
                CREATE TABLE IF NOT EXISTS reputation (
                  network TEXT PRIMARY KEY, kind TEXT NOT NULL, note TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS blocks (
                  source_ip TEXT PRIMARY KEY, blocked_at REAL NOT NULL,
                  expires_at REAL NOT NULL, backend TEXT NOT NULL
                );
                """
            )

    def add_event(self, event: AuthEvent) -> None:
        with self.connection() as db:
            db.execute(
                "INSERT INTO attempts(timestamp,source_ip,username,result,raw)"
                " VALUES(?,?,?,?,?)",
                (
                    event.timestamp.timestamp(),
                    event.source_ip,
                    event.username,
                    event.result.value,
                    event.raw,
                ),
            )

    def failures(self, ip: str, since: float) -> tuple[int, tuple[str, ...]]:
        with self.connection() as db:
            rows = db.execute(
                "SELECT username FROM attempts WHERE source_ip=? AND result='failed'"
                " AND timestamp>=?",
                (ip, since),
            ).fetchall()
        return len(rows), tuple(sorted({row["username"] for row in rows}))

    def recent_action(self, ip: str, stage: str, since: float) -> bool:
        with self.connection() as db:
            row = db.execute(
                "SELECT 1 FROM actions WHERE source_ip=? AND stage=? AND timestamp>=?"
                " LIMIT 1",
                (ip, stage, since),
            ).fetchone()
        return row is not None

    def record_action(self, ip: str, stage: str, detail: str) -> None:
        with self.connection() as db:
            db.execute(
                "INSERT INTO actions(timestamp,source_ip,stage,detail) VALUES(?,?,?,?)",
                (datetime.now(timezone.utc).timestamp(), ip, stage, detail),
            )

    def get_file_state(self, path: str) -> tuple[str, int] | None:
        with self.connection() as db:
            row = db.execute(
                "SELECT file_id,offset FROM file_state WHERE path=?", (path,)
            ).fetchone()
        return (row["file_id"], row["offset"]) if row else None

    def set_file_state(self, path: str, file_id: str, offset: int) -> None:
        with self.connection() as db:
            db.execute(
                "INSERT INTO file_state(path,file_id,offset) VALUES(?,?,?)"
                " ON CONFLICT(path) DO UPDATE SET file_id=excluded.file_id,"
                " offset=excluded.offset",
                (path, file_id, offset),
            )

    def add_block(self, ip: str, expires_at: float, backend: str) -> None:
        now = datetime.now(timezone.utc).timestamp()
        with self.connection() as db:
            db.execute(
                "INSERT INTO blocks(source_ip,blocked_at,expires_at,backend)"
                " VALUES(?,?,?,?) ON CONFLICT(source_ip) DO UPDATE SET"
                " blocked_at=excluded.blocked_at,expires_at=excluded.expires_at,"
                " backend=excluded.backend",
                (ip, now, expires_at, backend),
            )

    def remove_block(self, ip: str) -> None:
        with self.connection() as db:
            db.execute("DELETE FROM blocks WHERE source_ip=?", (ip,))

    def expired_blocks(self, now: float) -> list[tuple[str, str]]:
        with self.connection() as db:
            rows = db.execute(
                "SELECT source_ip,backend FROM blocks WHERE expires_at<=?", (now,)
            ).fetchall()
        return [(r["source_ip"], r["backend"]) for r in rows]

    def list_blocks(self) -> list[dict]:
        with self.connection() as db:
            return [dict(row) for row in db.execute("SELECT * FROM blocks")]

    def set_reputation(self, network: str, kind: str, note: str = "") -> None:
        with self.connection() as db:
            db.execute(
                "INSERT INTO reputation(network,kind,note) VALUES(?,?,?)"
                " ON CONFLICT(network) DO UPDATE SET kind=excluded.kind,note=excluded.note",
                (network, kind, note),
            )

    def delete_reputation(self, network: str) -> None:
        with self.connection() as db:
            db.execute("DELETE FROM reputation WHERE network=?", (network,))

    def reputation(self) -> list[tuple[str, str]]:
        with self.connection() as db:
            rows = db.execute("SELECT network,kind FROM reputation").fetchall()
        return [(r["network"], r["kind"]) for r in rows]

