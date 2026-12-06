"""SQLite-хранилище: пользователи, конфиги, результаты проверок."""

from __future__ import annotations

import os
import secrets
import sqlite3
import threading
import time
from typing import Any, Iterable

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    user_id    INTEGER PRIMARY KEY,
    token      TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS servers (
    key          TEXT PRIMARY KEY,
    uri          TEXT NOT NULL,
    scheme       TEXT NOT NULL,
    host         TEXT NOT NULL,
    port         INTEGER NOT NULL,
    source       TEXT NOT NULL,
    seen         INTEGER NOT NULL DEFAULT 1,
    ok           INTEGER,
    latency_ms   INTEGER,
    last_checked INTEGER,
    last_ok      INTEGER,
    last_error   TEXT
);

CREATE INDEX IF NOT EXISTS idx_servers_alive ON servers (ok, latency_ms);
CREATE INDEX IF NOT EXISTS idx_servers_checked ON servers (last_checked);

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


class DB:
    def __init__(self, path: str) -> None:
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(SCHEMA)
        self._conn.commit()
        self._lock = threading.Lock()

    # -- users ---------------------------------------------------------
    def get_or_create_token(self, user_id: int) -> str:
        with self._lock:
            row = self._conn.execute("SELECT token FROM users WHERE user_id = ?", (user_id,)).fetchone()
            if row:
                return row["token"]
            token = secrets.token_urlsafe(12)
            self._conn.execute(
                "INSERT INTO users (user_id, token, created_at) VALUES (?, ?, ?)",
                (user_id, token, int(time.time())),
            )
            self._conn.commit()
            return token

    def token_exists(self, token: str) -> bool:
        with self._lock:
            row = self._conn.execute("SELECT 1 FROM users WHERE token = ?", (token,)).fetchone()
            return row is not None

    def user_count(self) -> int:
        with self._lock:
            return int(self._conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"])

    # -- servers -------------------------------------------------------
    def upsert_servers(self, items: Iterable[dict[str, Any]]) -> int:
        now = int(time.time())
        rows = [
            (item["key"], item["uri"], item["scheme"], item["host"], item["port"], item["source"], now)
            for item in items
        ]
        if not rows:
            return 0
        with self._lock:
            self._conn.executemany(
                """
                INSERT INTO servers (key, uri, scheme, host, port, source, seen, last_checked)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                ON CONFLICT(key) DO UPDATE SET
                    uri = excluded.uri,
                    source = excluded.source,
                    seen = 1
                """,
                rows,
            )
            self._conn.commit()
        return len(rows)

    def prune(self, sources: Iterable[str]) -> int:
        sources = list(sources)
        if not sources:
            return 0
        placeholders = ",".join("?" for _ in sources)
        with self._lock:
            cur = self._conn.execute(
                f"DELETE FROM servers WHERE seen = 0 AND source IN ({placeholders})",
                sources,
            )
            self._conn.commit()
            return cur.rowcount

    def reset_seen(self) -> None:
        with self._lock:
            self._conn.execute("UPDATE servers SET seen = 0")
            self._conn.commit()

    def pick_for_check(self, limit: int) -> list[dict[str, Any]]:
        """Больше половины слота — перепроверка уже живых серверов.

        Иначе при большом пуле (тысячи конфигов) живые не успевают
        перепроверяться и вымываются из подписки по возрасту.
        """
        alive_quota = max(1, int(limit * 0.6))
        with self._lock:
            alive = self._conn.execute(
                """
                SELECT key, uri, scheme FROM servers
                WHERE ok = 1
                ORDER BY COALESCE(last_checked, 0) ASC
                LIMIT ?
                """,
                (alive_quota,),
            ).fetchall()
            rest = self._conn.execute(
                """
                SELECT key, uri, scheme FROM servers
                WHERE ok IS NOT 1
                ORDER BY COALESCE(last_checked, 0) ASC
                LIMIT ?
                """,
                (max(0, limit - len(alive)),),
            ).fetchall()
        return [dict(row) for row in (*alive, *rest)]

    def get_uri(self, key: str) -> str | None:
        with self._lock:
            row = self._conn.execute("SELECT uri FROM servers WHERE key = ?", (key,)).fetchone()
        return row["uri"] if row else None

    def save_check(self, key: str, ok: bool, latency_ms: int | None, error: str | None) -> None:
        now = int(time.time())
        with self._lock:
            self._conn.execute(
                """
                UPDATE servers
                SET ok = ?, latency_ms = ?, last_checked = ?, last_error = ?,
                    last_ok = CASE WHEN ? THEN ? ELSE last_ok END
                WHERE key = ?
                """,
                (1 if ok else 0, latency_ms, now, error, 1 if ok else 0, now, key),
            )
            self._conn.commit()

    def alive_servers(self, limit: int, max_age_sec: int) -> list[dict[str, Any]]:
        """Живые серверы без дублей: одна запись на пару host:port.

        Из нескольких рабочих конфигураций одного сервера остаётся самая быстрая,
        чтобы в подписке и в приложении не было повторов.

        Порядок — как у воркера: 443 → 80 → запасные порты, внутри по пингу.
        Hysteria2 (UDP) не отдаём: мобильный оператор душит такой трафик, и
        самый «быстрый» по пингу сервер оказывался первым в подписке и первым же
        умирал на телефоне.
        """
        threshold = int(time.time()) - max_age_sec
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT uri, scheme, host, port, latency_ms, last_ok FROM servers
                WHERE ok = 1 AND last_ok >= ? AND scheme != 'hysteria2'
                ORDER BY CASE port WHEN 443 THEN 0 WHEN 80 THEN 1 ELSE 2 END,
                         latency_ms ASC
                LIMIT ?
                """,
                (threshold, max(limit * 8, 200)),
            ).fetchall()

        unique: list[dict[str, Any]] = []
        seen: set[tuple[str, int]] = set()
        for row in rows:
            endpoint = (row["host"], int(row["port"]))
            if endpoint in seen:
                continue
            seen.add(endpoint)
            unique.append(dict(row))
            if len(unique) >= limit:
                break
        return unique

    def alive_uris(self, limit: int, max_age_sec: int) -> list[str]:
        return [row["uri"] for row in self.alive_servers(limit, max_age_sec)]

    def stats(self) -> dict[str, int]:
        threshold = int(time.time()) - 6 * 3600
        with self._lock:
            total = int(self._conn.execute("SELECT COUNT(*) AS c FROM servers").fetchone()["c"])
            alive = int(
                self._conn.execute(
                    "SELECT COUNT(*) AS c FROM servers WHERE ok = 1 AND last_ok >= ?",
                    (threshold,),
                ).fetchone()["c"]
            )
        return {"total": total, "alive": alive}

    # -- meta ----------------------------------------------------------
    def set_meta(self, key: str, value: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )
            self._conn.commit()

    def get_meta(self, key: str, default: str = "") -> str:
        with self._lock:
            row = self._conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default
