"""Цикл обновления: скачать источники → распарсить → проверить → сохранить.

Подписка при этом не меняется: у неё постоянный URL, меняется только её содержимое.
"""

from __future__ import annotations

import asyncio
import logging
import time

import aiohttp

from .checker import Checker
from .config import Settings
from .db import DB
from .parser import iter_config_uris, parse_uri

log = logging.getLogger(__name__)

HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; noyume-vpn/1.0)"}


class Updater:
    def __init__(self, db: DB, checker: Checker, settings: Settings) -> None:
        self.db = db
        self.checker = checker
        self.settings = settings
        self._lock = asyncio.Lock()

    @property
    def is_updating(self) -> bool:
        return self._lock.locked()

    async def run_forever(self) -> None:
        await asyncio.sleep(3)
        while True:
            try:
                await self.update_once()
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("цикл обновления упал")
            await asyncio.sleep(max(5, self.settings.update_interval_min) * 60)

    async def _fetch(self, session: aiohttp.ClientSession, url: str) -> str:
        async with session.get(url) as response:
            if response.status != 200:
                raise RuntimeError(f"HTTP {response.status}")
            return await response.text(errors="replace")

    async def update_once(self) -> dict[str, int]:
        if self._lock.locked():
            log.info("обновление уже идёт, пропускаю")
            return {"sources": 0, "configs": 0, "checked": 0, "alive": 0}

        async with self._lock:
            started = time.monotonic()
            timeout = aiohttp.ClientTimeout(total=60, sock_read=40)
            async with aiohttp.ClientSession(timeout=timeout, headers=HEADERS) as session:
                responses = await asyncio.gather(
                    *(self._fetch(session, url) for url in self.settings.sources),
                    return_exceptions=True,
                )

            ok_sources: list[str] = []
            items: dict[str, dict] = {}
            for url, response in zip(self.settings.sources, responses):
                if isinstance(response, Exception):
                    log.warning("источник недоступен: %s (%s)", url, response)
                    continue
                ok_sources.append(url)
                count = 0
                for uri in iter_config_uris(response):
                    parsed = parse_uri(uri)
                    if not parsed:
                        continue
                    parsed["source"] = url
                    items.setdefault(parsed["key"], parsed)
                    count += 1
                log.info("источник %s: %d строк, разобрано %d", url.rsplit("/", 1)[-1], count, count)

            if not items:
                log.warning("ни одного конфига не получено, оставляю прошлые данные")
                self.db.set_meta("last_update_error", "источники недоступны")
                return {"sources": 0, "configs": 0, "checked": 0, "alive": 0}

            self.db.reset_seen()
            self.db.upsert_servers(items.values())
            removed = self.db.prune(ok_sources)
            log.info("всего уникальных конфигов: %d (удалено устаревших: %d)", len(items), removed)

            candidates = self.db.pick_for_check(self.settings.max_check_per_cycle)
            log.info("проверяю %d конфигов", len(candidates))

            async def run_one(candidate: dict) -> tuple[str, bool, int | None, str | None]:
                uri = candidate["uri"] or self.db.get_uri(candidate["key"])
                parsed = parse_uri(uri) if uri else None
                if not parsed:
                    return candidate["key"], False, None, "не разобрался"
                ok, latency, error = await self.checker.check(parsed["outbound"])
                return candidate["key"], ok, latency, error

            checked = 0
            alive = 0
            batch: list[asyncio.Task] = []
            for candidate in candidates:
                batch.append(asyncio.create_task(run_one(candidate)))
            for future in asyncio.as_completed(batch):
                key, ok, latency, error = await future
                self.db.save_check(key, ok, latency, error)
                checked += 1
                alive += 1 if ok else 0
                if checked % 25 == 0:
                    log.info("проверено %d/%d, живых %d", checked, len(candidates), alive)

            stats = self.db.stats()
            elapsed = int(time.monotonic() - started)
            self.db.set_meta("last_update", str(int(time.time())))
            self.db.set_meta("last_update_summary", f"{stats['alive']} живых из {stats['total']}, {elapsed} с")
            self.db.set_meta("last_update_error", "")
            log.info("обновление завершено за %d с: живых %d из %d", elapsed, stats["alive"], stats["total"])
            return {
                "sources": len(ok_sources),
                "configs": len(items),
                "checked": checked,
                "alive": alive,
            }
