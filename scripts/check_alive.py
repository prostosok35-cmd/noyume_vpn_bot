#!/usr/bin/env python3
"""Проверка конфигов настоящим трафиком и публикация живых в подписку.

Логика та же, что у Python-сервиса (app/updater.py + app/checker.py), но без базы:
скачали источники → разобрали → подняли sing-box на каждый конфиг → отправили
живые на Worker (POST /alive), откуда их берёт подписка Happ/Incy.

Репозиторий приватный, поэтому список никуда не публикуется: он уходит только
на свой воркер по токену и лежит там в базе.

Локальный прогон без отправки:
    python scripts/check_alive.py --limit-white 15 --limit-regular 5 --dry-run
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
import time
from pathlib import Path
from typing import Any

import aiohttp

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.checker import Checker  # noqa: E402
from app.parser import iter_config_uris, parse_uri  # noqa: E402

# Те же источники, что в cloudflare/worker.js: список подписки потом собирает воркер.
IGARECK = "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/"
WHITELIST_SOURCES = (
    IGARECK + "WHITE-SNI-RU-all.txt",
    IGARECK + "WHITE-CIDR-RU-checked.txt",
    IGARECK + "Vless-Reality-White-Lists-Rus-Mobile.txt",
    "https://raw.githubusercontent.com/hussaroff/lte-universal-checked/main/whitelist.txt",
    IGARECK + "WHITE-CIDR-RU-all.txt",
    "https://raw.githubusercontent.com/wlunlocker/vpn-configs/main/whitelist_all.txt",
    "https://raw.githubusercontent.com/wlunlocker/vpn-configs/main/white_sni_ru.txt",
    "https://raw.githubusercontent.com/wlunlocker/vpn-configs/main/whitelist_cidr1_ru.txt",
    "https://raw.githubusercontent.com/wlunlocker/vpn-configs/main/whitelist_cidr2_ru.txt",
)
REGULAR_SOURCES = (
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
)

UDP_SCHEMES = ("hysteria2", "hy2", "tuic")


async def fetch_uris(session: aiohttp.ClientSession, url: str) -> list[str]:
    try:
        async with session.get(url) as response:
            if response.status != 200:
                print(f"источник {url.rsplit('/', 1)[-1]}: HTTP {response.status}")
                return []
            text = await response.text(errors="replace")
    except Exception as exc:  # noqa: BLE001 — источник просто пропускаем
        print(f"источник {url.rsplit('/', 1)[-1]}: {type(exc).__name__}")
        return []
    uris = iter_config_uris(text)
    print(f"источник {url.rsplit('/', 1)[-1]}: {len(uris)} конфигов")
    return uris


async def collect(
    session: aiohttp.ClientSession, sources: tuple[str, ...], limit: int
) -> list[dict[str, Any]]:
    """Разбирает источники и оставляет по одному конфигу на хост."""
    bodies = await asyncio.gather(*(fetch_uris(session, url) for url in sources))
    seen: set[str] = set()
    parsed: list[dict[str, Any]] = []
    for uris in bodies:
        for uri in uris:
            item = parse_uri(uri)
            if not item:
                continue
            host = str(item["host"]).lower()
            if host in seen:
                continue
            seen.add(host)
            parsed.append(item)
            if len(parsed) >= limit:
                return parsed
    return parsed


def order_key(entry: dict[str, Any]) -> tuple[int, int, int]:
    """Сначала TCP на 443 (мобильные операторы режут его реже), потом всё остальное."""
    item = entry["parsed"]
    udp = 1 if item["scheme"] in UDP_SCHEMES else 0
    return (0 if item["port"] == 443 else 2, udp, entry["latency"] or 99999)


async def check_all(
    checker: Checker, items: list[dict[str, Any]], label: str
) -> list[dict[str, Any]]:
    async def one(item: dict[str, Any]) -> dict[str, Any]:
        ok, latency, error = await checker.check(item["outbound"])
        return {"ok": ok, "latency": latency, "error": error, "parsed": item}

    results = await asyncio.gather(*(one(item) for item in items))
    alive = [entry for entry in results if entry["ok"]]
    alive.sort(key=order_key)
    print(f"{label}: живых {len(alive)} из {len(items)}")
    return alive


async def publish(url: str, token: str, payload: dict[str, Any]) -> bool:
    timeout = aiohttp.ClientTimeout(total=30)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        async with session.post(url, json=payload, headers={"x-alive-token": token}) as response:
            body = await response.text()
            print(f"публикация: HTTP {response.status} {body[:200]}")
            return response.status == 200


async def run(args: argparse.Namespace) -> int:
    checker = Checker(args.singbox, concurrency=args.concurrency, timeout=args.timeout)
    if not checker.available:
        print(f"sing-box не найден: {args.singbox}")
        return 2

    started = time.monotonic()
    timeout = aiohttp.ClientTimeout(total=60, sock_read=40)
    async with aiohttp.ClientSession(
        timeout=timeout, headers={"User-Agent": "Mozilla/5.0 (noyume-vpn)"}
    ) as session:
        white = await collect(session, WHITELIST_SOURCES, args.candidates_white)
        regular = await collect(session, REGULAR_SOURCES, args.candidates_regular)

    if not white and not regular:
        print("ни одного конфига из источников — оставляю прошлый список")
        return 0

    white_alive = (await check_all(checker, white, "белые"))[: args.limit_white]
    regular_alive = (await check_all(checker, regular, "обычные"))[: args.limit_regular]
    await checker.close()

    checked = len(white) + len(regular)
    payload = {
        "white": [entry["parsed"]["uri"] for entry in white_alive],
        "regular": [entry["parsed"]["uri"] for entry in regular_alive],
        "checked": checked,
        "alive": len(white_alive) + len(regular_alive),
    }
    print(
        f"итог: проверено {checked} за {int(time.monotonic() - started)} с, "
        f"рабочих {payload['alive']}"
    )

    if not payload["alive"]:
        print("живых нет — оставляю прошлый список")
        return 0

    if args.dry_run:
        for entry in white_alive[:5] + regular_alive[:5]:
            print("  жив:", entry["parsed"]["uri"][:80])
        print("dry-run: ничего не отправлено")
        return 0

    url = args.url or os.getenv("ALIVE_URL", "")
    token = args.token or os.getenv("ALIVE_TOKEN", "")
    if not url or not token:
        print("не заданы ALIVE_URL / ALIVE_TOKEN")
        return 2
    return 0 if await publish(url, token, payload) else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Проверка конфигов через sing-box")
    parser.add_argument("--singbox", default=os.getenv("SINGBOX_BIN", "sing-box"))
    parser.add_argument("--url", default="")
    parser.add_argument("--token", default="")
    parser.add_argument("--concurrency", type=int, default=20)
    parser.add_argument("--timeout", type=float, default=6.0)
    parser.add_argument("--candidates-white", type=int, default=200)
    parser.add_argument("--candidates-regular", type=int, default=80)
    parser.add_argument("--limit-white", type=int, default=120)
    parser.add_argument("--limit-regular", type=int, default=30)
    parser.add_argument("--dry-run", action="store_true")
    return asyncio.run(run(parser.parse_args()))


if __name__ == "__main__":
    raise SystemExit(main())
