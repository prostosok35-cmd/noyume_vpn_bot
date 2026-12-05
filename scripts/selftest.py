"""Самопроверка без Telegram: парсим реальные источники и валидируем конфиги sing-box.

    python scripts/selftest.py            # парсинг + sing-box check
    python scripts/selftest.py --live 3   # плюс реальное подключение к 3 серверам
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import subprocess
import sys
import tempfile

import aiohttp

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from app.checker import Checker, build_config  # noqa: E402
from app.config import DEFAULT_SOURCES  # noqa: E402
from app.parser import iter_config_uris, parse_uri  # noqa: E402


async def fetch(url: str) -> str:
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=60)) as session:
        async with session.get(url) as response:
            response.raise_for_status()
            return await response.text(errors="replace")


def check_schema(binary: str, outbound: dict) -> str | None:
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "config.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(build_config(outbound, 19999), handle)
        result = subprocess.run([binary, "check", "-c", path], capture_output=True, text=True)
        if result.returncode != 0:
            return (result.stderr or result.stdout).strip()
    return None


async def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=40)
    parser.add_argument("--live", type=int, default=0)
    parser.add_argument("--source", default=DEFAULT_SOURCES[0])
    args = parser.parse_args()

    binary = os.getenv("SINGBOX_BIN", "sing-box")
    if not os.path.exists(binary) and not any(
        os.path.exists(os.path.join(path, binary)) for path in os.environ.get("PATH", "").split(":")
    ):
        print(f"! sing-box не найден ({binary}) — проверю только парсер")
        binary = ""

    print(f"источник: {args.source}")
    body = await fetch(args.source)
    uris = iter_config_uris(body)
    print(f"строк: {len(uris)}")

    parsed = []
    seen = set()
    skipped = 0
    for uri in uris:
        item = parse_uri(uri)
        if not item:
            skipped += 1
            continue
        if item["key"] in seen:
            skipped += 1
            continue
        seen.add(item["key"])
        parsed.append(item)

    print(f"разобрано: {len(parsed)}, пропущено: {skipped}")
    by_scheme: dict[str, int] = {}
    for item in parsed:
        by_scheme[item["scheme"]] = by_scheme.get(item["scheme"], 0) + 1
    print("по протоколам:", by_scheme)

    failures = 0
    if binary:
        for item in parsed[: args.limit]:
            error = check_schema(binary, item["outbound"])
            if error:
                failures += 1
                print(f"  ✗ {item['scheme']} {item['host']}:{item['port']} — {error.splitlines()[0][:160]}")
        print(f"схема sing-box: проверено {min(len(parsed), args.limit)}, ошибок {failures}")

    if args.live:
        checker = Checker(binary, concurrency=min(4, args.live), timeout=8)
        live = parsed[: args.live]
        results = await asyncio.gather(*(checker.check(item["outbound"]) for item in live))
        for item, (ok, latency, error) in zip(live, results):
            mark = "✓" if ok else "✗"
            detail = f"{latency} мс" if ok else (error or "")
            print(f"  {mark} {item['scheme']} {item['host']}:{item['port']} {detail}")
        await checker.close()

    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
