#!/usr/bin/env python3
"""Проверка конфигов настоящим трафиком и публикация живых в подписку.

Схема с постоянным пулом, а не «пересобрать всё заново»:

1. Забираем у воркера текущий пул (то, что сейчас в подписке).
2. Проверяем серверы пула; выжившие остаются на своих местах и в том же порядке,
   упавшие (после повторной попытки) вылетают.
3. Только недостающее до лимита добираем из источников и проверяем.
4. Публикуем пул + добор.

Поэтому клиент не видит «всё новое» каждый цикл: у старых серверов текст
конфига не меняется → хеш в имени тоже → Happ не переписывает запись.

Локальный прогон без отправки:
    python scripts/check_alive.py --fresh --dry-run --limit-white 10 --limit-regular 5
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
    "https://raw.githubusercontent.com/Andrejewild/bypass-whitelist-vpn/main/sub.txt",
    "https://raw.githubusercontent.com/u23jd9/russia-whitelist-vpn/main/whitelist_raw.txt",
    # Не белый список, но мобильные конфиги: живыми их всё равно оставит проверка.
    IGARECK + "BLACK_VLESS_RUS_mobile.txt",
)
REGULAR_SOURCES = (
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
)

UDP_SCHEMES = ("hysteria2", "hy2", "tuic")
# Мобильные операторы РФ режут нестандартные порты сильнее всего, поэтому пул
# держим на 443/80 и классике Cloudflare (2053/2083/2087/2096) + 8443, только TCP.
# Нестандартные порты — запас: в порядке они идут последними.
MOBILE_PORTS = (443, 80, 8443, 2053, 2083, 2087, 2096)
# SNI российских сайтов из белых списков операторов: такой TLS пропускают
# всегда. Google/YouTube в РФ замедляют, поэтому они идут вторым эшелоном.
RU_SNI = (
    "gosuslugi", "vk.com", "userapi", "mail.ru", "ok.ru", "sber", "ozon",
    "wildberries", "avito", "yandex", "ya.ru", "mts.ru", "beeline", "megafon",
    "tele2", "rt.ru", "tinkoff", "alfabank", "2gis", "kinopoisk", "dns-shop",
)
PREFERRED_SNI = (
    "google", "gstatic", "googleapis", "youtube",
    "microsoft", "windowsupdate", "live.com", "bing",
    "apple", "icloud", "mzstatic",
    "cloudflare", "cdn",
)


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


async def tcp_alive(host: str, port: int, timeout: float, sem: asyncio.Semaphore) -> bool:
    """Дешёвая проверка: отвечает ли host:port вообще."""
    async with sem:
        writer = None
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
            _ = reader
            return True
        except (OSError, asyncio.TimeoutError):
            return False
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except (OSError, asyncio.TimeoutError):
                    pass


async def prefilter(
    items: list[dict[str, Any]], concurrency: int, timeout: float, label: str
) -> list[dict[str, Any]]:
    """Ступень 1: отсеиваем заведомо мёртвые адреса до запуска sing-box.

    TCP-рукопожатие в сотни раз дешевле полной проверки, поэтому через него
    можно прогнать весь список источников и на дорогую проверку отдать лучшие.
    """
    if not items:
        return []
    sem = asyncio.Semaphore(concurrency)
    results = await asyncio.gather(
        *(tcp_alive(str(item["host"]), int(item["port"]), timeout, sem) for item in items)
    )
    alive = [item for item, ok in zip(items, results) if ok]
    print(f"{label}: сетевой фильтр {len(alive)} из {len(items)}")
    return alive


async def fetch_pool(url: str, token: str) -> tuple[list[str], list[str]]:
    """Текущий пул подписки с воркера: (белые, обычные).

    Три попытки не зря: с мобильного сети один таймаут — обычное дело, а из-за
    него прогон раньше шёл «с нуля» и не перепроверял текущую подписку.
    """
    if not url or not token:
        return [], []
    # С мобильного сети ответ с пулом идёт заметно дольше, чем публикация:
    # 20 секунд на попытку регулярно кончались таймаутом, и прогон шёл «с нуля».
    timeout = aiohttp.ClientTimeout(total=60, connect=20)
    data: dict[str, Any] | None = None
    for attempt in range(3):
        try:
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.get(url, headers={"x-alive-token": token}) as response:
                    if response.status != 200:
                        print(f"пул: HTTP {response.status}, собираем с нуля")
                        return [], []
                    data = await response.json()
            break
        except Exception as exc:  # noqa: BLE001
            if attempt < 2:
                await asyncio.sleep(2 + attempt * 3)
                continue
            print(f"пул недоступен ({type(exc).__name__}), собираем с нуля")
            return [], []
    if data is None:
        return [], []
    # Без верного токена воркер отвечает 200 и сводкой {"servers": N} — без
    # списков. Раньше это выглядело как «пул пуст», и прогон зря собирал всё
    # с нуля, не перепроверив текущую подписку.
    if "white" not in data and "regular" not in data:
        print(
            "пул: воркер не принял токен (в ответе нет списков) — "
            "ALIVE_TOKEN должен совпадать с Sites → Secrets → ALIVE_TOKEN"
        )
        return [], []
    white = [uri for uri in data.get("white", []) if isinstance(uri, str)]
    regular = [uri for uri in data.get("regular", []) if isinstance(uri, str)]
    print(f"пул с воркера: белых {len(white)}, обычных {len(regular)}")
    return white, regular


# Признаки в логе sing-box, по которым понятна настоящая причина отказа.
REASON_HINTS = (
    "connection refused",
    "connection reset",
    "i/o timeout",
    "no route to host",
    "network is unreachable",
    "context canceled",
    "handshake",
    "certificate",
    "EOF",
)


def reason_key(error: str | None) -> str:
    """Короткая причина для счётчика: в полном тексте есть адрес и время."""
    text = str(error or "нет ответа")
    head = text.split(": ", 1)[0][:60]
    low = text.lower()
    for hint in REASON_HINTS:
        if hint.lower() in low:
            return f"{head} · {hint}"
    return head


def parse_many(uris: list[str]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for uri in uris:
        item = parse_uri(uri)
        if item:
            items.append(item)
    return items


async def check_items(
    checker: Checker, items: list[dict[str, Any]], label: str, retry: int = 0
) -> list[dict[str, Any]]:
    """Проверяет конфиги и возвращает живые в исходном порядке.

    retry — число дополнительных попыток для пула: разовый сбой сети не повод
    выкидывать сервер, который только что работал. У публичных конфигов это
    главная причина «пул похудел»: сами серверы живы, а проверка не дошла.
    """

    async def one(item: dict[str, Any]) -> dict[str, Any]:
        attempts = 1 + max(0, retry)
        ok = False
        latency: float | None = None
        error: str | None = None
        for attempt in range(attempts):
            ok, latency, error = await checker.check(item["outbound"])
            if ok:
                break
            if attempt + 1 < attempts:
                await asyncio.sleep(1.5)
        return {"ok": ok, "latency": latency, "error": error, "parsed": item}

    results = await asyncio.gather(*(one(item) for item in items))
    alive = [entry for entry in results if entry["ok"]]
    print(f"{label}: живых {len(alive)} из {len(items)}")
    if items and not alive:
        # «0 живых» без причины бесполезно: по одной строке видно, это сеть
        # оператора режет всё подряд или чекер не может поднять sing-box.
        counts: dict[str, int] = {}
        for entry in results:
            counts[reason_key(entry["error"])] = counts.get(reason_key(entry["error"]), 0) + 1
        top = sorted(counts.items(), key=lambda kv: -kv[1])[:4]
        print("  причины: " + ", ".join(f"{reason} ×{count}" for reason, count in top))
    return alive


def is_reality(item: dict[str, Any]) -> bool:
    tls = item["outbound"].get("tls") or {}
    return bool(tls.get("reality"))


def is_mobile(item: dict[str, Any]) -> bool:
    """Что имеет шанс работать на мобильном операторе РФ: TCP на мобильном порту."""
    return item["port"] in MOBILE_PORTS and item["scheme"] not in UDP_SCHEMES


def sni_rank(item: dict[str, Any]) -> int:
    """0 — российский SNI из белых списков, 1 — популярный иностранный,
    2 — любой другой, 3 — SNI нет."""
    tls = item["outbound"].get("tls") or {}
    sni = str(tls.get("server_name") or "").lower()
    if not sni:
        return 3
    if any(known in sni for known in RU_SNI):
        return 0
    if any(known in sni for known in PREFERRED_SNI):
        return 1
    return 2


def order_key(entry: dict[str, Any]) -> tuple[int, int, int, float]:
    """443 → 80 → запасные порты, внутри — SNI, потом Reality, потом задержка.

    SNI идёт раньше Reality намеренно: на мобильном ТСПУ режет Reality с
    зарубежным SNI в первую очередь, а обычный VLESS/WS на 443 с SNI из
    белого списка РФ проходит. Поэтому «российский SNI без Reality» выше
    «Reality с microsoft.com».
    """
    item = entry["parsed"]
    port = 0 if item["port"] == 443 else 1 if item["port"] == 80 else 2
    return (
        port,
        sni_rank(item),
        0 if is_reality(item) else 1,
        entry["latency"] or 99999,
    )


def candidates_url(alive_url: str) -> str:
    """Адрес списка кандидатов — тот же домен, что у /alive."""
    if not alive_url:
        return ""
    if alive_url.endswith("/alive"):
        return alive_url[: -len("/alive")] + "/candidates"
    return alive_url.rsplit("/", 1)[0] + "/candidates"


def cache_file(name: str) -> Path:
    base = Path(os.getenv("XDG_CACHE_HOME") or (Path.home() / ".cache"))
    return base / "noyume" / f"candidates-{name}.txt"


def read_cache(name: str) -> list[str]:
    try:
        text = cache_file(name).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return [line.strip() for line in text.splitlines() if line.strip()]


def write_cache(name: str, uris: list[str]) -> None:
    """Кеш кандидатов — удобство, а не условие работы: ошибки записи глотаем."""
    path = cache_file(name)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(uris) + "\n", encoding="utf-8")
    except OSError:
        pass


async def fetch_site_candidates(
    session: aiohttp.ClientSession, url: str, token: str, name: str
) -> list[str]:
    """Кандидаты с нашего сайта: GitHub с мобильной сети закрыт, а он открыт."""
    if not url or not token:
        return []
    try:
        async with session.get(url, headers={"x-alive-token": token}) as response:
            if response.status != 200:
                print(f"кандидаты с сайта: HTTP {response.status}")
                return []
            data = await response.json()
    except Exception as exc:  # noqa: BLE001 — перейдём к источникам/кешу
        print(f"кандидаты с сайта недоступны ({type(exc).__name__})")
        return []
    uris = [uri for uri in data.get(name, []) if isinstance(uri, str)]
    if uris:
        print(f"кандидаты с сайта · {name}: {len(uris)}")
    return uris


async def candidate_uris(
    session: aiohttp.ClientSession,
    name: str,
    sources: tuple[str, ...],
    url: str,
    token: str,
) -> tuple[list[str], str]:
    """Список кандидатов: сайт → источники → кеш прошлого удачного прогона.

    Порядок не случаен. На мобильном операторе РФ GitHub не открывается вообще,
    поэтому источники там и не пытаются скачаться, а сайт открыт. Кеш нужен на
    случай, когда недоступно и то и другое: лучше проверить прошлый список, чем
    закончить прогон с нулём кандидатов.

    Второе значение — откуда список: в логе раньше стоял адрес сайта даже когда
    кандидаты брались из кеша, и по логу нельзя было понять, что происходит.
    """
    uris = await fetch_site_candidates(session, url, token, name)
    if uris:
        write_cache(name, uris)
        return uris, "сайт"
    bodies = await asyncio.gather(*(fetch_uris(session, source) for source in sources))
    gathered = [uri for body in bodies for uri in body]
    if gathered:
        write_cache(name, gathered)
        return gathered, "источники GitHub"
    cached = read_cache(name)
    if cached:
        print(f"источники недоступны — беру кеш прошлого прогона · {name}: {len(cached)}")
        return cached, "кеш прошлого прогона"
    return [], "недоступны"


def select_candidates(
    uris: list[str], skip_hosts: set[str], offset_hours: int = 0
) -> list[dict[str, Any]]:
    """Кандидаты в нужном порядке, без хостов из пула и без мобильного мусора.

    Свежие конфиги лежат в начале каждого источника, но быстро вымирают и они же
    занимали все проверки. Поэтому половина идёт из головы (там шанс выше),
    а вторая половина — ротацией по хвосту раз в час: так за несколько прогонов
    просматривается весь список, а не одни и те же строки.
    """
    seen: set[str] = set()
    parsed: list[dict[str, Any]] = []
    for uri in uris:
        item = parse_uri(uri)
        if not item or not is_mobile(item):
            continue
        host = str(item["host"]).lower()
        if host in skip_hosts or host in seen:
            continue
        seen.add(host)
        parsed.append(item)

    if not parsed:
        return []
    # Половина — из свежей головы, половина — ротацией по хвосту, но возвращаем
    # весь список: сколько из него дойдёт до sing-box, решает сетевой фильтр.
    half = max(1, len(parsed) // 2)
    head = parsed[:half]
    rest = parsed[half:]
    if not rest:
        return head
    step = offset_hours % len(rest)
    return head + rest[step:] + rest[:step]


# Узлы check-host.net в РФ: единственный доступный из Actions способ увидеть,
# доходит ли адрес с российской сети. Проверка из зарубежного раннера доказывает
# только то, что сервер жив, а не то, что его пропускает мобильный оператор.
RU_PROBE_NODES = (
    "ru1.node.check-host.net",
    "ru2.node.check-host.net",
    "ru3.node.check-host.net",
    "ru4.node.check-host.net",
)


async def ru_reachability(
    items: list[dict[str, Any]], concurrency: int = 4, limit: int = 48
) -> dict[str, int]:
    """Сколько из узлов РФ видят host:port. Пустой словарь — API недоступен.

    Возвращает {"host:port": число узлов}. -1 в значении означает, что запрос
    к check-host не прошёл: такие адреса просто не переставляем.
    """
    # Прогоняем только начало пула: этого хватает, чтобы поднять доступные
    # адреса вверх, а полный перебор упёрся бы в лимит check-host и в минуты Actions.
    items = items[:limit]
    if not items:
        return {}
    sem = asyncio.Semaphore(concurrency)
    timeout = aiohttp.ClientTimeout(total=40, sock_read=20)
    headers = {"Accept": "application/json", "User-Agent": "noyume-vpn"}

    async with aiohttp.ClientSession(timeout=timeout, headers=headers) as session:
        async def one(item: dict[str, Any]) -> tuple[str, int]:
            hostport = f"{item['host']}:{item['port']}"
            params: list[tuple[str, str]] = [("host", hostport)]
            params += [("node", node) for node in RU_PROBE_NODES]
            async with sem:
                try:
                    async with session.get(
                        "https://check-host.net/check-tcp", params=params
                    ) as response:
                        request_id = (await response.json()).get("request_id")
                    if not request_id:
                        return hostport, -1
                    result: dict[str, Any] | None = None
                    for _ in range(8):
                        await asyncio.sleep(1.2)
                        async with session.get(
                            f"https://check-host.net/check-result/{request_id}"
                        ) as response:
                            result = await response.json()
                        if result and all(value is not None for value in result.values()):
                            break
                    seen = sum(
                        1
                        for value in (result or {}).values()
                        if isinstance(value, list) and value and value[0] is None
                    )
                    return hostport, seen
                except Exception:  # noqa: BLE001 — внешний сервис, не повод падать
                    return hostport, -1

        return {hostport: seen for hostport, seen in await asyncio.gather(*(one(i) for i in items))}


def reorder_by_ru(
    alive: list[dict[str, Any]], reach: dict[str, int]
) -> list[dict[str, Any]]:
    """Сначала адреса, которые видят с РФ; недоступные — в конец.

    Если API не ответил ни по одному адресу, порядок не трогаем: без данных
    лучше прежний список, чем случайная перестановка.
    """
    known = {hp: seen for hp, seen in reach.items() if seen >= 0}
    if not any(seen > 0 for seen in known.values()):
        return alive

    def key(entry: dict[str, Any]) -> tuple[int, int]:
        item = entry["parsed"]
        hp = f"{item['host']}:{item['port']}"
        return (0 if known.get(hp, 0) > 0 else 1, -known.get(hp, 0))

    return sorted(alive, key=key)


async def post_json(
    url: str, token: str, payload: dict[str, Any], label: str
) -> bool:
    """POST на воркер с повторами: с мобильной сети один таймаут — обычное дело.

    Раньше отправка шла одной попыткой с общим лимитом 30 с. На телефоне она
    упиралась в таймаут, и уже найденные живые конфиги терялись: проверка прошла,
    а пул остался прежним. Теперь три попытки и запас по времени.
    """
    # Ответ маленький, а вот соединение с мобильной сети устанавливается долго
    # и рвётся: 90 с на попытку, из них 20 с на коннект и 40 с на чтение.
    timeout = aiohttp.ClientTimeout(total=90, connect=20, sock_read=40)
    for attempt in range(3):
        try:
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.post(
                    url, json=payload, headers={"x-alive-token": token}
                ) as response:
                    body = await response.text()
                    print(f"{label}: HTTP {response.status} {body[:200]}")
                    if response.status == 200:
                        return True
                    # 4xx не лечится повтором: это неверный токен или адрес.
                    if response.status < 500:
                        return False
        except Exception as exc:  # noqa: BLE001 — сеть оператора, повторяем
            if attempt < 2:
                print(f"{label}: {type(exc).__name__}, повтор {attempt + 2}/3")
                await asyncio.sleep(3 + attempt * 5)
                continue
            print(f"{label}: не удалось отправить ({type(exc).__name__})")
    return False


async def publish(url: str, token: str, payload: dict[str, Any]) -> bool:
    return await post_json(url, token, payload, "публикация")


async def clear_phone(url: str, token: str) -> bool:
    """Стереть пул с телефона: его могли собрать при включённом VPN."""
    return await post_json(
        url, token, {"origin": "phone", "clear": True}, "очистка пула с телефона"
    )


async def run(args: argparse.Namespace) -> int:
    url = args.url or os.getenv("ALIVE_URL", "")
    token = args.token or os.getenv("ALIVE_TOKEN", "")

    # Только очистка, без проверки: так убирают пул, собранный через VPN.
    if args.clear_phone:
        if not url or not token:
            print("не заданы ALIVE_URL / ALIVE_TOKEN")
            return 2
        if args.dry_run:
            print("dry-run: очистка не отправлена")
            return 0
        return 0 if await clear_phone(url, token) else 1

    checker = Checker(args.singbox, concurrency=args.concurrency, timeout=args.timeout)
    if not checker.available:
        print(f"sing-box не найден: {args.singbox}")
        return 2

    started = time.monotonic()
    white_alive: list[dict[str, Any]] = []
    regular_alive: list[dict[str, Any]] = []
    pool_hosts: set[str] = set()

    # Шаг 1: текущий пул — его серверы идут первыми и в прежнем порядке.
    if not args.fresh:
        pool_white, pool_regular = await fetch_pool(url, token)
        # Старый пул тоже чистим: всё, что не 443/80 или UDP, больше не держим.
        pool_items = [item for item in parse_many(pool_white) if is_mobile(item)]
        pool_regular_items = [item for item in parse_many(pool_regular) if is_mobile(item)]
        pool_hosts = {str(item["host"]).lower() for item in pool_items + pool_regular_items}
        # Пул проверяем жёстче: три попытки с паузой, чтобы сетевой сбой
        # на стороне Actions не выбивал рабочие серверы из подписки.
        pool_checked = await check_items(checker, pool_items, "пул · белые", retry=2)
        white_alive = pool_checked
        regular_alive = await check_items(
            checker, pool_regular_items, "пул · обычные", retry=2
        )

    # Шаг 2: добираем недостающее из источников.
    need_white = max(0, args.limit_white - len(white_alive))
    checked = len(white_alive) + len(regular_alive)
    print(f"не хватает белых: {need_white}")

    offset_hours = int(time.time() // 3600)
    timeout = aiohttp.ClientTimeout(total=60, sock_read=40)
    # Сайт — основной путь за кандидатами: с мобильной сети РФ GitHub (и
    # raw.githubusercontent.com) не открывается вовсе, а домен сайта открыт.
    c_url = args.candidates or candidates_url(url)
    if need_white:
        async with aiohttp.ClientSession(
            timeout=timeout, headers={"User-Agent": "Mozilla/5.0 (noyume-vpn)"}
        ) as session:
            uris, source = await candidate_uris(
                session, "white", WHITELIST_SOURCES, c_url, token
            )
        candidates = select_candidates(uris, pool_hosts, offset_hours)
        print(f"белых кандидатов ({source}): {len(candidates)}")
        reachable = await prefilter(
            candidates, args.prefilter_concurrency, args.prefilter_timeout, "белые"
        )

        # Ступень 2: дорогая проверка трафиком — только по отсеянным адресам,
        # и добираем порциями до лимита, пока не кончится бюджет проверок.
        budget = args.max_checks_white
        pos = 0
        while pos < len(reachable) and budget > 0 and len(white_alive) < args.limit_white:
            remaining = args.limit_white - len(white_alive)
            take = min(budget, len(reachable) - pos, max(args.min_batch, remaining * 3))
            batch = reachable[pos : pos + take]
            pos += take
            budget -= take
            checked += len(batch)
            fresh = await check_items(checker, batch, f"новые · белые (до {pos}/{len(reachable)})")
            fresh.sort(key=order_key)
            white_alive += fresh
        white_alive = white_alive[: args.limit_white]

    # Обычные серверы — только запас: сколько их в списке, зависит от того,
    # сколько нашлось живых белых (чтобы они не занимали полсписка).
    white_target = min(len(white_alive), args.limit_white)
    regular_cap = max(
        args.min_regular, min(args.limit_regular, round(white_target * args.regular_share))
    )
    need_regular = max(0, regular_cap - len(regular_alive))
    print(f"обычные: цель {regular_cap}, не хватает {need_regular}")

    if need_regular:
        async with aiohttp.ClientSession(
            timeout=timeout, headers={"User-Agent": "Mozilla/5.0 (noyume-vpn)"}
        ) as session:
            uris, _ = await candidate_uris(
                session, "regular", REGULAR_SOURCES, c_url, token
            )
        regular_candidates = select_candidates(uris, pool_hosts, offset_hours)
        reachable_regular = await prefilter(
            regular_candidates, args.prefilter_concurrency, args.prefilter_timeout, "обычные"
        )
        batch = reachable_regular[: args.max_checks_regular]
        checked += len(batch)
        fresh_regular = await check_items(checker, batch, "новые · обычные")
        fresh_regular.sort(key=order_key)
        regular_alive += fresh_regular[:need_regular]

    regular_alive = regular_alive[:regular_cap]

    # Шаг 3: доступность с российских сетей. Раннер Actions — зарубежный, поэтому
    # без этого шага «белый список» мог целиком состоять из адресов, которые
    # мобильный оператор не пропускает: проверка говорит «жив», телефон — нет.
    if not args.no_ru_probe:
        reach = await ru_reachability([e["parsed"] for e in white_alive + regular_alive])
        if reach:
            seen_ru = sum(1 for value in reach.values() if value > 0)
            print(f"узлы РФ видят {seen_ru} из {len(reach)} адресов")
        white_alive = reorder_by_ru(white_alive, reach)
        regular_alive = reorder_by_ru(regular_alive, reach)

    await checker.close()

    payload = {
        "white": [entry["parsed"]["uri"] for entry in white_alive[: args.limit_white]],
        "regular": [entry["parsed"]["uri"] for entry in regular_alive[: args.limit_regular]],
        "checked": checked,
        "alive": min(len(white_alive), args.limit_white) + min(len(regular_alive), args.limit_regular),
        # "phone" — прогон с телефона (см. scripts/termux_check.sh): воркер тогда
        # не даёт Actions перетереть пул зарубежными проверками.
        "origin": args.origin,
    }
    print(
        f"итог: проверено {checked} за {int(time.monotonic() - started)} с, "
        f"в подписке {payload['alive']} (пул + добор)"
    )

    if not payload["alive"]:
        print("живых нет — оставляю прошлый список")
        if args.origin == "phone":
            print(
                "если этот список собран с включённым VPN и ему нельзя верить, "
                "уберите его: bash scripts/termux_check.sh --clear-phone"
            )
        return 0

    if args.dry_run:
        print("dry-run: ничего не отправлено")
        return 0

    if not url or not token:
        print("не заданы ALIVE_URL / ALIVE_TOKEN")
        return 2
    return 0 if await publish(url, token, payload) else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Проверка конфигов через sing-box")
    parser.add_argument("--singbox", default=os.getenv("SINGBOX_BIN", "sing-box"))
    parser.add_argument("--url", default="")
    parser.add_argument("--token", default="")
    # Список кандидатов от сайта (по умолчанию — /candidates рядом с /alive).
    parser.add_argument("--candidates", default=os.getenv("CANDIDATES_URL", ""))
    parser.add_argument("--concurrency", type=int, default=20)
    parser.add_argument("--timeout", type=float, default=6.0)
    parser.add_argument("--min-batch", type=int, default=60)
    # Сетевой фильтр (ступень 1): дёшево, поэтому гоняем весь список источников.
    parser.add_argument("--prefilter-concurrency", type=int, default=200)
    # 4 с, а не 2.5: TCP-рукопожатие до мобильного/далёкого узла с потерей
    # пакетов не укладывается в 2.5 с, и живой сервер отсекался ещё до sing-box.
    parser.add_argument("--prefilter-timeout", type=float, default=4.0)
    # Бюджет дорогих проверок трафиком (ступень 2).
    parser.add_argument("--max-checks-white", type=int, default=400)
    parser.add_argument("--max-checks-regular", type=int, default=120)
    # Доля обычных серверов относительно живых белых + нижняя граница.
    parser.add_argument("--regular-share", type=float, default=0.25)
    parser.add_argument("--min-regular", type=int, default=8)
    parser.add_argument("--limit-white", type=int, default=120)
    parser.add_argument("--limit-regular", type=int, default=30)
    # --fresh: не брать пул, собрать всё заново (пригодится, если пул испорчен)
    parser.add_argument("--fresh", action="store_true")
    # --clear-phone: стереть пул с телефона и выйти (прогон через VPN не считается)
    parser.add_argument("--clear-phone", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    # Проверка доступности с узлов РФ (check-host.net). --no-ru-probe отключает,
    # если сервис недоступен или не нужен.
    parser.add_argument("--no-ru-probe", action="store_true")
    # Откуда пул: пусто — GitHub Actions, "phone" — Termux на телефоне.
    parser.add_argument("--origin", default=os.getenv("ALIVE_ORIGIN", ""))
    return asyncio.run(run(parser.parse_args()))


if __name__ == "__main__":
    raise SystemExit(main())
