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
import json
import os
import re
import shutil
import socket
import ssl
import sys
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote, urlsplit

import aiohttp

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.checker import (  # noqa: E402
    CHECK_URLS,
    TLS_VARIANTS,
    Checker,
    _ipv4,
    build_config,
    check_targets,
)
from app.parser import iter_config_uris, parse_uri  # noqa: E402


def auth_headers(token: str) -> dict[str, str]:
    """Служебный токен — только в заголовке, не в query string."""
    return {"Authorization": "Bearer " + token}

# Те же источники, что в cloudflare/worker.js: список подписки потом собирает воркер.
IGARECK = "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/"
WHITELIST_SOURCES = (
    # Первыми — то, что пересобирается каждый час: igareck меняет входные
    # адреса по расписанию, и вчерашний список проверять бессмысленно.
    # 21.12.2026 рабочий конфиг (WS+TLS на 443) был в свежей версии этого
    # файла, а через час его адрес уже сменился.
    IGARECK + "WHITE-CIDR-RU-all.txt",
    IGARECK + "Vless-Reality-White-Lists-Rus-Mobile.txt",
    IGARECK + "WHITE-SNI-RU-all.txt",
    IGARECK + "WHITE-CIDR-RU-checked.txt",
    # Отдельная подписка «RU CIDR» под ограниченный мобильный интернет
    # (обновляется раз в 2 часа) и 500 конфигов, прошедших TCP. Это свежий
    # источник помимо igareck, когда его очередная ротация не проходит сеть.
    "https://raw.githubusercontent.com/aviamastersgh/vpn-free-russia/main/ru_configs.txt",
    "https://raw.githubusercontent.com/aviamastersgh/vpn-free-russia/main/verified_configs.txt",
    # Подписка под белые списки, пересобирается каждый час.
    "https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt",
    "https://raw.githubusercontent.com/hussaroff/lte-universal-checked/main/whitelist.txt",
    "https://raw.githubusercontent.com/wlunlocker/vpn-configs/main/whitelist_all.txt",
    "https://raw.githubusercontent.com/wlunlocker/vpn-configs/main/white_sni_ru.txt",
    "https://raw.githubusercontent.com/wlunlocker/vpn-configs/main/whitelist_cidr1_ru.txt",
    "https://raw.githubusercontent.com/wlunlocker/vpn-configs/main/whitelist_cidr2_ru.txt",
    "https://raw.githubusercontent.com/Andrejewild/bypass-whitelist-vpn/main/sub.txt",
    "https://raw.githubusercontent.com/u23jd9/russia-whitelist-vpn/main/whitelist_raw.txt",
    # Вторая мобильная подписка igareck (150 CIDR-конфигов): в основном
    # репозитории файл удалён и отдаёт 404, зато в форках он сохранился.
    # Форки не обновляются, поэтому идут после свежих источников: их старые
    # адреса не должны занимать место свежих в пределах лимита.
    "https://raw.githubusercontent.com/RuslanStrogov/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile-2.txt",
    "https://raw.githubusercontent.com/SeamniZ/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile-2.txt",
    "https://raw.githubusercontent.com/artembsk/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile-2.txt",
    # Не белый список, но мобильные конфиги: живыми их всё равно оставит проверка.
    IGARECK + "BLACK_VLESS_RUS_mobile.txt",
    # Большие белые сборники: в них есть другие адреса из сетей 82.202.*
    # (Lime: 82.202.179.107, Aetris: 82.202.181.16) и запас белых узлов.
    "https://raw.githubusercontent.com/ksenkovsolo/HardVPN-bypass-WhiteLists-/main/vpn-lte/WHITELIST-ALL.txt",
    "https://raw.githubusercontent.com/LimeHi/LimeVPN/main/whitelist.txt",
    "https://raw.githubusercontent.com/flaafix/AetrisVPN-white-list-lite/main/AetrisVPN.txt",
    "https://raw.githubusercontent.com/kort0881/vpn-checker-backend/main/checked/RU_Best/ru_white_all_WHITE.txt",
    # Добавлены 09.12.2026: старые 20 источников давали ~810 уникальных адресов,
    # и телефон упирался в них. Эти пять — тоже под белые списки РФ.
    "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/bypass/bypass-all.txt",
    "https://raw.githubusercontent.com/Hidashimora/free-vpn-anti-rkn/main/configs/30.txt",
    "https://raw.githubusercontent.com/aneek0/goida-vpn-configs/main/githubmirror/26.txt",
    "https://raw.githubusercontent.com/indelingDanil/MyAppVPN-subs/output/mobile.txt",
    "https://raw.githubusercontent.com/pie-with-jam/PulseProxy/main/githubmirror/30.txt",
)
REGULAR_SOURCES = (
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/mfuu/v2ray/master/v2ray",
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
    "https://raw.githubusercontent.com/aiboboxx/v2rayfree/main/v2",
    "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
    "https://raw.githubusercontent.com/ripaojiedian/freenode/main/sub",
    "https://raw.githubusercontent.com/freefq/free/master/v2",
    "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/server.txt",
)

UDP_SCHEMES = ("hysteria2", "hy2", "tuic")
# SNI российских сайтов из белых списков операторов: такой TLS пропускают
# всегда. Google/YouTube в РФ замедляют, поэтому они идут вторым эшелоном.
RU_SNI = (
    "gosuslugi", "vk.com", "userapi", "mail.ru", "ok.ru", "sber", "ozon",
    "wildberries", "avito", "yandex", "ya.ru", "mts.ru", "beeline", "megafon",
    "tele2", "rt.ru", "tinkoff", "alfabank", "2gis", "kinopoisk", "dns-shop",
    # Добавлено 15.12.2026: имена, с которыми конфиги прошли проверку симкой в
    # режиме белых списков (max.ru, x5.ru, hd.kinopoisk.ru) или стоят в
    # разрешённых списках операторов (госуслуги, банки, транспорт).
    "max.ru", "x5.ru", "rzd.ru", "vk.ru", "vkvideo", "rutube", "sberbank",
    "mos.ru", "nalog.ru", "vtb.ru", "psbank", "gazprombank", "dzen.ru",
)
PREFERRED_SNI = (
    "google", "gstatic", "googleapis", "youtube",
    "microsoft", "windowsupdate", "live.com", "bing",
    "apple", "icloud", "mzstatic",
    "cloudflare", "cdn",
)


# С мобильной сети РФ raw.githubusercontent.com часто закрыт, поэтому те же
# файлы берём через зеркала. Свежие зеркала — первыми: jsDelivr кеширует файл
# ветки на часы (проверено 21.12.2026: отдавал список 18:23 вместо 20:42), а
# конфиги белых списков меняют входные адреса каждый час. Поэтому jsDelivr
# оставлен последним запасным вариантом.
MIRRORS = (
    "https://gh-proxy.com/https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{path}",
    "https://ghproxy.net/https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{path}",
    "https://ghfast.top/https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{path}",
    "https://cdn.jsdelivr.net/gh/{owner}/{repo}@{ref}/{path}",
)
RAW_PREFIX = "https://raw.githubusercontent.com/"

# 25 с на попытку: источники качаются параллельно, и один зависший адрес не
# должен держать весь прогон (раньше было 60 с на источник без зеркал).
SOURCE_TIMEOUT = aiohttp.ClientTimeout(total=25, connect=8, sock_read=15)

# Сколько кандидатов от сайта считаем достаточными. Если меньше — источники
# качаем сами через зеркала и склеиваем: воркеру GitHub режет часть запросов,
# и его список выходит коротким.
SITE_ENOUGH = 600

# Квота на один источник при склейке: иначе один большой сборник (26.txt —
# 4300 строк) займёт весь список и вытеснит остальные.
PER_SOURCE_CANDIDATES = 300

# Потолок кандидатов на прогон: 2500 адресов при 12 соединениях — это 8–10
# минут на телефоне, влезает в бюджет 20 минут.
MAX_CANDIDATES = 2500


def mirror_urls(url: str) -> list[str]:
    """Те же файлы с других адресов: для raw-ссылки на GitHub — зеркала."""
    if not url.startswith(RAW_PREFIX):
        return []
    parts = url[len(RAW_PREFIX) :].split("/", 3)
    if len(parts) != 4 or not all(parts):
        return []
    owner, repo, ref, path = parts
    return [
        template.format(owner=owner, repo=repo, ref=ref, path=path)
        for template in MIRRORS
    ]


# Запомнили ли, что raw.githubusercontent открывается с этой сети. None — ещё
# не знаем. Если он закрыт (обычное дело на мобильном), остальные источники
# сразу идут через зеркала и не тратят по 25 с каждый на заведомый обрыв.
GITHUB_DIRECT: bool | None = None


async def fetch_uris(session: aiohttp.ClientSession, url: str) -> list[str]:
    global GITHUB_DIRECT
    name = url.rsplit("/", 1)[-1]
    mirrors = mirror_urls(url)
    attempts = list(mirrors) + [url] if GITHUB_DIRECT is False else [url, *mirrors]
    error = "нет ответа"
    for candidate in attempts:
        try:
            async with session.get(candidate, timeout=SOURCE_TIMEOUT) as response:
                if response.status != 200:
                    error = f"HTTP {response.status}"
                    continue
                text = await response.text(errors="replace")
        except Exception as exc:  # noqa: BLE001 — источник просто пропускаем
            error = type(exc).__name__
            if candidate == url:
                GITHUB_DIRECT = False
            continue
        uris = iter_config_uris(text)
        if candidate == url:
            GITHUB_DIRECT = True
            print(f"источник {name}: {len(uris)} конфигов")
        else:
            mirror = urlsplit(candidate).hostname or ""
            print(f"источник {name} через {mirror}: {len(uris)} конфигов")
        return uris
    print(f"источник {name}: недоступен напрямую и через зеркала ({error})")
    return []


async def tcp_alive(
    host: str,
    port: int,
    timeout: float,
    sem: asyncio.Semaphore,
    deadline: float | None = None,
) -> bool:
    """Дешёвая проверка: отвечает ли host:port вообще.

    Сначала явно IPv4, потом IPv6. На мобильной сети у имени часто есть и AAAA,
    и A, но IPv6 не ходит: `open_connection(host, …)` берёт первый адрес из DNS,
    висит на нём весь таймаут и до рабочего IPv4 не доходит. Поэтому адреса
    резолвим сами и соединяемся уже с IP, в пределах общего таймаута.

    deadline — общий потолок времени на всю пачку: после него новые адреса не
    трогаем, чтобы повтор отвергнутых не съел бюджет всего прогона.
    """
    loop = asyncio.get_running_loop()
    stop_at = time.monotonic() + timeout
    async with sem:
        if deadline is not None and time.monotonic() >= deadline:
            return False
        for family in (socket.AF_INET, socket.AF_INET6):
            remaining = stop_at - time.monotonic()
            if remaining <= 0.2:
                break
            try:
                infos = await asyncio.wait_for(
                    loop.getaddrinfo(host, port, family=family, type=socket.SOCK_STREAM),
                    timeout=remaining,
                )
            except (OSError, asyncio.TimeoutError):
                continue
            for info in infos[:2]:
                remaining = stop_at - time.monotonic()
                if remaining <= 0.2:
                    break
                writer = None
                try:
                    _reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(info[4][0], port), timeout=remaining
                    )
                    return True
                except (OSError, asyncio.TimeoutError):
                    continue
                finally:
                    if writer is not None:
                        writer.close()
                        try:
                            await writer.wait_closed()
                        except (OSError, asyncio.TimeoutError):
                            pass
        return False


# Адреса, которые с мобильной сети РФ не открываются по-настоящему: DPI
# обрывает TLS после ClientHello. Проверяем именно HTTPS-запрос, а не одно
# TCP-рукопожатие: SYN до 443 проходит и при блокировке по SNI, поэтому
# прежняя TCP-проверка врала «Termux через VPN» на честной мобильной сети
# (именно так и случилось, когда Termux был в исключениях VPN-клиента).
EGRESS_PROBES = (
    (
        "raw.githubusercontent.com",
        "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/README.md",
    ),
    ("github.com", "https://github.com/robots.txt"),
)


async def egress_via_vpn() -> str:
    """Узел-признак VPN или пустая строка, если Termux идёт напрямую.

    Смотреть на наличие `tun*` в /sys/class/net нельзя: при раздельном
    туннелировании (Termux исключён из VPN-клиента) интерфейс на телефоне есть,
    а трафик Termux всё равно выходит через вышку оператора. Поэтому проверяем
    сам факт: если запрос до закрытого адреса реально дошёл (любой HTTP-ответ,
    даже 404), значит трафик завернулся в туннель.
    """
    timeout = aiohttp.ClientTimeout(total=8, connect=5, sock_read=6)
    # trust_env=False: http_proxy из окружения (--site-proxy, NOYUME_PROXY) не
    # должен выдавать себя за прямой выход в сеть.
    async with aiohttp.ClientSession(timeout=timeout, trust_env=False) as session:
        for host, url in EGRESS_PROBES:
            try:
                async with session.get(url) as response:
                    await response.read()
                    status = response.status
            except Exception:  # noqa: BLE001 — это проверка, а не работа
                continue
            if 200 <= status < 500:
                return host
    return ""


def default_iface() -> str:
    """Интерфейс маршрута по умолчанию (на Android — /proc/net/route).

    Наличие tun-интерфейса при раздельном туннелировании ничего не значит, но
    имя маршрута по умолчанию подсказывает, что Termux вообще не в мобильной
    сети: например, телефон подключён к Wi-Fi.
    """
    try:
        lines = Path("/proc/net/route").read_text(errors="replace").splitlines()[1:]
    except OSError:
        return ""
    for line in lines:
        fields = line.split()
        if len(fields) > 1 and fields[1] == "00000000":
            return fields[0]
    return ""


def iface_kind(iface: str) -> str:
    """Человеческая подпись к имени интерфейса; пусто, если непонятно."""
    name = iface.lower()
    if name.startswith(("wlan", "swlan", "ap")):
        return "это Wi-Fi, а не мобильная сеть оператора"
    if name.startswith(("rmnet", "ccmni", "pdp", "v4-", "clat")):
        return "мобильная сеть оператора"
    if name.startswith(("tun", "utun", "ppp", "wg")):
        return "туннель VPN"
    return ""


# Сервис, который отвечает, каким адресом запрос виден в интернете. Хватает
# обычного HTTP без TLS: с мобильной сети РФ такой запрос не режется по SNI, а
# ответ совсем короткий. По стране внешнего IP видно главное — трафик Termux
# выходит через оператора (страна RU) или уже за границей (значит, туннель).
EGRESS_IP_URL = "http://ip-api.com/json/?fields=query,countryCode,isp"


async def egress_country(proxy: str | None = None) -> tuple[str, str]:
    """(страна, IP) этого запроса; ("", ""), если сервис не ответил."""
    timeout = aiohttp.ClientTimeout(total=8, connect=5, sock_read=6)
    try:
        async with aiohttp.ClientSession(timeout=timeout, trust_env=False) as session:
            async with session.get(EGRESS_IP_URL, proxy=proxy) as response:
                if response.status != 200:
                    return "", ""
                data = await response.json(content_type=None)
    except Exception:  # noqa: BLE001 — это проверка, а не работа
        return "", ""
    if not isinstance(data, dict):
        return "", ""
    return str(data.get("countryCode") or ""), str(data.get("query") or "")


async def vpn_egress() -> tuple[bool, str]:
    """(трафик Termux уходит в туннель, чем именно это видно).

    Признаки по надёжности:
    1) внешний IP не российский — трафик уже вышел за границу, то есть идёт
       через VPN-клиент, а не через вышку оператора;
    2) маршрут по умолчанию tun/wg/ppp — то же самое, но прямо по таблице
       маршрутов;
    3) маршрут по умолчанию wlan — это Wi-Fi, а не мобильная сеть.

    Открытый GitHub сам по себе признаком больше не считается: у части
    операторов raw.githubusercontent.com открыт, и прежняя страховка
    останавливала честные прогоны на ровном месте.
    """
    iface = default_iface()
    kind = iface_kind(iface)
    where = f"   сеть: маршрут по умолчанию {iface}" + (f" — {kind}" if kind else "")
    if kind.startswith("туннель"):
        return True, where.strip()
    if kind.startswith("это Wi-Fi"):
        return True, where.strip()
    country, ip = await egress_country()
    if country:
        where_ip = f"внешний IP {ip} — {country}" if ip else f"страна выхода — {country}"
        where_ip += f" ({kind})" if kind else ""
        if country.upper() == "RU":
            return False, f"{where_ip}, это адрес оператора"
        return True, (
            f"{where_ip}: трафик Termux выходит за границу, значит он внутри туннеля"
        )
    # Внешний IP не определить: сервис закрыт оператором или ответ не дошёл.
    # Остаётся GitHub — но его ответ только для информации, прогон не блокирует.
    via = await egress_via_vpn()
    tail = f" ({kind})" if kind else ""
    if via:
        return False, (
            f"{via} открывается напрямую{tail} — у части операторов это нормально, "
            "признаком VPN не считаю"
        )
    return False, f"внешний IP и GitHub не ответили{tail} — иду как напрямую"


async def prefilter(
    items: list[dict[str, Any]],
    concurrency: int,
    timeout: float,
    label: str,
    deadline: float | None = None,
    recover_max: int = 0,
) -> list[dict[str, Any]]:
    """Ступень 1: отсеиваем заведомо мёртвые адреса до запуска sing-box.

    TCP-рукопожатие в сотни раз дешевле полной проверки, поэтому через него
    можно прогнать весь список источников и на дорогую проверку отдать лучшие.

    deadline — общий потолок времени на пачку: он нужен повтору отвергнутых,
    чтобы тот не занял весь бюджет прогона.

    recover_max — сколько отвергнутых перепроверять сразу (0 — все). На
    телефоне повтор всех удваивает время фильтра, и на проверку трафиком уже
    ничего не остаётся.
    """
    if not items:
        return []
    sem = asyncio.Semaphore(concurrency)
    results = await asyncio.gather(
        *(
            tcp_alive(str(item["host"]), int(item["port"]), timeout, sem, deadline)
            for item in items
        )
    )
    flags = list(results)
    # Повтор для отсеянных: на мобильной сети SYN теряется пачками (перегрузка,
    # CGNAT), и живой адрес регулярно вылетал на первой попытке, так и не дойдя
    # до sing-box. Вторая попытка стоит секунды, а отсеивает в разы меньше.
    dead = [index for index, ok in enumerate(flags) if not ok]
    if recover_max > 0 and len(dead) > recover_max:
        dead = dead[:recover_max]
    recovered = 0
    if dead:
        await asyncio.sleep(1.0)
        again = await asyncio.gather(
            *(
                tcp_alive(
                    str(items[index]["host"]),
                    int(items[index]["port"]),
                    timeout,
                    sem,
                    deadline,
                )
                for index in dead
            )
        )
        for index, ok in zip(dead, again):
            if ok:
                flags[index] = True
                recovered += 1
    alive = [item for item, ok in zip(items, flags) if ok]
    second = f" (+{recovered} со второй попытки)" if recovered else ""
    print(f"{label}: сетевой фильтр {len(alive)} из {len(items)}{second}")
    if deadline is not None and time.monotonic() >= deadline:
        print(f"{label}: время на повтор вышло — часть адресов не проверял")
    # Когда проходят единицы, полезно видеть какие: по этим адресам можно
    # сразу сравнить с тем, что сейчас работает в VPN-клиенте, и понять,
    # режет ли сеть новые соединения или ошибка в проверке.
    if alive and len(alive) <= 12:
        shown = ", ".join(
            f"{item['host']}:{item['port']} ({item_class_label(item)})"
            for item in alive[:12]
        )
        print(f"  проходят: {shown}")
    return alive


def pool_url(url: str, scope: str) -> str:
    """Пул на сайте: общий или только телефонный (его перепроверяет Termux).

    Actions перепроверяет свой пул сам; телефону незачем тратить на него
    половину прогона, если с этой SIM эти адреса всё равно не открываются.
    """
    if scope == "phone":
        return url + ("&" if "?" in url else "?") + "pool=phone"
    return url


async def fetch_pool(
    url: str, token: str, scope: str = "all"
) -> tuple[list[str], list[str], bool]:
    """Текущий пул подписки с воркера: (белые, обычные).

    Три попытки не зря: с мобильного сети один таймаут — обычное дело, а из-за
    него прогон раньше шёл «с нуля» и не перепроверял текущую подписку.
    """
    if not url or not token:
        return [], [], False
    # С мобильного сети ответ с пулом идёт заметно дольше, чем публикация:
    # 20 секунд на попытку регулярно кончались таймаутом, и прогон шёл «с нуля».
    timeout = aiohttp.ClientTimeout(total=60, connect=20)
    data: dict[str, Any] | None = None
    target = pool_url(url, scope)
    for attempt in range(3):
        try:
            async with aiohttp.ClientSession(
                timeout=timeout, connector=site_connector(), proxy=control_proxy()
            ) as session:
                async with session.get(target, headers=auth_headers(token)) as response:
                    if response.status != 200:
                        print(f"пул: HTTP {response.status}, собираем с нуля")
                        return [], [], False
                    data = await response.json()
            break
        except Exception as exc:  # noqa: BLE001
            if attempt < 2:
                await asyncio.sleep(2 + attempt * 3)
                continue
            print(f"пул недоступен ({type(exc).__name__}), собираем с нуля")
            return [], [], False
    if data is None:
        return [], [], False
    # Телефонного пула ещё нет (первый прогон, таблица очищена) — не идём
    # собирать всё с нуля, а перепроверяем общий пул, как раньше.
    if scope == "phone" and (
        data.get("ok") is False
        or ("white" not in data and "regular" not in data)
    ):
        print("телефонный пул пуст или недоступен — беру общий пул")
        return await fetch_pool(url, token)
    # Без верного токена воркер отвечает 200 и сводкой {"servers": N} — без
    # списков. Раньше это выглядело как «пул пуст», и прогон зря собирал всё
    # с нуля, не перепроверив текущую подписку.
    if "white" not in data and "regular" not in data:
        print(
            "пул: воркер не принял токен (в ответе нет списков) — "
            "ALIVE_TOKEN должен совпадать с Sites → Secrets → ALIVE_TOKEN"
        )
        return [], [], False
    white = [uri for uri in data.get("white", []) if isinstance(uri, str)]
    regular = [uri for uri in data.get("regular", []) if isinstance(uri, str)]
    where = " (телефонный)" if scope == "phone" else ""
    print(f"пул с воркера{where}: белых {len(white)}, обычных {len(regular)}")
    # Третий элемент — прочитался ли пул вообще. Если нет, воркер при публикации
    # заменит пул целиком, и слабый добор может выкинуть из подписки рабочие
    # серверы, которые просто не удалось перепроверить.
    return white, regular, True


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


def alive_line(entry: dict[str, Any]) -> str:
    """Строка для лога: «host:port — 812 мс»."""
    item = entry["parsed"]
    where = f"{item['host']}:{item['port']}"
    latency = entry.get("latency")
    return f"{where} — {latency} мс" if isinstance(latency, int) else where


def item_class_label(item: dict[str, Any]) -> str:
    """Короткий класс конфига для лога: «ws+tls, www.example.com».

    Секреты сюда не попадают: только транспорт, TLS и SNI. По этой строке в
    логе телефона видно, какой именно класс адрес прошёл сеть, и можно
    сравнить с тем, что реально работает в клиенте.
    """
    out = item.get("outbound") or {}
    tls = out.get("tls") or {}
    transport = (out.get("transport") or {}).get("type") or "tcp"
    sec = "reality" if tls.get("reality") else "tls" if tls.get("enabled") else "none"
    sni = str(tls.get("server_name") or "")
    tail = f", {sni}" if sni else ""
    return f"{transport}+{sec}{tail}"


async def check_items(
    checker: Checker,
    items: list[dict[str, Any]],
    label: str,
    retry: int = 0,
    show_alive: bool = False,
    variant_retry: str = "",
) -> list[dict[str, Any]]:
    """Проверяет конфиги и возвращает живые в исходном порядке.

    retry — число дополнительных попыток для пула: разовый сбой сети не повод
    выкидывать сервер, который только что работал. У публичных конфигов это
    главная причина «пул похудел»: сами серверы живы, а проверка не дошла.

    show_alive — печатать адреса выживших: для пула важно видеть, кто именно
    остаётся в подписке, а не только их количество.

    variant_retry — TLS-вариант для последней попытки (пусто — не повторять):
    адрес прошёл TCP, но рукопожатие оборвалось, а с uTLS/фрагментацией
    тот же конфиг иногда проходит.
    """

    if not items:
        return []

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
        # Последний шанс для адресов, которые прошли TCP, но оборвались на
        # рукопожатии: тот же конфиг с uTLS/фрагментацией. Только для новых
        # кандидатов и только один раз — пул и так проверяется тремя попытками.
        if not ok and variant_retry:
            ok, latency, error = await checker.check(
                item["outbound"], variant=variant_retry
            )
        return {"ok": ok, "latency": latency, "error": error, "parsed": item}

    results = await asyncio.gather(*(one(item) for item in items))
    alive = [entry for entry in results if entry["ok"]]
    print(f"{label}: живых {len(alive)} из {len(items)}")
    if show_alive and alive:
        print("  выжили:")
        for entry in alive:
            print(f"    {alive_line(entry)}")
    if items and not alive:
        # «0 живых» без причины бесполезно: по одной строке видно, это сеть
        # оператора режет всё подряд или чекер не может поднять sing-box.
        counts: dict[str, int] = {}
        for entry in results:
            counts[reason_key(entry["error"])] = counts.get(reason_key(entry["error"]), 0) + 1
        top = sorted(counts.items(), key=lambda kv: -kv[1])[:4]
        print("  причины: " + ", ".join(f"{reason} ×{count}" for reason, count in top))
    return alive


async def check_pool(
    checker: Checker,
    items: list[dict[str, Any]],
    label: str,
    retry: int,
    deadline: float | None,
    chunk: int = 24,
) -> list[dict[str, Any]]:
    """Перепроверка старого пула порциями, с потолком времени.

    Пул может быть большим и почти полностью мёртвым. Три попытки на адрес
    при concurrency 6 занимают больше двадцати минут, и до новых кандидатов
    очередь не доходит — прогон публикует только выживших из старого пула.
    Поэтому пул проверяется только до отведённой доли бюджета.
    """
    alive: list[dict[str, Any]] = []
    pos = 0
    while pos < len(items):
        if deadline is not None and time.monotonic() >= deadline:
            break
        batch = items[pos : pos + chunk]
        pos += len(batch)
        alive += await check_items(
            checker,
            batch,
            f"{label} ({pos}/{len(items)})",
            retry=retry,
            show_alive=True,
        )
    if pos < len(items):
        print(
            f"{label}: время на перепроверку вышло, "
            f"{len(items) - pos} адресов не проверял — освобождаю время новым"
        )
    return alive


def is_reality(item: dict[str, Any]) -> bool:
    tls = item["outbound"].get("tls") or {}
    return bool(tls.get("reality"))


def is_domain(host: str) -> bool:
    """Домен, а не IP-литерал: в имени есть буквы, двоеточий нет (не IPv6)."""
    h = str(host or "")
    return bool(h) and ":" not in h and any(c.isalpha() for c in h)


def whitelist_rank(item: dict[str, Any]) -> int:
    """Класс конфига для сети в режиме белых списков: меньше — раньше проверяем.

    Замеры сентября 2026 (Толмачёв, 28 живых серверов на SIM) показали: через
    белый список прошли 4, и все — VLESS + TLS/Reality на 443 с разрешённым
    SNI; голый WebSocket без TLS и конфиги без TLS — 0. Замер декабря 2026
    (Red Atlas, 35 модемов) уточнил: фильтр смотрит прежде всего на адрес
    назначения, а не на SNI; рабочие входы у сервисов — на разрешённых
    российских адресах, в том числе CDN, и там проходит обычный TLS на 443,
    включая WebSocket+TLS. 21.12.2026 такой конфиг (WS+TLS на 443) был жив и
    работал, а прошлый приоритет ставил его в самый хвост.

    Поэтому старшинство такое:
    - TLS: любой настоящий TLS раньше конфигов без TLS (без TLS не проходит);
    - имя сайта (SNI): разрешённое российское раньше иностранного и пустого;
    - порт: 443 раньше 80 и остальных (в белом списке открыт 443);
    - транспорт и Reality — лишь небольшое предпочтение, а не класс:
      tcp/raw/gRPC и ws с TLS на 443 проверяются почти наравне.

    26.12.2026: раньше порт стоял выше SNI, и в квоту каждого источника
    попадали только тысячи конфигов на 443 с иностранным именем; российские
    конфиги на 8443 (рабочий класс, напр. adfstat.yandex.ru) в список не
    проходили вообще. Теперь российское имя важнее порта: 8443 с российским
    SNI проверяется раньше, чем 443 с чужим.
    """
    out = item["outbound"]
    tls = out.get("tls") or {}
    transport = (out.get("transport") or {}).get("type") or "tcp"
    native_pen = 0 if transport in ("tcp", "raw", "grpc") else 10
    real_tls = 0 if tls.get("enabled") else 1
    port = 0 if item["port"] == 443 else 1 if item["port"] == 80 else 2
    # Российское имя (0) — отдельный верхний класс, выше любого порта.
    # Остальные имена, как и раньше, сначала делятся по порту, потом по SNI.
    sni = sni_rank(item)
    rank = real_tls * 100000 + (0 if sni == 0 else 10000) + port * 1000 + sni * 100 + native_pen
    return rank + (0 if tls.get("reality") else 5)


def is_mobile(item: dict[str, Any]) -> bool:
    """Оставляем TCP-конфиги на любых портах; UDP не проверяем этим чекером."""
    return item["scheme"] not in UDP_SCHEMES


# Подписи, по которым видно, что сервер российский. В подписке такие не нужны:
# VPN берут, чтобы попасть в зарубежный интернет, а не в свои же сайты.
RU_MARKERS = (
    "\U0001F1F7\U0001F1FA",
    "russia",
    "russian",
    "\u0440\u043e\u0441\u0441\u0438\u044f",
    "\u043c\u043e\u0441\u043a\u0432\u0430",
    "moscow",
    "saint petersburg",
    "\u0441\u0430\u043d\u043a\u0442-\u043f\u0435\u0442\u0435\u0440\u0431\u0443\u0440\u0433",
    "novosibirsk",
    "\u043d\u043e\u0432\u043e\u0441\u0438\u0431\u0438\u0440\u0441\u043a",
)


def looks_russian(item: dict[str, Any]) -> bool:
    """Сервер явно российский: подпись в ссылке или домен .ru/.su."""
    text = str(item.get("uri") or "").lower()
    if "#" in text:
        text = text.split("#", 1)[1]
    label = unquote(text)
    if any(marker in label for marker in RU_MARKERS):
        return True
    host = str(item.get("host") or "").lower()
    return host.endswith(".ru") or host.endswith(".su")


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


def order_key(entry: dict[str, Any]) -> tuple[int, float]:
    """Порядок в подписке: сначала класс, который проходит белый список,
    внутри класса — меньшая задержка.

    Страну выхода и метку в имени ставит attach_exit_country, поэтому
    «российская» подпись в исходной ссылке качество не описывает и в
    сортировке не участвует.
    """
    item = entry["parsed"]
    return (whitelist_rank(item), entry["latency"] or 99999)


def candidate_key(item: dict[str, Any]) -> tuple[int, int]:
    """Порядок проверки кандидатов: класс для белых списков (whitelist_rank),
    а внутри него — российское имя раньше чужого, потом порт.

    Бюджет проверок на телефоне ограничен, поэтому первыми идут конфиги,
    которые в замерах реально проходили белый список. Российское имя (SNI)
    важнее порта: иначе свежие российские конфиги на 8443 тонули за тысячами
    адресов на 443 с иностранным именем. Сортировка стабильная, поэтому
    ротация внутри групп одинакового качества сохраняется.
    """
    return (whitelist_rank(item), sni_rank(item))


def _ip24(host: str) -> str:
    """Первые три октета IPv4-литерала; пусто для имени или IPv6."""
    try:
        socket.inet_aton(str(host))
    except OSError:
        return ""
    return str(host).rsplit(".", 1)[0]


def known_subnets(uris: list[str]) -> set[str]:
    """/24 сетей, на которых уже работал хотя бы один узел.

    Сеть оператора пускает не «всё российское», а отдельные сети: адреса
    одного провайдера (82.202.17x–18x) проходили, соседние — нет. Поэтому
    отвергнутых кандидатов сначала перепроверяем на знакомых /24.
    """
    subnets: set[str] = set()
    for uri in uris:
        item = parse_uri(uri)
        if not item:
            continue
        host = str(item.get("host") or "")
        # IP-литерал не резолвим: на телефоне DNS может ответить мусором,
        # а для сети это лишний запрос.
        subnet = _ip24(host) or _ip24(_ipv4(host))
        if subnet:
            subnets.add(subnet)
    return subnets


def retry_key(item: dict[str, Any], subnets: set[str]) -> tuple[int, ...]:
    """Порядок повтора: сначала адреса из сетей, которые уже работали."""
    familiar = 0 if _ip24(str(item.get("host") or "")) in subnets else 1
    return (familiar, *candidate_key(item))


def candidates_url(alive_url: str) -> str:
    """Адрес списка кандидатов — тот же домен, что у /alive."""
    if not alive_url:
        return ""
    if alive_url.endswith("/alive"):
        return alive_url[: -len("/alive")] + "/candidates"
    return alive_url.rsplit("/", 1)[0] + "/candidates"


def site_connector() -> aiohttp.TCPConnector:
    """К сайту — только по IPv4.

    У мобильных операторов РФ IPv6 часто «есть», но на деле не работает: имя
    резолвится в AAAA, соединение висит и кончается таймаутом. Из-за этого
    прогон не мог ни взять пул, ни забрать кандидатов, ни опубликовать
    результат. Принудительный IPv4 убирает этот сценарий целиком.
    """
    return aiohttp.TCPConnector(family=socket.AF_INET)


# Локальный прокси через проверенный конфиг. Заполняется, когда прямой путь
# до сайта закрыт: для мобильной сети это обычное дело — адреса Cloudflare
# (104.21.x, 172.67.x) не открываются по TCP вовсе.
SITE_PROXY: str | None = None
# Прокси «пульта»: сайт, кандидаты, публикация. Это локальный порт VPN-клиента
# на телефоне (--site-proxy), когда Termux выведен из VPN раздельным
# туннелированием. Проверка конфигов через него не идёт никогда: иначе она
# показывала бы серверы, которые оператор не пропускает.
CONTROL_PROXY: str | None = None


def control_proxy() -> str | None:
    """Через что ходить на сайт: свой туннель важнее внешнего прокси."""
    return SITE_PROXY or CONTROL_PROXY
_TUNNEL: tuple[asyncio.subprocess.Process, str] | None = None
# Текущий Checker: нужен, чтобы закрыть его HTTP-сессию при Ctrl+C.
_CHECKER: Any = None


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


async def _stop_singbox(proc: asyncio.subprocess.Process, tmpdir: str) -> None:
    try:
        proc.terminate()
    except ProcessLookupError:
        pass
    try:
        await asyncio.wait_for(proc.wait(), timeout=3)
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        try:
            await proc.wait()
        except ProcessLookupError:
            pass
    shutil.rmtree(tmpdir, ignore_errors=True)


TLS_VARIANT = ""


async def _start_singbox(
    binary: str, outbound: dict[str, Any], log_level: str = "error", variant: str = ""
) -> tuple[asyncio.subprocess.Process, int, str] | None:
    """Поднять sing-box с локальным mixed-входом на одном конфиге."""
    port = _free_port()
    tmpdir = tempfile.mkdtemp(prefix="tunnel-")
    config_path = os.path.join(tmpdir, "config.json")
    with open(config_path, "w", encoding="utf-8") as handle:
        json.dump(
            build_config(outbound, port, log_level, variant=variant or TLS_VARIANT), handle
        )
    log_path = os.path.join(tmpdir, "singbox.log")
    with open(log_path, "wb") as log_file:
        proc = await asyncio.create_subprocess_exec(
            binary,
            "run",
            "-c",
            config_path,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=log_file,
        )
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        if proc.returncode is not None:
            break
        try:
            _reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.close()
            await writer.wait_closed()
            return proc, port, tmpdir
        except OSError:
            await asyncio.sleep(0.1)
    await _stop_singbox(proc, tmpdir)
    return None


async def close_tunnel() -> None:
    global SITE_PROXY, _TUNNEL
    SITE_PROXY = None
    if _TUNNEL:
        proc, tmpdir = _TUNNEL
        _TUNNEL = None
        await _stop_singbox(proc, tmpdir)


async def site_reachable(url: str, token: str, total: float = 25) -> bool:
    """Доходит ли до /alive. Через прокси, если он уже поднят."""
    if not url or not token:
        return False
    try:
        timeout = aiohttp.ClientTimeout(total=total, connect=10, sock_read=15)
        async with aiohttp.ClientSession(
            timeout=timeout, connector=site_connector(), proxy=control_proxy()
        ) as session:
            async with session.get(url, headers=auth_headers(token)) as response:
                await response.read()
                return response.status == 200
    except Exception:  # noqa: BLE001 — это проверка доступности
        return False


async def open_site_tunnel(args: argparse.Namespace, url: str, token: str) -> bool:
    """Сайт через конфиг из кеша: проверка не меняется, меняется только транспорт.

    Адреса Cloudflare с мобильной сети режутся по IP (TCP 443 не открывается),
    а конфиги из белых списков с этой же сети работают. Сама проверка конфигов
    по-прежнему идёт напрямую через оператора, поэтому VPN здесь ни при чём:
    это только доставка пула и результата до сайта.
    """
    global SITE_PROXY, _TUNNEL
    if SITE_PROXY and _TUNNEL:
        return True
    binary = shutil.which(args.singbox) or ""
    if not binary:
        print("туннель: sing-box не найден")
        return False
    # Порядок источников важен: сначала то, что проверено с этой же SIM (пул
    # прошлого прогона и отложенный список), потом кеш кандидатов — он не
    # проверен и в нём много мёртвых.
    pending = load_pending() or {}
    known = list(pending.get("white") or []) + list(pending.get("regular") or [])
    uris = read_pool_cache() + [uri for uri in known if isinstance(uri, str)]
    uris += read_cache("white") + read_cache("regular")
    items = select_candidates(uris, set(), int(time.time() // 3600))
    if not items:
        print("туннель: в кеше нет кандидатов, строить не из чего")
        return False
    # Порядок туннеля — как у кандидатов на проверку: сначала класс, который
    # проходит белый список (TLS на 443 поверх TCP/raw/gRPC с разрешённым SNI),
    # потом WebSocket и конфиги без TLS. Сортировка стабильная, поэтому пул
    # прошлого прогона (он стоит первым в uris) при равном классе идёт впереди
    # непроверенного кеша кандидатов.
    items.sort(key=candidate_key)
    reachable = await prefilter(items[: args.tunnel_pool], 32, 5.0, "туннель")
    if not reachable:
        print("туннель: ни один адрес из кеша не отвечает")
        return False
    # Каждая попытка — до 12 с вместо 25: кандидатов немного, и по логу должно
    # быть видно, какие из них пробовали. Туннель нужен только для публикации,
    # а проверка конфигов всё равно идёт напрямую.
    # Первый вариант — TLS как записан в конфиге. Если задан --tls-retry
    # (телефон включает chrome-fragment), каждый конфиг получает второй шанс:
    # на мобильном ТСПУ TCP проходит, а рукопожатие режется, и повтор с другим
    # отпечатком/фрагментацией возвращает туннель. Без этого прогоны кончались
    # «туннель не поднялся ни на одном конфиге» при живых в клиенте серверах.
    variants = ["", args.tls_retry] if args.tls_retry else [""]
    tried = 0
    for item in reachable[: args.tunnel_tries]:
        tried += 1
        for variant in variants:
            label = f"{item['host']}:{item['port']}" + (f" ({variant})" if variant else "")
            started = await _start_singbox(binary, item["outbound"], variant=variant)
            if not started:
                print(f"туннель: {label} — sing-box не запустился")
                continue
            proc, port, tmpdir = started
            SITE_PROXY = f"http://127.0.0.1:{port}"
            if await site_reachable(url, token, total=12):
                _TUNNEL = (proc, tmpdir)
                print(f"туннель через {label} — сайт снова доступен")
                return True
            SITE_PROXY = None
            await _stop_singbox(proc, tmpdir)
            print(f"туннель: {label} — не пустил")
    print(
        f"туннель не поднялся ни на одном конфиге (пробовал {tried} из {len(reachable)})"
    )
    return False



def cache_dir() -> Path:
    base = Path(os.getenv("XDG_CACHE_HOME") or (Path.home() / ".cache"))
    return base / "noyume"


def cache_file(name: str) -> Path:
    return cache_dir() / f"candidates-{name}.txt"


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
    """Кандидаты с нашего сайта: GitHub с мобильной сети закрыт, а он открыт.

    Две попытки: через прокси телефона запрос иногда падает на соединении
    (ClientConnectorError), хотя сайт в этот момент открывается — следующий
    запрос через секунду проходит. Второе значение ошибки печатается текстом:
    по одному имени класса не видно, виноват прокси, DNS или таймаут.
    """
    if not url or not token:
        return []
    data: dict[str, Any] | None = None
    error = ""
    for attempt in range(2):
        try:
            async with session.get(url, headers=auth_headers(token)) as response:
                if response.status != 200:
                    print(f"кандидаты с сайта: HTTP {response.status}")
                    return []
                data = await response.json()
            break
        except Exception as exc:  # noqa: BLE001 — перейдём к источникам/кешу
            error = f"{type(exc).__name__}: {str(exc)[:140]}"
            if attempt == 0:
                await asyncio.sleep(2)
    if data is None:
        print(f"кандидаты с сайта недоступны ({error or 'нет ответа'})")
        return []
    uris = [uri for uri in data.get(name, []) if isinstance(uri, str)]
    if uris:
        print(f"кандидаты с сайта · {name}: {len(uris)}")
    return uris


def best_source_uris(uris: list[str], limit: int) -> list[str]:
    """Лучшие конфиги одного источника: сначала класс для белых списков,
    потом порядок строк (свежие обычно сверху).

    Раньше квота источника заполнялась первыми строками файла: у большого
    сборника (26.txt — 4174 строки) всё «полезное» могло остаться за квотой.
    """
    items: list[dict[str, Any]] = []
    for uri in uris:
        item = parse_uri(uri)
        if item and is_mobile(item):
            items.append(item)
    items.sort(key=candidate_key)
    return [item["uri"] for item in items[:limit]]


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
    # Сайт отдаёт только то, что воркер успел скачать: GitHub режет часть его
    # запросов, и список выходит коротким. Тогда источники качаем сами через
    # зеркала и склеиваем — сайт первым, дубли убираем. Так у телефона всегда
    # весь список, даже когда воркер получил половину.
    if len(uris) < SITE_ENOUGH:
        bodies = await asyncio.gather(*(fetch_uris(session, source) for source in sources))
        gathered = [
            uri
            for body in bodies
            for uri in best_source_uris(body, PER_SOURCE_CANDIDATES)
        ]
        if gathered:
            seen: set[str] = set()
            merged: list[str] = []
            for uri in uris + gathered:
                if uri in seen:
                    continue
                seen.add(uri)
                merged.append(uri)
            write_cache(name, merged)
            print(f"сайт дал {len(uris)}, источники — ещё {len(gathered)}; всего {len(merged)}")
            return merged, "сайт + источники GitHub" if uris else "источники GitHub"
    if uris:
        write_cache(name, uris)
        return uris, "сайт"
    cached = read_cache(name)
    if cached:
        print(f"источники недоступны — беру кеш прошлого прогона · {name}: {len(cached)}")
        return cached, "кеш прошлого прогона"
    return [], "недоступны"


def select_candidates(
    uris: list[str], skip_hosts: set[str], offset_hours: int = 0
) -> list[dict[str, Any]]:
    """Кандидаты в нужном порядке, без серверов из пула и без мобильного мусора.

    Свежие конфиги лежат в начале каждого источника, но быстро вымирают и они же
    занимали все проверки. Поэтому половина идёт из головы (там шанс выше),
    а вторая половина — ротацией по хвосту раз в час: так за несколько прогонов
    просматривается весь список, а не одни и те же строки.

    skip_hosts — это ключи host:port. Раньше дедуп шёл по голому хосту, и второй
    рабочий конфиг того же хоста (другой порт/SNI) терялся, хотя он может
    проходить там, где первый режется.
    """
    seen: dict[str, int] = {}
    parsed: list[dict[str, Any]] = []
    for uri in uris:
        item = parse_uri(uri)
        if not item or not is_mobile(item):
            continue
        host = str(item["host"]).lower()
        key = f"{host}:{item['port']}"
        # Голый хост в skip_hosts — совместимость со старым форматом пула.
        if key in skip_hosts or host in skip_hosts:
            continue
        if key in seen:
            # На один host:port оставляем лучший класс: свежий WS+TLS не
            # должен проигрывать старому конфигу без TLS на том же адресе.
            previous = parsed[seen[key]]
            if candidate_key(item) < candidate_key(previous):
                parsed[seen[key]] = item
            continue
        seen[key] = len(parsed)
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
    ordered = head + rest[step:] + rest[:step]
    # Хвост сверх потолка не проверяем: он вернётся в следующем часу,
    # когда ротация сдвинется.
    return ordered[:MAX_CANDIDATES]


FLAG_RE = re.compile("[\U0001F1E6-\U0001F1FF]{2}")


def flag_emoji(code: str) -> str:
    """"DE" → 🇩🇪."""
    code = str(code or "").strip().upper()
    if len(code) != 2 or not code.isalpha():
        return ""
    return chr(0x1F1E6 + ord(code[0]) - 65) + chr(0x1F1E6 + ord(code[1]) - 65)


def has_flag(uri: str) -> bool:
    label = unquote(uri.split("#", 1)[1]) if "#" in uri else ""
    return bool(FLAG_RE.search(label))


async def decorate_flags(items: list[dict[str, Any]], chunk: int = 100) -> None:
    """Вписывает иконку страны в имя: без неё в Happ одни серые строки.

    Cтрану знает только сервер, а бесплатные конфиги часто подписаны
    «@best_vpn_1» без неё. Один бесплатный запрос на сотню адресов — и имя
    становится понятным. Не ответил — ничего страшного: имена остаются как были.
    """
    missing = [item for item in items if not has_flag(str(item.get("uri") or ""))]
    if not missing:
        return
    hosts = [str(item.get("host") or "") for item in missing]
    found: dict[str, str] = {}
    timeout = aiohttp.ClientTimeout(total=20, connect=8, sock_read=15)
    try:
        async with aiohttp.ClientSession(timeout=timeout, proxy=control_proxy()) as session:
            for start in range(0, len(hosts), chunk):
                part = [host for host in hosts[start : start + chunk] if host]
                if not part:
                    continue
                async with session.post(
                    "http://ip-api.com/batch?fields=status,query,countryCode",
                    json=[{"query": host} for host in part],
                ) as response:
                    if response.status != 200:
                        continue
                    rows = await response.json(content_type=None)
                for row in rows if isinstance(rows, list) else []:
                    flag = flag_emoji(row.get("countryCode"))
                    if row.get("status") == "success" and flag:
                        found[str(row.get("query") or "").lower()] = flag
    except Exception as exc:  # noqa: BLE001 — косметика, не повод падать
        print(f"иконки стран: API недоступен ({type(exc).__name__})")
        return

    added = 0
    for item in missing:
        flag = found.get(str(item.get("host") or "").lower())
        if not flag:
            continue
        uri = str(item["uri"])
        label = unquote(uri.split("#", 1)[1]) if "#" in uri else f"{item['host']}:{item['port']}"
        item["uri"] = uri.split("#", 1)[0] + "#" + quote(f"{flag} {label}")
        added += 1
    print(f"иконки стран: добавлены {added} из {len(missing)}")


def exit_label(code: str, label: str) -> str:
    """«🇳🇱 NL — выход · <имя>»: страна, куда сервер реально выпускает трафик.

    Слово «выход» отделяет метку от флага страны входа, который источники уже
    пишут в имени: у белых списков вход почти всегда российский, и без этого
    все они выглядели как 🇷🇺, даже когда выход в Амстердаме.
    """
    flag = flag_emoji(code)
    if not flag:
        return label
    prefix = f"{flag} {code.upper()} — выход"
    if label.startswith(prefix):
        return label
    return f"{prefix} · {label}" if label else prefix


async def attach_exit_country(
    checker: Checker, entries: list[dict[str, Any]], concurrency: int = 6
) -> None:
    """Вписывает в имена реальную страну выхода — только у выживших конфигов.

    Один запуск sing-box на конфиг: у мертвых ничего не спрашиваем, поэтому
    прогон удлиняется секундами, а не минутами. Не ответило — имя остаётся
    прежним, подписка не портится.
    """
    if not entries:
        return
    sem = asyncio.Semaphore(max(1, concurrency))
    found = 0

    async def one(entry: dict[str, Any]) -> None:
        nonlocal found
        item = entry["parsed"]
        async with sem:
            code = await checker.egress_country(item["outbound"])
        if not code:
            return
        uri = str(item.get("uri") or "")
        label = unquote(uri.split("#", 1)[1]) if "#" in uri else f"{item['host']}:{item['port']}"
        item["uri"] = uri.split("#", 1)[0] + "#" + quote(exit_label(code, label))
        found += 1

    await asyncio.gather(*(one(entry) for entry in entries))
    print(f"страна выхода: определена у {found} из {len(entries)}")


# Узлы check-host.net в РФ: единственный доступный из Actions способ увидеть,
# доходит ли адрес с российской сети. Проверка из зарубежного раннера доказывает
# только то, что сервер жив, а не то, что его пропускает мобильный оператор.
RU_PROBE_NODES = (
    "ru1.node.check-host.net",
    "ru2.node.check-host.net",
    "ru3.node.check-host.net",
    "ru4.node.check-host.net",
)


def node_connected(value: Any) -> bool | None:
    """Установил ли узел check-host TCP-соединение.

    Успех приходит как [{"address": ..., "time": ...}], а не как None:
    прежняя проверка `value[0] is None` не считала успехом ничего, поэтому
    «узлы РФ не видят» срабатывало на каждом адресе, и фильтр по России молча
    не работал. None — узел ещё не ответил; это не отказ, и такой адрес нельзя
    выбрасывать из пула.
    """
    if not isinstance(value, list) or not value:
        return None
    first = value[0]
    if isinstance(first, dict):
        return "time" in first and "error" not in first
    return False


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
                    flags = [node_connected(value) for value in (result or {}).values()]
                    # Хотя бы один узел не ответил — данных нет, адрес не трогаем.
                    if not flags or any(flag is None for flag in flags):
                        return hostport, -1
                    return hostport, sum(1 for flag in flags if flag)
                except Exception:  # noqa: BLE001 — внешний сервис, не повод падать
                    return hostport, -1

        return {hostport: seen for hostport, seen in await asyncio.gather(*(one(i) for i in items))}


def reorder_by_ru(
    alive: list[dict[str, Any]], reach: dict[str, int], drop_unreachable: bool = True
) -> list[dict[str, Any]]:
    """Сначала адреса, которые видят с РФ; невидимые — вон из списка.

    Если API не ответил ни по одному адресу, порядок и состав не трогаем: без
    данных лучше прежний список, чем случайная перестановка.

    Когда узлы РФ ответили и ни один из них не видит адрес, с российской сети он
    не открывается — держать его в пуле бессмысленно: проверка из зарубежного
    раннера доказала только существование сервера, а не проходимость ТСПУ.
    Адреса, по которым check-host молчит, остаются (known.get(..., 1) != 0).
    """
    known = {hp: seen for hp, seen in reach.items() if seen >= 0}
    if not any(seen > 0 for seen in known.values()):
        return alive

    def hostport(entry: dict[str, Any]) -> str:
        item = entry["parsed"]
        return f"{item['host']}:{item['port']}"

    kept = alive
    if drop_unreachable:
        kept = [entry for entry in alive if known.get(hostport(entry), 1) != 0]
        dropped = len(alive) - len(kept)
        if dropped:
            print(
                f"узлы РФ не видят {dropped} адресов — убираю их из пула: "
                "с российской сети они не открываются"
            )

    def key(entry: dict[str, Any]) -> tuple[int, int]:
        hp = hostport(entry)
        return (0 if known.get(hp, 0) > 0 else 1, -known.get(hp, 0))

    return sorted(kept, key=key)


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
            async with aiohttp.ClientSession(
                timeout=timeout, connector=site_connector(), proxy=control_proxy()
            ) as session:
                async with session.post(
                    url, json=payload, headers=auth_headers(token)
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


# Сколько живых нужно, чтобы перетереть пул, который не удалось прочитать.
# Воркер при публикации заменяет пул с телефона целиком, поэтому отправка
# «1 живой» после неудачного GET стёрла бы из подписки десятки рабочих серверов.
POOL_UNKNOWN_FLOOR = 5


def pending_file() -> Path:
    return cache_dir() / "pending-phone.json"


def pool_cache_file() -> Path:
    return cache_dir() / "pool-phone.txt"


def write_pool_cache(payload: dict[str, Any]) -> None:
    """Запомнить последний проверенный с телефона список.

    Из него потом собирается туннель до сайта, когда Cloudflare с мобильной
    сети режется по IP: эти конфиги уже доказали, что работают с этой SIM.
    """
    uris = [
        uri
        for uri in list(payload.get("white") or []) + list(payload.get("regular") or [])
        if isinstance(uri, str)
    ]
    if not uris:
        return
    try:
        path = pool_cache_file()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(uris) + "\n", encoding="utf-8")
    except OSError:
        pass


def read_pool_cache() -> list[str]:
    try:
        text = pool_cache_file().read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return [line.strip() for line in text.splitlines() if line.strip()]


def save_pending(payload: dict[str, Any]) -> None:
    """Отложить проверенный список, если сайт сейчас недоступен.

    Сеть оператора отваливается на минуты, а проверка длится шесть: без этого
    файла найденные конфиги умирали вместе с запуском.
    """
    write_pool_cache(payload)
    path = pending_file()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        path.chmod(0o600)
        print(f"список сохранён на телефоне: {path}")
        print("дошлётся в следующем прогоне или сразу: bash scripts/termux_check.sh --publish")
    except OSError as exc:  # noqa: BLE001 — кеш не критичен для работы
        print(f"не удалось сохранить список на телефоне ({type(exc).__name__})")


def load_pending() -> dict[str, Any] | None:
    try:
        data = json.loads(pending_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def drop_pending() -> None:
    try:
        pending_file().unlink()
    except OSError:
        pass


async def flush_pending(url: str, token: str) -> bool:
    """Дослать список, который не ушёл в прошлый раз из-за сети."""
    data = load_pending()
    if not data:
        return False
    count = len(data.get("white") or []) + len(data.get("regular") or [])
    print(f"на телефоне лежит неотправленный список ({count} шт.), пробую отправить")
    if await publish(url, token, data):
        drop_pending()
        print("неотправленный список дошёл — файл убран")
        return True
    print("и сейчас не ушёл — оставляю на следующий раз")
    return False


async def diag_site(url: str, token: str) -> int:
    """Быстро: доходит ли телефон до сайта (DNS, TCP, /alive).

    Полный прогон идёт минуты. Если сеть оператора не пускает сам домен, лучше
    узнать это за пятнадцать секунд, чем после «проверено 8 за 390 с».
    """
    host = urlsplit(url).hostname or ""
    if not host:
        print("не задан ALIVE_URL")
        return 2
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(
            host, 443, type=socket.SOCK_STREAM
        )
    except OSError as exc:
        print(f"DNS {host}: не разрешается ({type(exc).__name__})")
        return 1
    v4 = sorted({info[4][0] for info in infos if info[0] == socket.AF_INET})
    v6 = sorted({info[4][0] for info in infos if info[0] == socket.AF_INET6})
    print(f"DNS {host}: IPv4 {v4 or '—'}, IPv6 {v6 or '—'}")
    sem = asyncio.Semaphore(1)
    any_open = False
    for label, addrs in (("IPv4", v4), ("IPv6", v6)):
        if not addrs:
            continue
        ok = await tcp_alive(addrs[0], 443, 8.0, sem)
        any_open = any_open or ok
        print(f"TCP 443 по {label} ({addrs[0]}): {'открыт' if ok else 'НЕ открывается'}")
    if not any_open:
        print(
            "прямого пути до сайта нет — обычный прогон сам поднимет туннель "
            "через конфиг из кеша, писать здесь ничего не нужно"
        )
    if not token:
        print("ALIVE_TOKEN не задан — /alive не проверяю")
        return 0
    status = 0
    proxy = control_proxy()
    if proxy:
        print(f"сайт проверяю через прокси {proxy}")
    timeout = aiohttp.ClientTimeout(total=25, connect=12, sock_read=12)
    try:
        async with aiohttp.ClientSession(
            timeout=timeout, connector=site_connector(), proxy=proxy
        ) as session:
            async with session.get(url, headers=auth_headers(token)) as response:
                status = response.status
                body = await response.text()
            print(f"GET /alive по IPv4: HTTP {status} {body[:160]}")
            if status != 200:
                if status == 403:
                    print(
                        "токен не совпадает с ALIVE_TOKEN сайта. Одно и то же значение "
                        "должно быть в трёх местах: Sites → Secrets, GitHub Actions → "
                        "Secrets и ~/.noyume_alive_token на телефоне."
                    )
                return 1
            # Кандидаты — вторая половина той же связи: без них проверять нечего,
            # и прогон закончится «живых нет», хотя сеть и сайт в порядке.
            async with session.get(
                candidates_url(url), headers=auth_headers(token)
            ) as response:
                c_status = response.status
                data = await response.json(content_type=None)
        white = len(data.get("white") or []) if isinstance(data, dict) else 0
        regular = len(data.get("regular") or []) if isinstance(data, dict) else 0
        print(f"GET /candidates: HTTP {c_status}, белых {white}, обычных {regular}")
    except Exception as exc:  # noqa: BLE001 — диагностика, а не проверка
        print(f"запрос к сайту не дошёл ({type(exc).__name__})")
        return 1
    if not white:
        print(
            "кандидатов нет — проверять нечего: прогон закончится «живых нет», "
            "даже если сеть и сайт работают."
        )
        return 1
    print("итог: сайт, токен и кандидаты в порядке — можно запускать проверку")
    return 0


async def _tls_probe(host: str, port: int, sni: str, timeout: float) -> tuple[bool, str]:
    """Рукопожатие TLS с тем же SNI, что у конфига.

    TCP-рукопожатие проходит и при блокировке по имени: ТСПУ рвёт уже TLS.
    Поэтому отдельная проверка SNI отвечает на вопрос «режут адрес или имя».
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    started = time.monotonic()
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                host,
                port,
                ssl=ctx,
                server_hostname=sni,
                ssl_handshake_timeout=timeout,
            ),
            timeout=timeout,
        )
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:  # noqa: BLE001 — закрытие уже ни на что не влияет
            pass
        return True, f"ок, {int((time.monotonic() - started) * 1000)} мс"
    except asyncio.TimeoutError:
        return False, "таймаут — пакеты до сервера не доходят"
    except ConnectionResetError:
        return False, "сброс на рукопожатии — так режет ТСПУ по SNI"
    except ssl.SSLError as exc:
        reason = str(exc.reason or exc).lower()
        if "eof" in reason or "reset" in reason:
            return False, "сброс на рукопожатии — так режет ТСПУ по SNI"
        return False, f"TLS: {exc.reason or type(exc).__name__}"
    except OSError as exc:
        return False, f"сеть: {exc.strerror or type(exc).__name__}"


def _log_reason(path: str) -> str:
    """Настоящая причина из лога sing-box: ERROR/WARN, иначе хвост лога.

    В sing-box 1.13 отказ dial может идти без слова ERROR, и тогда диагностика
    печатала только «HTTP 502» — без причины. Теперь читается и хвост: лучше
    показать две последние строки, чем ничего.
    """
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    for line in reversed(lines):
        # Именно ERROR/WARN как слово: в «NOERROR» из DNS-лога их нет.
        if re.search(r"\b(ERROR|WARN)\b", line):
            return line.split("] ", 1)[-1][:200]
    meaningful = [line for line in lines if not line.lower().startswith("sing-box")]
    tail = meaningful[-2:]
    return " | ".join(line.split("] ", 1)[-1][:150] for line in tail)[:300]


async def _why_singbox(
    binary: str, outbound: dict[str, Any], variant: str = ""
) -> tuple[bool, str]:
    """Один запрос через sing-box с отладочным логом: что именно не вышло."""
    started = await _start_singbox(binary, outbound, log_level="debug", variant=variant)
    if not started:
        return False, "sing-box не запустился"
    proc, port, tmpdir = started
    status = "запрос не ушёл"
    try:
        timeout = aiohttp.ClientTimeout(total=14)
        target, target_host = check_targets()[0]
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(
                target,
                proxy=f"http://127.0.0.1:{port}",
                allow_redirects=False,
                headers={"Host": target_host} if target_host else None,
            ) as response:
                await response.read()
                status = f"HTTP {response.status}"
    except asyncio.TimeoutError:
        status = "таймаут"
    except aiohttp.ClientError as exc:
        status = type(exc).__name__
    # Пауза перед чтением лога: sing-box дописывает строку уже после ответа.
    await asyncio.sleep(0.4)
    reason = _log_reason(os.path.join(tmpdir, "singbox.log"))
    await _stop_singbox(proc, tmpdir)
    # Причина нужна только у отказа: на успехе в хвосте лога — шум остановки
    # («use of closed network connection»), и он пугает вместо «всё прошло».
    ok = status.startswith("HTTP 2")
    text = f"{status} · {reason}" if reason and not ok else status
    return ok, text


# Адреса, которые обязаны открываться с любой российской SIM. Без них вывод
# «TCP не открывается» говорит не о конфигах, а о том, что Termux вообще не
# выпускают в интернет (VPN-клиент без исключения Termux, Wi-Fi, авиарежим).
CONTROL_HOSTS = (("ya.ru", 443), ("mail.ru", 443))


SUBSCRIPTION_UAS = ("curl/8", "Mozilla/5.0")
# Подписки вроде vpreal.link привязаны к устройству: настоящие конфиги они
# отдают только запросу с заголовком x-hwid, а каждый новый идентификатор
# считается ещё одним устройством и занимает слот в лимите (ответ — «Превышен
# лимит устройств»). Поэтому чужой x-hwid не подставляем: лучше проверить
# адрес узла через --why-host, чем молча израсходовать слот пользователя.


def _decoy_uri(uri: str) -> bool:
    """Заглушка вместо конфига: 0.0.0.0, localhost или порт 1."""
    item = parse_uri(uri)
    if not item:
        return True
    host = str(item["host"]).lower()
    return host in ("0.0.0.0", "127.0.0.1", "localhost", "::1") or int(item["port"]) == 1


async def _subscription_uris(link: str, limit: int) -> list[str]:
    """Конфиги из ссылки на подписку: качаем через прокси, проверяем напрямую.

    Подписка — это файл со строками конфигов; страницы-приглашения сервисов
    (HTML) их не содержат, и об этом надо сказать прямо, а не молча ничего
    не проверять и объявить сеть виноватой.
    """
    proxy = control_proxy()
    print(f"качаю подписку через {proxy or 'прямое соединение'}")
    status = 0
    body = ""
    try:
        async with aiohttp.ClientSession(connector=site_connector()) as session:
            # Сервисы подписок часто отдают 502 браузерному User-Agent и файл —
            # клиентскому: vpreal.link так и делает. Пробуем по очереди.
            for ua in SUBSCRIPTION_UAS:
                async with session.get(
                    link,
                    proxy=proxy,
                    headers={"User-Agent": ua},
                    timeout=SOURCE_TIMEOUT,
                ) as response:
                    status = response.status
                    if status == 200:
                        body = await response.text(errors="replace")
                        break
    except Exception as exc:  # noqa: BLE001 — ссылка могла не открыться
        print(f"подписка не открылась: {type(exc).__name__}")
        return []
    if status != 200:
        print(f"подписка не открылась: HTTP {status}")
        return []
    uris = [uri for uri in iter_config_uris(body) if not _decoy_uri(uri)]
    if not uris:
        print(
            "по ссылке нет конфигов: это либо страница сайта (HTML), либо\n"
            "      подписка-заглушка 0.0.0.0:1 («App not supported»). Такие сервисы\n"
            "      (например, vpreal.link) отдают узлы только своему приложению и\n"
            "      считают каждый новый клиент отдельным устройством — подставляться\n"
            "      под него мы не будем. Адрес узла можно проверить без подписки:\n"
            "      --why-host адрес:порт [sni]"
        )
        return []
    print(f"подписка: {len(uris)} конфигов")
    count = max(1, min(limit, len(uris)))
    step = max(1, len(uris) // count)
    return [uris[index * step] for index in range(count) if index * step < len(uris)]


async def diag_why(url: str, token: str, args: argparse.Namespace) -> int:
    """Почему белые не проходят: адрес, SNI и настоящая строка sing-box.

    «HTTP 502» — это ответ локального sing-box, а не сервера: он не смог
    открыть соединение. Одинаковые 502 на всём пуле значат не «серверы
    мертвы», а «до них не доходит сеть». Здесь видно, на каком шаге: TCP,
    TLS по SNI или сам протокол.
    """
    control_sem = asyncio.Semaphore(2)
    control = await asyncio.gather(
        *(tcp_alive(host, port, 6.0, control_sem) for host, port in CONTROL_HOSTS)
    )
    state = ", ".join(
        f"{host}:{'открыт' if ok else 'НЕ открывается'}"
        for (host, _port), ok in zip(CONTROL_HOSTS, control)
    )
    print(f"контроль (обычные сайты): {state}")
    if not any(control):
        print(
            "итог: у Termux нет прямого выхода в интернет — не открывается даже Яндекс.\n"
            "      Значит проверка идёт не с сети оператора: Termux не исключён из\n"
            "      VPN-клиента (раздельное туннелирование) или телефон не на мобильных\n"
            "      данных. Конфиги тут ни при чём: выпустите Termux напрямую (выключите\n"
            "      VPN целиком либо исключите Termux в клиенте), перезапустите Termux\n"
            "      и повторите --why."
        )
        return 1
    single = str(getattr(args, "why_uri", "") or "").strip()
    picks: list[str] = []
    white: list[str] = []
    if single:
        lower = single.lower()
        if lower.startswith(("http://", "https://")):
            picks = await _subscription_uris(single, max(1, args.why or 5))
            if not picks:
                return 1
            print(f"разбираю {len(picks)} конфигов из подписки")
        elif parse_uri(single):
            picks = [single]
            print("разбираю указанный конфиг")
        else:
            print(
                "не понял ссылку: нужен сам конфиг, а не сайт.\n"
                "      В Happ откройте профиль → «⋮» → «Поделиться»: он скопирует\n"
                "      ссылку вида vless://… — её и вставляйте в --why-uri.\n"
                "      Либо пришлите адрес сервера (host:порт) и SNI из профиля."
            )
            return 1
    else:
        white, _regular, _pool_ok = await fetch_pool(url, token)
        if not white:
            white = read_pool_cache()
            if white:
                print(f"пул с сайта недоступен — беру кеш прошлого прогона: {len(white)}")
        if not white:
            print("в пуле нет белых конфигов — разбирать нечего")
            return 1
    binary = shutil.which(args.singbox) or ""
    if not binary:
        print(f"sing-box не найден: {args.singbox}")
        return 2
    version = ""
    try:
        proc = await asyncio.create_subprocess_exec(
            binary,
            "version",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=5)
        version = out.decode("utf-8", "replace").splitlines()[0][:80] if out else ""
    except Exception:  # noqa: BLE001 — версия только для сведения
        version = ""
    if version:
        print(version)
    if not single:
        count = max(1, min(args.why, len(white)))
        step = max(1, len(white) // count)
        picks = [
            white[index * step] for index in range(count) if index * step < len(white)
        ]
        print(f"разбираю {len(picks)} белых из пула ({len(white)})")
    if not picks:
        print("итог: ни одного конфига для проверки — разбирать нечего.")
        return 1
    sem = asyncio.Semaphore(1)
    tcp_ok_n = tls_ok_n = tls_n = alive_n = checked = 0
    for index, uri in enumerate(picks, 1):
        item = parse_uri(uri)
        if not item:
            continue
        checked += 1
        tls = item["outbound"].get("tls") or {}
        sni = str(tls.get("server_name") or "")
        kind = "Reality" if tls.get("reality") else ("TLS" if tls else "без TLS")
        head = f"{index}) {item['scheme']} · {item['host']}:{item['port']} · {kind}"
        print(head + (f" · SNI {sni}" if sni else ""))
        tcp_ok = await tcp_alive(str(item["host"]), int(item["port"]), 8.0, sem)
        tcp_ok_n += int(tcp_ok)
        print(f"   TCP: {'открыт' if tcp_ok else 'НЕ открывается'}")
        # Без TCP рукопожатие всё равно не пройдёт — не тратим на него 10 с.
        if tcp_ok and sni:
            tls_n += 1
            tls_ok, text = await _tls_probe(
                str(item["host"]), int(item["port"]), sni, 10.0
            )
            tls_ok_n += int(tls_ok)
            print(f"   TLS по SNI: {text}")
        worked, text = await _why_singbox(binary, item["outbound"])
        alive_n += int(worked)
        print(f"   sing-box: {text}")
    print()
    if not checked:
        print("итог: ни один конфиг не разобрался — проверять нечего.")
        return 1
    if alive_n:
        print(f"итог: {alive_n} из {checked} работают — сеть их пропускает.")
        if alive_n < checked:
            print("      Остальные отсеялись по причине из строк sing-box — так у мёртвых")
            print("      конфигов и бывает; сеть тут ни при чём.")
    elif tcp_ok_n == 0:
        print("итог: TCP не открывается — оператор блокирует сами адреса.")
        print("      Нужны конфиги на разрешённых (российских) адресах: другой код")
        print("      проверки здесь ничего не изменит.")
    elif tls_n and tls_ok_n == 0:
        print("итог: TCP открыт, а TLS не прошёл ни на одном — до серверов сеть")
        print("      доходит, но рукопожатие обрывается. Если те же конфиги работают")
        print("      с другой сети (Wi-Fi, зарубежный сервер) — это блокировка по SNI,")
        print("      и нужны свежие SNI из белого списка оператора. Если не работают")
        print("      нигде — конфиги мёртвы, и дело не в сети.")
    elif tcp_ok_n < checked:
        print(f"итог: по TCP открылось {tcp_ok_n} из {checked} — сеть пускает не все адреса.")
        print("      Если среди закрытых есть адрес из работающего профиля, проверьте его")
        print("      отдельно: --why-host host:port sni — клиент мог ходить не напрямую.")
    elif tls_n and tls_ok_n == tls_n:
        print("итог: TCP и TLS проходят — дело в самом протоколе или конфиге,")
        print("      причина в строке sing-box выше.")
    else:
        print("итог: часть адресов режется по TCP, часть по SNI — смотрите строки выше.")
    return 0


async def direct_gate(
    items: list[dict[str, Any]],
    concurrency: int = 8,
    timeout: float = 5.0,
    retry: int = 0,
    retry_timeout: float = 4.0,
) -> list[dict[str, Any]] | None:
    """Какие адреса пула сеть реально пропускает: None — нет прямого выхода.

    Сайт, кандидаты и отправка идут через прокси VPN-клиента, а проверка
    конфигов — всегда напрямую через оператора: в этом её смысл. Поэтому
    сначала два дешёвых вопроса: выпускают ли Termux в сеть вообще (Яндекс)
    и до каких адресов пула он дотягивается.

    Проверяем весь пул, а не первые двенадцать: при блокировках сеть пускает
    только белый список (российские адреса), а они стоят в пуле в конце.
    Раньше прогон останавливался на первых зарубежных и не видел их вовсе.
    """
    sem = asyncio.Semaphore(4)
    control = await asyncio.gather(
        *(tcp_alive(host, port, 6.0, sem) for host, port in CONTROL_HOSTS)
    )
    state = ", ".join(
        f"{host}:{'открыт' if ok else 'НЕ открывается'}"
        for (host, _port), ok in zip(CONTROL_HOSTS, control)
    )
    print(f"прямой путь: {state}")
    if not any(control):
        print(
            "прямого выхода у Termux нет — не открывается даже Яндекс.\n"
            "   Значит проверка идёт не с сети оператора: Termux не исключён из\n"
            "   VPN-клиента (или телефон не на мобильных данных). Пока это не так,\n"
            "   все конфиги получат 502 — прогон не запускаю, пул не трогаю."
        )
        return None
    if not items:
        return []
    # Параллелизм у пула меньше, чем у кандидатов: мобильная сеть при десятках
    # одновременных SYN режет больше адресов, чем пускает поодиночке (пул — 2
    # из 121, а --why-host на тот же адрес через минуту — открыт). Пул короткий,
    # лишние секунды тут не важны; у кандидатов свои настройки из обёртки.
    reachable = await prefilter(items, concurrency, timeout, "пул: прямой путь")
    # Ложные отказы: 185.178.208.167 в пачке из 121 не открылся, а одиночный
    # --why-host на тот же адрес — открыт за 134 мс. Поэтому отвергнутые
    # перепроверяем маленькой пачкой, а не выбрасываем: один такой адрес —
    # единственный рабочий узел в пуле.
    if retry and 0 <= len(reachable) < len(items):
        found = {id(item) for item in reachable}
        missed = [item for item in items if id(item) not in found]
        print(
            f"перепроверяю {len(missed)} отвергнутых по {retry} соединения:"
            " одиночный адрес сеть пускает там, где пачка отказывает",
            flush=True,
        )
        again = await prefilter(missed, retry, retry_timeout, "пул: повтор")
        if again:
            order = {id(item): index for index, item in enumerate(items)}
            reachable = sorted(reachable + again, key=lambda item: order[id(item)])
    if not reachable:
        print(
            "из пула ни один адрес не открывается — оператор пропускает только\n"
            "   белый список. Пул пропускаю, собираю заново из источников: там\n"
            "   могут быть адреса, которые эта сеть всё-таки пускает."
        )
        return []
    if len(reachable) < len(items):
        print(
            f"проверяю {len(reachable)} из {len(items)}: остальные сеть не пускает,"
            " они всё равно дали бы 502."
        )
    return reachable


async def run(args: argparse.Namespace) -> int:
    """Обёртка: туннель до сайта (если он поднялся) гасится при любом выходе."""
    global _CHECKER
    try:
        return await _run_inner(args)
    finally:
        # Ctrl+C посреди проверки: без этого в лог летел трейсбек
        # с «Unclosed client session», хотя всё уже остановлено.
        if _CHECKER is not None:
            checker, _CHECKER = _CHECKER, None
            try:
                await checker.close()
            except Exception:  # noqa: BLE001 — выходу это не мешает
                pass
        await close_tunnel()


async def diag_host(
    spec: str, sni: str, singbox: str = "", url: str = "", token: str = ""
) -> int:
    """Один адрес без конфига: режет ли сеть TCP, TLS по SNI или сам протокол.

    Нужно, когда узел нельзя выгрузить ссылкой (например, подписка в Happ не
    даёт экспорта): из профиля видно адрес, порт и SNI — этого хватает, чтобы
    понять, пропускает ли оператор этот узел.

    Если в пуле бота есть конфиг на тот же адрес — он прогоняется целиком
    через sing-box. Это отвечает на главный вопрос «в Happ работает, а бот
    не видит»: сеть пускает адрес и SNI, а падает уже сам конфиг — или всё
    наоборот.
    """
    host, _, port_text = spec.strip().partition(":")
    host = host.strip()
    if not host:
        print("нужен адрес: --why-host host:port [sni]")
        return 1
    port = int(port_text) if port_text.isdigit() else 443
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(
            host, port, family=socket.AF_INET
        )
        resolved = infos[0][4][0]
    except OSError:
        print(f"{host}:{port}: имя не резолвится (DNS через VPN-клиент?)")
        return 1
    print(f"адрес {host}:{port} → {resolved}")
    sem = asyncio.Semaphore(1)
    tcp_ok = await tcp_alive(host, port, 8.0, sem)
    print(f"   TCP: {'открыт' if tcp_ok else 'НЕ открывается'}")
    if not tcp_ok:
        print(
            "итог: этот адрес не открывается — либо сеть его режет, либо на нём\n"
            "      никто не слушает. Если адрес взят из профиля, который сейчас\n"
            "      работает, — клиент ходит не на него: где-то промежуточный сервер\n"
            "      или другой транспорт."
        )
        return 0
    name = sni.strip() or ("" if resolved == host else host)
    if not name:
        print("итог: TCP проходит; если сервер с TLS — укажите его имя: --why-host host:port sni")
        return 0
    tls_ok, text = await _tls_probe(host, port, name, 10.0)
    print(f"   TLS по SNI {name}: {text}")
    if tls_ok:
        print(
            "итог: адрес и SNI проходят — такой узел на этой SIM работать может.\n"
            "      Адреса пула не проходят, значит оператор пускает не всё:\n"
            "      ищите конфиги на таких же адресах, а не перебором."
        )
    else:
        print(
            "итог: TCP открыт, а TLS обрывается — сеть режет по SNI.\n"
            "      Нужен SNI из белого списка оператора; адрес тут ни при чём."
        )

    # Конфиг на этот же адрес из пула — прогнать полностью, а не только TCP/TLS.
    binary = singbox or shutil.which("sing-box") or ""
    matches: list[dict[str, Any]] = []
    if binary and url and token:
        try:
            white, _regular, _pool_ok = await fetch_pool(url, token)
        except Exception:  # noqa: BLE001 — пул нужен только для диагностики
            white = []
        for uri in white:
            item = parse_uri(uri)
            if not item:
                continue
            if str(item["host"]).lower() == host.lower() and int(item["port"]) == port:
                matches.append(item)
    if binary and url and token and not matches:
        print("конфига с таким адресом в пуле нет — в Happ он мог прийти из другой подписки")
    for item in matches[:2]:
        transport = (item["outbound"].get("transport") or {}).get("type") or "tcp"
        tls = item["outbound"].get("tls") or {}
        kind = "Reality" if tls.get("reality") else ("TLS" if tls else "без TLS")
        print(
            f"конфиг из пула: {item['scheme']} · {transport} · {kind}"
            f" · SNI {tls.get('server_name') or '—'}"
        )
        # Если конфиг не прошёл как есть, пробуем варианты TLS: на мобильных
        # сетях ТСПУ часто режет именно ClientHello, а смена отпечатка или
        # фрагментация возвращают соединение.
        variants = [("как есть", "")] + list(TLS_VARIANTS.items())
        for name, variant in variants:
            worked, text = await _why_singbox(binary, item["outbound"], variant)
            print(f"   sing-box ({name}): {text}")
            if worked:
                if variant:
                    print(
                        f"   → проходит вариант «{name}»: включите его для проверки —"
                        f" --tls-variant {variant}"
                    )
                else:
                    print("   → конфиг полностью проходит: сеть его пускает")
                break
    return 0


async def _run_inner(args: argparse.Namespace) -> int:
    global CONTROL_PROXY, _CHECKER, TLS_VARIANT
    TLS_VARIANT = args.tls_variant
    url = args.url or os.getenv("ALIVE_URL", "")
    token = args.token or os.getenv("ALIVE_TOKEN", "")

    # Прокси только для пульта: сайт, кандидаты, публикация. Проверка конфигов
    # идёт напрямую всегда — в этом весь смысл проверки с этой SIM.
    if args.site_proxy:
        if args.site_proxy.startswith("socks"):
            print(
                "--site-proxy: aiohttp умеет только HTTP-прокси. Возьмите HTTP "
                "(mixed) порт клиента: v2rayNG — 10809, Hiddify — 12334."
            )
            return 2
        CONTROL_PROXY = args.site_proxy

    # Быстрая диагностика сети: доходит ли телефон до самого сайта.
    if args.check_site:
        return await diag_site(url, token)

    # Один адрес без конфига: когда узел нельзя выгрузить ссылкой.
    if args.why_host:
        return await diag_host(args.why_host, args.why_sni, args.singbox, url, token)

    # Разбор белых конфигов: на каком шаге их режет сеть оператора.
    if args.why or args.why_uri:
        return await diag_why(url, token, args)


    # Защита от «проверки через VPN». Включённый VPN заворачивает трафик Termux,
    # и в пул попадают серверы, которые оператор не пропускает. Выключать VPN
    # не нужно: если VPN-клиент умеет раздельное туннелирование и Termux из него
    # исключён, запросы идут напрямую и эта проверка проходит.
    # GitHub Actions тоже за границей по определению: адрес, закрытый с
    # мобильной сети, у раннера открыт. Без поблажки страховка срабатывала на
    # каждом прогоне (exit 3 через секунду после старта — так и случилось,
    # когда из workflow убрали --foreign-only).
    in_actions = os.getenv("GITHUB_ACTIONS") == "true"
    if not (
        args.publish_pending
        or args.clear_phone
        or args.foreign_only
        or args.allow_vpn
        or in_actions
    ):
        tunnel, reason = await vpn_egress()
        if tunnel:
            print(
                f"!! Termux идёт не через оператора: {reason}.\n"
                "   Значит, его трафик уходит через VPN или Wi-Fi, и проверка\n"
                "   скажет не о вашей сети SIM.\n"
                "   Что проверить:\n"
                "   1) Termux в исключениях клиента (Happ / Hiddify / v2rayNG / Clash)"
                " — раздельное туннелирование по приложениям;\n"
                "   2) телефон на мобильных данных, а не на Wi-Fi;\n"
                "   3) после включения исключения Termux перезапустите: Android"
                " применяет правила при новом соединении, старую сессию с VPN"
                " может оставить как есть. Закройте Termux полностью (свайп из"
                " списка задач) и откройте заново.\n"
                "   Для сайта и обновлений при этом передайте HTTP-порт клиента:"
                " NOYUME_PROXY=http://127.0.0.1:10809.\n"
                "   Если уверены, что Termux идёт через оператора: ALLOW_VPN=1 bash"
                " scripts/termux_check.sh пропустит эту страховку."
            )
            return 3
        # Обратный случай тоже проговариваем: по логу должно быть видно, с какой
        # сети шла проверка, а не «наверное, напрямую».
        print(f"сеть: Termux идёт напрямую — {reason}")
    elif args.foreign_only:
        print("сеть: зарубежный раннер GitHub Actions — собираю только иностранные серверы")
    elif in_actions:
        print(
            "сеть: зарубежный раннер GitHub Actions — проверяю белые списки "
            "и иностранные серверы"
        )

    # Только досылка отложенного списка: без sing-box и без проверок.
    if args.publish_pending:
        if not url or not token:
            print("не заданы ALIVE_URL / ALIVE_TOKEN")
            return 2
        if args.dry_run:
            print("dry-run: не отправляю")
            return 0
        if not load_pending():
            print("нечего отправлять: отложенного списка нет")
            return 0
        if not args.no_tunnel and not await site_reachable(url, token):
            print("сайт напрямую не открывается — пробую через проверенный конфиг")
            if not await open_site_tunnel(args, url, token):
                print("и через туннель не вышло — повторите позже или с VPN")
                return 1
        return 0 if await flush_pending(url, token) else 1

    # Только очистка, без проверки: так убирают пул, собранный через VPN.
    if args.clear_phone:
        if not url or not token:
            print("не заданы ALIVE_URL / ALIVE_TOKEN")
            return 2
        if args.dry_run:
            print("dry-run: очистка не отправлена")
            return 0
        return 0 if await clear_phone(url, token) else 1

    # Шаг 0: путь до сайта. С мобильной сети адреса Cloudflare иногда режутся по
    # IP (TCP 443 не открывается вовсе): тогда нет ни пула, ни кандидатов, ни
    # отправки. В этом случае поднимаем локальный прокси через конфиг из кеша.
    site_up = False
    if url and token:
        # Две пробы, а не одна: при включённом VPN сайт открывается через его
        # HTTP-прокси, и одиночная проба часто попадает в момент переподключения.
        # Раньше из-за этого прогон решал «сайт закрыт» и шёл без пула.
        for attempt in range(2):
            site_up = await site_reachable(url, token, total=15)
            if site_up or attempt:
                break
            await asyncio.sleep(3)
        if not site_up and not args.no_tunnel:
            proxy = control_proxy()
            via = f"даже через прокси {proxy}" if proxy else "напрямую"
            print(f"сайт не открывается {via} — пробую через проверенный конфиг")
            site_up = await open_site_tunnel(args, url, token)
        if not site_up:
            print("сайт недоступен — работаю с кешем, отправка отложится")
            print(
                "   включите VPN-клиент и укажите его HTTP-порт: "
                "export NOYUME_PROXY=http://127.0.0.1:10809 (Hiddify — 12334);\n"
                "   готовый список дошлётся сам: bash scripts/termux_check.sh --publish"
            )
        else:
            proxy = control_proxy()
            where = f"через прокси {proxy}" if proxy else "напрямую"
            print(f"сайт: доступен {where} (проверка конфигов всё равно идёт напрямую)")

    # Отложенный список — первым делом: он уже проверен, терять его незачем.
    if site_up and not args.dry_run:
        await flush_pending(url, token)

    checker = Checker(
        args.singbox,
        concurrency=args.concurrency,
        timeout=args.timeout,
        variant=args.tls_variant,
    )
    _CHECKER = checker
    if not checker.available:
        print(f"sing-box не найден: {args.singbox}")
        return 2

    started = time.monotonic()
    # Потолок времени прогона: телефон занят, и висеть час на проверках нельзя.
    # Когда время вышло, добирать новых не начинаем, но уже проверенное публикуем.
    deadline = started + args.budget_minutes * 60 if args.budget_minutes > 0 else None

    def in_budget() -> bool:
        return deadline is None or time.monotonic() < deadline

    # Доля бюджета на перепроверку старого пула; остальное — новым кандидатам.
    # Иначе большой мёртвый пул съедает прогон, и добор не начинается.
    pool_deadline = None
    if deadline is not None:
        pool_deadline = started + (deadline - started) * min(
            1.0, max(0.0, args.pool_share)
        )

    white_alive: list[dict[str, Any]] = []
    regular_alive: list[dict[str, Any]] = []
    pool_hosts: set[str] = set()

    # Шаг 1: текущий пул — его серверы идут первыми и в прежнем порядке.
    # pool_loaded: пул реально прочитан, а не «собираем с нуля» после таймаута.
    pool_loaded = bool(args.fresh)
    if not args.fresh:
        pool_white, pool_regular, pool_loaded = await fetch_pool(
            url, token, scope=args.pool_scope
        )
        # Старый пул тоже чистим: держим только TCP (на любых портах),
        # UDP-конфиги чекер не проверяет и из пула больше не держим.
        # В ручном режиме --foreign-only белые из пула выбрасываются (их
        # приносит телефон), поэтому и не перепроверяем: это лишние проверки.
        pool_items = (
            [] if args.foreign_only else [item for item in parse_many(pool_white) if is_mobile(item)]
        )
        # --skip-foreign: с мобильной сети зарубежные серверы напрямую не
        # открываются, поэтому их перепроверка здесь — гарантированные 502.
        # Раньше телефон тратил на это десять минут и публиковал пустоту;
        # зарубежный пул собирает Actions, телефон его не трогает.
        pool_regular_items = (
            []
            if args.skip_foreign
            else [item for item in parse_many(pool_regular) if is_mobile(item)]
        )
        pool_hosts = {
            f"{str(item['host']).lower()}:{item['port']}"
            for item in pool_items + pool_regular_items
        }
        # Прежде чем тратить бюджет: до каких адресов пула есть прямой путь.
        if args.pool_prefilter == "off":
            # На мобильной сети TCP-фильтр пула даёт ложные отказы: одиночный
            # адрес открыт, а в пачке из 121 — нет, и живой конфиг теряется
            # (повтор в том же прогоне не помогает — сеть «остывает» после
            # пачки). Пул короткий, поэтому проверяем его целиком настоящим
            # sing-box: это дороже, но честнее.
            if await direct_gate([]) is None:
                return 3
            print(
                f"пул: TCP-фильтр отключён — проверяю все {len(pool_items)} конфигов",
                flush=True,
            )
        else:
            reachable_pool = await direct_gate(
                pool_items,
                min(args.prefilter_concurrency, args.pool_prefilter_concurrency),
                args.prefilter_timeout,
                retry=args.prefilter_retry,
                retry_timeout=args.prefilter_retry_timeout,
            )
            if reachable_pool is None:
                return 3
            pool_items = reachable_pool
        # Пул проверяем жёстче: три попытки с паузой, чтобы сетевой сбой
        # на стороне Actions не выбивал рабочие серверы из подписки.
        white_alive = await check_pool(
            checker, pool_items, "пул · белые", retry=2, deadline=pool_deadline
        )
        regular_alive = await check_pool(
            checker,
            pool_regular_items,
            "пул · обычные",
            retry=2,
            deadline=pool_deadline,
        )

    # --foreign-only — ручной режим «только зарубежные»: белые списки не трогаем.
    # Обычный прогон (и GitHub Actions) собирает оба пула.
    if args.foreign_only:
        white_alive = []
        regular_alive = [
            entry for entry in regular_alive if not looks_russian(entry["parsed"])
        ]

    # Шаг 2: добираем недостающее из источников.
    need_white = 0 if args.foreign_only else max(0, args.limit_white - len(white_alive))
    white_sources = () if args.foreign_only else WHITELIST_SOURCES
    checked = len(white_alive) + len(regular_alive)
    print(f"не хватает белых: {need_white}")

    offset_hours = int(time.time() // 3600)
    timeout = aiohttp.ClientTimeout(total=60, sock_read=40)
    # Сайт — основной путь за кандидатами: с мобильной сети РФ GitHub (и
    # raw.githubusercontent.com) не открывается вовсе, а домен сайта открыт.
    c_url = args.candidates or candidates_url(url)
    if need_white and white_sources:
        async with aiohttp.ClientSession(
            timeout=timeout,
            connector=site_connector(),
            proxy=control_proxy(),
            headers={"User-Agent": "Mozilla/5.0 (noyume-vpn)"},
        ) as session:
            uris, source = await candidate_uris(
                session, "white", white_sources, c_url, token
            )
        candidates = select_candidates(uris, pool_hosts, offset_hours)
        print(f"белых кандидатов ({source}): {len(candidates)}")
        # Сети, на которых уже работал хоть один узел: их адреса пробуем
        # первыми и в повторе, и в доборе на проверку трафиком. Сеть оператора
        # пускает не «всё российское», а отдельные сети.
        known = known_subnets(
            read_pool_cache()
            + [entry["parsed"]["uri"] for entry in white_alive + regular_alive]
        )
        # Когда на фильтр есть потолок времени, проверяем сначала знакомые сети,
        # а внутри них — порядок кандидатов (свежие источники первыми, лучший
        # класс первым внутри источника). Сортировка по одному SNI-классу
        # топила бы свежий CDN WS+TLS за тысячами старых Reality-адресов.
        scan = candidates
        filter_deadline = None
        if args.prefilter_budget > 0:
            filter_deadline = time.monotonic() + args.prefilter_budget
            scan = sorted(candidates, key=lambda item: retry_key(item, known)[0])
        reachable = await prefilter(
            scan,
            args.prefilter_concurrency,
            args.prefilter_timeout,
            "белые",
            deadline=filter_deadline,
            recover_max=args.prefilter_recover_max,
        )
        # Два разных исхода фильтра, в логе их не путать:
        # — время вышло на середине списка: часть адресов не проверена и
        #   правда уйдёт в следующие прогоны;
        # — список проверен целиком: «остальные» — те, кого сеть не пустила
        #   (или серверы мертвы), повтор ниже перепроверит их ещё раз.
        if filter_deadline is not None and time.monotonic() >= filter_deadline:
            print(
                f"белые: время на фильтр вышло — просмотрел {len(scan)} адресов,"
                " остальные уйдут в следующие прогоны"
            )
        elif len(reachable) < len(candidates):
            print(
                f"белые: фильтр прошёл весь список ({len(scan)}) —"
                " остальных сеть не пустила (или серверы мертвы)"
            )
        # Порядок исходного списка (свежая голова, ротация хвоста) сохраняем:
        # сортировка выше служила только выбору под потолком времени.
        if scan is not candidates:
            order = {id(item): index for index, item in enumerate(candidates)}
            reachable.sort(key=lambda item: order[id(item)])

        # Сеть только что пропустила эти адреса — значит, их /24 разрешены
        # оператором прямо сейчас. Их проверяем следующими в повторе и доборе,
        # даже если раньше они не работали: так живой адрес находится сразу,
        # а не после перебора всего списка.
        if reachable:
            fresh_known = known_subnets([item["uri"] for item in reachable])
            if fresh_known:
                known |= fresh_known
                print(
                    f"белые: сеть пропустила {len(fresh_known)} сетей /24 — "
                    "их адреса проверяю следом"
                )

        # Повтор отвергнутых малыми пачками: на мобильной сети пачка SYN
        # отказывает там, где одиночный адрес открывается (в пуле это уже
        # проверено на 185.178.208.167).
        if args.prefilter_retry > 0 and in_budget():
            found = {id(item) for item in reachable}
            missed = [item for item in candidates if id(item) not in found]
            missed.sort(key=lambda item: retry_key(item, known))
            if args.prefilter_retry_max > 0:
                missed = missed[: args.prefilter_retry_max]
            retry_deadline = None
            if args.prefilter_retry_budget > 0:
                retry_deadline = time.monotonic() + args.prefilter_retry_budget
            if missed:
                print(
                    f"белые: перепроверяю {len(missed)} отвергнутых по "
                    f"{args.prefilter_retry} соединения — одиночный адрес сеть "
                    "пускает там, где пачка отказывает",
                    flush=True,
                )
                again = await prefilter(
                    missed,
                    args.prefilter_retry,
                    args.prefilter_retry_timeout,
                    "белые: повтор",
                    deadline=retry_deadline,
                )
                if again:
                    order = {id(item): index for index, item in enumerate(candidates)}
                    reachable = sorted(
                        reachable + again, key=lambda item: order[id(item)]
                    )
                    known |= known_subnets([item["uri"] for item in again])
        reachable.sort(key=candidate_key)

        # Ступень 1 дешёвая, но на мобильной сети она ошибается: пачка SYN
        # теряется, а тот же адрес в одиночку открыт. Если после фильтра
        # кандидатов мало, отдаём ступени 2 отвергнутых — иначе бюджет
        # проверок трафиком стоит без дела (600 разрешено, 30 дошло).
        fallback_ids: set[int] = set()
        if args.traffic_fallback > 0 and in_budget():
            found = {id(item) for item in reachable}
            spare = [item for item in candidates if id(item) not in found]
            room = min(
                args.traffic_fallback,
                args.limit_white - len(white_alive) - len(reachable),
            )
            if room > 0 and spare:
                spare.sort(key=lambda item: retry_key(item, known))
                chosen = spare[:room]
                passed_count = len(reachable)
                fallback_ids = {id(item) for item in chosen}
                reachable += chosen
                print(
                    f"белые: фильтр пропустил {passed_count} — добавляю "
                    f"{len(chosen)} отвергнутых на проверку трафиком без повторов",
                    flush=True,
                )

        # Ступень 2: дорогая проверка трафиком — только по отсеянным адресам,
        # и добираем порциями до лимита, пока не кончится бюджет проверок.
        budget = args.max_checks_white
        pos = 0
        while (
            in_budget()
            and pos < len(reachable)
            and budget > 0
            and len(white_alive) < args.limit_white
        ):
            remaining = args.limit_white - len(white_alive)
            take = min(
                budget,
                len(reachable) - pos,
                max(args.min_batch, remaining * 3),
                args.check_batch,
            )
            batch = reachable[pos : pos + take]
            pos += take
            budget -= take
            checked += len(batch)
            label = f"новые · белые (до {pos}/{len(reachable)})"
            fresh: list[dict[str, Any]] = []
            passed = [item for item in batch if id(item) not in fallback_ids]
            spare_batch = [item for item in batch if id(item) in fallback_ids]
            if passed:
                fresh += await check_items(
                    checker,
                    passed,
                    label,
                    retry=args.retry_fresh,
                    variant_retry=args.tls_retry,
                )
            if spare_batch:
                # Адрес, не прошедший даже TCP, почти наверняка мёртв: полный
                # повтор и второй TLS-вариант стоят втрое дороже и находят
                # единицы. Одна попытка — за те же минуты успевает больше.
                fresh += await check_items(
                    checker, spare_batch, f"{label} · без повторов"
                )
            fresh.sort(key=order_key)
            white_alive += fresh
        white_alive = white_alive[: args.limit_white]

    # Обычные серверы — только запас: сколько их в списке, зависит от того,
    # сколько нашлось живых белых (чтобы они не занимали полсписка).
    white_target = min(len(white_alive), args.limit_white)
    # В режиме «только иностранные» белых нет, и запас не от чего считать:
    # отдаём весь лимит обычных.
    regular_cap = (
        0
        if args.skip_foreign
        else args.limit_regular
        if args.foreign_only
        else max(
            args.min_regular,
            min(args.limit_regular, round(white_target * args.regular_share)),
        )
    )
    need_regular = max(0, regular_cap - len(regular_alive))
    if args.skip_foreign:
        print(
            "обычные: пропускаю — зарубежные серверы проверяет GitHub Actions "
            "(с этой сети они напрямую не открываются)"
        )
    else:
        print(f"обычные: цель {regular_cap}, не хватает {need_regular}")

    if need_regular and in_budget():
        async with aiohttp.ClientSession(
            timeout=timeout,
            connector=site_connector(),
            proxy=control_proxy(),
            headers={"User-Agent": "Mozilla/5.0 (noyume-vpn)"},
        ) as session:
            uris, _ = await candidate_uris(
                session, "regular", REGULAR_SOURCES, c_url, token
            )
        regular_candidates = select_candidates(uris, pool_hosts, offset_hours)
        if args.foreign_only:
            regular_candidates = [
                item for item in regular_candidates if not looks_russian(item)
            ]
        reachable_regular = await prefilter(
            regular_candidates, args.prefilter_concurrency, args.prefilter_timeout, "обычные"
        )
        batch = reachable_regular[: args.max_checks_regular]
        checked += len(batch)
        fresh_regular = await check_items(
            checker, batch, "новые · обычные", retry=args.retry_fresh
        )
        fresh_regular.sort(key=order_key)
        regular_alive += fresh_regular[:need_regular]

    regular_alive = regular_alive[:regular_cap]

    # Шаг 3: доступность с российских сетей. Раннер Actions — зарубежный, поэтому
    # без этого шага «белый список» мог целиком состоять из адресов, которые
    # мобильный оператор не пропускает: проверка говорит «жив», телефон — нет.
    if not args.no_ru_probe and not args.foreign_only:
        reach = await ru_reachability(
            [e["parsed"] for e in white_alive + regular_alive],
            limit=args.ru_probe_limit,
        )
        if reach:
            seen_ru = sum(1 for value in reach.values() if value > 0)
            print(f"узлы РФ видят {seen_ru} из {len(reach)} адресов")
        white_alive = reorder_by_ru(white_alive, reach)
        regular_alive = reorder_by_ru(regular_alive, reach)

    # Страна выхода — до иконок стран: иначе decorate_flags первым впишет
    # флаг страны входа (у белых это почти всегда 🇷🇺) и запись уже не тронет.
    if not args.no_exit_geo:
        await attach_exit_country(
            checker, white_alive, concurrency=args.exit_geo_concurrency
        )

    # Иконки стран — до публикации: в Happ у каждой записи должна быть страна.
    if not args.no_flags:
        await decorate_flags([entry["parsed"] for entry in white_alive + regular_alive])

    # Порядок белых списков в подписке задан order_key: сначала класс,
    # который проходит белый список (Reality/TLS на 443 с разрешённым SNI),
    # затем меньшая задержка. Делить на «российские» и «зарубежные» по
    # подписи ссылки больше не нужно: вход у белого списка всегда российский,
    # а страна выхода уже стоит в имени («🇳🇱 NL — выход»).

    await checker.close()

    payload = {
        "white": [entry["parsed"]["uri"] for entry in white_alive[: args.limit_white]],
        "regular": [entry["parsed"]["uri"] for entry in regular_alive[: args.limit_regular]],
        "checked": checked,
        "alive": min(len(white_alive), args.limit_white) + min(len(regular_alive), args.limit_regular),
        # "phone" — прогон с телефона (см. scripts/termux_check.sh): воркер тогда
        # не даёт Actions перетереть пул зарубежными проверками.
        "origin": args.origin,
        # Время проверки, а не доставки: воркер покажет возраст и не даст
        # запоздавшему ретраю перетереть более свежий пул.
        "ts": int(time.time()),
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

    # Пул не прочитан, а нашли мало: отправка заменила бы в подписке весь
    # телефонный пул этим огрызком. Откладываем список — он дошлётся, когда
    # сайт ответит и пул получится перепроверить.
    if not pool_loaded and payload["alive"] < POOL_UNKNOWN_FLOOR:
        print(
            f"пул не прочитан, а проверку прошли всего {payload['alive']} — "
            "не перетираю прошлый список в подписке"
        )
        save_pending(payload)
        return 1

    if not site_up:
        print("сайт недоступен — отправлять некуда, сохраняю список")
        print(
            "публикация проверок не делает: можно включить VPN для Termux "
            "(или задать NOYUME_PROXY) и дослать список — bash scripts/termux_check.sh --publish"
        )
        save_pending(payload)
        return 1

    # Список проверен с этой SIM — годится и для туннеля до сайта в следующий раз.
    write_pool_cache(payload)

    if await publish(url, token, payload):
        drop_pending()
        return 0
    save_pending(payload)
    return 1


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
    # Отдельный, меньший параллелизм для пула: он короткий, а мобильная сеть
    # при десятках одновременных SYN режет живые адреса.
    parser.add_argument("--pool-prefilter-concurrency", type=int, default=8)
    # Перепроверка отвергнутых адресов пула маленькой пачкой: при блокировках
    # пачка даёт ложные отказы (адрес открыт поодиночке и закрыт в списке).
    parser.add_argument("--prefilter-retry", type=int, default=0)
    parser.add_argument("--prefilter-retry-timeout", type=float, default=4.0)
    # Потолок повтора отвергнутых: 0 — без потолка. На телефоне 80 адресов,
    # чтобы повтор не съел весь 20-минутный бюджет.
    parser.add_argument("--prefilter-retry-max", type=int, default=0)
    # Потолок времени на этот повтор, секунды: 0 — без потолка. На телефоне
    # 120 с, чтобы после него осталось время на проверку трафиком.
    parser.add_argument("--prefilter-retry-budget", type=float, default=0.0)
    # Потолок времени на сетевой фильтр кандидатов, секунды: 0 — без потолка.
    # На телефоне 2500 адресов при 12 соединениях и 8 с на адрес — это около
    # 28 минут, и на проверку трафиком уже ничего не оставалось. С потолком
    # фильтр проверяет столько, сколько влезает, и отдаёт их дальше.
    parser.add_argument("--prefilter-budget", type=float, default=0.0)
    # Сколько отвергнутых перепроверять сразу в фильтре (0 — все). На телефоне
    # 400: полный повтор удваивал время фильтра и съедал бюджет прогона.
    parser.add_argument("--prefilter-recover-max", type=int, default=0)
    # "off" — не отсеивать адреса пула по TCP: на мобильной сети такой фильтр
    # даёт ложные отказы, а пул короткий, чтобы проверять его целиком.
    parser.add_argument("--pool-prefilter", choices=["on", "off"], default="on")
    # "phone" — с телефона перепроверять только его пул: Actions-пул живёт
    # отдельно и перепроверяется самим Actions.
    parser.add_argument("--pool-scope", choices=["all", "phone"], default="all")
    # Повторные попытки для новых кандидатов (не для пула): с мобильной сети
    # первый запрос часто упирается в таймаут, а со второго проходит. По
    # умолчанию 0 — на сервере в этом нет нужды, телефон включает 1.
    parser.add_argument("--retry-fresh", type=int, default=0)
    # Повтор с другим TLS-вариантом для прошедших TCP, но упавших на
    # рукопожатии. Пусто — не повторять; телефон включает chrome-fragment.
    parser.add_argument("--tls-retry", default="")
    # Размер порции дорогих проверок: между порциями видно, не вышел ли
    # бюджет, поэтому телефон берёт 40, а не все прошедшие TCP сразу.
    parser.add_argument("--check-batch", type=int, default=120)
    # Бюджет дорогих проверок трафиком (ступень 2).
    parser.add_argument("--max-checks-white", type=int, default=400)
    # Сколько отвергнутых сетевым фильтром адресов всё равно отдать ступени 2,
    # когда прошедших мало: на мобильной сети TCP-отказ бывает ложным.
    # 0 — не добирать.
    parser.add_argument("--traffic-fallback", type=int, default=0)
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
    # --publish-pending: только дослать отложенный список, без проверок
    parser.add_argument("--publish-pending", action="store_true")
    # --check-site: быстрая диагностика — доходит ли телефон до сайта
    parser.add_argument("--check-site", action="store_true")
    # --why [N]: разобрать N белых конфигов из пула — TCP, TLS по SNI и лог sing-box
    parser.add_argument("--why", nargs="?", type=int, const=5, default=0)
    # --why-uri: то же для одного конкретного конфига (например, узла из Happ)
    parser.add_argument("--why-uri", default="")
    # --why-host host:port [--why-sni sni]: то же без конфига, по адресу
    parser.add_argument("--why-host", default="")
    parser.add_argument("--why-sni", default="")
    # --no-tunnel: не поднимать прокси через конфиг, когда сайт режется по IP
    parser.add_argument("--no-tunnel", action="store_true")
    # --site-proxy: HTTP-порт VPN-клиента для сайта и источников (не для проверки!)
    parser.add_argument("--site-proxy", default=os.getenv("NOYUME_PROXY", ""))
    # --allow-vpn: намеренно проверять через VPN, хотя это не сеть оператора
    parser.add_argument("--allow-vpn", action="store_true")
    parser.add_argument("--tunnel-tries", type=int, default=16)
    parser.add_argument("--tunnel-pool", type=int, default=120)
    parser.add_argument("--dry-run", action="store_true")
    # Проверка доступности с узлов РФ (check-host.net). --no-ru-probe отключает,
    # если сервис недоступен или не нужен.
    parser.add_argument("--no-ru-probe", action="store_true")
    # Сколько адресов проверять через check-host.net. Каждый идёт до 15 секунд,
    # поэтому в Actions (где бюджет минуты считаются) лучше меньше.
    parser.add_argument("--ru-probe-limit", type=int, default=48)
    # --foreign-only: только иностранные серверы, без белых списков (ручной режим).
    parser.add_argument("--foreign-only", action="store_true")
    # --skip-foreign: не перепроверять и не добирать обычные (зарубежные)
    # серверы. Включается в Termux: с мобильной сети они всё равно не
    # открываются, их пул собирает GitHub Actions.
    parser.add_argument("--skip-foreign", action="store_true")
    # --budget-minutes: потолок длительности прогона; 0 — без ограничения.
    parser.add_argument("--budget-minutes", type=float, default=0.0)
    # --pool-share: какую долю бюджета можно потратить на перепроверку пула.
    parser.add_argument("--pool-share", type=float, default=0.5)
    # --no-flags: не дописывать иконки стран (если geo-API недоступен).
    parser.add_argument("--no-flags", action="store_true")
    # --no-exit-geo: не выяснять, куда сервер реально выпускает трафик.
    # По умолчанию страна выхода вписывается в имя («🇳🇱 NL — выход»).
    parser.add_argument("--no-exit-geo", action="store_true")
    parser.add_argument("--exit-geo-concurrency", type=int, default=6)
    # Вариант TLS для проверки: на мобильной сети ТСПУ режет ClientHello, и
    # другой отпечаток/фрагментация могут вернуть соединение (--why-host
    # показывает, какой вариант проходит).
    parser.add_argument(
        "--tls-variant",
        default=os.getenv("SINGBOX_TLS_VARIANT", ""),
        choices=["", *TLS_VARIANTS],
    )
    # Откуда пул: пусто — GitHub Actions, "phone" — Termux на телефоне.
    parser.add_argument("--origin", default=os.getenv("ALIVE_ORIGIN", ""))
    try:
        return asyncio.run(run(parser.parse_args()))
    except KeyboardInterrupt:
        print("\nостановлено с клавиатуры: пул в подписке не тронут")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
