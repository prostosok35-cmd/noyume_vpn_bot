"""Проверка конфигов «по-настоящему»: sing-box поднимает локальный прокси,
мы идём через него HTTP-запросом и меряем время ответа.

TCP-пинг тут не используется: он показывает живой порт, а не рабочий прокси.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import socket
import tempfile
import time
import urllib.parse
from typing import Any

import aiohttp

log = logging.getLogger(__name__)

CHECK_URLS = (
    "http://cp.cloudflare.com/generate_204",
    "http://connectivitycheck.gstatic.com/generate_204",
)

# Страна выхода — через уже поднятый туннель, обычным HTTP-запросом к geo-API.
# По ней видно, куда VPN реально выпускает: у белых списков вход российский,
# а выход бывает в Нидерландах или Германии, и имя «🇷🇺» тут вводит в заблуждение.
#
# Несколько независимых сервисов: если основной не ответил (заблокирован,
# 429, таймаут), спрашиваем запасные. Все только по HTTP: на Android sing-box
# не резолвит имена, поэтому адрес подставляется IP-литералом, а с HTTPS по IP
# не сойдётся сертификат.
EGRESS_SOURCES = (
    ("http://ip-api.com/json/?fields=countryCode,country,query", "json", "countryCode"),
    # cp.cloudflare.com уже используется для проверки конфигов, поэтому многие
    # белые списки пропускают его, даже когда ip-api закрыт. В ответе trace
    # есть строка `loc=FI` — страна, в которой Cloudflare видит выход.
    ("http://cp.cloudflare.com/cdn-cgi/trace", "trace", "loc"),
    ("http://ipwho.is/?fields=success,country,country_code", "json", "country_code"),
)


def _ipv4(host: str, port: int | None = None) -> str:
    """IPv4-адрес имени, иначе "".

    Резолвим здесь, а не в sing-box: на Android у него нет рабочего
    /etc/resolv.conf, и любой домен в его конфиге превращается в
    «lookup …: read response» — проверка получает 502 на живом узле.
    Python (Bionic) резолвит нормально. Если разрешить не вышло — отдаём
    имя как есть: на десктопе sing-box справится сам.
    """
    host = str(host or "").strip()
    if not host:
        return ""
    try:
        socket.inet_aton(host)
        return host
    except OSError:
        pass
    try:
        infos = socket.getaddrinfo(
            host, port, family=socket.AF_INET, type=socket.SOCK_STREAM
        )
    except OSError:
        return ""
    return infos[0][4][0] if infos else ""


def _with_resolved_server(outbound: dict[str, Any]) -> dict[str, Any]:
    """Адрес узла — IP-литералом: так sing-box на телефоне не ходит в DNS."""
    server = str(outbound.get("server") or "")
    ip = _ipv4(server)
    if not ip or ip == server:
        return outbound
    out = dict(outbound)
    out["server"] = ip
    return out


def _url_with_ip(url: str) -> tuple[str, str]:
    """(тот же URL, но с IP вместо имени, исходный Host)."""
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    ip = _ipv4(host, port)
    if ip and ip != host:
        return url.replace(host, ip, 1), host
    return url, ""


def _trace_fields(text: str) -> dict[str, str]:
    """Поля Cloudflare trace (`loc=FI`) в обычный словарь."""
    fields: dict[str, str] = {}
    for line in text.splitlines():
        name, sep, value = line.partition("=")
        if sep:
            fields[name.strip()] = value.strip()
    return fields


def _egress_code(data: Any, key: str) -> str:
    """Код страны из ответа geo-API; пусто, если сервис вернул ошибку."""
    if not isinstance(data, dict) or data.get("success") is False:
        return ""
    code = str(data.get(key) or "").strip().upper()
    return code if len(code) == 2 and code.isalpha() else ""


def check_targets() -> tuple[tuple[str, str], ...]:
    """Проверочные адреса с IP вместо имён: sing-box не должен резолвить их сам."""
    return tuple(_url_with_ip(url) for url in CHECK_URLS)

# Варианты TLS для сети, которая режет рукопожатие: uTLS-отпечаток браузера
# и/или фрагментация ClientHello. Пустая строка — как задано в конфиге.
TLS_VARIANTS = {
    "chrome": "uTLS chrome",
    "fragment": "фрагментация TLS",
    "chrome-fragment": "uTLS chrome + фрагментация",
}


def apply_variant(outbound: dict[str, Any], variant: str) -> dict[str, Any]:
    """Копия outbound с выбранным вариантом TLS (для DPI на мобильной сети)."""
    if not variant:
        return outbound
    tls = outbound.get("tls")
    if not isinstance(tls, dict):
        return outbound
    out = dict(outbound)
    tls_copy = dict(tls)
    if "chrome" in variant:
        utls = dict(tls_copy.get("utls") or {})
        utls.update({"enabled": True, "fingerprint": "chrome"})
        tls_copy["utls"] = utls
    if "fragment" in variant:
        tls_copy["fragment"] = True
        tls_copy.setdefault("fragment_fallback_delay", "500ms")
    out["tls"] = tls_copy
    return out


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def log_tail(path: str, limit: int = 200) -> str:
    """Последняя содержательная строка лога sing-box: она и есть причина отказа.

    Без этого проверка говорит только «таймаут», и по подписке невозможно
    понять, что случилось: оператор режет TLS, сервер умер или битый конфиг.
    """
    try:
        with open(path, "rb") as handle:
            data = handle.read()[-8000:]
    except OSError:
        return ""
    for line in reversed(data.decode("utf-8", "replace").splitlines()):
        line = line.strip()
        if line:
            return line[:limit]
    return ""


# Отпечатки uTLS, которые есть в sing-box. Клиенты и подписки пишут свои
# метки вроде «hellofirefox_120» — с ними sing-box не стартует («unknown
# fingerprint»), и рабочий узел в проверке считается мёртвым. Reality
# принимает любой ClientHello, поэтому меняем метку на ближайшую известную.
SINGBOX_FINGERPRINTS = {
    "chrome",
    "firefox",
    "safari",
    "ios",
    "android",
    "edge",
    "360",
    "qq",
    "random",
    "randomized",
}


def _fingerprint(value: Any) -> str:
    name = str(value or "").lower()
    if name in SINGBOX_FINGERPRINTS:
        return name
    for known in ("firefox", "safari", "ios", "android", "edge", "360", "qq"):
        if known in name:
            return known
    return "chrome"


def _singbox_outbound(outbound: dict[str, Any]) -> dict[str, Any]:
    tls = outbound.get("tls")
    if not isinstance(tls, dict):
        return outbound
    utls = tls.get("utls")
    if not isinstance(utls, dict) or not utls.get("fingerprint"):
        return outbound
    fixed = _fingerprint(utls["fingerprint"])
    if fixed == utls["fingerprint"]:
        return outbound
    out = dict(outbound)
    tls_copy = dict(tls)
    utls_copy = dict(utls)
    utls_copy["fingerprint"] = fixed
    tls_copy["utls"] = utls_copy
    out["tls"] = tls_copy
    return out


def build_config(
    outbound: dict[str, Any], port: int, log_level: str = "error", variant: str = ""
) -> dict[str, Any]:
    outbound = _with_resolved_server(_singbox_outbound(apply_variant(outbound, variant)))
    return {
        "log": {"level": log_level, "timestamp": True},
        "inbounds": [
            {
                "type": "mixed",
                "tag": "in",
                "listen": "127.0.0.1",
                "listen_port": port,
            }
        ],
        "outbounds": [outbound, {"type": "direct", "tag": "direct"}],
        "route": {"final": "proxy"},
    }


class Checker:
    def __init__(
        self, binary: str, concurrency: int = 10, timeout: float = 7.0, variant: str = ""
    ) -> None:
        self.binary = binary
        self.timeout = timeout
        self.variant = variant
        # IP вместо имён проверочных сайтов: иначе sing-box на телефоне
        # не сможет их резолвить и даст таймаут на живом узле.
        self.targets = check_targets()
        self._sem = asyncio.Semaphore(concurrency)
        self._session: aiohttp.ClientSession | None = None
        self.available = shutil.which(binary) is not None

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=self.timeout),
                headers={"User-Agent": "Mozilla/5.0"},
            )
        return self._session

    async def close(self) -> None:
        if self._session and not self._session.closed:
            await self._session.close()

    async def check(
        self, outbound: dict[str, Any], variant: str | None = None
    ) -> tuple[bool, int | None, str | None]:
        """Возвращает (работает, задержка в мс, текст ошибки).

        variant — переопределить TLS-вариант для одной попытки: повтор с
        uTLS/фрагментацией, когда обычное рукопожатие оборвалось.
        """
        if not self.available:
            return False, None, "sing-box не найден"

        async with self._sem:
            port = _free_port()
            tmpdir = tempfile.mkdtemp(prefix="sb-")
            config_path = os.path.join(tmpdir, "config.json")
            log_path = os.path.join(tmpdir, "singbox.log")
            with open(config_path, "w", encoding="utf-8") as handle:
                json.dump(
                    build_config(
                        outbound,
                        port,
                        variant=self.variant if variant is None else variant,
                    ),
                    handle,
                )

            # stderr пишем в файл: он остаётся читаемым после выхода процесса,
            # и по нему видно настоящую причину отказа.
            with open(log_path, "wb") as log_file:
                proc = await asyncio.create_subprocess_exec(
                    self.binary,
                    "run",
                    "-c",
                    config_path,
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=log_file,
                )
            started = time.monotonic()
            ok, latency, error = False, None, "прокси не поднялся"
            try:
                # 5 с, а не 2: при concurrency 20 процессы sing-box на общем
                # раннере стартуют заметно медленнее, и жёсткие 2 с давали
                # ложные «прокси не поднялся» — сервер вылетал из подписки живым.
                if await self._wait_port(port, proc, timeout=5.0):
                    ok, latency, error = await self._probe(port)
            finally:
                # Процесс мог завершиться сам (битый конфиг): тогда terminate() бросает
                # ProcessLookupError, и без этой защиты падал весь цикл проверки.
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
                if not ok:
                    tail = log_tail(log_path)
                    if tail:
                        error = f"{error}: {tail}"
                shutil.rmtree(tmpdir, ignore_errors=True)
                _ = started
            return ok, latency, error

    async def egress_country(self, outbound: dict[str, Any], timeout: float = 12.0) -> str:
        """Страна выхода конфига ("NL"), иначе пустая строка.

        Отдельный запуск sing-box, а не ещё один запрос внутри check(): выход
        определяется только у выживших конфигов и не удлиняет проверку мёртвых.

        Провайдеров опрашиваем по очереди в одном туннеле: если первый
        заблокирован или ответил ошибкой, второй получает свой шанс без
        повторного запуска sing-box. Таймаут — общий бюджет на все попытки.
        """
        if not self.available:
            return ""
        port = _free_port()
        tmpdir = tempfile.mkdtemp(prefix="sb-egress-")
        config_path = os.path.join(tmpdir, "config.json")
        log_path = os.path.join(tmpdir, "singbox.log")
        with open(config_path, "w", encoding="utf-8") as handle:
            json.dump(build_config(outbound, port, variant=self.variant), handle)
        with open(log_path, "wb") as log_file:
            proc = await asyncio.create_subprocess_exec(
                self.binary,
                "run",
                "-c",
                config_path,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=log_file,
            )
        code = ""
        try:
            if await self._wait_port(port, proc, timeout=5.0):
                deadline = time.monotonic() + timeout
                async with aiohttp.ClientSession(
                    timeout=aiohttp.ClientTimeout(total=timeout), trust_env=False
                ) as session:
                    for url, kind, key in EGRESS_SOURCES:
                        remaining = deadline - time.monotonic()
                        if remaining <= 1.0:
                            break
                        egress_url, egress_host = _url_with_ip(url)
                        headers = {"User-Agent": "Mozilla/5.0 (noyume-vpn)"}
                        if egress_host:
                            headers["Host"] = egress_host
                        try:
                            async with session.get(
                                egress_url,
                                proxy=f"http://127.0.0.1:{port}",
                                headers=headers,
                                allow_redirects=False,
                                timeout=aiohttp.ClientTimeout(
                                    total=min(6.0, remaining),
                                    connect=min(4.0, remaining),
                                ),
                            ) as response:
                                if response.status != 200:
                                    continue
                                if kind == "trace":
                                    data = _trace_fields(
                                        await response.text(errors="replace")
                                    )
                                else:
                                    data = await response.json(content_type=None)
                        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError):
                            continue
                        code = _egress_code(data, key)
                        if code:
                            break
        finally:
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
        return code if len(code) == 2 and code.isalpha() else ""

    async def _probe(self, port: int) -> tuple[bool, int | None, str | None]:
        """HTTP-запрос через локальный прокси и очередь резервных адресов.

        timeout — это бюджет на всю проверку, а не на каждый адрес: таймаут
        aiohttp действует на запрос, поэтому раньше мёртвый конфиг занимал
        2×timeout (а с повтором — 4×timeout) и очередь кандидатов таяла
        втрое быстрее, чем обещает --timeout.
        """
        session = await self._get_session()
        proxy = f"http://127.0.0.1:{port}"
        last_error = "нет ответа"
        deadline = time.monotonic() + self.timeout
        for url, host in self.targets:
            remaining = deadline - time.monotonic()
            if remaining <= 0.2:
                last_error = "таймаут"
                break
            try:
                attempt = time.monotonic()
                async with session.get(
                    url,
                    proxy=proxy,
                    allow_redirects=False,
                    headers={"Host": host} if host else None,
                    timeout=aiohttp.ClientTimeout(total=remaining),
                ) as response:
                    await response.read()
                    if response.status in (200, 204, 301, 302):
                        return True, int((time.monotonic() - attempt) * 1000), None
                    last_error = f"HTTP {response.status}"
            except asyncio.TimeoutError:
                last_error = "таймаут"
            except aiohttp.ClientError as exc:
                last_error = type(exc).__name__
        return False, None, last_error

    @staticmethod
    async def _wait_port(port: int, proc: asyncio.subprocess.Process, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if proc.returncode is not None:
                return False
            try:
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                writer.close()
                await writer.wait_closed()
                _ = reader
                return True
            except OSError:
                await asyncio.sleep(0.05)
        return False
