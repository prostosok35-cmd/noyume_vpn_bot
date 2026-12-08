"""Разбор ссылок конфигураций (vless / vmess / trojan / ss / hysteria2) в outbound sing-box.

Всё, что не удалось разобрать, просто отбрасывается: такие конфиги не попадут
в подписку и не будут проверяться.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

SUPPORTED = ("vless", "vmess", "trojan", "ss", "hysteria2", "hy2")

# Транспорт, которого нет в sing-box. Такой конфиг нельзя честно проверить,
# и нельзя делать вид, что это обычный TCP: проверка гарантированно упадёт и
# займёт место в лимите. Поэтому разбор возвращает None и конфиг отбрасывается.
UNSUPPORTED_TRANSPORT = object()

_B64_RE = re.compile(r"^[A-Za-z0-9+/_\-\s]+={0,2}$")


def _b64decode(data: str) -> str:
    data = data.strip().replace("-", "+").replace("_", "/")
    data += "=" * (-len(data) % 4)
    return base64.b64decode(data).decode("utf-8", "replace")


def _q(query: dict[str, list[str]], key: str, default: str = "") -> str:
    values = query.get(key)
    return values[0] if values else default


def _tls_from_query(query: dict[str, list[str]], host_fallback: str = "") -> dict[str, Any] | None:
    security = _q(query, "security", "").lower()
    sni = _q(query, "sni") or _q(query, "peer") or host_fallback
    fp = _q(query, "fp", "")
    insecure = _q(query, "allowInsecure", "0") in ("1", "true") or _q(query, "insecure", "0") in ("1", "true")
    alpn = [a for a in _q(query, "alpn", "").split(",") if a]

    if security not in ("tls", "reality", "xtls"):
        return None

    tls: dict[str, Any] = {"enabled": True}
    if sni:
        tls["server_name"] = sni
    if insecure:
        tls["insecure"] = True
    if alpn:
        tls["alpn"] = alpn

    if security == "reality":
        pbk = _q(query, "pbk")
        if not pbk:
            return None
        tls["utls"] = {"enabled": True, "fingerprint": fp or "chrome"}
        tls["reality"] = {"enabled": True, "public_key": pbk, "short_id": _q(query, "sid")}
    elif fp:
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    return tls


def _transport_from_query(
    query: dict[str, list[str]], host_fallback: str = ""
) -> dict[str, Any] | None | object:
    net = (_q(query, "type", "tcp") or "tcp").lower()
    path = unquote(_q(query, "path", "/")) or "/"
    host = _q(query, "host") or host_fallback

    if net in ("tcp", "none", "raw"):
        return None
    if net == "ws":
        transport: dict[str, Any] = {"type": "ws", "path": path}
        if host:
            transport["headers"] = {"Host": host}
        return transport
    if net == "grpc":
        return {"type": "grpc", "service_name": _q(query, "serviceName")}
    if net == "httpupgrade":
        transport = {"type": "httpupgrade", "path": path}
        if host:
            transport["host"] = host
        return transport
    if net == "http":
        return {"type": "http", "path": path, "host": [h for h in host.split(",") if h]}
    return UNSUPPORTED_TRANSPORT  # xhttp / kcp / quic и прочее


def _vless(parts, query: dict[str, list[str]]) -> dict[str, Any] | None:
    uuid = unquote(parts.username or "")
    if not uuid or not parts.hostname:
        return None
    outbound: dict[str, Any] = {
        "type": "vless",
        "tag": "proxy",
        "server": parts.hostname,
        "server_port": parts.port or 443,
        "uuid": uuid,
    }
    flow = _q(query, "flow")
    if flow:
        outbound["flow"] = flow
    tls = _tls_from_query(query, parts.hostname)
    if tls:
        outbound["tls"] = tls
    # WS без параметра host раньше уходил с Host = IP сервера и получал 502
    # от белого шлюза, хотя тот же адрес с Host = SNI работает. SNI — это и
    # есть домен, который просит сервер; для WS без TLS остаётся имя/IP узла.
    transport = _transport_from_query(
        query, _q(query, "sni") or _q(query, "peer") or parts.hostname
    )
    if transport is UNSUPPORTED_TRANSPORT:
        return None
    if transport:
        outbound["transport"] = transport
    return outbound


def _vmess(uri: str) -> dict[str, Any] | None:
    payload = uri[len("vmess://") :].split("#", 1)[0].strip()
    try:
        data = json.loads(_b64decode(payload))
    except Exception:
        return None

    host = str(data.get("add", "")).strip()
    port = int(data.get("port") or 0)
    uuid = str(data.get("id", "")).strip()
    if not host or not port or not uuid:
        return None

    outbound: dict[str, Any] = {
        "type": "vmess",
        "tag": "proxy",
        "server": host,
        "server_port": port,
        "uuid": uuid,
        "security": data.get("scy") or "auto",
        "alter_id": int(data.get("aid") or 0),
    }

    net = str(data.get("net") or "tcp").lower()
    tls_enabled = str(data.get("tls") or "").lower() == "tls"
    sni = str(data.get("sni") or data.get("host") or "")
    if tls_enabled:
        tls: dict[str, Any] = {"enabled": True}
        if sni:
            tls["server_name"] = sni
        outbound["tls"] = tls

    path = str(data.get("path") or "/")
    host_header = str(data.get("host") or "")
    if net == "ws":
        transport: dict[str, Any] = {"type": "ws", "path": path}
        if host_header:
            transport["headers"] = {"Host": host_header}
        outbound["transport"] = transport
    elif net == "grpc":
        outbound["transport"] = {"type": "grpc", "service_name": str(data.get("path") or "")}
    elif net == "h2":
        outbound["transport"] = {
            "type": "http",
            "path": path,
            "host": [h for h in host_header.split(",") if h],
        }
    elif net not in ("tcp", ""):
        return None
    return outbound


def _trojan(parts, query: dict[str, list[str]]) -> dict[str, Any] | None:
    password = unquote(parts.username or "")
    if not password or not parts.hostname:
        return None
    sni = _q(query, "sni") or _q(query, "peer") or parts.hostname
    tls: dict[str, Any] = {"enabled": True, "server_name": sni}
    if _q(query, "allowInsecure", "0") in ("1", "true"):
        tls["insecure"] = True
    outbound: dict[str, Any] = {
        "type": "trojan",
        "tag": "proxy",
        "server": parts.hostname,
        "server_port": parts.port or 443,
        "password": password,
        "tls": tls,
    }
    transport = _transport_from_query(query)
    if transport is UNSUPPORTED_TRANSPORT:
        return None
    if transport:
        outbound["transport"] = transport
    return outbound


def _shadowsocks(uri: str) -> dict[str, Any] | None:
    body = uri[len("ss://") :].split("#", 1)[0]
    body = body.split("?", 1)[0]
    if "@" not in body:
        try:
            body = _b64decode(body)
        except Exception:
            return None
    if "@" not in body:
        return None

    credentials, endpoint = body.rsplit("@", 1)
    if ":" in credentials and not _looks_base64(credentials):
        method, password = credentials.split(":", 1)
    else:
        try:
            method, password = _b64decode(credentials).split(":", 1)
        except Exception:
            return None

    if endpoint.startswith("["):
        host, _, rest = endpoint.partition("]")
        host = host[1:]
        port = rest.lstrip(":")
    else:
        host, _, port = endpoint.rpartition(":")
    if not host or not port.isdigit():
        return None
    return {
        "type": "shadowsocks",
        "tag": "proxy",
        "server": host,
        "server_port": int(port),
        "method": method.strip(),
        "password": password,
    }


def _looks_base64(value: str) -> bool:
    return len(value) > 20 and " " not in value and bool(_B64_RE.match(value))


def _hysteria2(parts, query: dict[str, list[str]]) -> dict[str, Any] | None:
    if not parts.hostname:
        return None
    password = unquote(parts.username or "") or _q(query, "auth")
    if not password:
        return None
    outbound: dict[str, Any] = {
        "type": "hysteria2",
        "tag": "proxy",
        "server": parts.hostname,
        "server_port": parts.port or 443,
        "password": password,
    }
    tls: dict[str, Any] = {"enabled": True, "server_name": _q(query, "sni") or parts.hostname}
    if _q(query, "insecure", "0") in ("1", "true"):
        tls["insecure"] = True
    outbound["tls"] = tls
    obfs = _q(query, "obfs")
    if obfs == "salamander" and _q(query, "obfs-password"):
        outbound["obfs"] = {"type": "salamander", "password": _q(query, "obfs-password")}
    return outbound


def _uri_credential(parts, fallback: str = "") -> str:
    return unquote(parts.username or "") or fallback


def parse_uri(uri: str) -> dict[str, Any] | None:
    """Возвращает {"key", "uri", "outbound", "host", "port", "scheme"} или None."""
    uri = uri.strip()
    if "://" not in uri:
        return None
    raw_scheme = uri.split("://", 1)[0].lower()
    if raw_scheme not in SUPPORTED:
        return None
    scheme = "hysteria2" if raw_scheme == "hy2" else raw_scheme

    try:
        if scheme == "vmess":
            outbound = _vmess(uri)
            parts = urlsplit(uri)
            credential = ""
        elif scheme == "ss":
            outbound = _shadowsocks(uri)
            parts = urlsplit(uri)
            credential = outbound["password"] if outbound else ""
        else:
            parts = urlsplit(uri)
            query = parse_qs(parts.query, keep_blank_values=True)
            credential = _uri_credential(parts)
            if scheme == "vless":
                outbound = _vless(parts, query)
            elif scheme == "trojan":
                outbound = _trojan(parts, query)
            else:
                outbound = _hysteria2(parts, query)
    except Exception:
        return None

    if not outbound:
        return None

    host = outbound["server"]
    port = int(outbound["server_port"])
    if not host or not (0 < port < 65536):
        return None

    key = f"{scheme}|{host}|{port}|{credential}"
    return {
        "key": key,
        "uri": uri,
        "outbound": outbound,
        "host": host,
        "port": port,
        "scheme": scheme,
    }


def iter_config_uris(body: str) -> list[str]:
    """Достаёт ссылки из тела файла. Понимает plain-списки и base64-подписки."""
    body = body.strip()
    if not body:
        return []

    if "://" not in body[:2000] and _looks_base64(body.replace("\n", "")[:400]):
        try:
            body = _b64decode(body)
        except Exception:
            return []

    return [
        line.strip()
        for line in body.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
