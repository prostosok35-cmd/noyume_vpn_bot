"""HTTP-часть: постоянная подписка и мини-приложение.

URL /sub/<token> не меняется никогда — меняется только тело ответа.
"""

from __future__ import annotations

import asyncio
import base64
import hmac
import io
import logging
from collections import Counter
from datetime import datetime
from pathlib import Path
from urllib.parse import quote, unquote

import segno
from aiohttp import web

from .config import Settings
from .db import DB
from .webapp_auth import parse_init_data

log = logging.getLogger(__name__)

WEBAPP_FILE = Path(__file__).resolve().parent.parent / "webapp" / "index.html"
ART_DIR = WEBAPP_FILE.parent / "art"
# aiohttp 3.14 собирает свой список типов без /etc/mime.types, поэтому .webp
# уходил как application/octet-stream: браузер с nosniff такую картинку не покажет.
ART_TYPES = {".webp": "image/webp", ".png": "image/png", ".jpg": "image/jpeg"}



def build_subscription(body_lines: list[str], settings: Settings) -> str:
    header = [
        f"#profile-title: {settings.profile_title}",
        f"#profile-update-interval: {max(1, settings.update_interval_min // 60)}",
    ]
    if settings.support_url:
        # Happ/Incy рисуют по этой строке кнопку поддержки (иконка Telegram для t.me).
        header.append(f"#support-url: {settings.support_url}")
    return "\n".join([*header, *body_lines]) + "\n"


def _server_name(uri: str, host: str, port: int) -> str:
    name = unquote(uri.split("#", 1)[1]) if "#" in uri else ""
    name = " ".join(name.split())
    return name[:60] or f"{host}:{port}"


def _relabel(uri: str, label: str) -> str:
    """Меняет только подпись в #фрагменте — сам конфиг остаётся прежним."""
    return uri.split("#", 1)[0] + "#" + quote(label, safe="")


def shared_servers(db: DB, settings: Settings) -> list[dict[str, object]]:
    """Единый для всех список серверов: без повторов адресов и без повторов подписей.

    Список не зависит от пользователя — все токены получают один и тот же набор.
    """
    items = db.alive_servers(settings.sub_max_servers, settings.sub_max_age_hours * 3600)
    bases = [_server_name(item["uri"], item["host"], item["port"]) for item in items]
    repeated = Counter(bases)
    used: set[str] = set()

    result: list[dict[str, object]] = []
    for item, base in zip(items, bases):
        endpoint = f"{item['host']}:{item['port']}"
        label = base if repeated[base] == 1 else f"{base} · {endpoint}"
        suffix = 2
        while label in used:
            label = f"{base} · {endpoint} ({suffix})"
            suffix += 1
        used.add(label)

        result.append(
            {
                **item,
                "name": label,
                "uri_labeled": _relabel(item["uri"], label),
            }
        )
    return result


def _init_data(request: web.Request) -> str:
    return request.headers.get("X-Telegram-Init-Data") or request.query.get("init_data", "")


def _webapp_user(request: web.Request, settings: Settings) -> dict | None:
    init_data = _init_data(request)
    if init_data:
        user = parse_init_data(init_data, settings.bot_token)
        if user:
            return user
    if settings.webapp_demo:
        return {"id": 0, "first_name": "Preview", "demo": True}
    return None


def create_app(db: DB, settings: Settings) -> web.Application:
    app = web.Application()

    async def healthz(_: web.Request) -> web.Response:
        return web.json_response({"ok": True, "stats": db.stats()})

    async def subscription(request: web.Request) -> web.Response:
        token = request.match_info["token"]
        # Личный ключ пользователя; старый общий SUB_TOKEN принимаем как запасной,
        # чтобы уже добавленные в Happ подписки не перестали работать.
        legacy = bool(settings.sub_token) and hmac.compare_digest(token, settings.sub_token)
        if not legacy and not db.token_exists(token):
            raise web.HTTPNotFound(text="unknown subscription")

        uris = [item["uri_labeled"] for item in shared_servers(db, settings)]
        if not uris:
            # Пустую подписку клиенты воспринимают как «всё сломалось» и могут
            # стереть профиль, поэтому отдаём 503 до первого успешного обхода.
            return web.Response(
                status=503,
                text="# серверы ещё проверяются, попробуйте через несколько минут\n",
                content_type="text/plain",
                headers={"Retry-After": "300"},
            )

        payload = build_subscription(uris, settings)
        if request.query.get("format") == "base64":
            payload = base64.b64encode(payload.encode()).decode()

        return web.Response(
            text=payload,
            content_type="text/plain",
            charset="utf-8",
            headers={
                "Profile-Update-Interval": str(max(1, settings.update_interval_min // 60)),
                **({"Support-Url": settings.support_url} if settings.support_url else {}),
                "Cache-Control": "no-store",
                "Access-Control-Allow-Origin": "*",
            },
        )

    async def api_subscription(request: web.Request) -> web.Response:
        user = _webapp_user(request, settings)
        if not user:
            return web.json_response({"error": "unauthorized"}, status=401)

        token = db.get_or_create_token(int(user["id"]))
        url = f"{settings.subscription_base}/sub/{token}"
        servers = shared_servers(db, settings)
        stats = db.stats()

        updated_raw = db.get_meta("last_update")
        updated_at = datetime.fromtimestamp(int(updated_raw)).isoformat() if updated_raw else ""

        payload = {
            "title": settings.profile_title,
            "subscription_url": url,
            "happ": f"happ://add/{url}",
            "incy": f"incy://add/{url}",
            "demo": bool(user.get("demo")),
            "interval_min": settings.update_interval_min,
            "stats": {
                "alive": len(servers),
                "checked": stats["total"],
                "updated_at": updated_at,
            },
            "servers": [
                {
                    "name": item["name"],
                    "scheme": item["scheme"],
                    "host": item["host"],
                    "port": int(item["port"]),
                    "latency": item["latency_ms"],
                    "best": index == 0,
                }
                for index, item in enumerate(servers)
            ],
        }
        return web.json_response(payload, headers={"Cache-Control": "no-store"})

    async def api_qr(request: web.Request) -> web.Response:
        user = _webapp_user(request, settings)
        if not user:
            return web.json_response({"error": "unauthorized"}, status=401)

        token = db.get_or_create_token(int(user["id"]))
        url = f"{settings.subscription_base}/sub/{token}"
        buffer = io.BytesIO()
        segno.make(url, error="m").save(buffer, kind="png", scale=9, border=2)
        return web.Response(
            body=buffer.getvalue(),
            content_type="image/png",
            headers={"Cache-Control": "no-store"},
        )

    async def art(request: web.Request) -> web.Response:
        path = (ART_DIR / request.match_info["name"]).resolve()
        if path.parent != ART_DIR.resolve() or not path.is_file():
            raise web.HTTPNotFound()
        # Арты маленькие (до 150 КБ), поэтому незачем держать общий поток.
        body = await asyncio.to_thread(path.read_bytes)
        return web.Response(
            body=body,
            content_type=ART_TYPES.get(path.suffix.lower(), "application/octet-stream"),
            headers={"Cache-Control": "public, max-age=86400"},
        )

    async def webapp(_: web.Request) -> web.Response:
        try:
            html = WEBAPP_FILE.read_text(encoding="utf-8")
        except OSError:
            raise web.HTTPServiceUnavailable(text="webapp not installed")
        return web.Response(
            text=html,
            content_type="text/html",
            charset="utf-8",
            headers={"Cache-Control": "no-store"},
        )

    app.router.add_get("/art/{name}", art)
    app.router.add_get("/", webapp)
    app.router.add_get("/app", webapp)
    app.router.add_get("/healthz", healthz)
    app.router.add_get("/health", healthz)
    app.router.add_get("/sub/{token}", subscription)
    app.router.add_get("/api/subscription", api_subscription)
    app.router.add_get("/api/qr", api_qr)
    return app
