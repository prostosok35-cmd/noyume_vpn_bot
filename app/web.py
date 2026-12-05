"""HTTP-часть: постоянная ссылка подписки.

URL /sub/<token> не меняется никогда — меняется только тело ответа.
"""

from __future__ import annotations

import base64
import logging
import time
from datetime import datetime, timezone

from aiohttp import web

from .config import Settings
from .db import DB

log = logging.getLogger(__name__)


def build_subscription(body_lines: list[str], settings: Settings) -> str:
    header = [
        f"#profile-title: {settings.profile_title}",
        f"#profile-update-interval: {max(1, settings.update_interval_min // 60)}",
    ]
    return "\n".join([*header, *body_lines]) + "\n"


def create_app(db: DB, settings: Settings) -> web.Application:
    app = web.Application()

    async def healthz(_: web.Request) -> web.Response:
        return web.json_response({"ok": True, "stats": db.stats()})

    async def subscription(request: web.Request) -> web.Response:
        token = request.match_info["token"]
        if not db.token_exists(token):
            raise web.HTTPNotFound(text="unknown subscription")

        uris = db.alive_uris(settings.sub_max_servers, settings.sub_max_age_hours * 3600)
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
                "Cache-Control": "no-store",
                "Access-Control-Allow-Origin": "*",
            },
        )

    app.router.add_get("/healthz", healthz)
    app.router.add_get("/sub/{token}", subscription)
    _ = time, datetime, timezone
    return app
