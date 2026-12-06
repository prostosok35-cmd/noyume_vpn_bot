"""Проверка подписи Telegram WebApp initData.

Схема из документации Telegram:
    secret_key = HMAC_SHA256(key=bot_token, msg="WebAppData")
    hash       = HMAC_SHA256(key=secret_key, msg=data_check_string)
где data_check_string — отсортированные пары key=value через перевод строки.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from urllib.parse import parse_qsl

MAX_AGE_SEC = 24 * 3600


def parse_init_data(init_data: str, bot_token: str) -> dict | None:
    """Возвращает объект user, если подпись верна, иначе None."""
    if not init_data or not bot_token:
        return None

    try:
        pairs = parse_qsl(init_data, keep_blank_values=True)
    except ValueError:
        return None

    data = dict(pairs)
    received_hash = data.get("hash", "")
    if not received_hash:
        return None

    check_string = "\n".join(f"{key}={value}" for key, value in sorted(pairs) if key != "hash")
    secret = hmac.new(bot_token.encode(), b"WebAppData", hashlib.sha256).digest()
    computed = hmac.new(secret, check_string.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(computed, received_hash):
        return None

    try:
        auth_date = int(data.get("auth_date", "0"))
    except ValueError:
        return None
    if auth_date and time.time() - auth_date > MAX_AGE_SEC:
        return None

    try:
        user = json.loads(data.get("user") or "{}")
    except json.JSONDecodeError:
        return None
    if not user.get("id"):
        return None
    return user
