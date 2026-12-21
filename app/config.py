"""Настройки сервиса. Всё читается из переменных окружения (см. .env.example)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


def _int_list(value: str) -> list[int]:
    return [int(part) for part in value.replace(" ", "").split(",") if part]


def _urls(value: str) -> list[str]:
    return [part.strip() for part in value.split(",") if part.strip()]


# LEGACY: Python-сервис под будущий VPS, сейчас в бою Cloudflare Worker.
# Актуальный список источников живёт в cloudflare/worker.js (WHITELIST_SOURCES)
# и scripts/check_alive.py (WHITELIST_SOURCES) — правя источники, обновите все три.
DEFAULT_SOURCES = [
    # igareck/vpn-configs-for-russia — автотест раз в 2-4 часа, 10 форматов.
    # Берём только списки под белые списки РФ.
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-checked.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-SNI-RU-all.txt",
    # независимые сборники белых списков
    "https://raw.githubusercontent.com/hussaroff/lte-universal-checked/main/whitelist.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-all.txt",
    "https://raw.githubusercontent.com/wlunlocker/vpn-configs/main/whitelist_all.txt",
    "https://raw.githubusercontent.com/wlunlocker/vpn-configs/main/white_sni_ru.txt",
    "https://raw.githubusercontent.com/wlunlocker/vpn-configs/main/whitelist_cidr1_ru.txt",
    "https://raw.githubusercontent.com/wlunlocker/vpn-configs/main/whitelist_cidr2_ru.txt",
    "https://raw.githubusercontent.com/Andrejewild/bypass-whitelist-vpn/main/sub.txt",
    "https://raw.githubusercontent.com/u23jd9/russia-whitelist-vpn/main/whitelist_raw.txt",
    # Вторая мобильная подписка igareck: в основном репозитории 404, живёт в форках.
    "https://raw.githubusercontent.com/RuslanStrogov/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile-2.txt",
    "https://raw.githubusercontent.com/SeamniZ/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile-2.txt",
    "https://raw.githubusercontent.com/artembsk/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile-2.txt",
    # Большие белые сборники: другие адреса из сетей 82.202.* и запас узлов.
    "https://raw.githubusercontent.com/ksenkovsolo/HardVPN-bypass-WhiteLists-/main/vpn-lte/WHITELIST-ALL.txt",
    "https://raw.githubusercontent.com/LimeHi/LimeVPN/main/whitelist.txt",
    "https://raw.githubusercontent.com/flaafix/AetrisVPN-white-list-lite/main/AetrisVPN.txt",
    "https://raw.githubusercontent.com/kort0881/vpn-checker-backend/main/checked/RU_Best/ru_white_all_WHITE.txt",
]


@dataclass
class Settings:
    bot_token: str = field(default_factory=lambda: os.getenv("BOT_TOKEN", ""))
    admin_ids: list[int] = field(default_factory=lambda: _int_list(os.getenv("ADMIN_IDS", "")))

    # Публичный адрес, по которому клиент скачивает подписку (https://vpn.example.com)
    public_base_url: str = field(default_factory=lambda: os.getenv("PUBLIC_BASE_URL", "").rstrip("/"))

    # Постоянный ключ подписки, если её отдаёт внешний сервис (временный Cloudflare).
    # Пусто — значит каждому пользователю свой токен из базы.
    sub_token: str = field(default_factory=lambda: os.getenv("SUB_TOKEN", "").strip())

    host: str = field(default_factory=lambda: os.getenv("HTTP_HOST", "0.0.0.0"))
    port: int = field(default_factory=lambda: int(os.getenv("HTTP_PORT", "8080")))

    db_path: str = field(default_factory=lambda: os.getenv("DB_PATH", "data/noyume.db"))
    singbox_bin: str = field(default_factory=lambda: os.getenv("SINGBOX_BIN", "sing-box"))

    profile_title: str = field(default_factory=lambda: os.getenv("PROFILE_TITLE", "Noyume VPN"))

    # Кнопка поддержки в карточке подписки Happ/Incy (ссылка на Telegram или сайт).
    support_url: str = field(
        default_factory=lambda: os.getenv("SUPPORT_URL", "https://t.me/noyume_vpn_bot").strip()
    )

    # Обязательная подписка на канал после первого входа в бота.
    # Бот должен быть администратором канала, иначе get_chat_member не работает.
    channel_id: str = field(default_factory=lambda: os.getenv("TG_CHANNEL_ID", "@noyume_vpn").strip())
    channel_url: str = field(
        default_factory=lambda: os.getenv("TG_CHANNEL_URL", "https://t.me/noyume_vpn").strip()
    )

    # Открывать мини-приложение без Telegram (только для локального превью)
    webapp_demo: bool = field(default_factory=lambda: os.getenv("WEBAPP_DEMO", "0") in ("1", "true", "yes"))

    update_interval_min: int = field(default_factory=lambda: int(os.getenv("UPDATE_INTERVAL_MIN", "60")))
    check_concurrency: int = field(default_factory=lambda: int(os.getenv("CHECK_CONCURRENCY", "10")))
    max_check_per_cycle: int = field(default_factory=lambda: int(os.getenv("MAX_CHECK_PER_CYCLE", "250")))
    check_timeout_sec: float = field(default_factory=lambda: float(os.getenv("CHECK_TIMEOUT_SEC", "7")))

    # Сколько серверов отдавать в подписке и насколько свежими они должны быть
    sub_max_servers: int = field(default_factory=lambda: int(os.getenv("SUB_MAX_SERVERS", "30")))
    sub_max_age_hours: int = field(default_factory=lambda: int(os.getenv("SUB_MAX_AGE_HOURS", "6")))

    sources: list[str] = field(
        default_factory=lambda: _urls(os.getenv("SOURCES", "")) or list(DEFAULT_SOURCES)
    )

    # 0 — запустить только HTTP-часть (подписка + мини-приложение), без polling бота
    run_bot: bool = field(default_factory=lambda: os.getenv("RUN_BOT", "1") in ("1", "true", "yes"))

    @property
    def subscription_base(self) -> str:
        if self.public_base_url:
            return self.public_base_url
        return f"http://127.0.0.1:{self.port}"

    def validate(self) -> None:
        if not self.bot_token:
            raise SystemExit("BOT_TOKEN не задан. Получите токен у @BotFather и положите его в .env")


settings = Settings()
