"""Точка входа: HTTP-сервер подписки + фоновое обновление + Telegram-бот."""

from __future__ import annotations

import asyncio
import logging

from aiogram import Bot, Dispatcher
from aiogram.client.default import DefaultBotProperties
from aiogram.enums import ParseMode
from aiohttp import web

from app.checker import Checker
from app.config import settings
from app.db import DB
from app.handlers import router
from app.updater import Updater
from app.web import create_app

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
log = logging.getLogger("noyume")


async def main() -> None:
    settings.validate()

    db = DB(settings.db_path)
    checker = Checker(settings.singbox_bin, settings.check_concurrency, settings.check_timeout_sec)
    if not checker.available:
        log.warning("sing-box не найден (%s): проверка конфигов работать не будет", settings.singbox_bin)

    updater = Updater(db, checker, settings)

    bot = Bot(
        settings.bot_token,
        default=DefaultBotProperties(parse_mode=ParseMode.HTML, link_preview_is_disabled=True),
    )
    dispatcher = Dispatcher()
    dispatcher.include_router(router)
    dispatcher["db"] = db
    dispatcher["settings"] = settings
    dispatcher["updater"] = updater

    app = create_app(db, settings)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, settings.host, settings.port)
    await site.start()
    log.info("подписка доступна на %s/sub/<token>", settings.subscription_base)

    updater_task = asyncio.create_task(updater.run_forever())
    try:
        if settings.run_bot:
            await dispatcher.start_polling(bot, allowed_updates=dispatcher.resolve_used_update_types())
        else:
            log.info("RUN_BOT=0: работаю только как HTTP-сервис, polling отключён")
            await asyncio.Event().wait()
    finally:
        updater_task.cancel()
        await checker.close()
        await runner.cleanup()
        await bot.session.close()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except (KeyboardInterrupt, SystemExit):
        log.info("остановлено")
