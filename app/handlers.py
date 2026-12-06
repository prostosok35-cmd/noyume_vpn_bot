"""Команды бота. Бот выдаёт одну постоянную ссылку и QR к ней."""

from __future__ import annotations

import asyncio
import io
import logging
from datetime import datetime
from html import escape

import segno
from aiogram import F, Router
from aiogram.filters import Command, CommandStart
from aiogram.types import (
    BufferedInputFile,
    CallbackQuery,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Message,
    WebAppInfo,
)

from .config import Settings
from .db import DB
from .updater import Updater
from .web import shared_servers

log = logging.getLogger(__name__)
router = Router()


def _subscription_url(settings: Settings, token: str) -> str:
    # sub_token задан, когда подписку отдаёт внешний сервис (временный Cloudflare):
    # тогда ключ общий для всех и не зависит от пользователя.
    return f"{settings.subscription_base}/sub/{settings.sub_token or token}"


def _status_line(db: DB) -> str:
    stats = db.stats()
    raw = db.get_meta("last_update")
    if raw:
        updated = datetime.fromtimestamp(int(raw)).strftime("%d.%m.%Y %H:%M")
    else:
        updated = "ещё не было"
    return f"Серверов в подписке: <b>{stats['alive']}</b> (проверено {stats['total']})\nОбновлено: {updated}"


def _qr(token_value: str) -> BufferedInputFile:
    buffer = io.BytesIO()
    segno.make(token_value, error="m").save(buffer, kind="png", scale=8, border=2)
    buffer.seek(0)
    return BufferedInputFile(buffer.getvalue(), filename="subscription.png")


@router.message(CommandStart())
async def start(message: Message, db: DB, settings: Settings) -> None:
    user_id = message.from_user.id if message.from_user else 0
    token = db.get_or_create_token(user_id)
    url = _subscription_url(settings, token)

    intro = (
        "Это единая подписка — ключ одинаковый для всех. "
        if settings.sub_token
        else "Это ваша персональная подписка. "
    )

    text = (
        f"🛡 <b>{settings.profile_title}</b>\n\n"
        f"{intro}Ссылка <b>не меняется</b>: серверы внутри "
        f"обновляются автоматически каждые {settings.update_interval_min} мин.\n\n"
        f"<code>{url}</code>\n\n"
        "<b>Как подключиться</b>\n"
        "1. Скопируйте ссылку выше.\n"
        "2. Happ или Incy → «Добавить подписку» → вставьте ссылку.\n"
        "3. В настройках подписки включите автообновление.\n\n"
        "<b>Добавить в один тап</b>\n"
        f"Happ: <code>happ://add/{url}</code>\n"
        f"Incy: <code>incy://add/{url}</code>\n\n"
        f"{_status_line(db)}"
    )

    rows = []
    if settings.subscription_base.startswith("https://"):
        rows.append(
            [
                InlineKeyboardButton(
                    text="📱 Открыть приложение",
                    web_app=WebAppInfo(url=f"{settings.subscription_base}/app"),
                )
            ]
        )
    rows.append([InlineKeyboardButton(text="🌐 Открыть ссылку подписки", url=url)])
    rows.append([InlineKeyboardButton(text="🔄 Статус", callback_data="status")])
    keyboard = InlineKeyboardMarkup(inline_keyboard=rows)
    await message.answer(text, reply_markup=keyboard)
    await message.answer_photo(_qr(url), caption="QR на подписку — сканируйте из приложения")


@router.message(Command("status"))
async def status(message: Message, db: DB, settings: Settings) -> None:
    token = db.get_or_create_token(message.from_user.id if message.from_user else 0)
    await message.answer(f"{_status_line(db)}\n\n<code>{_subscription_url(settings, token)}</code>")


@router.message(Command("qr"))
async def qr(message: Message, db: DB, settings: Settings) -> None:
    token = db.get_or_create_token(message.from_user.id if message.from_user else 0)
    await message.answer_photo(_qr(_subscription_url(settings, token)), caption="QR на подписку")


@router.message(Command("best"))
async def best(message: Message, db: DB, settings: Settings) -> None:
    servers = shared_servers(db, settings)
    if not servers:
        await message.answer("Проверенных серверов пока нет — идёт первый обход.")
        return

    top = servers[0]
    latency = f"{top['latency_ms']} мс" if top["latency_ms"] is not None else "только что"
    await message.answer(
        "⚡ <b>Лучший сервер сейчас</b>\n"
        f"{escape(str(top['name']))}\n"
        f"{str(top['scheme']).upper()} · {top['host']}:{top['port']} · {latency}\n\n"
        f"<code>{escape(str(top['uri']))}</code>\n\n"
        "Это отдельный сервер. В подписке он всегда идёт первым — Happ и Incy в режиме "
        "«АВТО» сами выбирают его по наименьшей задержке."
    )


@router.message(Command("refresh"))
async def refresh(message: Message, db: DB, settings: Settings, updater: Updater) -> None:
    user_id = message.from_user.id if message.from_user else 0
    if settings.admin_ids and user_id not in settings.admin_ids:
        await message.answer("Эта команда только для владельца бота.")
        return
    if updater.is_updating:
        await message.answer("Обновление уже идёт, подождите.")
        return
    await message.answer("Запустил внеплановую проверку. Это займёт пару минут.")
    asyncio.create_task(updater.update_once())


@router.callback_query(F.data == "status")
async def status_callback(callback: CallbackQuery, db: DB, settings: Settings) -> None:
    token = db.get_or_create_token(callback.from_user.id)
    await callback.answer()
    if callback.message:
        await callback.message.answer(
            f"{_status_line(db)}\n\n<code>{_subscription_url(settings, token)}</code>"
        )
    _ = log
