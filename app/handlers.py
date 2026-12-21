"""Команды бота. Бот выдаёт одну постоянную ссылку и QR к ней."""

from __future__ import annotations

import asyncio
import io
import logging
from datetime import datetime
from html import escape

import segno
from aiogram import Bot, F, Router
from aiogram.exceptions import TelegramAPIError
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
    # У каждого пользователя свой неизменяемый ключ: ссылка не меняется, а список
    # серверов внутри обновляется. Общий SUB_TOKEN больше не раздаём.
    return f"{settings.subscription_base}/sub/{token}"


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


def _start_text(settings: Settings, db: DB, token: str) -> str:
    url = _subscription_url(settings, token)
    intro = "Это ваша личная подписка — ссылка привязана к аккаунту и не меняется. "
    return (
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


def _start_keyboard(settings: Settings) -> InlineKeyboardMarkup:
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
    rows.append([InlineKeyboardButton(text="🔄 Статус", callback_data="status")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


# --- Обязательная подписка на канал ---------------------------------------

def _is_member(member: object) -> bool:
    status = getattr(member, "status", "")
    value = str(getattr(status, "value", status) or "").lower()
    if value in ("creator", "administrator", "member"):
        return True
    if value == "restricted":
        return bool(getattr(member, "is_member", False))
    return False


async def _check_channel(
    bot: Bot, user_id: int, settings: Settings, retries: int = 1
) -> tuple[bool, bool]:
    """Вернуть (проверка_удалась, подписан).

    После вступления Telegram может пару секунд отдавать «left», поэтому при
    ответе «не подписан» делаем повторные попытки с паузой.
    """
    last_ok = False
    for attempt in range(max(0, retries) + 1):
        if attempt:
            await asyncio.sleep(0.7)
        try:
            member = await bot.get_chat_member(settings.channel_id, user_id)
        except TelegramAPIError as exc:
            # Чаще всего бот не администратор канала или Telegram временно недоступен.
            log.warning("проверка подписки на канал не удалась: %s", exc)
            return False, False
        last_ok = True
        if _is_member(member):
            return True, True
    return last_ok, False


def _gate_text(settings: Settings, check_failed: bool = False) -> str:
    head = f"🛡 <b>{settings.profile_title}</b>\n\n"
    if check_failed:
        return (
            head
            + "Не удалось проверить подписку на канал. Нажмите «Проверить подписку» "
            "ещё раз через несколько секунд.\n\n"
            f"Если вы уже подписаны, но проверка не проходит, напишите в поддержку: {settings.support_url}"
        )
    return (
        head
        + f"🔒 Чтобы открыть доступ к подписке, подпишитесь на наш канал "
        f'<a href="{escape(settings.channel_url)}">@{settings.channel_id.lstrip("@")}</a>.\n\n'
        "После подписки нажмите кнопку <b>«Проверить подписку»</b> — бот проверит её сразу."
    )


def _gate_keyboard(settings: Settings) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text="📢 Подписаться на канал", url=settings.channel_url)],
            [InlineKeyboardButton(text="✅ Проверить подписку", callback_data="chk:sub")],
        ]
    )


async def _send_gate(message: Message, settings: Settings, check_failed: bool = False) -> None:
    await message.answer(
        _gate_text(settings, check_failed),
        reply_markup=_gate_keyboard(settings),
    )


async def _require_channel(message: Message, bot: Bot, settings: Settings) -> bool:
    ok, subscribed = await _check_channel(bot, message.from_user.id if message.from_user else 0, settings)
    if subscribed:
        return True
    await _send_gate(message, settings, check_failed=not ok)
    return False


@router.message(CommandStart())
async def start(message: Message, bot: Bot, db: DB, settings: Settings) -> None:
    if not await _require_channel(message, bot, settings):
        return
    user_id = message.from_user.id if message.from_user else 0
    token = db.get_or_create_token(user_id)
    await message.answer(_start_text(settings, db, token), reply_markup=_start_keyboard(settings))


@router.message(Command("status"))
async def status(message: Message, bot: Bot, db: DB, settings: Settings) -> None:
    if not await _require_channel(message, bot, settings):
        return
    token = db.get_or_create_token(message.from_user.id if message.from_user else 0)
    await message.answer(f"{_status_line(db)}\n\n<code>{_subscription_url(settings, token)}</code>")


@router.message(Command("qr"))
async def qr(message: Message, bot: Bot, db: DB, settings: Settings) -> None:
    if not await _require_channel(message, bot, settings):
        return
    token = db.get_or_create_token(message.from_user.id if message.from_user else 0)
    await message.answer_photo(_qr(_subscription_url(settings, token)), caption="QR на подписку")


@router.message(Command("best"))
async def best(message: Message, bot: Bot, db: DB, settings: Settings) -> None:
    if not await _require_channel(message, bot, settings):
        return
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
async def refresh(message: Message, bot: Bot, db: DB, settings: Settings, updater: Updater) -> None:
    user_id = message.from_user.id if message.from_user else 0
    if settings.admin_ids and user_id not in settings.admin_ids:
        await message.answer("Эта команда только для владельца бота.")
        return
    if not await _require_channel(message, bot, settings):
        return
    if updater.is_updating:
        await message.answer("Обновление уже идёт, подождите.")
        return
    await message.answer("Запустил внеплановую проверку. Это займёт пару минут.")
    asyncio.create_task(updater.update_once())


@router.callback_query(F.data == "chk:sub")
async def check_sub_callback(callback: CallbackQuery, bot: Bot, db: DB, settings: Settings) -> None:
    user_id = callback.from_user.id
    ok, subscribed = await _check_channel(bot, user_id, settings, retries=2)
    if not subscribed:
        await callback.answer(
            "Подписка пока не найдена. Подпишитесь на канал и нажмите «Проверить» ещё раз."
            if ok
            else "Не удалось проверить подписку. Попробуйте ещё раз через несколько секунд.",
            show_alert=True,
        )
        if not ok and callback.message:
            await callback.message.answer(
                _gate_text(settings, True),
                reply_markup=_gate_keyboard(settings),
            )
        return
    token = db.get_or_create_token(user_id)
    await callback.answer("Подписка подтверждена")
    if not callback.message:
        return
    text = _start_text(settings, db, token)
    keyboard = _start_keyboard(settings)
    try:
        await callback.message.edit_text(text, reply_markup=keyboard)
    except TelegramAPIError:
        await callback.message.answer(text, reply_markup=keyboard)


@router.callback_query(F.data == "status")
async def status_callback(callback: CallbackQuery, bot: Bot, db: DB, settings: Settings) -> None:
    ok, subscribed = await _check_channel(bot, callback.from_user.id, settings)
    if not subscribed:
        await callback.answer(
            "Сначала подпишитесь на канал и нажмите «Проверить подписку»."
            if ok
            else "Не удалось проверить подписку. Попробуйте ещё раз через несколько секунд.",
            show_alert=True,
        )
        if not ok and callback.message:
            await callback.message.answer(
                _gate_text(settings, True),
                reply_markup=_gate_keyboard(settings),
            )
        return
    token = db.get_or_create_token(callback.from_user.id)
    await callback.answer()
    if callback.message:
        await callback.message.answer(
            f"{_status_line(db)}\n\n<code>{_subscription_url(settings, token)}</code>"
        )
    _ = log
