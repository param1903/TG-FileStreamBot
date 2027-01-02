# This file is a part of TG-FileStreamBot
# Enhanced: Works in authorized Channels and Groups owned/administered by configured owners

import os
import html
import logging
import time
import hmac
import hashlib
from urllib.parse import quote_plus
import pyrogram.utils

# 64-bit Telegram channel ID compatibility fix
pyrogram.utils.MIN_CHANNEL_ID = -1009999999999

from pyrogram import filters, Client, errors
from pyrogram.types import Message, InlineKeyboardMarkup, InlineKeyboardButton, ChatMemberUpdated, CallbackQuery
from pyrogram.enums import ParseMode

from WebStreamer.vars import Var
from WebStreamer.bot import StreamBot, logger
from WebStreamer.utils import get_name
import aiohttp
from WebStreamer.utils.link_store import (
    issue_token, revoke_link, revoke_all_links, trust_ip, get_last_ip,
    decrement_download, set_expiry, get_token_state, get_stats, set_file_name,
    add_authorized_user, remove_authorized_user, is_authorized_user_db, list_authorized_users,
)


def _is_owner_user(user) -> bool:
    return bool(user and user.id in OWNER_IDS)


def _is_allowed_user(user) -> bool:
    if not user:
        return False
    if user.id in OWNER_IDS:
        return True
    if is_authorized_user_db(user.id):
        return True
    uname = str(user.username) if getattr(user, "username", None) else ""
    return bool(Var.ALLOWED_USERS and (str(user.id) in Var.ALLOWED_USERS or (uname and uname in Var.ALLOWED_USERS)))


def _user_label(user) -> str:
    if not user:
        return ""
    name = f"{getattr(user, 'first_name', '') or ''} {getattr(user, 'last_name', '') or ''}".strip()
    uname = getattr(user, "username", None)
    if uname:
        return f"{name} (@{uname})".strip()
    return name


def _is_command_chat_allowed(chat) -> bool:
    if not chat:
        return False
    ctype = getattr(getattr(chat, "type", None), "name", "")
    return ctype == "PRIVATE" or chat.id in authorized_chats or chat.id == Var.BIN_CHANNEL


async def _send_owner_private_or_reply(bot: Client, m: Message, text: str) -> None:
    """For sensitive owner output: send directly in DM; in groups, DM the owner to avoid leaking IDs/lists."""
    ctype = getattr(getattr(m.chat, "type", None), "name", "")
    if ctype == "PRIVATE":
        await m.reply_text(text, parse_mode=ParseMode.HTML, quote=True)
        return
    try:
        await bot.send_message(m.from_user.id, text, parse_mode=ParseMode.HTML)
        await m.reply_text("🔒 Sent to your DM.", quote=True)
    except Exception:
        await m.reply_text(
            "⚠️ Start a DM with me first so I can send private details safely.",
            quote=True,
        )


def _build_link_markup(msg_id: int, stream_link: str = "", revoked: bool = False, stream_label: str = "🎬 Stream", has_expiry: bool = False) -> InlineKeyboardMarkup:
    if revoked:
        return InlineKeyboardMarkup(
            [[InlineKeyboardButton("🔄 Regenerate Link", callback_data=f"regen:{msg_id}")]]
        )
    watch_link = stream_link
    if "/watch/" not in stream_link and Var.URL and stream_link.startswith(Var.URL):
        watch_link = f"{Var.URL}watch/{stream_link[len(Var.URL):]}"
    download_link = f"{stream_link}{'&' if '?' in stream_link else '?'}dl=1"
    exp_btn = (
        InlineKeyboardButton("♾ Remove Expiry", callback_data=f"expire:{msg_id}:0")
        if has_expiry
        else InlineKeyboardButton("⏳ Expire 24h", callback_data=f"expire:{msg_id}:24")
    )
    return InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton(stream_label, url=watch_link),
                InlineKeyboardButton("🚀 Download", url=download_link),
            ],
            [
                InlineKeyboardButton("🚫 Revoke Link", callback_data=f"revoke:{msg_id}"),
                InlineKeyboardButton("🔄 Regenerate", callback_data=f"regen:{msg_id}"),
            ],
            [exp_btn],
        ]
    )


async def _apply_copy_text_button(chat_id: int, message_id: int, msg_id: int, stream_link: str, stream_label: str = "🎬 Stream", has_expiry: bool = False):
    """Updates reply markup via Bot API to include native copy_text button (Bot API 7.11+)."""
    watch_link = stream_link
    if "/watch/" not in stream_link and Var.URL and stream_link.startswith(Var.URL):
        watch_link = f"{Var.URL}watch/{stream_link[len(Var.URL):]}"
    download_link = f"{stream_link}{'&' if '?' in stream_link else '?'}dl=1"
    exp_btn = (
        {"text": "♾ Remove Expiry", "callback_data": f"expire:{msg_id}:0"}
        if has_expiry
        else {"text": "⏳ Expire 24h", "callback_data": f"expire:{msg_id}:24"}
    )
    payload = {
        "chat_id": chat_id,
        "message_id": message_id,
        "reply_markup": {
            "inline_keyboard": [
                [
                    {"text": stream_label, "url": watch_link},
                    {"text": "🚀 Download", "url": download_link},
                ],
                [
                    {"text": "📋 Copy Link", "copy_text": {"text": stream_link}},
                    exp_btn,
                ],
                [
                    {"text": "🚫 Revoke Link", "callback_data": f"revoke:{msg_id}"},
                    {"text": "🔄 Regenerate", "callback_data": f"regen:{msg_id}"},
                ],
            ]
        },
    }
    try:
        url = f"https://api.telegram.org/bot{Var.BOT_TOKEN}/editMessageReplyMarkup"
        async with aiohttp.ClientSession() as session:
            async with session.post(url, json=payload, timeout=aiohttp.ClientTimeout(total=8)) as resp:
                if resp.status != 200:
                    body = await resp.text()
                    logger.debug(f"copy_text markup update skipped ({resp.status}): {body[:120]}")
    except Exception as exc:
        logger.debug(f"copy_text markup update error: {exc}")

OWNER_IDS = Var.OWNER_IDS
AUTH_CHATS_FILE = os.environ.get("AUTH_CHATS_FILE", "authorized_chats.txt")

# In-memory set of verified chat IDs
authorized_chats = set()

# Pre-populate with configured BIN_CHANNEL
if Var.BIN_CHANNEL:
    try:
        authorized_chats.add(int(Var.BIN_CHANNEL))
    except Exception:
        pass

# Load previously verified chats from disk
def load_authorized_chats():
    if os.path.exists(AUTH_CHATS_FILE):
        try:
            with open(AUTH_CHATS_FILE, "r") as f:
                for line in f:
                    cid = line.strip()
                    if cid and not cid.startswith("#"):
                        authorized_chats.add(int(cid))
            logger.info(f"Loaded {len(authorized_chats)} authorized chats from {AUTH_CHATS_FILE}")
        except Exception as e:
            logger.warning(f"Could not load {AUTH_CHATS_FILE}: {e}")

load_authorized_chats()

def save_authorized_chat(chat_id: int):
    authorized_chats.add(chat_id)
    try:
        existing = set()
        if os.path.exists(AUTH_CHATS_FILE):
            with open(AUTH_CHATS_FILE, "r") as f:
                existing = {line.strip() for line in f if line.strip()}
        if str(chat_id) not in existing:
            with open(AUTH_CHATS_FILE, "a") as f:
                f.write(f"{chat_id}\n")
            logger.info(f"Saved chat {chat_id} to {AUTH_CHATS_FILE}")
    except Exception as e:
        logger.warning(f"Could not save authorized chat {chat_id}: {e}")

def remove_authorized_chat(chat_id: int):
    authorized_chats.discard(chat_id)
    try:
        if os.path.exists(AUTH_CHATS_FILE):
            with open(AUTH_CHATS_FILE, "r") as f:
                lines = [line for line in f if line.strip() != str(chat_id)]
            with open(AUTH_CHATS_FILE, "w") as f:
                f.writelines(lines)
    except Exception as e:
        logger.warning(f"Could not remove authorized chat {chat_id}: {e}")


async def is_owner_chat(bot: Client, chat_id: int) -> bool:
    """Verifies if the chat is authorized or if an authorized owner is an admin/creator."""
    if chat_id in authorized_chats or chat_id == Var.BIN_CHANNEL:
        return True

    try:
        async for admin in bot.get_chat_administrators(chat_id):
            if admin.user and admin.user.id in OWNER_IDS:
                save_authorized_chat(chat_id)
                logger.info(f"Chat {chat_id} verified: Admin {admin.user.id} ({admin.user.first_name}) is an authorized owner")
                return True
    except errors.ChatAdminRequired:
        for oid in OWNER_IDS:
            try:
                m = await bot.get_chat_member(chat_id, oid)
                if m:
                    save_authorized_chat(chat_id)
                    logger.info(f"Chat {chat_id} verified: Owner {oid} is in chat")
                    return True
            except Exception:
                pass
    except Exception as e:
        logger.warning(f"Error checking administrators in {chat_id}: {e}")

    return False


# ========================================================
# 1. BOT MEMBERSHIP EVENT (AUTO-DETECT OWNER INVITE)
# ========================================================
@StreamBot.on_chat_member_updated()
async def chat_member_updated_handler(bot: Client, update: ChatMemberUpdated):
    if update.new_chat_member and update.new_chat_member.user.is_self:
        status_name = getattr(getattr(update.new_chat_member, "status", None), "name", "")
        if status_name in ("LEFT", "BANNED"):
            return
        chat = update.chat
        added_by = update.from_user.id if update.from_user else 0
        logger.info(f"Bot membership updated in {chat.type}: {chat.title} ({chat.id}) by user {added_by}")

        # Strict Rule: Must be added directly by an authorized owner (OWNER_IDS)
        # In broadcast channels where from_user may be None, verify owner is admin
        is_added_by_owner = added_by in OWNER_IDS
        is_channel_owned = (chat.type.name == "CHANNEL" and added_by == 0 and await is_owner_chat(bot, chat.id))

        if is_added_by_owner or is_channel_owned:
            save_authorized_chat(chat.id)
            logger.info(f"✅ Chat {chat.title} ({chat.id}) authorized by owner!")
            try:
                await bot.send_message(
                    chat.id,
                    "✅ <b>FileStream Bot Activated!</b>\nAdded by Owner. All files posted here will automatically receive direct streaming links.",
                    parse_mode=ParseMode.HTML
                )
            except Exception:
                pass
        else:
            logger.warning(f"⛔ Bot was added by unauthorized user {added_by} to {chat.title} ({chat.id}). Leaving...")
            left_ok = False
            try:
                await bot.send_message(
                    chat.id,
                    "⛔ <b>Unauthorized:</b> This bot is private and only operates in chats where its owner is an administrator.",
                    parse_mode=ParseMode.HTML
                )
                await bot.leave_chat(chat.id)
                left_ok = True
            except Exception as e:
                logger.error(f"Error leaving unauthorized chat {chat.id}: {e}")
            # Notify owners in DM
            actor = update.from_user
            actor_name = html.escape(
                f"{actor.first_name or ''} {actor.last_name or ''}".strip() if actor else "Unknown"
            )
            actor_handle = f" (@{html.escape(actor.username)})" if (actor and actor.username) else ""
            actor_role = "authorized user" if (actor and _is_allowed_user(actor)) else "stranger"
            safe_title = html.escape(chat.title or "Unnamed Chat")
            safe_type = html.escape(chat.type.name if getattr(chat, "type", None) else "UNKNOWN")
            status_line = "Left chat automatically ✅" if left_ok else "Failed to leave automatically ⚠️"
            alert_text = (
                "🚨 <b>Unauthorized Group/Channel Invite</b>\n\n"
                f"• <b>Chat:</b> {safe_title} (<code>{chat.id}</code>)\n"
                f"• <b>Type:</b> {safe_type}\n"
                f"• <b>Added by:</b> {actor_name}{actor_handle} (<code>{added_by}</code> — <i>{actor_role}</i>)\n"
                f"• <b>Action:</b> {status_line}"
            )
            for oid in OWNER_IDS:
                try:
                    await bot.send_message(oid, alert_text, parse_mode=ParseMode.HTML)
                except Exception as notify_err:
                    logger.warning(f"Could not send unauthorized-invite alert to owner {oid}: {notify_err}")


# ========================================================
# 2. OWNER /auth & /unauth (MLTB-STYLE: USERS & CHATS)
# ========================================================
@StreamBot.on_message(filters.command(["auth", "authorize"]))
async def manual_auth_handler(bot: Client, m: Message):
    if not _is_owner_user(m.from_user):
        return
    owner_id = m.from_user.id
    parts = (m.text or "").split()
    ctype = getattr(getattr(m.chat, "type", None), "name", "")

    # Reply to a message -> authorize that user
    if len(parts) == 1 and m.reply_to_message and m.reply_to_message.from_user:
        target = m.reply_to_message.from_user
        if target.is_bot:
            return await m.reply_text("⚠️ Cannot authorize a bot account.", quote=True)
        if target.id in OWNER_IDS:
            return await m.reply_text(f"ℹ️ <code>{target.id}</code> is already an Owner.", parse_mode=ParseMode.HTML, quote=True)
        label = _user_label(target)
        add_authorized_user(target.id, added_by=owner_id, label=label)
        safe_label = html.escape(label or str(target.id))
        return await m.reply_text(
            f"✅ <b>User Authorized:</b> {safe_label} (<code>{target.id}</code>)\n"
            "<i>They can now generate links in DM and use /trust.</i>",
            parse_mode=ParseMode.HTML,
            quote=True,
        )

    # Explicit numeric ID arg -> negative = chat ID, positive = user ID
    if len(parts) >= 2:
        raw_id = parts[1].strip()
        try:
            target_id = int(raw_id)
        except ValueError:
            return await m.reply_text(
                "Usage:\n"
                "• <code>/auth</code> in a group — authorize that group\n"
                "• Reply <code>/auth</code> — authorize that user\n"
                "• <code>/auth &lt;user_id&gt;</code> — authorize a user\n"
                "• <code>/auth &lt;-100...chat_id&gt;</code> — authorize a chat",
                parse_mode=ParseMode.HTML,
                quote=True,
            )
        if target_id < 0:
            save_authorized_chat(target_id)
            return await m.reply_text(
                f"✅ <b>Chat Authorized:</b> <code>{target_id}</code>",
                parse_mode=ParseMode.HTML,
                quote=True,
            )
        if target_id in OWNER_IDS:
            return await m.reply_text(f"ℹ️ <code>{target_id}</code> is already an Owner.", parse_mode=ParseMode.HTML, quote=True)
        label = ""
        try:
            u = await bot.get_users(target_id)
            label = _user_label(u)
        except Exception:
            pass
        add_authorized_user(target_id, added_by=owner_id, label=label)
        safe_label = html.escape(label or str(target_id))
        return await m.reply_text(
            f"✅ <b>User Authorized:</b> {safe_label} (<code>{target_id}</code>)",
            parse_mode=ParseMode.HTML,
            quote=True,
        )

    # No args inside a group/channel -> authorize current chat
    if ctype in ("GROUP", "SUPERGROUP", "CHANNEL"):
        save_authorized_chat(m.chat.id)
        await m.reply_text(
            f"✅ <b>Chat Authorized!</b>\n<code>{html.escape(m.chat.title or str(m.chat.id))}</code> (<code>{m.chat.id}</code>) is now authorized to generate file links.",
            parse_mode=ParseMode.HTML,
            quote=True,
        )
        logger.info(f"Owner {owner_id} manually authorized chat: {m.chat.title} ({m.chat.id})")
        return

    return await m.reply_text(
        "Usage:\n"
        "• <code>/auth</code> in a group — authorize that group\n"
        "• Reply <code>/auth</code> — authorize that user\n"
        "• <code>/auth &lt;user_id&gt;</code> — authorize a user\n"
        "• <code>/auth &lt;-100...chat_id&gt;</code> — authorize a chat",
        parse_mode=ParseMode.HTML,
        quote=True,
    )


@StreamBot.on_message(filters.command(["unauth", "deauthorize", "unauthorize"]))
async def manual_unauth_handler(bot: Client, m: Message):
    if not _is_owner_user(m.from_user):
        return
    parts = (m.text or "").split()
    ctype = getattr(getattr(m.chat, "type", None), "name", "")

    # Reply to a message -> unauthorize that user
    if len(parts) == 1 and m.reply_to_message and m.reply_to_message.from_user:
        target = m.reply_to_message.from_user
        if target.id in OWNER_IDS:
            return await m.reply_text("⛔ Cannot remove an Owner (defined in .env OWNER_IDS).", quote=True)
        removed = remove_authorized_user(target.id)
        msg = (
            f"🚫 <b>User Unauthorized:</b> <code>{target.id}</code>"
            if removed
            else f"ℹ️ <code>{target.id}</code> was not in dynamic authorized users (check .env ALLOWED_USERS if static)."
        )
        return await m.reply_text(msg, parse_mode=ParseMode.HTML, quote=True)

    # Explicit numeric ID arg -> negative = chat ID, positive = user ID
    if len(parts) >= 2:
        raw_id = parts[1].strip()
        try:
            target_id = int(raw_id)
        except ValueError:
            return await m.reply_text(
                "Usage: <code>/unauth &lt;user_id|-100chat_id&gt;</code> or reply to a user.",
                parse_mode=ParseMode.HTML,
                quote=True,
            )
        if target_id < 0:
            remove_authorized_chat(target_id)
            return await m.reply_text(
                f"❌ <b>Chat Deauthorized:</b> <code>{target_id}</code>",
                parse_mode=ParseMode.HTML,
                quote=True,
            )
        if target_id in OWNER_IDS:
            return await m.reply_text("⛔ Cannot remove an Owner (defined in .env OWNER_IDS).", quote=True)
        removed = remove_authorized_user(target_id)
        msg = (
            f"🚫 <b>User Unauthorized:</b> <code>{target_id}</code>"
            if removed
            else f"ℹ️ <code>{target_id}</code> was not in dynamic authorized users (check .env ALLOWED_USERS if static)."
        )
        return await m.reply_text(msg, parse_mode=ParseMode.HTML, quote=True)

    # No args inside a group/channel -> deauthorize & leave current chat
    if ctype in ("GROUP", "SUPERGROUP", "CHANNEL"):
        remove_authorized_chat(m.chat.id)
        await m.reply_text(
            "❌ <b>Chat Deauthorized!</b>\nLeaving chat...",
            parse_mode=ParseMode.HTML,
            quote=True,
        )
        try:
            await bot.leave_chat(m.chat.id)
        except Exception:
            pass
        return

    return await m.reply_text(
        "Usage: <code>/unauth &lt;user_id|-100chat_id&gt;</code> (or run <code>/unauth</code> inside a group to leave it).",
        parse_mode=ParseMode.HTML,
        quote=True,
    )


# ========================================================
# 3. CHANNELS & GROUPS MEDIA HANDLER
# ========================================================
@StreamBot.on_message(
    (filters.channel | filters.group)
    & (
        filters.document
        | filters.video
        | filters.audio
        | filters.animation
        | filters.voice
        | filters.video_note
        | filters.photo
    ),
    group=1,
)
async def channel_or_group_receive_handler(bot: Client, m: Message):
    chat_title = m.chat.title or "Unknown Chat"
    sender_id = m.from_user.id if m.from_user else 0

    # Auto-authorize if message was posted directly by an owner
    if sender_id in OWNER_IDS:
        save_authorized_chat(m.chat.id)

    # Check if chat is authorized or owned by an authorized owner
    if not (m.chat.id in authorized_chats or m.chat.id == Var.BIN_CHANNEL):
        if not await is_owner_chat(bot, m.chat.id):
            logger.warning(f"Unauthorized media in {chat_title} ({m.chat.id}). Ignoring...")
            return

    try:
        # If media was posted directly in the storage BIN_CHANNEL, reuse it directly
        if m.chat.id == Var.BIN_CHANNEL:
            log_msg = m
        else:
            log_msg = await m.forward(chat_id=Var.BIN_CHANNEL)

        file_hash = issue_token(log_msg.id, Var.HASH_LENGTH, file_name=get_name(m))
        file_name = quote_plus(get_name(m))
        stream_link = f"{Var.URL}{log_msg.id}/{file_name}?hash={file_hash}"

        buttons = _build_link_markup(log_msg.id, stream_link, revoked=False, stream_label="🎬 Stream Online")

        # In Channels: Try editing message reply markup first
        if m.chat.type.name == "CHANNEL":
            try:
                await bot.edit_message_reply_markup(
                    chat_id=m.chat.id,
                    message_id=m.id,
                    reply_markup=buttons
                )
                logger.info(f"Attached inline buttons to channel message {m.id} in {chat_title}")
                await _apply_copy_text_button(m.chat.id, m.id, log_msg.id, stream_link, stream_label="🎬 Stream Online")
                return
            except errors.MessageNotModified:
                return
            except Exception as edit_err:
                logger.warning(f"Could not edit channel message: {edit_err}. Replying instead...")

        # In Groups: Reply directly to the message
        sent = await m.reply_text(
            text=f"🔗 <b>Direct Link:</b> <code>{stream_link}</code>",
            quote=True,
            parse_mode=ParseMode.HTML,
            reply_markup=buttons
        )
        await _apply_copy_text_button(m.chat.id, sent.id, log_msg.id, stream_link, stream_label="🎬 Stream Online")
        logger.info(f"Replied with link to message {m.id} in {chat_title}")

    except Exception as e:
        logger.error(f"Error processing media in {chat_title} ({m.chat.id}): {e}", exc_info=True)


# ========================================================
# 4. PERSONAL DM HANDLER (STRICT ANTI-ABUSE)
# ========================================================
@StreamBot.on_message(
    filters.private
    & (
        filters.document
        | filters.video
        | filters.audio
        | filters.animation
        | filters.voice
        | filters.video_note
        | filters.photo
        | filters.sticker
    ),
    group=4,
)
async def private_receive_handler(bot: Client, m: Message):
    user_id = m.from_user.id if m.from_user else 0
    is_allowed = _is_allowed_user(m.from_user)

    if not is_allowed:
        logger.warning(f"Unauthorized DM from {m.from_user.first_name if m.from_user else 'unknown'} (ID: {user_id}). Blocked.")
        return await m.reply_text(
            "⛔ <b>Access Denied:</b> This bot is private and only generates links for files posted inside authorized channels and groups.",
            quote=True,
            parse_mode=ParseMode.HTML
        )

    # Allowed Owner private link generation
    try:
        log_msg = await m.forward(chat_id=Var.BIN_CHANNEL)
        file_hash = issue_token(log_msg.id, Var.HASH_LENGTH, file_name=get_name(m))
        file_name = quote_plus(get_name(m))
        stream_link = f"{Var.URL}{log_msg.id}/{file_name}?hash={file_hash}"
        short_link = f"{Var.URL}{file_hash}{log_msg.id}"

        sent = await m.reply_text(
            text=f"<code>{stream_link}</code>\n\nShortened: {short_link}",
            quote=True,
            parse_mode=ParseMode.HTML,
            reply_markup=_build_link_markup(log_msg.id, stream_link, revoked=False, stream_label="🎬 Stream"),
        )
        await _apply_copy_text_button(m.chat.id, sent.id, log_msg.id, stream_link, stream_label="🎬 Stream")
        logger.info(f"Generated owner private link: {stream_link}")
    except Exception as e:
        logger.error(f"Error in private media handler: {e}", exc_info=True)


# ========================================================
# 5. LINK REVOKE & REGENERATE CALLBACK HANDLER
# ========================================================
@StreamBot.on_callback_query(filters.regex(r"^(revoke|regen|trustip|expire):(\d+)(?::(\d+))?$"))
async def link_manage_callback(bot: Client, cb: CallbackQuery):
    if not _is_owner_user(cb.from_user):
        return await cb.answer("⛔ Only the bot owner can manage links.", show_alert=True)
    uid = cb.from_user.id

    action = cb.matches[0].group(1)
    msg_id = int(cb.matches[0].group(2))
    is_channel = cb.message.chat.type.name == "CHANNEL"

    if action == "trustip":
        ip = get_last_ip(msg_id)
        if not ip:
            return await cb.answer("No IP recorded for this link.", show_alert=True)
        stored = trust_ip(ip, uid)
        decrement_download(msg_id)
        await cb.message.edit_text(
            f"✅ <b>Trusted IP / Subnet Added:</b> <code>{stored}</code>\n\n"
            "<i>Future downloads from this IP/subnet won't be counted or trigger alerts.</i>",
            parse_mode=ParseMode.HTML,
        )
        return await cb.answer(f"✅ Trusted {stored}", show_alert=False)

    if action == "expire":
        hours = int(cb.matches[0].group(3) or "0")
        exp_ts = (time.time() + hours * 3600) if hours > 0 else None
        set_expiry(msg_id, exp_ts)
        log_msg = await bot.get_messages(Var.BIN_CHANNEL, msg_id)
        if log_msg and not log_msg.empty:
            state = get_token_state(msg_id)
            tok = state[0] if state else ""
            if tok:
                file_name = quote_plus(get_name(log_msg))
                s_link = f"{Var.URL}{msg_id}/{file_name}?hash={tok}"
                label = "🎬 Stream Online" if cb.message.chat.type.name != "PRIVATE" else "🎬 Stream"
                await _apply_copy_text_button(cb.message.chat.id, cb.message.id, msg_id, s_link, stream_label=label, has_expiry=(hours > 0))
        msg_text = f"⏳ Link will expire in {hours}h!" if hours > 0 else "♾ Link expiry removed."
        return await cb.answer(msg_text, show_alert=False)

    if action == "revoke":
        revoke_link(msg_id)
        markup = _build_link_markup(msg_id, revoked=True)
        if is_channel:
            await cb.message.edit_reply_markup(reply_markup=markup)
        else:
            await cb.message.edit_text(
                "🚫 <b>Link Revoked</b>\n\n<i>Media is still kept in storage. Tap Regenerate to create a new link.</i>",
                parse_mode=ParseMode.HTML,
                reply_markup=markup,
            )
        return await cb.answer("🚫 Link revoked!", show_alert=False)

    # action == "regen"
    log_msg = await bot.get_messages(Var.BIN_CHANNEL, msg_id)
    if not log_msg or log_msg.empty:
        return await cb.answer("❌ Media no longer exists in storage channel.", show_alert=True)

    file_hash = issue_token(msg_id, Var.HASH_LENGTH, file_name=get_name(log_msg))
    file_name = quote_plus(get_name(log_msg))
    stream_link = f"{Var.URL}{msg_id}/{file_name}?hash={file_hash}"
    short_link = f"{Var.URL}{file_hash}{msg_id}"

    if is_channel:
        await cb.message.edit_reply_markup(
            reply_markup=_build_link_markup(msg_id, stream_link, revoked=False, stream_label="🎬 Stream Online")
        )
    elif cb.message.chat.type.name == "PRIVATE":
        await cb.message.edit_text(
            f"<code>{stream_link}</code>\n\nShortened: {short_link}",
            parse_mode=ParseMode.HTML,
            reply_markup=_build_link_markup(msg_id, stream_link, revoked=False, stream_label="🎬 Stream"),
        )
    else:
        await cb.message.edit_text(
            f"🔗 <b>Direct Link:</b> <code>{stream_link}</code>",
            parse_mode=ParseMode.HTML,
            reply_markup=_build_link_markup(msg_id, stream_link, revoked=False, stream_label="🎬 Stream Online"),
        )
    return await cb.answer("🔄 New link generated!", show_alert=False)


@StreamBot.on_message(filters.command("trust"))
async def trust_command_handler(bot: Client, m: Message):
    if not _is_command_chat_allowed(m.chat):
        return
    if not _is_allowed_user(m.from_user):
        if getattr(getattr(m.chat, "type", None), "name", "") == "PRIVATE":
            return await m.reply_text("⛔ Access denied.", quote=True)
        return
    if getattr(getattr(m.chat, "type", None), "name", "") != "PRIVATE":
        return await m.reply_text(
            "🛡 For security, please send <code>/trust</code> in a <b>private DM</b> with me so your personal trust link isn't posted in a group.",
            parse_mode=ParseMode.HTML,
            quote=True,
        )
    uid = m.from_user.id
    exp = int(time.time()) + 600
    sig = hmac.new(
        Var.BOT_TOKEN.encode("utf-8"),
        f"{uid}:{exp}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:24]
    trust_url = f"{Var.URL}trust?u={uid}&exp={exp}&sig={sig}"
    await m.reply_text(
        "🛡 <b>Trust Your Device &amp; IP</b>\n\n"
        "Tap the button below in your browser to:\n"
        "• Set a <b>1-year browser cookie</b> (works across Wi-Fi, 5G &amp; VPN)\n"
        "• Trust your current <b>IP</b> (or <b>IPv6 /64 prefix</b>)\n\n"
        "<i>Link is valid for 10 minutes.</i>",
        quote=True,
        parse_mode=ParseMode.HTML,
        reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("🛡 Trust My Device & IP", url=trust_url)]]),
    )


def _human_size(num_bytes: int) -> str:
    if not num_bytes or num_bytes <= 0:
        return ""
    val = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return ""


async def _resolve_file_display(bot: Client, msg_id: int, cached_name: str) -> tuple[str, str]:
    name = (cached_name or "").strip()
    if name == f"msg_{msg_id}":
        name = ""
    size_str = ""
    if not name:
        try:
            msg = await bot.get_messages(Var.BIN_CHANNEL, msg_id)
            if msg and not getattr(msg, "empty", False):
                media = getattr(msg, "document", None) or getattr(msg, "video", None) or getattr(msg, "audio", None) or getattr(msg, "animation", None) or getattr(msg, "voice", None) or getattr(msg, "video_note", None)
                if media and getattr(media, "file_size", None):
                    size_str = _human_size(media.file_size)
                resolved = ""
                try:
                    resolved = (get_name(msg) or "").strip()
                except Exception:
                    resolved = ""
                if not resolved and getattr(msg, "caption", None):
                    resolved = msg.caption.strip().splitlines()[0].strip()
                if not resolved:
                    for attr, label in (("photo", "Photo"), ("voice", "Voice message"), ("video_note", "Video note"), ("sticker", "Sticker"), ("animation", "GIF")):
                        if getattr(msg, attr, None):
                            resolved = label
                            break
                if resolved:
                    name = resolved
                    set_file_name(msg_id, name)
        except Exception:
            pass
    if not name:
        name = f"File #{msg_id}"
    return name, size_str


async def _format_user_id_entry(bot: Client, raw_id: str, fallback_label: str = "") -> str:
    uid_str = str(raw_id).strip()
    safe_id = html.escape(uid_str)
    if not uid_str.lstrip("-").isdigit():
        return f"• <code>{safe_id}</code>"
    uid = int(uid_str)
    name = ""
    username = ""
    try:
        u = await bot.get_users(uid)
        parts = [p for p in (getattr(u, "first_name", None), getattr(u, "last_name", None)) if p]
        name = " ".join(parts).strip()
        username = (getattr(u, "username", None) or "").strip()
    except Exception:
        pass
    details = []
    if name:
        details.append(html.escape(name))
    elif fallback_label:
        details.append(html.escape(fallback_label))
    if username:
        details.append(f"@{html.escape(username)}")
    if details:
        if len(details) == 2:
            return f"• <code>{safe_id}</code> — {details[0]} ({details[1]})"
        return f"• <code>{safe_id}</code> — {details[0]}"
    return f"• <code>{safe_id}</code> — <i>name unavailable</i>"


@StreamBot.on_message(filters.command("stats"))
async def stats_command(bot: Client, m: Message):
    if not _is_owner_user(m.from_user) or not _is_command_chat_allowed(m.chat):
        return
    s = get_stats(limit=5)
    lines = [
        "📊 <b>FileStream Stats</b>",
        "",
        f"• Total links: <b>{s['total']}</b>",
        f"• Active: <b>{s['active']}</b>  |  Revoked: <b>{s['revoked']}</b>  |  Expired: <b>{s['expired']}</b>",
        f"• Total downloads/streams: <b>{s['total_downloads']}</b>",
    ]
    if s["top_files"]:
        lines.append("")
        lines.append("<b>Top Files:</b>")
        for mid, fname, cnt, rev, exp in s["top_files"]:
            display_name, size_str = await _resolve_file_display(bot, mid, fname)
            safe_name = html.escape(display_name[:60] + ("…" if len(display_name) > 60 else ""))
            meta = f"<code>#{mid}</code>" + (f" · {size_str}" if size_str else "")
            noun = "download" if cnt == 1 else "downloads"
            flag = " [revoked]" if rev else (" [expired]" if (exp and time.time() > exp) else "")
            lines.append(f"• <b>{safe_name}</b> ({meta}) — <b>{cnt} {noun}</b>{flag}")
    await _send_owner_private_or_reply(bot, m, "\n".join(lines))


@StreamBot.on_message(filters.command("expire"))
async def expire_command(bot: Client, m: Message):
    if not _is_owner_user(m.from_user) or not _is_command_chat_allowed(m.chat):
        return
    parts = (m.text or "").split()
    if len(parts) != 3 or not parts[1].isdigit():
        return await m.reply_text("Usage: <code>/expire &lt;message_id&gt; &lt;hours|off&gt;</code>", parse_mode=ParseMode.HTML, quote=True)
    mid = int(parts[1])
    val = parts[2].lower()
    if val in ("off", "0", "never"):
        set_expiry(mid, None)
        return await m.reply_text(f"♾ Removed expiry for link <code>{mid}</code>.", parse_mode=ParseMode.HTML, quote=True)
    try:
        hours = float(val)
        if hours <= 0:
            raise ValueError
    except ValueError:
        return await m.reply_text("Hours must be a positive number or <code>off</code>.", parse_mode=ParseMode.HTML, quote=True)
    set_expiry(mid, time.time() + hours * 3600)
    return await m.reply_text(f"⏳ Link <code>{mid}</code> will expire in <b>{hours:g}h</b>.", parse_mode=ParseMode.HTML, quote=True)


@StreamBot.on_message(filters.command(["users", "authlist"]))
async def users_command(bot: Client, m: Message):
    if not _is_owner_user(m.from_user) or not _is_command_chat_allowed(m.chat):
        return
    lines = ["👥 <b>Access List</b>", ""]
    lines.append("<b>Owners</b> (<code>.env OWNER_IDS</code>):")
    for oid in sorted(OWNER_IDS):
        lines.append(await _format_user_id_entry(bot, str(oid)))
    lines.append("")
    lines.append("<b>Static Allowed Users</b> (<code>.env ALLOWED_USERS</code>):")
    if Var.ALLOWED_USERS:
        for entry in Var.ALLOWED_USERS:
            lines.append(await _format_user_id_entry(bot, entry))
    else:
        lines.append("• <i>none</i>")
    dyn = list_authorized_users()
    lines.append("")
    lines.append("<b>Dynamic Authorized Users</b> (DB via <code>/auth</code>):")
    if dyn:
        for uid, _added_by, label, _ts in dyn:
            lines.append(await _format_user_id_entry(bot, str(uid), fallback_label=label or ""))
    else:
        lines.append("• <i>none</i>")
    lines.append("")
    lines.append(f"<b>Authorized Chats:</b> {len(authorized_chats)} (use <code>/chats</code> for details)")
    await _send_owner_private_or_reply(bot, m, "\n".join(lines))


@StreamBot.on_message(filters.command("chats"))
async def chats_command(bot: Client, m: Message):
    if not _is_owner_user(m.from_user) or not _is_command_chat_allowed(m.chat):
        return
    if not authorized_chats:
        return await m.reply_text("No authorized chats configured.", quote=True)
    lines = ["📋 <b>Authorized Chats</b>", ""]
    for cid in sorted(authorized_chats):
        tag = " <i>(BIN_CHANNEL)</i>" if cid == Var.BIN_CHANNEL else ""
        try:
            chat = await bot.get_chat(cid)
            title = html.escape(chat.title or chat.first_name or "Unnamed")
            ctype = html.escape(chat.type.name if getattr(chat, "type", None) else "")
            lines.append(f"• {title} [{ctype}] — <code>{cid}</code>{tag}")
        except Exception:
            lines.append(f"• <code>{cid}</code>{tag} <i>(unreachable)</i>")
    await _send_owner_private_or_reply(bot, m, "\n".join(lines))


@StreamBot.on_message(filters.command("revoke"))
async def revoke_command(bot: Client, m: Message):
    if not _is_owner_user(m.from_user) or not _is_command_chat_allowed(m.chat):
        return
    parts = (m.text or "").split()
    if len(parts) != 2 or not parts[1].isdigit():
        return await m.reply_text("Usage: <code>/revoke &lt;message_id&gt;</code>", parse_mode=ParseMode.HTML, quote=True)
    mid = int(parts[1])
    revoke_link(mid)
    await m.reply_text(
        f"🚫 Link <code>{mid}</code> revoked.\n<i>Media stays in storage. Use the message button or regenerate if needed.</i>",
        parse_mode=ParseMode.HTML,
        quote=True,
    )


@StreamBot.on_message(filters.command(["revokeall", "revoke_all"]))
async def revoke_all_command(bot: Client, m: Message):
    if not _is_owner_user(m.from_user) or not _is_command_chat_allowed(m.chat):
        return
    s = get_stats(limit=1)
    active_count = s["active"]
    already_revoked = s["revoked"]
    if active_count == 0 and already_revoked >= s["total"]:
        return await m.reply_text("✅ No active links to revoke.", parse_mode=ParseMode.HTML, quote=True)
    markup = InlineKeyboardMarkup([
        [
            InlineKeyboardButton(f"⚠️ Revoke All ({active_count} active)", callback_data="revall:confirm"),
            InlineKeyboardButton("✖️ Cancel", callback_data="revall:cancel"),
        ]
    ])
    await m.reply_text(
        f"⚠️ <b>Revoke ALL FileStream links?</b>\n\n"
        f"• Active links: <b>{active_count}</b>\n"
        f"• Already revoked: <b>{already_revoked}</b>\n\n"
        "<i>Media stays safely in storage. Whenever you need a file again, just tap 🔄 Regenerate on its message for a new link.</i>",
        parse_mode=ParseMode.HTML,
        reply_markup=markup,
        quote=True,
    )


@StreamBot.on_callback_query(filters.regex(r"^revall:(confirm|cancel)$"))
async def revoke_all_callback(bot: Client, cb: CallbackQuery):
    if not _is_owner_user(cb.from_user):
        return await cb.answer("⛔ Only the bot owner can revoke links.", show_alert=True)
    action = cb.matches[0].group(1)
    if action == "cancel":
        await cb.message.edit_text("❎ <b>Cancelled</b> — no links were revoked.", parse_mode=ParseMode.HTML)
        return await cb.answer("Cancelled", show_alert=False)
    count = revoke_all_links()
    await cb.message.edit_text(
        f"🚫 <b>Revoked {count} link(s).</b>\n\n"
        "<i>All old links are now invalid. Media stays in storage — tap 🔄 Regenerate on any file message to issue a new link.</i>",
        parse_mode=ParseMode.HTML,
    )
    await cb.answer(f"🚫 Revoked {count} link(s)", show_alert=False)


@StreamBot.on_message(filters.command("help"))
async def help_command(bot: Client, m: Message):
    if not _is_command_chat_allowed(m.chat):
        return
    is_owner = _is_owner_user(m.from_user)
    is_allowed = _is_allowed_user(m.from_user)
    lines = ["🤖 <b>FileStream Bot Commands</b>", ""]
    lines.append("<b>Everyone (in authorized groups):</b>")
    lines.append("• Post any file/media → get Stream &amp; Download links")
    lines.append("• <code>/help</code> — show this menu")
    if is_allowed:
        lines.append("")
        lines.append("<b>Authorized Users:</b>")
        lines.append("• Send any file in DM → get private Stream &amp; Download links")
        lines.append("• <code>/trust</code> — trust your browser cookie &amp; IPv6 /64 (DM)")
    if is_owner:
        lines.append("")
        lines.append("<b>Owner Commands (DM &amp; authorized groups):</b>")
        lines.append("• <code>/auth</code> — authorize current group, replied user, <code>&lt;user_id&gt;</code>, or <code>&lt;chat_id&gt;</code>")
        lines.append("• <code>/unauth</code> — deauthorize current group, replied user, <code>&lt;user_id&gt;</code>, or <code>&lt;chat_id&gt;</code>")
        lines.append("• <code>/users</code> (<code>/authlist</code>) — list owners, users &amp; chat count")
        lines.append("• <code>/chats</code> — list authorized groups &amp; channels")
        lines.append("• <code>/stats</code> — link &amp; download stats")
        lines.append("• <code>/revoke &lt;msg_id&gt;</code> — revoke a link")
        lines.append("• <code>/revokeall</code> — revoke all active links (with confirm)")
        lines.append("• <code>/expire &lt;msg_id&gt; &lt;hours|off&gt;</code> — set/remove expiry")
        lines.append("• <code>/vps</code> / <code>/bots</code> — VPS health &amp; service controls")
    await m.reply_text("\n".join(lines), parse_mode=ParseMode.HTML, quote=True)
