# Taken from megadlbot_oss <https://github.com/eyaadh/megadlbot_oss/blob/master/mega/webserver/routes.py>
# Thanks to Eyaadh <https://github.com/eyaadh>

import re
import asyncio
import html
import hmac
import hashlib
import time
import math
import logging
import secrets
import mimetypes
from aiohttp import web
from pyrogram.types import InlineKeyboardMarkup, InlineKeyboardButton
from pyrogram.enums import ParseMode
from aiohttp.http_exceptions import BadStatusLine
from WebStreamer.bot import multi_clients, work_loads
from WebStreamer.server.exceptions import FIleNotFound, InvalidHash
from WebStreamer import Var, utils, StartTime, __version__, StreamBot
from WebStreamer.utils import link_store

logger = logging.getLogger("routes")


routes = web.RouteTableDef()

@routes.get("/", allow_head=True)
async def root_route_handler(_):
    return web.json_response(
        {
            "server_status": "running",
            "uptime": utils.get_readable_time(time.time() - StartTime),
            "telegram_bot": "@" + StreamBot.username,
            "connected_bots": len(multi_clients),
            "loads": dict(
                ("bot" + str(c + 1), l)
                for c, (_, l) in enumerate(
                    sorted(work_loads.items(), key=lambda x: x[1], reverse=True)
                )
            ),
            "version": f"v{__version__}",
        }
    )



@routes.get("/trust")
async def trust_ip_handler(request: web.Request):
    uid_str = request.rel_url.query.get("u", "")
    exp_str = request.rel_url.query.get("exp", "")
    sig = request.rel_url.query.get("sig", "")
    try:
        uid = int(uid_str)
        exp = int(exp_str)
    except ValueError:
        return web.Response(status=400, text="Invalid parameters.")
    if exp < int(time.time()):
        return web.Response(status=403, text="Trust link expired. Run /trust in the bot again.")
    expected = hmac.new(
        Var.BOT_TOKEN.encode("utf-8"),
        f"{uid}:{exp}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:24]
    if not secrets.compare_digest(expected, sig):
        return web.Response(status=403, text="Invalid signature.")
    client_ip = (
        request.headers.get("CF-Connecting-IP")
        or request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        or request.remote
        or ""
    )
    if not client_ip:
        return web.Response(status=400, text="Could not determine client IP.")
    link_store.trust_ip(client_ip, uid)
    return web.Response(
        content_type="text/html",
        text=f"<h3>Trusted IP Added</h3><p><code>{html.escape(client_ip)}</code> is now trusted for owner/approved downloads and will not trigger download limit alerts.</p>",
    )

@routes.get(r"/{path:\S+}", allow_head=True)
async def stream_handler(request: web.Request):
    try:
        path = request.match_info["path"]
        match = re.search(r"^([0-9a-f]{%s})(\d+)$" % (Var.HASH_LENGTH), path)
        if match:
            secure_hash = match.group(1)
            message_id = int(match.group(2))
        else:
            message_id = int(re.search(r"(\d+)(?:\/\S+)?", path).group(1))
            secure_hash = request.rel_url.query.get("hash")
        return await media_streamer(request, message_id, secure_hash)
    except InvalidHash as e:
        raise web.HTTPForbidden(text=e.message)
    except FIleNotFound as e:
        raise web.HTTPNotFound(text=e.message)
    except (AttributeError, BadStatusLine, ConnectionResetError):
        pass
    except Exception as e:
        logger.critical(str(e), exc_info=True)
        raise web.HTTPInternalServerError(text=str(e))


def _get_alert_chat_id():
    for entry in (Var.ALLOWED_USERS or []):
        if entry.isdigit():
            return int(entry)
    return None


async def _send_download_alert(message_id: int, file_name: str, count: int, client_ip: str):
    try:
        chat_id = _get_alert_chat_id()
        if chat_id is None:
            return
        safe_name = html.escape(file_name or f"file_{message_id}")
        safe_ip = html.escape(client_ip or "unknown")
        text = (
            "⚠️ <b>Download Limit Alert</b>\n\n"
            f"📄 <b>File:</b> <code>{safe_name}</code>\n"
            f"🔢 <b>Downloads:</b> {count} (current link)\n"
            f"🌐 <b>Last IP:</b> <code>{safe_ip}</code>\n\n"
            "<i>If you didn't expect this, tap Revoke below to disable the link immediately (media stays in storage).</i>"
        )
        markup = InlineKeyboardMarkup(
            [
                [
                    InlineKeyboardButton("🚫 Revoke Link", callback_data=f"revoke:{message_id}"),
                    InlineKeyboardButton("✅ It Was Me (Trust IP)", callback_data=f"trustip:{message_id}"),
                ]
            ]
        )
        await StreamBot.send_message(
            chat_id=chat_id,
            text=text,
            parse_mode=ParseMode.HTML,
            reply_markup=markup,
        )
    except Exception as exc:
        logger.warning(f"Failed to send download alert for {message_id}: {exc}")

class_cache = {}

async def media_streamer(request: web.Request, message_id: int, secure_hash: str):
    range_header = request.headers.get("Range", 0)
    
    index = min(work_loads, key=work_loads.get)
    faster_client = multi_clients[index]
    
    if Var.MULTI_CLIENT:
        logger.info(f"Client {index} is now serving {request.remote}")

    if faster_client in class_cache:
        tg_connect = class_cache[faster_client]
        logger.debug(f"Using cached ByteStreamer object for client {index}")
    else:
        logger.debug(f"Creating new ByteStreamer object for client {index}")
        tg_connect = utils.ByteStreamer(faster_client)
        class_cache[faster_client] = tg_connect
    logger.debug("before calling get_file_properties")
    file_id = await tg_connect.get_file_properties(message_id)
    logger.debug("after calling get_file_properties")
    
    
    default_hash = utils.get_hash(file_id.unique_id, Var.HASH_LENGTH)
    if not link_store.validate_hash(message_id, secure_hash, default_hash):
        logger.debug(f"Invalid or revoked hash for message with ID {message_id}")
        raise InvalidHash

    if request.method == "GET":
        client_ip = (
            request.headers.get("CF-Connecting-IP")
            or request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
            or request.remote
            or "unknown"
        )
        new_count = link_store.record_download(message_id, secure_hash, client_ip)
        if new_count is not None and new_count > 2:
            logger.warning(
                f"Download alert: message_id={message_id} file={file_id.file_name} count={new_count} ip={client_ip}"
            )
            asyncio.create_task(
                _send_download_alert(
                    message_id,
                    file_id.file_name or f"file_{message_id}",
                    new_count,
                    client_ip,
                )
            )
    
    file_size = file_id.file_size

    if range_header:
        from_bytes, until_bytes = range_header.replace("bytes=", "").split("-")
        from_bytes = int(from_bytes)
        until_bytes = int(until_bytes) if until_bytes else file_size - 1
    else:
        from_bytes = request.http_range.start or 0
        until_bytes = (request.http_range.stop or file_size) - 1

    if (until_bytes > file_size) or (from_bytes < 0) or (until_bytes < from_bytes):
        return web.Response(
            status=416,
            body="416: Range not satisfiable",
            headers={"Content-Range": f"bytes */{file_size}"},
        )

    chunk_size = 1024 * 1024
    until_bytes = min(until_bytes, file_size - 1)

    offset = from_bytes - (from_bytes % chunk_size)
    first_part_cut = from_bytes - offset
    last_part_cut = until_bytes % chunk_size + 1

    req_length = until_bytes - from_bytes + 1
    part_count = math.ceil(until_bytes / chunk_size) - math.floor(offset / chunk_size)
    body = tg_connect.yield_file(
        file_id, index, offset, first_part_cut, last_part_cut, part_count, chunk_size
    )
    mime_type = file_id.mime_type
    file_name = utils.get_name(file_id)
    disposition = "attachment"

    if not mime_type:
        mime_type = mimetypes.guess_type(file_name)[0] or "application/octet-stream"

    if "video/" in mime_type or "audio/" in mime_type or "/html" in mime_type:
        disposition = "inline"

    return web.Response(
        status=206 if range_header else 200,
        body=body,
        headers={
            "Content-Type": f"{mime_type}",
            "Content-Range": f"bytes {from_bytes}-{until_bytes}/{file_size}",
            "Content-Length": str(req_length),
            "Content-Disposition": f'{disposition}; filename="{file_name}"',
            "Accept-Ranges": "bytes",
        },
    )
