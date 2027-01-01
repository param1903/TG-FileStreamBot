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
    stored_ip = link_store.trust_ip(client_ip, uid)
    user_agent = (request.headers.get("User-Agent") or "")[:120]
    device_token = link_store.issue_trust_device(uid, label=user_agent)
    is_https = (request.headers.get("X-Forwarded-Proto", "").lower() == "https") or request.secure
    if stored_ip and stored_ip != client_ip:
        ip_line = f"<code>{html.escape(stored_ip)}</code> (from <code>{html.escape(client_ip)}</code>)"
    else:
        ip_line = f"<code>{html.escape(stored_ip or client_ip)}</code>"
    resp = web.Response(
        content_type="text/html",
        text=(
            "<h3>Trusted Device &amp; IP Added</h3>"
            f"<p><b>Trusted network/IP:</b> {ip_line}</p>"
            "<p><b>Browser cookie:</b> Set for 1 year — downloads and streams from this browser "
            "won't trigger alerts even when you switch Wi-Fi, 5G, or VPN.</p>"
            "<p style='color:#666;font-size:0.9em'>Note: if the tunnel hostname changes, run <code>/trust</code> once on the new URL to refresh the browser cookie.</p>"
        ),
    )
    resp.set_cookie(
        link_store.TRUST_COOKIE_NAME,
        device_token,
        max_age=link_store.TRUST_COOKIE_MAX_AGE,
        httponly=True,
        samesite="Lax",
        secure=is_https,
        path="/",
    )
    return resp

def _guess_mime_type(file_id, file_name: str) -> str:
    mime_type = getattr(file_id, "mime_type", None) or ""
    if not mime_type or mime_type == "application/octet-stream":
        guessed = mimetypes.guess_type(file_name)[0]
        if guessed:
            return guessed
        return "application/octet-stream"
    return mime_type


def _parse_path_and_hash(request: web.Request):
    path = request.match_info["path"]
    match = re.search(r"^([0-9a-f]{%s})(\d+)$" % (Var.HASH_LENGTH), path)
    if match:
        return int(match.group(2)), match.group(1), path
    message_id = int(re.search(r"(\d+)(?:\/\S+)?", path).group(1))
    secure_hash = request.rel_url.query.get("hash")
    return message_id, secure_hash, path


@routes.get(r"/watch/{path:\S+}", allow_head=True)
async def watch_handler(request: web.Request):
    try:
        message_id, secure_hash, path = _parse_path_and_hash(request)
        index = min(work_loads, key=work_loads.get)
        faster_client = multi_clients[index]
        tg_connect = class_cache.get(faster_client)
        if tg_connect is None:
            tg_connect = utils.ByteStreamer(faster_client)
            class_cache[faster_client] = tg_connect
        file_id = await tg_connect.get_file_properties(message_id)
        default_hash = utils.get_hash(file_id.unique_id, Var.HASH_LENGTH)
        if not link_store.validate_hash(message_id, secure_hash, default_hash):
            raise InvalidHash

        file_name = utils.get_name(file_id)
        mime_type = _guess_mime_type(file_id, file_name)
        qs = f"?hash={html.escape(secure_hash or "", quote=True)}" if secure_hash else ""
        stream_url = f"/{html.escape(path, quote=True)}{qs}"
        dl_url = f"{stream_url}{"&" if qs else "?"}dl=1"
        safe_title = html.escape(file_name)
        safe_mime = html.escape(mime_type, quote=True)

        badges = []
        fsize = getattr(file_id, "file_size", 0) or 0
        if fsize > 0:
            for unit in ("B", "KB", "MB", "GB", "TB"):
                if fsize < 1024.0 or unit == "TB":
                    badges.append(f"{fsize:.2f} {unit}" if unit != "B" else f"{int(fsize)} B")
                    break
                fsize /= 1024.0
        dur = getattr(file_id, "duration", 0) or 0
        if dur > 0:
            h, rem = divmod(int(dur), 3600)
            m, s = divmod(rem, 60)
            badges.append(f"{h}h {m:02d}m {s:02d}s" if h else f"{m}m {s:02d}s")
        badges.append(safe_mime)
        badge_html = " &middot; ".join(f"<span>{b}</span>" for b in badges)
        codec_hint = ""
        if mime_type in ("video/x-matroska", "video/x-msvideo", "video/avi"):
            codec_hint = '<p class="hint">Tip: Browsers may not decode MKV/AVI natively. Use <b>Open in IINA</b> or <b>Open in VLC</b> for smooth playback.</p>'


        if mime_type.startswith("video/"):
            player = (
                f'<video controls autoplay playsinline preload="metadata" '
                f'style="width:100%;max-height:78vh;background:#000;border-radius:10px;">'
                f'<source src="{stream_url}" type="{safe_mime}">'
                f'Your browser cannot play this format inline.</video>'
            )
        elif mime_type.startswith("audio/"):
            player = (
                f'<audio controls autoplay preload="metadata" style="width:100%;">'
                f'<source src="{stream_url}" type="{safe_mime}"></audio>'
            )
        elif mime_type.startswith("image/"):
            player = f'<img src="{stream_url}" alt="{safe_title}" style="max-width:100%;max-height:78vh;border-radius:10px;">'
        elif mime_type == "application/pdf":
            player = f'<iframe src="{stream_url}" style="width:100%;height:78vh;border:0;border-radius:10px;background:#fff;"></iframe>'
        else:
            player = f'<p style="color:#cbd5e1;">Inline preview is not available for <code>{safe_mime}</code>. Use the Download button below.</p>'

        page = (
            "<!doctype html>"
            "<html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            f"<title>{safe_title}</title>"
            "<style>"
            "body{margin:0;padding:20px;background:#0f172a;color:#f8fafc;"
            "font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;"
            "display:flex;flex-direction:column;align-items:center;min-height:100vh;box-sizing:border-box;}"
            ".wrap{width:100%;max-width:960px;}"
            "h1{font-size:16px;font-weight:600;margin:0 0 6px;word-break:break-word;}"
            ".meta{font-size:13px;color:#94a3b8;margin:0 0 14px;}"
            ".hint{font-size:13px;color:#fbbf24;margin:10px 0 0;}"
            ".actions{margin-top:14px;display:flex;gap:10px;flex-wrap:wrap;}"
            "a.btn{display:inline-block;padding:10px 16px;border-radius:8px;text-decoration:none;"
            "font-size:14px;font-weight:600;background:#2563eb;color:#fff;}"
            "a.btn.sec,button.btn.sec{background:#334155;border:0;cursor:pointer;font-family:inherit;}button.btn{padding:10px 16px;border-radius:8px;font-size:14px;font-weight:600;color:#fff;}"
            "</style></head>"
            "<body><div class=\"wrap\">"
            f"<h1>{safe_title}</h1>"
            f"<div class=\"meta\">{badge_html}</div>"
            f"{player}"
            f"{codec_hint}"
            "<div class=\"actions\">"
            f"<a class=\"btn\" href=\"{dl_url}\">Download</a>"
            f"<button class=\"btn sec\" id=\"copyBtn\" type=\"button\" data-path=\"{stream_url}\">Copy Stream URL</button>"
            f"<a class=\"btn sec\" id=\"iinaBtn\" href=\"#\" data-path=\"{stream_url}\">Open in IINA</a>"
            f"<a class=\"btn sec\" id=\"vlcBtn\" href=\"#\" data-path=\"{stream_url}\">Open in VLC</a>"
            f"<a class=\"btn sec\" href=\"{stream_url}\">Direct Stream URL</a>"
            "</div>"
            "<script>"
            "(function(){var b=document.getElementById('copyBtn');if(!b)return;"
            "b.addEventListener('click',function(){"
            "var u=window.location.origin+b.getAttribute('data-path');"
            "function ok(){var t=b.textContent;b.textContent='Copied!';setTimeout(function(){b.textContent=t;},1800);}"
            "if(navigator.clipboard&&navigator.clipboard.writeText){"
            "navigator.clipboard.writeText(u).then(ok).catch(function(){fb(u,ok);});"
            "}else{fb(u,ok);}"
            "function fb(v,cb){var ta=document.createElement('textarea');ta.value=v;ta.style.position='fixed';ta.style.opacity='0';"
            "document.body.appendChild(ta);ta.select();try{document.execCommand('copy');cb();}finally{ta.remove();}}"
            "});"
            "var iina=document.getElementById('iinaBtn');"
            "if(iina){iina.href='iina://weblink?url='+encodeURIComponent(window.location.origin+iina.getAttribute('data-path'));}"
            "var vlc=document.getElementById('vlcBtn');"
            "if(vlc){vlc.href='vlc://'+window.location.origin+vlc.getAttribute('data-path');}"
            "})();"
            "</script>"
            "</div></body></html>"
        )
        return web.Response(content_type="text/html", text=page)
    except InvalidHash as e:
        raise web.HTTPForbidden(text=e.message)
    except FIleNotFound as e:
        raise web.HTTPNotFound(text=e.message)
    except (AttributeError, BadStatusLine, ConnectionResetError):
        raise web.HTTPBadRequest(text="Invalid stream link.")
    except Exception as e:
        logger.critical(str(e), exc_info=True)
        raise web.HTTPInternalServerError(text=str(e))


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
        trust_cookie = request.cookies.get(link_store.TRUST_COOKIE_NAME, "")
        if not link_store.is_trusted_device(trust_cookie):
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
    file_name = utils.get_name(file_id)
    mime_type = _guess_mime_type(file_id, file_name)
    force_download = request.rel_url.query.get("dl") == "1"
    disposition = "attachment"

    if not force_download and (
        "video/" in mime_type
        or "audio/" in mime_type
        or "image/" in mime_type
        or mime_type == "application/pdf"
    ):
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
