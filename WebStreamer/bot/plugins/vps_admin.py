import asyncio
import html
import os
import shutil
from pyrogram import Client, filters
from pyrogram.enums import ParseMode
from pyrogram.types import CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, Message

from WebStreamer.bot import StreamBot
from WebStreamer.vars import Var

OWNER_IDS = Var.OWNER_IDS
TUNNEL_URL_FILE = os.environ.get("TUNNEL_URL_FILE", "../tunnel_url.txt")
WATCHDOG_LOG_FILE = os.environ.get("WATCHDOG_LOG_FILE", "/var/log/bot-watchdog/watchdog.log")
ALLOWED_RESTARTS = {
    "catuserbot": ("systemctl", "restart", "catuserbot"),
    "cloudflared-tunnel": ("systemctl", "restart", "cloudflared-tunnel"),
    "mltb": ("docker", "restart", "mltb"),
}


async def _run(*cmd: str, timeout: float = 10.0) -> str:
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        return out.decode("utf-8", "ignore").strip()
    except Exception:
        return "error"


def _read_first_line(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.readline().strip()
    except Exception:
        return ""


def _read_last_line(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = [ln.strip() for ln in f if ln.strip()]
            return lines[-1] if lines else ""
    except Exception:
        return ""


def _get_memory_summary() -> str:
    try:
        info = {}
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2:
                    info[parts[0].rstrip(":")] = int(parts[1])
        total_mb = info.get("MemTotal", 0) // 1024
        avail_mb = info.get("MemAvailable", 0) // 1024
        used_mb = max(0, total_mb - avail_mb)
        return f"{used_mb / 1024:.1f} / {total_mb / 1024:.1f} GB"
    except Exception:
        return "unknown"


def _get_disk_summary() -> str:
    try:
        usage = shutil.disk_usage("/")
        used_gb = usage.used / (1024 ** 3)
        total_gb = usage.total / (1024 ** 3)
        pct = (usage.used / usage.total * 100) if usage.total else 0
        return f"{used_gb:.1f} / {total_gb:.1f} GB ({pct:.0f}%)"
    except Exception:
        return "unknown"


def _build_markup() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton("🔄 Refresh", callback_data="vpsadmin:refresh"),
                InlineKeyboardButton("🔄 CatUserBot", callback_data="vpsadmin:restart:catuserbot"),
            ],
            [
                InlineKeyboardButton("🔄 MLTB", callback_data="vpsadmin:restart:mltb"),
                InlineKeyboardButton("🔄 Tunnel", callback_data="vpsadmin:restart:cloudflared-tunnel"),
            ],
        ]
    )


async def _collect_status_text() -> str:
    services = ["postgresql", "catuserbot", "filestream", "cloudflared-tunnel", "docker"]
    statuses = await asyncio.gather(*[_run("systemctl", "is-active", s) for s in services])
    mltb = await _run("sudo", "-n", "docker", "ps", "--filter", "name=^/mltb$", "--format", "{{.Status}}")
    uptime = await _run("uptime", "-p")
    tunnel_url = _read_first_line(TUNNEL_URL_FILE) or (Var.URL or "").rstrip("/")
    last_wd = _read_last_line(WATCHDOG_LOG_FILE)

    def badge(st: str) -> str:
        return "🟢 UP" if st == "active" else f"🔴 {html.escape(st or 'down')}"

    mltb_badge = f"🟢 {html.escape(mltb)}" if mltb.startswith("Up") else f"🔴 {html.escape(mltb or 'down')}"
    lines = [
        "🖥 <b>VPS &amp; Bots Health</b>",
        "",
        f"• <b>CatUserBot + Assistant:</b> {badge(statuses[1])}",
        f"• <b>MLTB:</b> {mltb_badge}",
        f"• <b>FileStream:</b> {badge(statuses[2])}",
        f"• <b>PostgreSQL:</b> {badge(statuses[0])}",
        f"• <b>Cloudflare Tunnel:</b> {badge(statuses[3])}",
        f"• <b>Docker:</b> {badge(statuses[4])}",
        "",
        f"<b>Uptime:</b> {html.escape(uptime or 'unknown')}",
        f"<b>RAM:</b> {html.escape(_get_memory_summary())}",
        f"<b>Disk (/):</b> {html.escape(_get_disk_summary())}",
    ]
    if tunnel_url:
        lines.append(f"<b>Tunnel:</b> <code>{html.escape(tunnel_url)}</code>")
    if last_wd:
        lines.append(f"\n<i>Watchdog:</i> <code>{html.escape(last_wd[:160])}</code>")
    return "\n".join(lines)


@StreamBot.on_message(filters.command(["vps", "bots"]) & filters.private)
async def vps_status_command(bot: Client, m: Message):
    if not m.from_user or m.from_user.id not in OWNER_IDS:
        return
    text = await _collect_status_text()
    await m.reply_text(
        text,
        parse_mode=ParseMode.HTML,
        disable_web_page_preview=True,
        reply_markup=_build_markup(),
    )


@StreamBot.on_callback_query(filters.regex(r"^vpsadmin:(refresh|restart:([a-z-]+))$"))
async def vps_admin_callback(bot: Client, cb: CallbackQuery):
    if not cb.from_user or cb.from_user.id not in OWNER_IDS:
        return await cb.answer("⛔ Owner only.", show_alert=True)

    action = cb.matches[0].group(1)
    if action == "refresh":
        text = await _collect_status_text()
        try:
            await cb.message.edit_text(
                text,
                parse_mode=ParseMode.HTML,
                disable_web_page_preview=True,
                reply_markup=_build_markup(),
            )
        except Exception:
            pass
        return await cb.answer("Refreshed!")

    target = cb.matches[0].group(2)
    cmd = ALLOWED_RESTARTS.get(target)
    if not cmd:
        return await cb.answer("Invalid service.", show_alert=True)

    await cb.answer(f"Restarting {target}…", show_alert=False)
    await _run("sudo", "-n", *cmd, timeout=30.0)
    await asyncio.sleep(3)
    text = await _collect_status_text()
    try:
        await cb.message.edit_text(
            text,
            parse_mode=ParseMode.HTML,
            disable_web_page_preview=True,
            reply_markup=_build_markup(),
        )
    except Exception:
        pass
    return None
