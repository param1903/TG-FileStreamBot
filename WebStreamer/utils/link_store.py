import hashlib
import ipaddress
import os
import secrets
import sqlite3
import time
from typing import Optional, Tuple

DB_PATH = os.environ.get("LINK_STORE_DB", "link_tokens.db")
TRUST_COOKIE_NAME = "fs_trust"
TRUST_COOKIE_MAX_AGE = 365 * 24 * 3600  # 1 year
IPV6_TRUST_PREFIX = 64


def _connect() -> sqlite3.Connection:
    db_dir = os.path.dirname(DB_PATH)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS link_tokens (
            message_id INTEGER PRIMARY KEY,
            token TEXT NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0,
            download_count INTEGER NOT NULL DEFAULT 0,
            last_ip TEXT NOT NULL DEFAULT '',
            updated_at REAL NOT NULL
        )
        """
    )
    cols = {row[1] for row in conn.execute("PRAGMA table_info(link_tokens)").fetchall()}
    if "download_count" not in cols:
        conn.execute("ALTER TABLE link_tokens ADD COLUMN download_count INTEGER NOT NULL DEFAULT 0")
    if "last_ip" not in cols:
        conn.execute("ALTER TABLE link_tokens ADD COLUMN last_ip TEXT NOT NULL DEFAULT ''")
    if "file_name" not in cols:
        conn.execute("ALTER TABLE link_tokens ADD COLUMN file_name TEXT NOT NULL DEFAULT ''")
    if "expires_at" not in cols:
        conn.execute("ALTER TABLE link_tokens ADD COLUMN expires_at REAL")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS download_sessions (
            message_id INTEGER NOT NULL,
            token TEXT NOT NULL,
            client_ip TEXT NOT NULL,
            last_seen REAL NOT NULL,
            PRIMARY KEY (message_id, token, client_ip)
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS trusted_ips (
            ip TEXT PRIMARY KEY,
            added_by INTEGER NOT NULL DEFAULT 0,
            added_at REAL NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS trusted_devices (
            token_hash TEXT PRIMARY KEY,
            added_by INTEGER NOT NULL DEFAULT 0,
            label TEXT NOT NULL DEFAULT '',
            created_at REAL NOT NULL,
            last_seen REAL NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS authorized_users (
            user_id INTEGER PRIMARY KEY,
            added_by INTEGER NOT NULL DEFAULT 0,
            label TEXT NOT NULL DEFAULT '',
            added_at REAL NOT NULL
        )
        """
    )
    return conn


def add_authorized_user(user_id: int, added_by: int = 0, label: str = "") -> None:
    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO authorized_users (user_id, added_by, label, added_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                added_by = excluded.added_by,
                label = CASE WHEN excluded.label != '' THEN excluded.label ELSE authorized_users.label END,
                added_at = excluded.added_at
            """,
            (int(user_id), int(added_by), (label or "")[:120], time.time()),
        )


def remove_authorized_user(user_id: int) -> bool:
    with _connect() as conn:
        cur = conn.execute("DELETE FROM authorized_users WHERE user_id = ?", (int(user_id),))
    return cur.rowcount > 0


def is_authorized_user_db(user_id: int) -> bool:
    if not user_id:
        return False
    with _connect() as conn:
        row = conn.execute(
            "SELECT 1 FROM authorized_users WHERE user_id = ?",
            (int(user_id),),
        ).fetchone()
    return row is not None


def list_authorized_users() -> list:
    with _connect() as conn:
        return conn.execute(
            "SELECT user_id, added_by, label, added_at FROM authorized_users ORDER BY added_at ASC"
        ).fetchall()


def _ipv6_prefix(ip: str, prefix_len: int = IPV6_TRUST_PREFIX) -> Optional[str]:
    clean = (ip or "").strip()
    if not clean:
        return None
    try:
        if "/" in clean:
            net = ipaddress.ip_network(clean, strict=False)
            if isinstance(net, ipaddress.IPv6Network):
                return str(net.supernet(new_prefix=prefix_len)) if net.prefixlen > prefix_len else str(net)
            return None
        addr = ipaddress.ip_address(clean)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is None:
            return str(ipaddress.IPv6Network((addr, prefix_len), strict=False))
    except ValueError:
        return None
    return None


def _normalize_trust_ip(ip: str) -> str:
    clean = (ip or "").strip()
    if not clean:
        return ""
    prefix = _ipv6_prefix(clean)
    return prefix if prefix else clean


def _hash_device_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def issue_trust_device(added_by: int = 0, label: str = "") -> str:
    """Create a new trusted-device cookie token and store only its SHA-256 hash."""
    raw_token = secrets.token_urlsafe(32)
    token_hash = _hash_device_token(raw_token)
    now = time.time()
    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO trusted_devices (token_hash, added_by, label, created_at, last_seen)
            VALUES (?, ?, ?, ?, ?)
            """,
            (token_hash, added_by, (label or "")[:120], now, now),
        )
    return raw_token


def is_trusted_device(token: str) -> bool:
    clean = (token or "").strip()
    if not clean:
        return False
    token_hash = _hash_device_token(clean)
    now = time.time()
    with _connect() as conn:
        row = conn.execute(
            "SELECT 1 FROM trusted_devices WHERE token_hash = ?",
            (token_hash,),
        ).fetchone()
        if row is not None:
            conn.execute(
                "UPDATE trusted_devices SET last_seen = ? WHERE token_hash = ?",
                (now, token_hash),
            )
            return True
    return False


def is_trusted_ip(ip: str) -> bool:
    clean_ip = (ip or "").strip()
    if not clean_ip:
        return False
    prefix = _ipv6_prefix(clean_ip)
    with _connect() as conn:
        row = conn.execute("SELECT 1 FROM trusted_ips WHERE ip = ?", (clean_ip,)).fetchone()
        if row is not None:
            return True
        if prefix:
            row = conn.execute("SELECT 1 FROM trusted_ips WHERE ip = ?", (prefix,)).fetchone()
            if row is not None:
                return True
            # Backward-compatibility: match previously saved full IPv6 addresses in the same /64.
            target_net = ipaddress.IPv6Network(prefix, strict=False)
            for (stored,) in conn.execute("SELECT ip FROM trusted_ips WHERE ip LIKE '%:%'").fetchall():
                try:
                    if "/" in stored:
                        if target_net.subnet_of(ipaddress.IPv6Network(stored, strict=False)):
                            return True
                    else:
                        stored_addr = ipaddress.ip_address(stored)
                        if isinstance(stored_addr, ipaddress.IPv6Address) and stored_addr.ipv4_mapped is None:
                            if stored_addr in target_net:
                                return True
                except ValueError:
                    continue
    return False


def trust_ip(ip: str, added_by: int = 0) -> str:
    stored = _normalize_trust_ip(ip)
    if not stored:
        return ""
    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO trusted_ips (ip, added_by, added_at)
            VALUES (?, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET
                added_by = excluded.added_by,
                added_at = excluded.added_at
            """,
            (stored, added_by, time.time()),
        )
    return stored


def get_last_ip(message_id: int) -> str:
    with _connect() as conn:
        row = conn.execute(
            "SELECT last_ip FROM link_tokens WHERE message_id = ?",
            (message_id,),
        ).fetchone()
    return row[0] if row and row[0] else ""


def decrement_download(message_id: int) -> None:
    with _connect() as conn:
        conn.execute(
            "UPDATE link_tokens SET download_count = MAX(0, download_count - 1) WHERE message_id = ?",
            (message_id,),
        )


def get_token_state(message_id: int) -> Optional[Tuple[str, bool]]:
    with _connect() as conn:
        row = conn.execute(
            "SELECT token, revoked FROM link_tokens WHERE message_id = ?",
            (message_id,),
        ).fetchone()
    if row is None:
        return None
    return row[0], bool(row[1])


def issue_token(message_id: int, length: int = 6, file_name: str = "", expires_at: Optional[float] = None) -> str:
    token = secrets.token_hex((length + 1) // 2)[:length]
    now = time.time()
    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO link_tokens (message_id, token, revoked, download_count, last_ip, file_name, expires_at, updated_at)
            VALUES (?, ?, 0, 0, '', ?, ?, ?)
            ON CONFLICT(message_id) DO UPDATE SET
                token = excluded.token,
                revoked = 0,
                download_count = 0,
                last_ip = '',
                file_name = CASE WHEN excluded.file_name != '' THEN excluded.file_name ELSE link_tokens.file_name END,
                expires_at = excluded.expires_at,
                updated_at = excluded.updated_at
            """,
            (message_id, token, file_name or "", expires_at, now),
        )
        conn.execute("DELETE FROM download_sessions WHERE message_id = ?", (message_id,))
    return token


def set_expiry(message_id: int, expires_at: Optional[float]) -> None:
    with _connect() as conn:
        conn.execute(
            "UPDATE link_tokens SET expires_at = ?, updated_at = ? WHERE message_id = ?",
            (expires_at, time.time(), message_id),
        )


def get_expiry(message_id: int) -> Optional[float]:
    with _connect() as conn:
        row = conn.execute(
            "SELECT expires_at FROM link_tokens WHERE message_id = ?",
            (message_id,),
        ).fetchone()
    return row[0] if row and row[0] is not None else None


def set_file_name(message_id: int, file_name: str) -> None:
    if not file_name:
        return
    with _connect() as conn:
        conn.execute(
            "UPDATE link_tokens SET file_name = ? WHERE message_id = ?",
            (file_name, message_id),
        )


def get_stats(limit: int = 5) -> dict:
    now = time.time()
    with _connect() as conn:
        total = conn.execute("SELECT COUNT(*) FROM link_tokens").fetchone()[0]
        revoked = conn.execute("SELECT COUNT(*) FROM link_tokens WHERE revoked = 1").fetchone()[0]
        expired = conn.execute(
            "SELECT COUNT(*) FROM link_tokens WHERE revoked = 0 AND expires_at IS NOT NULL AND expires_at < ?",
            (now,),
        ).fetchone()[0]
        active = total - revoked - expired
        total_downloads = conn.execute("SELECT COALESCE(SUM(download_count), 0) FROM link_tokens").fetchone()[0]
        top_files = conn.execute(
            """
            SELECT message_id, file_name, download_count, revoked, expires_at
            FROM link_tokens
            ORDER BY download_count DESC, updated_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return {
        "total": total,
        "active": active,
        "revoked": revoked,
        "expired": expired,
        "total_downloads": total_downloads,
        "top_files": top_files,
    }


def revoke_link(message_id: int, fallback_token: str = "") -> None:
    now = time.time()
    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO link_tokens (message_id, token, revoked, download_count, last_ip, updated_at)
            VALUES (?, ?, 1, 0, '', ?)
            ON CONFLICT(message_id) DO UPDATE SET
                revoked = 1,
                updated_at = excluded.updated_at
            """,
            (message_id, fallback_token, now),
        )


def revoke_all_links() -> int:
    now = time.time()
    with _connect() as conn:
        cur = conn.execute(
            "UPDATE link_tokens SET revoked = 1, updated_at = ? WHERE revoked = 0",
            (now,),
        )
        return cur.rowcount or 0


def validate_hash(message_id: int, secure_hash: Optional[str], default_hash: str) -> bool:
    if not secure_hash:
        return False
    with _connect() as conn:
        row = conn.execute(
            "SELECT token, revoked, expires_at FROM link_tokens WHERE message_id = ?",
            (message_id,),
        ).fetchone()
    if row is not None:
        token, revoked, expires_at = row
        if revoked or not token:
            return False
        if expires_at is not None and time.time() > expires_at:
            return False
        return secrets.compare_digest(token, secure_hash)
    return secrets.compare_digest(default_hash, secure_hash)


def record_download(
    message_id: int,
    token: str,
    client_ip: str,
    session_window_sec: int = 300,
    now: Optional[float] = None,
) -> Optional[int]:
    """Record a download session for untrusted IPs. Returns new total download_count if incremented, else None."""
    ts = now if now is not None else time.time()
    ip = (client_ip or "unknown").strip()
    if is_trusted_ip(ip):
        return None
    with _connect() as conn:
        conn.execute(
            """
            INSERT OR IGNORE INTO link_tokens (message_id, token, revoked, download_count, last_ip, updated_at)
            VALUES (?, ?, 0, 0, '', ?)
            """,
            (message_id, token, ts),
        )
        row = conn.execute(
            "SELECT last_seen FROM download_sessions WHERE message_id = ? AND token = ? AND client_ip = ?",
            (message_id, token, ip),
        ).fetchone()
        if row is not None and (ts - row[0]) < session_window_sec:
            conn.execute(
                "UPDATE download_sessions SET last_seen = ? WHERE message_id = ? AND token = ? AND client_ip = ?",
                (ts, message_id, token, ip),
            )
            return None

        conn.execute(
            """
            INSERT INTO download_sessions (message_id, token, client_ip, last_seen)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(message_id, token, client_ip) DO UPDATE SET
                last_seen = excluded.last_seen
            """,
            (message_id, token, ip, ts),
        )
        conn.execute(
            "UPDATE link_tokens SET download_count = download_count + 1, last_ip = ?, updated_at = ? WHERE message_id = ?",
            (ip, ts, message_id),
        )
        new_count = conn.execute(
            "SELECT download_count FROM link_tokens WHERE message_id = ?",
            (message_id,),
        ).fetchone()[0]
    return int(new_count)
