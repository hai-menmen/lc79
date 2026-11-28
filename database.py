# database.py — SQLite Manager (Key, Đơn SePay, Hòm thông báo, Cấu hình Telegram + API ID/Hash)
import os
import json
import time
import hmac
import secrets
import hashlib
import sqlite3
from typing import Optional, Dict, List, Any

DB_PATH = os.getenv("DB_PATH", "indra_bot.db")


def _conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn


def hash_secret(plain: str, salt: Optional[str] = None) -> str:
    salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", plain.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return f"{salt}${dk.hex()}"


def verify_secret(plain: str, stored: str) -> bool:
    try:
        salt, _ = stored.split("$", 1)
        return hmac.compare_digest(hash_secret(plain, salt), stored)
    except Exception:
        return False


def init_db(default_admin_key: str):
    with _conn() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS settings (
            k TEXT PRIMARY KEY,
            v TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS access_keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key_code TEXT UNIQUE NOT NULL,
            plan_name TEXT NOT NULL,
            duration_hours INTEGER NOT NULL,
            price INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'unused', -- unused | active | revoked
            device_id TEXT DEFAULT '',
            tg_handle TEXT DEFAULT '',
            created_at INTEGER NOT NULL,
            activated_at INTEGER,
            expires_at INTEGER
        );

        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_code TEXT UNIQUE NOT NULL,
            device_id TEXT NOT NULL,
            plan_name TEXT NOT NULL,
            duration_hours INTEGER NOT NULL,
            amount INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending', -- pending | paid | expired
            key_code TEXT DEFAULT '',
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            paid_at INTEGER
        );

        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT NOT NULL,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            key_code TEXT DEFAULT '',
            is_read INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            role TEXT NOT NULL, -- user | admin
            key_id INTEGER,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS tg_configs (
            key_id INTEGER PRIMARY KEY,
            api_id INTEGER NOT NULL DEFAULT 0,
            api_hash TEXT DEFAULT '',
            phone TEXT DEFAULT '',
            string_session TEXT DEFAULT '',
            tg_account_name TEXT DEFAULT '',
            target TEXT DEFAULT '',
            fixed_msg TEXT DEFAULT '',
            random_pool TEXT DEFAULT '[]',
            use_random INTEGER NOT NULL DEFAULT 0,
            interval_sec INTEGER NOT NULL DEFAULT 90,
            updated_at INTEGER NOT NULL
        );
        """)

        # Tự bổ sung cột nếu DB cũ đã tồn tại trước bản cập nhật
        for col_sql in (
            "ALTER TABLE tg_configs ADD COLUMN api_id INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE tg_configs ADD COLUMN api_hash TEXT DEFAULT ''",
        ):
            try:
                c.execute(col_sql)
            except sqlite3.OperationalError:
                pass

        row = c.execute("SELECT v FROM settings WHERE k='admin_key_hash'").fetchone()
        if not row:
            c.execute(
                "INSERT INTO settings (k, v) VALUES ('admin_key_hash', ?)",
                (hash_secret(default_admin_key),),
            )
        c.commit()


# ── Admin Key ───────────────────────────────────────────────────────────────

def verify_admin_key(raw_key: str) -> bool:
    with _conn() as c:
        row = c.execute("SELECT v FROM settings WHERE k='admin_key_hash'").fetchone()
        return bool(row and verify_secret(raw_key, row["v"]))


def update_admin_key(new_key: str):
    with _conn() as c:
        c.execute(
            "INSERT OR REPLACE INTO settings (k, v) VALUES ('admin_key_hash', ?)",
            (hash_secret(new_key),),
        )
        c.execute("DELETE FROM sessions WHERE role='admin'")
        c.commit()


# ── Keys ────────────────────────────────────────────────────────────────────

def _gen_key_code() -> str:
    return f"INDRA-{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}"


def create_access_key(plan_name: str, duration_hours: int, price: int, custom_key: str = "") -> Dict[str, Any]:
    now = int(time.time())
    code = custom_key.strip().upper() if custom_key.strip() else _gen_key_code()
    with _conn() as c:
        cur = c.execute(
            """INSERT INTO access_keys (key_code, plan_name, duration_hours, price, status, created_at)
               VALUES (?, ?, ?, ?, 'unused', ?)""",
            (code, plan_name, int(duration_hours), int(price), now),
        )
        c.commit()
        return dict(c.execute("SELECT * FROM access_keys WHERE id=?", (cur.lastrowid,)).fetchone())


def list_access_keys() -> List[Dict[str, Any]]:
    now = int(time.time())
    with _conn() as c:
        rows = c.execute("SELECT * FROM access_keys ORDER BY id DESC").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            if d["status"] == "active" and d["expires_at"] and d["expires_at"] > 0 and d["expires_at"] < now:
                d["status"] = "expired"
            out.append(d)
        return out


def activate_or_validate_key(key_code: str, device_id: str = "") -> tuple[Optional[Dict[str, Any]], Optional[str]]:
    now = int(time.time())
    code = key_code.strip().upper()
    with _conn() as c:
        row = c.execute("SELECT * FROM access_keys WHERE key_code=?", (code,)).fetchone()
        if not row:
            return None, "Key không tồn tại."
        k = dict(row)
        if k["status"] == "revoked":
            return None, "Key đã bị Admin thu hồi."
        if k["status"] == "unused":
            exp = 0 if k["duration_hours"] <= 0 else now + k["duration_hours"] * 3600
            c.execute(
                "UPDATE access_keys SET status='active', activated_at=?, expires_at=?, device_id=? WHERE id=?",
                (now, exp, device_id, k["id"]),
            )
            c.execute("INSERT OR IGNORE INTO tg_configs (key_id, updated_at) VALUES (?, ?)", (k["id"], now))
            c.commit()
            k["status"] = "active"
            k["activated_at"] = now
            k["expires_at"] = exp
            k["device_id"] = device_id
        elif k["expires_at"] and k["expires_at"] > 0 and k["expires_at"] < now:
            return None, "Key đã hết hạn sử dụng."
        return k, None


def get_key_by_id(key_id: int) -> Optional[Dict[str, Any]]:
    with _conn() as c:
        row = c.execute("SELECT * FROM access_keys WHERE id=?", (key_id,)).fetchone()
        return dict(row) if row else None


def bind_user_telegram(key_id: int, tg_handle: str):
    with _conn() as c:
        c.execute("UPDATE access_keys SET tg_handle=? WHERE id=?", (tg_handle.strip(), key_id))
        c.commit()


def revoke_access_key(key_id: int):
    with _conn() as c:
        c.execute("DELETE FROM sessions WHERE key_id=?", (key_id,))
        c.execute("UPDATE access_keys SET status='revoked' WHERE id=?", (key_id,))
        c.commit()


def delete_access_key(key_id: int):
    with _conn() as c:
        c.execute("DELETE FROM sessions WHERE key_id=?", (key_id,))
        c.execute("DELETE FROM tg_configs WHERE key_id=?", (key_id,))
        c.execute("DELETE FROM access_keys WHERE id=?", (key_id,))
        c.commit()


# ── Orders & SePay + Hòm thông báo ──────────────────────────────────────────

def create_order(device_id: str, plan_name: str, duration_hours: int, amount: int, ttl_sec: int = 600) -> Dict[str, Any]:
    now = int(time.time())
    order_code = f"INDRA{secrets.randbelow(900000) + 100000}"
    with _conn() as c:
        cur = c.execute(
            """INSERT INTO orders (order_code, device_id, plan_name, duration_hours, amount, status, created_at, expires_at)
               VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)""",
            (order_code, device_id, plan_name, int(duration_hours), int(amount), now, now + ttl_sec),
        )
        c.commit()
        return dict(c.execute("SELECT * FROM orders WHERE id=?", (cur.lastrowid,)).fetchone())


def get_order_by_code(order_code: str) -> Optional[Dict[str, Any]]:
    now = int(time.time())
    with _conn() as c:
        row = c.execute("SELECT * FROM orders WHERE order_code=?", (order_code.strip().upper(),)).fetchone()
        if not row:
            return None
        d = dict(row)
        if d["status"] == "pending" and d["expires_at"] < now:
            c.execute("UPDATE orders SET status='expired' WHERE id=?", (d["id"],))
            c.commit()
            d["status"] = "expired"
        return d


def list_orders(limit: int = 40) -> List[Dict[str, Any]]:
    now = int(time.time())
    with _conn() as c:
        rows = c.execute("SELECT * FROM orders ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            if d["status"] == "pending" and d["expires_at"] < now:
                d["status"] = "expired"
            out.append(d)
        return out


def find_pending_order_in_content(content: str, amount: int) -> Optional[Dict[str, Any]]:
    text_upper = (content or "").upper()
    with _conn() as c:
        rows = c.execute("SELECT * FROM orders WHERE status='pending' ORDER BY id DESC").fetchall()
        for r in rows:
            d = dict(r)
            if d["order_code"].upper() in text_upper and int(amount) >= int(d["amount"]):
                return d
    return None


def complete_order_and_notify(order_id: int) -> Optional[Dict[str, Any]]:
    now = int(time.time())
    with _conn() as c:
        row = c.execute("SELECT * FROM orders WHERE id=?", (order_id,)).fetchone()
        if not row:
            return None
        order = dict(row)
        if order["status"] == "paid" and order["key_code"]:
            return order

        key_code = _gen_key_code()
        c.execute(
            """INSERT INTO access_keys (key_code, plan_name, duration_hours, price, status, device_id, created_at)
               VALUES (?, ?, ?, ?, 'unused', ?, ?)""",
            (key_code, order["plan_name"], order["duration_hours"], order["amount"], order["device_id"], now),
        )
        c.execute(
            "UPDATE orders SET status='paid', key_code=?, paid_at=? WHERE id=?",
            (key_code, now, order_id),
        )
        c.execute(
            """INSERT INTO notifications (device_id, title, content, key_code, is_read, created_at)
               VALUES (?, ?, ?, ?, 0, ?)""",
            (
                order["device_id"],
                f"Thanh toán thành công ({order['plan_name']})",
                f"Đơn {order['order_code']} ({order['amount']:,}đ) đã được SePay xác nhận. Key kích hoạt của bạn đã sẵn sàng bên dưới.",
                key_code,
                now,
            ),
        )
        c.commit()
        return dict(c.execute("SELECT * FROM orders WHERE id=?", (order_id,)).fetchone())


def list_notifications(device_id: str) -> List[Dict[str, Any]]:
    with _conn() as c:
        rows = c.execute(
            "SELECT * FROM notifications WHERE device_id=? ORDER BY id DESC LIMIT 30",
            (device_id,),
        ).fetchall()
        return [dict(r) for r in rows]


def mark_notifications_read(device_id: str):
    with _conn() as c:
        c.execute("UPDATE notifications SET is_read=1 WHERE device_id=?", (device_id,))
        c.commit()


def get_total_revenue() -> int:
    with _conn() as c:
        row = c.execute("SELECT COALESCE(SUM(price), 0) AS total FROM access_keys WHERE status!='revoked'").fetchone()
        return int(row["total"])


# ── Sessions ────────────────────────────────────────────────────────────────

def create_session(role: str, key_id: Optional[int] = None, ttl_seconds: int = 86400 * 7) -> str:
    now = int(time.time())
    token = secrets.token_urlsafe(36)
    with _conn() as c:
        c.execute(
            "INSERT INTO sessions (token, role, key_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
            (token, role, key_id, now, now + ttl_seconds),
        )
        c.commit()
    return token


def get_session(token: str) -> Optional[Dict[str, Any]]:
    if not token:
        return None
    now = int(time.time())
    with _conn() as c:
        row = c.execute("SELECT * FROM sessions WHERE token=?", (token,)).fetchone()
        if not row:
            return None
        s = dict(row)
        if s["expires_at"] < now:
            c.execute("DELETE FROM sessions WHERE token=?", (token,))
            c.commit()
            return None
        if s["role"] == "user" and s["key_id"]:
            k = c.execute("SELECT status, expires_at FROM access_keys WHERE id=?", (s["key_id"],)).fetchone()
            if not k or k["status"] != "active" or (k["expires_at"] and k["expires_at"] > 0 and k["expires_at"] < now):
                c.execute("DELETE FROM sessions WHERE token=?", (token,))
                c.commit()
                return None
        return s


def delete_session(token: str):
    with _conn() as c:
        c.execute("DELETE FROM sessions WHERE token=?", (token,))
        c.commit()


# ── Telegram Config ─────────────────────────────────────────────────────────

def get_tg_config(key_id: int) -> Dict[str, Any]:
    now = int(time.time())
    with _conn() as c:
        c.execute("INSERT OR IGNORE INTO tg_configs (key_id, updated_at) VALUES (?, ?)", (key_id, now))
        c.commit()
        row = dict(c.execute("SELECT * FROM tg_configs WHERE key_id=?", (key_id,)).fetchone())
        try:
            row["random_pool"] = json.loads(row.get("random_pool") or "[]")
        except Exception:
            row["random_pool"] = []
        row["use_random"] = bool(row.get("use_random"))
        return row


def save_tg_config(key_id: int, **kwargs):
    allowed = {
        "api_id", "api_hash", "phone", "string_session", "tg_account_name",
        "target", "fixed_msg", "random_pool", "use_random", "interval_sec",
    }
    fields = {}
    for k, v in kwargs.items():
        if k not in allowed:
            continue
        if k == "random_pool" and isinstance(v, list):
            fields[k] = json.dumps(v, ensure_ascii=False)
        elif k == "use_random":
            fields[k] = 1 if v else 0
        else:
            fields[k] = v
    if not fields:
        return
    fields["updated_at"] = int(time.time())
    cols = ", ".join(f"{k}=?" for k in fields)
    vals = list(fields.values()) + [key_id]
    with _conn() as c:
        c.execute("INSERT OR IGNORE INTO tg_configs (key_id, updated_at) VALUES (?, ?)", (key_id, int(time.time())))
        c.execute(f"UPDATE tg_configs SET {cols} WHERE key_id=?", vals)
        c.commit()
