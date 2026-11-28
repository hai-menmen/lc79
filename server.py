# server.py — Backend API (SePay + Hòm thông báo + Telegram Forwarder + Admin Panel)
import os
import time
import json
import hmac
import logging
from pathlib import Path
from urllib.parse import quote
from collections import defaultdict
from typing import Dict

from aiohttp import web
from dotenv import load_dotenv

import database as db
import tg_manager as tgm

load_dotenv()
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("IndraTGServer")

BASE_DIR = Path(__file__).resolve().parent
HOST = os.getenv("HOST", "0.0.0.0")
PORT = int(os.getenv("PORT", "8080"))
DEFAULT_ADMIN_KEY = os.getenv("ADMIN_LOGIN_KEY", "INDRA-ADM-2026-VIP")

# Cấu hình SePay (đọc từ Environment Variables trên Render, không lộ trong HTML)
SEPAY_BANK = os.getenv("SEPAY_BANK", "TCB").strip()
SEPAY_ACC = os.getenv("SEPAY_ACC", "").strip()
SEPAY_HOLDER = os.getenv("SEPAY_HOLDER", "").strip()
SEPAY_API_KEY = os.getenv("SEPAY_API_KEY", "").strip()

PLANS = [
    {"id": "1h", "name": "Gói 1 Giờ", "hours": 1, "price": 15000, "tag": "TRẢI NGHIỆM"},
    {"id": "1d", "name": "Gói 1 Ngày", "hours": 24, "price": 35000, "tag": "PHỔ BIẾN"},
    {"id": "3d", "name": "Gói 3 Ngày", "hours": 72, "price": 75000, "tag": "TIẾT KIỆM"},
    {"id": "7d", "name": "Gói 1 Tuần", "hours": 168, "price": 150000, "tag": "VIP"},
    {"id": "30d", "name": "Gói 1 Tháng", "hours": 720, "price": 299000, "tag": "PRO"},
    {"id": "forever", "name": "Gói Vĩnh Viễn", "hours": 0, "price": 499000, "tag": "UNLIMITED"},
]

LOGIN_ATTEMPTS: Dict[str, list] = defaultdict(list)


def check_rate_limit(key: str, limit: int = 10, window: int = 300) -> bool:
    now = time.time()
    LOGIN_ATTEMPTS[key] = [t for t in LOGIN_ATTEMPTS[key] if now - t < window]
    if len(LOGIN_ATTEMPTS[key]) >= limit:
        return False
    LOGIN_ATTEMPTS[key].append(now)
    return True


def extract_token(req: web.Request) -> str:
    auth = req.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth[7:].strip()
    return ""


def require_user(req: web.Request):
    sess = db.get_session(extract_token(req))
    if not sess or sess["role"] != "user" or not sess["key_id"]:
        raise web.HTTPUnauthorized(
            text=json.dumps({"error": "Phiên hết hạn hoặc Key không hợp lệ."}),
            content_type="application/json",
        )
    return sess


def require_admin(req: web.Request):
    sess = db.get_session(extract_token(req))
    if not sess or sess["role"] != "admin":
        raise web.HTTPForbidden(
            text=json.dumps({"error": "Không có quyền Admin."}),
            content_type="application/json",
        )
    return sess


def build_sepay_qr(amount: int, order_code: str) -> str:
    return (
        f"https://qr.sepay.vn/img?acc={quote(SEPAY_ACC)}"
        f"&bank={quote(SEPAY_BANK)}&amount={int(amount)}"
        f"&des={quote(order_code)}&template=compact"
    )


# ── Static Frontend (phẳng tại thư mục gốc) ─────────────────────────────────

async def handle_index(req: web.Request):
    return web.FileResponse(BASE_DIR / "index.html")


# ── Public Plans, SePay Order & Hòm thông báo ───────────────────────────────

async def api_plans(req: web.Request):
    return web.json_response({"plans": PLANS, "admin_telegram": "@indra6688"})


async def api_create_order(req: web.Request):
    if not SEPAY_ACC or not SEPAY_BANK:
        return web.json_response({"error": "Admin chưa cấu hình tài khoản SePay trên Server."}, status=500)

    body = await req.json()
    plan_id = str(body.get("plan_id", "")).strip()
    device_id = str(body.get("device_id", "")).strip()[:64]
    if not device_id:
        return web.json_response({"error": "Thiếu mã thiết bị."}, status=400)

    plan = next((p for p in PLANS if p["id"] == plan_id), None)
    if not plan:
        return web.json_response({"error": "Gói không tồn tại."}, status=400)

    order = db.create_order(device_id, plan["name"], plan["hours"], plan["price"], ttl_sec=600)
    return web.json_response({
        "order": order,
        "payment": {
            "bank": SEPAY_BANK,
            "account": SEPAY_ACC,
            "holder": SEPAY_HOLDER,
            "amount": order["amount"],
            "content": order["order_code"],
            "qr_url": build_sepay_qr(order["amount"], order["order_code"]),
        },
    })


async def api_check_order(req: web.Request):
    code = req.match_info["code"]
    order = db.get_order_by_code(code)
    if not order:
        return web.json_response({"error": "Không tìm thấy đơn hàng."}, status=404)
    return web.json_response({
        "status": order["status"],
        "key_code": order["key_code"] if order["status"] == "paid" else "",
        "expires_at": order["expires_at"],
    })


async def api_sepay_webhook(req: web.Request):
    # Xác thực API Key từ SePay (Header: Authorization: Apikey <KEY>)
    if SEPAY_API_KEY:
        auth_header = req.headers.get("Authorization", "").strip()
        expected = f"Apikey {SEPAY_API_KEY}"
        if not hmac.compare_digest(auth_header, expected):
            logger.warning("SePay webhook sai Apikey.")
            return web.json_response({"success": False, "error": "Unauthorized"}, status=401)

    try:
        payload = await req.json()
    except Exception:
        return web.json_response({"success": False, "error": "Invalid JSON"}, status=400)

    transfer_type = str(payload.get("transferType", "")).lower()
    amount = int(float(payload.get("transferAmount") or 0))
    content = str(payload.get("content") or payload.get("description") or "")

    if transfer_type != "in" or amount <= 0:
        return web.json_response({"success": True, "ignored": True})

    order = db.find_pending_order_in_content(content, amount)
    if not order:
        logger.info(f"SePay webhook không khớp đơn nào: amount={amount} content={content}")
        return web.json_response({"success": True, "matched": False})

    done = db.complete_order_and_notify(order["id"])
    logger.info(f"SePay xác nhận thành công đơn {order['order_code']} -> Key {done['key_code']}")
    return web.json_response({"success": True, "matched": True, "order_code": order["order_code"]})


async def api_inbox(req: web.Request):
    device_id = req.query.get("device_id", "").strip()[:64]
    if not device_id:
        return web.json_response({"items": [], "unread": 0})
    items = db.list_notifications(device_id)
    unread = sum(1 for x in items if not x["is_read"])
    return web.json_response({"items": items, "unread": unread})


async def api_inbox_read(req: web.Request):
    body = await req.json()
    device_id = str(body.get("device_id", "")).strip()[:64]
    if device_id:
        db.mark_notifications_read(device_id)
    return web.json_response({"ok": True})


# ── Auth (User Key & Admin Key) ─────────────────────────────────────────────

async def api_key_login(req: web.Request):
    ip = req.remote or "unknown"
    if not check_rate_limit(f"u:{ip}", limit=12, window=300):
        return web.json_response({"error": "Thử quá nhiều lần. Vui lòng đợi 5 phút."}, status=429)

    body = await req.json()
    key_code = str(body.get("key", "")).strip()
    device_id = str(body.get("device_id", "")).strip()[:64]
    if not key_code:
        return web.json_response({"error": "Vui lòng nhập Key kích hoạt."}, status=400)

    key_info, err = db.activate_or_validate_key(key_code, device_id)
    if err or not key_info:
        return web.json_response({"error": err or "Key không hợp lệ."}, status=401)

    token = db.create_session("user", key_id=key_info["id"])
    return web.json_response({
        "token": token,
        "role": "user",
        "key": key_info,
        "needs_telegram": not bool(key_info.get("tg_handle")),
    })


async def api_admin_login(req: web.Request):
    ip = req.remote or "unknown"
    if not check_rate_limit(f"adm:{ip}", limit=5, window=300):
        return web.json_response({"error": "Quá số lần thử Key Admin. Đợi 5 phút."}, status=429)

    body = await req.json()
    raw_key = str(body.get("admin_key", "")).strip()
    if not raw_key or not db.verify_admin_key(raw_key):
        return web.json_response({"error": "Sai Key đăng nhập Admin."}, status=401)

    token = db.create_session("admin", key_id=None, ttl_seconds=86400)
    return web.json_response({"token": token, "role": "admin"})


async def api_logout(req: web.Request):
    token = extract_token(req)
    if token:
        db.delete_session(token)
    return web.json_response({"ok": True})


# ── User Mandatory Telegram Bind & Telethon Controls ────────────────────────

async def api_me(req: web.Request):
    sess = require_user(req)
    key_info = db.get_key_by_id(sess["key_id"])
    return web.json_response({
        "key": key_info,
        "needs_telegram": not bool(key_info and key_info.get("tg_handle")),
        "tg": tgm.build_user_state(sess["key_id"]),
    })


async def api_bind_telegram(req: web.Request):
    sess = require_user(req)
    body = await req.json()
    tg_handle = str(body.get("telegram", "")).strip()
    if len(tg_handle) < 3:
        return web.json_response({"error": "Vui lòng nhập @username hoặc SĐT Telegram hợp lệ."}, status=400)
    db.bind_user_telegram(sess["key_id"], tg_handle)
    return web.json_response({"ok": True, "tg_handle": tg_handle})

async def api_tg_send_otp(req: web.Request):
    sess = require_user(req)
    body = await req.json()
    try:
        res = await tgm.send_otp(
            sess["key_id"],
            body.get("api_id", ""),
            str(body.get("api_hash", "")),
            str(body.get("phone", "")),
        )
        return web.json_response(res)
    except Exception as e:
        return web.json_response({"error": str(e)}, status=400)

async def api_tg_verify_otp(req: web.Request):
    sess = require_user(req)
    body = await req.json()
    try:
        res = await tgm.verify_otp(
            sess["key_id"],
            str(body.get("code", "")),
            str(body.get("password_2fa", "")),
        )
        return web.json_response(res)
    except Exception as e:
        return web.json_response({"error": str(e)}, status=400)


async def api_tg_logout(req: web.Request):
    sess = require_user(req)
    await tgm.logout_tg(sess["key_id"])
    return web.json_response({"ok": True, "tg": tgm.build_user_state(sess["key_id"])})


async def api_tg_config(req: web.Request):
    sess = require_user(req)
    body = await req.json()
    target = str(body.get("target", "")).strip().lstrip("@")
    fixed_msg = str(body.get("fixed_msg", "")).strip()
    use_random = bool(body.get("use_random", False))
    try:
        interval_sec = int(body.get("interval_sec", 90))
    except Exception:
        interval_sec = 90
    if interval_sec < 10:
        return web.json_response({"error": "Thời gian giãn cách (Interval) tối thiểu 10 giây."}, status=400)

    db.save_tg_config(
        sess["key_id"],
        target=target,
        fixed_msg=fixed_msg,
        use_random=use_random,
        interval_sec=interval_sec,
    )
    return web.json_response({"ok": True, "tg": tgm.build_user_state(sess["key_id"])})


async def api_tg_pool_add(req: web.Request):
    sess = require_user(req)
    body = await req.json()
    text = str(body.get("text", "")).strip()
    if not text:
        return web.json_response({"error": "Nội dung tin ngẫu nhiên không được để trống."}, status=400)
    cfg = db.get_tg_config(sess["key_id"])
    pool = cfg["random_pool"]
    pool.append(text)
    db.save_tg_config(sess["key_id"], random_pool=pool)
    return web.json_response({"ok": True, "tg": tgm.build_user_state(sess["key_id"])})


async def api_tg_pool_delete(req: web.Request):
    sess = require_user(req)
    idx = int(req.match_info["idx"])
    cfg = db.get_tg_config(sess["key_id"])
    pool = cfg["random_pool"]
    if 0 <= idx < len(pool):
        pool.pop(idx)
        db.save_tg_config(sess["key_id"], random_pool=pool)
    return web.json_response({"ok": True, "tg": tgm.build_user_state(sess["key_id"])})


async def api_tg_pool_clear(req: web.Request):
    sess = require_user(req)
    db.save_tg_config(sess["key_id"], random_pool=[])
    return web.json_response({"ok": True, "tg": tgm.build_user_state(sess["key_id"])})


async def api_tg_run(req: web.Request):
    sess = require_user(req)
    try:
        await tgm.start_loop(sess["key_id"])
        return web.json_response({"ok": True, "tg": tgm.build_user_state(sess["key_id"])})
    except Exception as e:
        return web.json_response({"error": str(e)}, status=400)


async def api_tg_stop(req: web.Request):
    sess = require_user(req)
    await tgm.stop_loop(sess["key_id"])
    return web.json_response({"ok": True, "tg": tgm.build_user_state(sess["key_id"])})


# ── Admin Panel Endpoints ───────────────────────────────────────────────────

async def api_admin_overview(req: web.Request):
    require_admin(req)
    keys = db.list_access_keys()
    orders = db.list_orders(40)
    return web.json_response({
        "revenue": db.get_total_revenue(),
        "total_keys": len(keys),
        "running_bots": tgm.count_running_tasks(),
        "keys": keys,
        "orders": orders,
    })


async def api_admin_create_key(req: web.Request):
    require_admin(req)
    body = await req.json()
    try:
        item = db.create_access_key(
            str(body.get("plan_name", "VIP 1 Ngày")),
            int(body.get("duration_hours", 24)),
            max(0, int(body.get("price", 0))),
            str(body.get("custom_key", "")),
        )
        return web.json_response({"ok": True, "key": item})
    except Exception:
        return web.json_response({"error": "Key đã tồn tại."}, status=400)


async def api_admin_approve_order(req: web.Request):
    require_admin(req)
    order_id = int(req.match_info["id"])
    done = db.complete_order_and_notify(order_id)
    if not done:
        return web.json_response({"error": "Không tìm thấy đơn hàng."}, status=404)
    return web.json_response({"ok": True, "order": done})


async def api_admin_revoke_key(req: web.Request):
    require_admin(req)
    key_id = int(req.match_info["id"])
    await tgm.logout_tg(key_id)
    db.revoke_access_key(key_id)
    return web.json_response({"ok": True})


async def api_admin_delete_key(req: web.Request):
    require_admin(req)
    key_id = int(req.match_info["id"])
    await tgm.logout_tg(key_id)
    db.delete_access_key(key_id)
    return web.json_response({"ok": True})


async def api_admin_change_key(req: web.Request):
    require_admin(req)
    body = await req.json()
    old_key = str(body.get("old_key", "")).strip()
    new_key = str(body.get("new_key", "")).strip()
    if len(new_key) < 8:
        return web.json_response({"error": "Key Admin mới tối thiểu 8 ký tự."}, status=400)
    if not db.verify_admin_key(old_key):
        return web.json_response({"error": "Key Admin hiện tại không đúng."}, status=400)
    db.update_admin_key(new_key)
    new_token = db.create_session("admin", key_id=None, ttl_seconds=86400)
    return web.json_response({"ok": True, "token": new_token})


# ── App Bootstrap ───────────────────────────────────────────────────────────

async def on_shutdown(app):
    await tgm.shutdown_all()


def create_app() -> web.Application:
    db.init_db(DEFAULT_ADMIN_KEY)
    app = web.Application()
    app.on_shutdown.append(on_shutdown)

    app.router.add_get("/", handle_index)
    app.router.add_get("/api/plans", api_plans)
    app.router.add_post("/api/orders/create", api_create_order)
    app.router.add_get("/api/orders/{code}", api_check_order)
    app.router.add_post("/api/sepay/webhook", api_sepay_webhook)
    app.router.add_get("/api/inbox", api_inbox)
    app.router.add_post("/api/inbox/read", api_inbox_read)

    app.router.add_post("/api/auth/key-login", api_key_login)
    app.router.add_post("/api/auth/admin-login", api_admin_login)
    app.router.add_post("/api/auth/logout", api_logout)

    app.router.add_get("/api/me", api_me)
    app.router.add_post("/api/user/bind-telegram", api_bind_telegram)
    app.router.add_post("/api/tg/send-otp", api_tg_send_otp)
    app.router.add_post("/api/tg/verify-otp", api_tg_verify_otp)
    app.router.add_post("/api/tg/logout", api_tg_logout)
    app.router.add_post("/api/tg/config", api_tg_config)
    app.router.add_post("/api/tg/pool/add", api_tg_pool_add)
    app.router.add_delete("/api/tg/pool/{idx}", api_tg_pool_delete)
    app.router.add_post("/api/tg/pool/clear", api_tg_pool_clear)
    app.router.add_post("/api/tg/run", api_tg_run)
    app.router.add_post("/api/tg/stop", api_tg_stop)

    app.router.add_get("/api/admin/overview", api_admin_overview)
    app.router.add_post("/api/admin/keys", api_admin_create_key)
    app.router.add_post("/api/admin/orders/{id}/approve", api_admin_approve_order)
    app.router.add_post("/api/admin/keys/{id}/revoke", api_admin_revoke_key)
    app.router.add_delete("/api/admin/keys/{id}", api_admin_delete_key)
    app.router.add_post("/api/admin/change-key", api_admin_change_key)

    return app


if __name__ == "__main__":
    print("=" * 56)
    print(f"INDRA TELEGRAM ENGINE RUNNING: http://{HOST}:{PORT}")
    print("SePay Webhook: /api/sepay/webhook | Admin: @indra6688")
    print("=" * 56)
    web.run_app(create_app(), host=HOST, port=PORT)
