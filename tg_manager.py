# tg_manager.py — Telethon đa người dùng (tự nhập TG_API_ID & TG_API_HASH trên Web)
import time
import random
import asyncio
import logging
from collections import deque
from typing import Dict, Any, Optional

from telethon import TelegramClient, errors
from telethon.sessions import StringSession

import database as db

logger = logging.getLogger("TGManager")


class UserTGState:
    def __init__(self, key_id: int):
        self.key_id = key_id
        self.client: Optional[TelegramClient] = None
        self.pending_phone: str = ""
        self.phone_code_hash: str = ""
        self.running: bool = False
        self.task: Optional[asyncio.Task] = None
        self.sent_count: int = 0
        self.logs: deque = deque(maxlen=35)

    def add_log(self, text: str, level: str = "info"):
        ts = time.strftime("%H:%M:%S")
        self.logs.appendleft({"time": ts, "text": text, "level": level})


STATES: Dict[int, UserTGState] = {}


def get_runtime(key_id: int) -> UserTGState:
    if key_id not in STATES:
        STATES[key_id] = UserTGState(key_id)
    return STATES[key_id]


async def ensure_client_connected(key_id: int) -> Optional[TelegramClient]:
    st = get_runtime(key_id)
    if st.client and st.client.is_connected():
        if await st.client.is_user_authorized():
            return st.client

    cfg = db.get_tg_config(key_id)
    sess_str = cfg.get("string_session") or ""
    api_id = int(cfg.get("api_id") or 0)
    api_hash = (cfg.get("api_hash") or "").strip()
    if not sess_str or not api_id or not api_hash:
        return None

    client = TelegramClient(StringSession(sess_str), api_id, api_hash)
    await client.connect()
    if await client.is_user_authorized():
        st.client = client
        return client
    await client.disconnect()
    return None


async def send_otp(key_id: int, api_id_raw: Any, api_hash_raw: str, phone: str) -> Dict[str, Any]:
    cfg = db.get_tg_config(key_id)

    raw_id = str(api_id_raw or "").strip()
    if raw_id:
        try:
            api_id = int(raw_id)
        except ValueError:
            raise ValueError("TG_API_ID phải là dãy số hợp lệ.")
    else:
        api_id = int(cfg.get("api_id") or 0)

    api_hash = str(api_hash_raw or "").strip() or (cfg.get("api_hash") or "").strip()
    if api_id <= 0 or len(api_hash) < 10:
        raise ValueError("Vui lòng nhập đầy đủ TG_API_ID và TG_API_HASH của bạn.")

    phone = phone.strip().replace(" ", "")
    if not phone.startswith("+"):
        raise ValueError("Số điện thoại phải có mã quốc gia (ví dụ: +84912345678).")

    db.save_tg_config(key_id, api_id=api_id, api_hash=api_hash)

    st = get_runtime(key_id)
    if st.client:
        try:
            await st.client.disconnect()
        except Exception:
            pass

    client = TelegramClient(StringSession(), api_id, api_hash)
    await client.connect()
    try:
        sent = await client.send_code_request(phone)
    except Exception as e:
        await client.disconnect()
        raise ValueError(f"Không gửi được OTP (kiểm tra lại API_ID / API_HASH / SĐT): {e}")

    st.client = client
    st.pending_phone = phone
    st.phone_code_hash = sent.phone_code_hash
    st.add_log(f"Đã gửi mã OTP tới {phone}", "info")
    return {"ok": True, "phone": phone}


async def verify_otp(key_id: int, code: str, password_2fa: str = "") -> Dict[str, Any]:
    st = get_runtime(key_id)
    if not st.client or not st.pending_phone:
        raise ValueError("Chưa gửi mã OTP. Hãy nhập API_ID, API_HASH, SĐT và bấm Gửi OTP trước.")

    code = code.strip().replace(" ", "")
    try:
        if password_2fa:
            await st.client.sign_in(password=password_2fa)
        else:
            await st.client.sign_in(
                phone=st.pending_phone,
                code=code,
                phone_code_hash=st.phone_code_hash,
            )
    except errors.SessionPasswordNeededError:
        return {"need_2fa": True, "message": "Tài khoản bật bảo mật 2 lớp (2FA). Vui lòng nhập mật khẩu đám mây."}
    except errors.PhoneCodeInvalidError:
        raise ValueError("Mã OTP không chính xác.")
    except errors.PhoneCodeExpiredError:
        raise ValueError("Mã OTP đã hết hạn. Vui lòng gửi lại mã mới.")

    me = await st.client.get_me()
    sess_str = st.client.session.save()
    display_name = f"{me.first_name or ''} (+{me.phone})".strip()
    db.save_tg_config(
        key_id,
        phone=st.pending_phone,
        string_session=sess_str,
        tg_account_name=display_name,
    )
    st.pending_phone = ""
    st.phone_code_hash = ""
    st.add_log(f"Đăng nhập Telegram thành công: {display_name}", "ok")
    return {"ok": True, "account_name": display_name}


async def logout_tg(key_id: int):
    await stop_loop(key_id)
    st = get_runtime(key_id)
    if st.client:
        try:
            await st.client.log_out()
        except Exception:
            try:
                await st.client.disconnect()
            except Exception:
                pass
        st.client = None
    db.save_tg_config(
        key_id,
        api_id=0,
        api_hash="",
        phone="",
        string_session="",
        tg_account_name="",
    )
    st.add_log("Đã đăng xuất và xóa toàn bộ session + API Telegram.", "warn")


async def _forwarder_loop(key_id: int):
    st = get_runtime(key_id)
    st.add_log("Khởi động vòng lặp gửi tin nhắn Telegram...", "ok")
    while st.running:
        try:
            cfg = db.get_tg_config(key_id)
            target_raw = (cfg.get("target") or "").strip().lstrip("@")
            pool = cfg.get("random_pool") or []
            use_rand = bool(cfg.get("use_random"))
            fixed_msg = (cfg.get("fixed_msg") or "").strip()

            msg = random.choice(pool) if (use_rand and pool) else fixed_msg
            if not target_raw or not msg:
                st.add_log("Thiếu Target hoặc nội dung tin nhắn, tự tạm dừng.", "err")
                st.running = False
                break

            client = await ensure_client_connected(key_id)
            if not client:
                st.add_log("Mất kết nối tài khoản Telegram, hãy đăng nhập lại.", "err")
                st.running = False
                break

            entity = await client.get_entity(target_raw)
            await client.send_message(entity, msg)
            st.sent_count += 1
            st.add_log(f"[✓] Đã gửi tới @{target_raw}: {msg[:60]}", "ok")
        except asyncio.CancelledError:
            break
        except Exception as e:
            st.add_log(f"[!] Lỗi gửi tin: {e}", "err")

        cfg_wait = db.get_tg_config(key_id)
        wait_sec = max(10, int(cfg_wait.get("interval_sec") or 90))
        try:
            await asyncio.sleep(wait_sec)
        except asyncio.CancelledError:
            break

    st.running = False
    st.add_log("Đã dừng vòng lặp gửi tin.", "warn")


async def start_loop(key_id: int):
    st = get_runtime(key_id)
    if st.running:
        return
    cfg = db.get_tg_config(key_id)
    client = await ensure_client_connected(key_id)
    if not client:
        raise ValueError("Chưa đăng nhập tài khoản Telegram (cần nhập API_ID, API_HASH, SĐT & OTP trước).")
    if not (cfg.get("target") or "").strip():
        raise ValueError("Chưa nhập Target (@bot hoặc @username nhận tin).")
    if cfg.get("use_random"):
        if not cfg.get("random_pool"):
            raise ValueError("Đang bật chế độ Ngẫu nhiên nhưng Kho tin đang trống.")
    else:
        if not (cfg.get("fixed_msg") or "").strip():
            raise ValueError("Chưa nhập nội dung tin nhắn cố định.")

    st.running = True
    st.task = asyncio.create_task(_forwarder_loop(key_id))


async def stop_loop(key_id: int):
    st = get_runtime(key_id)
    st.running = False
    if st.task and not st.task.done():
        st.task.cancel()
        try:
            await st.task
        except asyncio.CancelledError:
            pass
    st.task = None


async def shutdown_all():
    for kid in list(STATES.keys()):
        await stop_loop(kid)
        st = STATES[kid]
        if st.client:
            try:
                await st.client.disconnect()
            except Exception:
                pass


def build_user_state(key_id: int) -> Dict[str, Any]:
    cfg = db.get_tg_config(key_id)
    st = get_runtime(key_id)
    return {
        "tg_logged_in": bool(cfg.get("string_session")),
        "tg_account_name": cfg.get("tg_account_name") or "",
        "api_id": int(cfg.get("api_id") or 0),
        "has_api_hash": bool(cfg.get("api_hash")),
        "phone": cfg.get("phone") or "",
        "target": cfg.get("target") or "",
        "fixed_msg": cfg.get("fixed_msg") or "",
        "random_pool": cfg.get("random_pool") or [],
        "use_random": bool(cfg.get("use_random")),
        "interval_sec": int(cfg.get("interval_sec") or 90),
        "running": st.running,
        "sent_count": st.sent_count,
        "logs": list(st.logs),
    }


def count_running_tasks() -> int:
    return sum(1 for st in STATES.values() if st.running)
