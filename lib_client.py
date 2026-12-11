"""HTTP client for ZJU Library Space Reservation System & ZJU CAS SSO."""

from __future__ import annotations

import datetime as _dt
import html
import json
import os
import re
import time
import warnings
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qs, urljoin, urlparse

warnings.filterwarnings("ignore", message="urllib3 v2 only supports OpenSSL.*")
import requests

from crypto_utils import aes_decrypt_text, aes_encrypt_json, cas_rsa_encrypt

LIB_BASE_URL = "https://booking.lib.zju.edu.cn"
CAS_LOGIN_URL = "https://zjuam.zju.edu.cn/cas/login"
CAS_SERVICE_URL = f"{LIB_BASE_URL}/api/cas/cas"
CAS_PUBKEY_URL = "https://zjuam.zju.edu.cn/cas/v2/getPubKey"
CAS_KAPTCHA_STATUS_URL = "https://zjuam.zju.edu.cn/cas/v2/getKaptchaStatus"

DEFAULT_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


class LibError(Exception):
    """Base error for ZJU library booking client."""


class AuthError(LibError):
    """Raised when authentication fails."""


class AuthExpiredError(AuthError):
    """Raised when bearer token is missing or expired (code 10001)."""


class CaptchaRequiredError(AuthError):
    """Raised when CAS requires an interactive CAPTCHA."""


def _normalize_bearer_token(raw_token: str) -> str:
    token = raw_token.strip()
    if token.lower().startswith("bearer"):
        token = token[6:].strip()
    return token


class ZJULibClient:
    """Client for booking.lib.zju.edu.cn using pure HTTP requests."""

    def __init__(
        self,
        token: Optional[str] = None,
        base_url: str = LIB_BASE_URL,
        timeout: float = 10.0,
        token_cache_path: Optional[Path] = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.token_cache_path = token_cache_path
        self.token: str = _normalize_bearer_token(token) if token else ""
        self.member: dict[str, Any] = {}
        self.time_offset_sec: float = 0.0  # server_ts - local_ts

        self.session = requests.Session()
        ca_bundle = requests.certs.where()
        if not os.path.exists(ca_bundle):
            for fallback_ca in ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt"):
                if os.path.exists(fallback_ca):
                    self.session.verify = fallback_ca
                    break
        self.session.headers.update(
            {
                "User-Agent": DEFAULT_UA,
                "Accept": "*/*",
            }
        )

    @property
    def auth_header_value(self) -> str:
        return f"bearer{self.token}" if self.token else ""

    def load_cached_token(self) -> Optional[str]:
        if not self.token_cache_path or not self.token_cache_path.exists():
            return None
        try:
            data = json.loads(self.token_cache_path.read_text(encoding="utf-8"))
            cached = _normalize_bearer_token(str(data.get("token", "")))
            if cached:
                self.token = cached
                self.member = data.get("member", {}) or {}
                return self.token
        except Exception:
            return None
        return None

    def save_cached_token(self) -> None:
        if not self.token_cache_path or not self.token:
            return
        payload = {
            "token": self.token,
            "member": self.member,
            "saved_at": _dt.datetime.now().isoformat(timespec="seconds"),
        }
        self.token_cache_path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        try:
            os.chmod(self.token_cache_path, 0o600)
        except OSError:
            pass

    def clear_cached_token(self) -> None:
        if self.token_cache_path and self.token_cache_path.exists():
            try:
                self.token_cache_path.unlink()
            except OSError:
                pass

    def server_now(self) -> _dt.datetime:
        """Return current datetime estimated in server clock."""
        return _dt.datetime.fromtimestamp(time.time() + self.time_offset_sec)

    def _api_post(
        self,
        path: str,
        data: Optional[dict[str, Any]] = None,
        encrypt_payload: bool = False,
        require_auth: bool = True,
    ) -> dict[str, Any]:
        if require_auth and not self.token:
            raise AuthExpiredError("未设置登录 Token，请先登录或提供 Token。")

        body: dict[str, Any] = dict(data or {})
        if encrypt_payload:
            body = {"aesjson": aes_encrypt_json(body, now=self.server_now())}

        headers: dict[str, str] = {
            "Accept": "application/json, text/plain, */*",
            "Content-Type": "application/json",
            "Origin": self.base_url,
            "Referer": f"{self.base_url}/h5/index.html",
            "X-Requested-With": "XMLHttpRequest",
            "lang": "zh",
        }
        if self.token:
            auth_val = self.auth_header_value
            headers["authorization"] = auth_val
            body["authorization"] = auth_val

        url = f"{self.base_url}{path}"
        resp = self.session.post(url, json=body, headers=headers, timeout=self.timeout)
        resp.raise_for_status()
        result = resp.json()

        code = str(result.get("code", ""))
        if code == "10001":
            raise AuthExpiredError(result.get("msg") or "登录状态已失效 (code=10001)")
        return result

    def sync_time(self) -> tuple[_dt.datetime, float]:
        """Synchronize local clock offset against `/api/index/time`."""
        t0 = time.time()
        res = self._api_post("/api/index/time", data={}, require_auth=False)
        t1 = time.time()
        if str(res.get("code")) != "1":
            raise LibError(f"获取服务器时间失败: {res}")

        raw_time = float(res["data"]["time"])
        server_ts = raw_time / 29.0 - 509.0
        local_mid = (t0 + t1) / 2.0
        self.time_offset_sec = server_ts - local_mid
        return _dt.datetime.fromtimestamp(server_ts), self.time_offset_sec

    def get_config(self) -> dict[str, Any]:
        """Fetch and decrypt `/api/index/config`."""
        res = self._api_post("/api/index/config", data={}, require_auth=False)
        if str(res.get("code")) != "1":
            raise LibError(f"获取系统配置失败: {res}")
        encrypted_data = res.get("data")
        if isinstance(encrypted_data, str):
            decrypted = aes_decrypt_text(encrypted_data, now=self.server_now())
            return json.loads(decrypted)
        return encrypted_data if isinstance(encrypted_data, dict) else {}

    def login_cas(self, username: str, password: str) -> str:
        """Authenticate via ZJU CAS SSO and exchange `cas` ticket for bearer token."""
        if not username or not password:
            raise AuthError("学号/账号和密码不能为空。")

        # 1. Load CAS login page for execution token (never send cross-site Origin on GET)
        cas_nav_headers = {
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        }
        login_page = self.session.get(
            CAS_LOGIN_URL,
            params={"service": CAS_SERVICE_URL},
            headers=cas_nav_headers,
            timeout=self.timeout,
        )
        login_page.raise_for_status()
        cas_param = _extract_cas_from_url(login_page.url)
        if cas_param:
            user_res = self._api_post(
                "/api/cas/user",
                data={"cas": cas_param},
                require_auth=False,
            )
            if str(user_res.get("code")) == "1":
                member = user_res.get("member") or {}
                token = _normalize_bearer_token(str(member.get("token", "")))
                if token:
                    self.token = token
                    self.member = member
                    self.save_cached_token()
                    return self.token

        exec_match = (
            re.search(r'name=["\']execution["\'][^>]*value=["\']([^"\']+)["\']', login_page.text)
            or re.search(r'value=["\']([^"\']+)["\'][^>]*name=["\']execution["\']', login_page.text)
        )
        if not exec_match:
            raise AuthError("未能从浙大统一身份认证页面提取 execution 参数。")
        execution = exec_match.group(1)

        # 2. Check whether CAS currently enforces a CAPTCHA
        cas_xhr_headers = {
            "Accept": "application/json, text/javascript, */*; q=0.01",
            "Referer": login_page.url,
            "X-Requested-With": "XMLHttpRequest",
        }
        kaptcha_resp = self.session.get(
            CAS_KAPTCHA_STATUS_URL,
            headers=cas_xhr_headers,
            timeout=self.timeout,
        )
        kaptcha_resp.raise_for_status()
        if kaptcha_resp.text.strip().lower() == "true":
            raise CaptchaRequiredError(
                "浙大统一身份认证当前触发了图形验证码，脚本不自动破解验证码；"
                "请在浏览器完成登录后获取 sessionStorage 中的 token 填入配置。"
            )

        # 3. Fetch RSA public key and encrypt reversed password
        pubkey_resp = self.session.get(
            CAS_PUBKEY_URL,
            headers=cas_xhr_headers,
            timeout=self.timeout,
        )
        pubkey_resp.raise_for_status()
        pubkey = pubkey_resp.json()
        enc_pwd = cas_rsa_encrypt(password, pubkey["modulus"], pubkey["exponent"])

        # 4. Submit CAS form and follow redirects manually to capture `cas` query param
        form_data = {
            "username": username,
            "password": enc_pwd,
            "execution": execution,
            "_eventId": "submit",
            "rememberMe": "true",
        }
        cas_post_headers = {
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Origin": "https://zjuam.zju.edu.cn",
            "Referer": login_page.url,
        }
        next_url: Optional[str] = CAS_LOGIN_URL
        cas_param: Optional[str] = None
        resp = self.session.post(
            CAS_LOGIN_URL,
            params={"service": CAS_SERVICE_URL},
            data=form_data,
            headers=cas_post_headers,
            allow_redirects=False,
            timeout=self.timeout,
        )

        for _ in range(10):
            cas_param = _extract_cas_from_url(resp.url)
            if cas_param:
                break

            if resp.status_code in (301, 302, 303, 307, 308):
                location = resp.headers.get("Location", "")
                cas_param = _extract_cas_from_url(location)
                if cas_param:
                    break
                next_url = urljoin(resp.url, location)
                resp = self.session.get(
                    next_url,
                    headers=cas_nav_headers,
                    allow_redirects=False,
                    timeout=self.timeout,
                )
                continue

            # Returned 200 without redirecting to service -> likely invalid credentials or error
            err_match = re.search(
                r'id=["\']errormsg["\'][^>]*>(.*?)</p>',
                resp.text,
                re.S | re.I,
            )
            err_text = re.sub(r"<[^>]+>", "", html.unescape(err_match.group(1))).strip() if err_match else ""
            if "验证码" in resp.text and "kaptcha" in resp.text.lower() and not err_text:
                err_text = "登录页要求验证码"
            raise AuthError(f"浙大统一身份认证登录失败: {err_text or f'HTTP {resp.status_code}'}")

        if not cas_param:
            raise AuthError("CAS 重定向链中未找到 cas 授权参数，请检查账号密码或是否触发额外验证。")

        # 5. Exchange `cas` param for library bearer token
        user_res = self._api_post(
            "/api/cas/user",
            data={"cas": cas_param},
            require_auth=False,
        )
        if str(user_res.get("code")) != "1":
            raise AuthError(f"换取图书馆登录 Token 失败: {user_res.get('msg') or user_res}")

        member = user_res.get("member") or {}
        token = _normalize_bearer_token(str(member.get("token", "")))
        if not token:
            raise AuthError(f"响应中缺少 member.token: {user_res}")

        self.token = token
        self.member = member
        self.save_cached_token()
        return self.token

    def get_seat_tree(self) -> Any:
        res = self._api_post("/api/Seat/tree", data={})
        if str(res.get("code")) != "1":
            raise LibError(f"获取场馆区域树失败: {res}")
        return res.get("data", [])

    def list_areas(
        self,
        date_str: Optional[str] = None,
        search: str = "",
        page_size: int = 100,
    ) -> list[dict[str, Any]]:
        """List seat-booking areas via `/reserve/index/list` (returns `code == 0`)."""
        items: list[dict[str, Any]] = []
        page = 1
        while True:
            payload: dict[str, Any] = {
                "id": "1",
                "size": page_size,
                "page": page,
            }
            if date_str:
                payload["date"] = date_str
            if search:
                payload["name"] = search

            res = self._api_post("/reserve/index/list", data=payload)
            if str(res.get("code")) != "0":
                raise LibError(f"获取场馆空间列表失败: {res}")
            data = res.get("data") or {}
            page_list = data.get("list") or []
            total = int(data.get("count") or len(page_list))
            items.extend(page_list)
            if not page_list or len(items) >= total:
                break
            page += 1
        return items

    def get_seat_dates(self, area_id: int) -> list[dict[str, Any]]:
        res = self._api_post("/api/Seat/date", data={"build_id": int(area_id)})
        if str(res.get("code")) != "1":
            raise LibError(f"获取可预约日期/时段失败: {res}")
        return res.get("data") or []

    def get_seats(
        self,
        area_id: int,
        segment_id: Any,
        day: str,
        start_time: str,
        end_time: str,
        label_ids: Optional[list[int]] = None,
    ) -> list[dict[str, Any]]:
        payload: dict[str, Any] = {
            "area": int(area_id),
            "segment": segment_id,
            "day": day,
            "startTime": start_time,
            "endTime": end_time,
        }
        if label_ids:
            payload["label_id"] = ",".join(str(x) for x in label_ids if int(x) != -1)
        res = self._api_post("/api/Seat/seat", data=payload)
        if str(res.get("code")) != "1":
            raise LibError(f"获取座位列表失败: {res}")
        return res.get("data") or []

    def confirm_seat(self, seat_id: Any, segment_id: Any) -> dict[str, Any]:
        payload = {"seat_id": seat_id, "segment": segment_id}
        return self._api_post("/api/Seat/confirm", data=payload, encrypt_payload=True)

    def get_my_seats(self, page: int = 1, limit: int = 20) -> Any:
        res = self._api_post("/api/Member/seat", data={"page": page, "limit": limit})
        if str(res.get("code")) != "1":
            raise LibError(f"查询我的座位预约失败: {res}")
        return res.get("data")

    def get_active_seat_bookings(self, day: Optional[str] = None) -> list[dict[str, Any]]:
        """Return active seat bookings (status 1/2/9), optionally filtered by `YYYY-MM-DD`."""
        data = self.get_my_seats(page=1, limit=50)
        if isinstance(data, dict):
            records = data.get("data") or []
        elif isinstance(data, list):
            records = data
        else:
            records = []

        active: list[dict[str, Any]] = []
        day_mmdd = day[5:] if day and len(day) == 10 and day[4] == "-" else day
        inactive_words = ("已结束", "取消", "签退", "违约", "失效")
        active_words = ("使用中", "待签到", "暂离", "预约成功", "已预约")
        for item in records:
            if not isinstance(item, dict):
                continue
            status_str = str(item.get("status", ""))
            status_name = str(item.get("statusName", ""))
            if any(w in status_name for w in inactive_words):
                continue
            is_active = status_str in {"1", "2", "3", "9"} or any(
                w in status_name for w in active_words
            )
            if not is_active:
                continue
            item_day = str(item.get("day", ""))
            if day and item_day not in {day, day_mmdd}:
                continue
            active.append(item)
        return active

    def cancel_booking(self, booking_id: Any) -> dict[str, Any]:
        """Cancel an upcoming reservation via `/api/Space/cancel`."""
        return self._api_post("/api/Space/cancel", data={"id": booking_id})

    def checkout_booking(self, booking_id: Any) -> dict[str, Any]:
        """Check out / release an in-use seat via `/api/Space/checkout`."""
        return self._api_post("/api/Space/checkout", data={"id": booking_id})


def _extract_cas_from_url(url: str) -> Optional[str]:
    if not url:
        return None
    parsed = urlparse(url)
    for part in (parsed.query, parsed.fragment):
        if not part:
            continue
        query_str = part.split("?", 1)[1] if "?" in part else part
        qs = parse_qs(query_str)
        if "cas" in qs and qs["cas"]:
            return qs["cas"][0]
    return None
