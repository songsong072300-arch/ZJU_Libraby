#!/usr/bin/python3
"""ZJU Library seat reservation script.

Supports:
- Prioritized multi-area seat grabbing (e.g. 主馆-二层-二层北 -> 主馆-二层-二层南 -> ...)
- Scheduled opening grab (`schedule`), continuous snipe polling (`snipe`), and combined (`auto`)
- Active reservation conflict detection & optional opt-in `--replace-existing` seat switching
"""

from __future__ import annotations

import argparse
import datetime as _dt
import getpass
import json
import os
import re
import signal
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from crypto_utils import aes_encrypt_json
from lib_client import (
    AuthError,
    AuthExpiredError,
    CaptchaRequiredError,
    LibError,
    ZJULibClient,
)

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH = BASE_DIR / "config.json"
DEFAULT_TOKEN_CACHE = BASE_DIR / ".token_cache.json"

_STOP_REQUESTED = False

_CN_FLOOR_MAP = {
    "1层": "一层",
    "2层": "二层",
    "3层": "三层",
    "4层": "四层",
    "5层": "五层",
    "6层": "六层",
    "7层": "七层",
    "8层": "八层",
    "9层": "九层",
}

_DUPLICATE_BOOKING_KEYWORDS = (
    "已有预约",
    "只能预约",
    "不可重复",
    "重复预约",
    "不能同时",
    "存在预约",
    "先取消",
)


@dataclass
class AreaTarget:
    area_id: int
    label: str
    preferred_seats: Optional[list[str]] = None


def _handle_sigint(signum: int, frame: Any) -> None:
    global _STOP_REQUESTED
    _STOP_REQUESTED = True
    print("\n[!] 收到中断信号，正在安全退出...", flush=True)


def _log(msg: str) -> None:
    now_str = _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    print(f"[{now_str}] {msg}", flush=True)


def load_config(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"配置文件格式错误（应为 JSON 对象）: {path}")
    return data


def normalize_area_text(text: str) -> str:
    s = re.sub(r"[\s\-_/]+", "", str(text or "").strip()).lower()
    for digit_floor, cn_floor in _CN_FLOOR_MAP.items():
        s = s.replace(digit_floor, cn_floor)
    return s


def resolve_target_date(
    date_spec: str,
    server_now: _dt.datetime,
    dates_data: Optional[list[dict[str, Any]]] = None,
) -> str:
    spec = (date_spec or "latest").strip().lower()
    if spec == "today":
        return server_now.strftime("%Y-%m-%d")
    if spec == "tomorrow":
        return (server_now + _dt.timedelta(days=1)).strftime("%Y-%m-%d")
    if spec == "latest":
        if dates_data:
            return str(dates_data[-1]["day"])
        return (server_now + _dt.timedelta(days=1)).strftime("%Y-%m-%d")
    return date_spec.strip()


def parse_open_datetime(open_time_str: str, server_now: _dt.datetime) -> _dt.datetime:
    text = open_time_str.strip()
    if len(text) == 5:
        text = f"{text}:00"
    if len(text) == 8:
        hh, mm, ss = (int(x) for x in text.split(":"))
        return server_now.replace(hour=hh, minute=mm, second=ss, microsecond=0)
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return _dt.datetime.strptime(text, fmt)
        except ValueError:
            continue
    raise ValueError(f"无法解析开放时间 '{open_time_str}'，请使用 HH:MM:SS 或 YYYY-MM-DD HH:MM:SS")


def _normalize_seat_name(name: str) -> str:
    s = str(name).strip()
    stripped = s.lstrip("0")
    return stripped if stripped else ("0" if s else "")


def pick_segment(
    day_entry: dict[str, Any],
    prefer_start: Optional[str] = None,
    prefer_end: Optional[str] = None,
) -> Optional[dict[str, Any]]:
    times = day_entry.get("times") or []
    valid_times: list[dict[str, Any]] = []
    for item in times:
        start = str(item.get("start") or "")
        end = str(item.get("end") or "")
        status = str(item.get("status", ""))
        if not start or not end or start >= end or status != "1":
            continue
        valid_times.append(item)

    if not valid_times:
        return None

    if prefer_start or prefer_end:
        for item in valid_times:
            s_ok = (not prefer_start) or str(item.get("start", "")).startswith(prefer_start)
            e_ok = (not prefer_end) or str(item.get("end", "")).startswith(prefer_end)
            if s_ok and e_ok:
                return item
    return valid_times[0]


def pick_seat(
    seats: list[dict[str, Any]],
    preferred_names: list[str],
    fallback_any: bool,
) -> Optional[dict[str, Any]]:
    available = [
        s
        for s in seats
        if str(s.get("status", "")) == "1" and str(s.get("in_label", 1)) == "1"
    ]
    if not available:
        return None

    if preferred_names:
        by_exact = {str(s.get("name", "")).strip(): s for s in available}
        by_norm: dict[str, dict[str, Any]] = {}
        for s in available:
            norm = _normalize_seat_name(str(s.get("name", "")))
            by_norm.setdefault(norm, s)

        for target in preferred_names:
            t_str = str(target).strip()
            if t_str in by_exact:
                return by_exact[t_str]
            t_norm = _normalize_seat_name(t_str)
            if t_norm in by_norm:
                return by_norm[t_norm]

        if not fallback_any:
            return None

    return available[0]


def format_area_label(area: dict[str, Any]) -> str:
    if area.get("nameMerge"):
        return str(area["nameMerge"])
    parts = [str(area.get("premisesName") or ""), str(area.get("storeyName") or ""), str(area.get("name") or "")]
    joined = "-".join(p for p in parts if p)
    return joined or f"区域#{area.get('id')}"


def match_area_from_catalog(
    spec: Any,
    catalog: list[dict[str, Any]],
    premises_hint: str = "",
) -> Optional[AreaTarget]:
    """Match an area spec (int, numeric str, name str, or dict) against catalog entries."""
    per_seats: Optional[list[str]] = None
    raw_id: Optional[int] = None
    raw_name: str = ""

    if isinstance(spec, dict):
        if spec.get("id") is not None and str(spec.get("id")).strip() != "":
            raw_id = int(spec["id"])
        raw_name = str(spec.get("name") or spec.get("area") or "").strip()
        if spec.get("seats") is not None:
            per_seats = [str(x).strip() for x in spec["seats"] if str(x).strip()]
    elif isinstance(spec, int) or (isinstance(spec, str) and spec.strip().isdigit()):
        raw_id = int(str(spec).strip())
    else:
        raw_name = str(spec).strip()

    if raw_id is not None:
        matched = next((a for a in catalog if int(a.get("id", -1)) == raw_id), None)
        label = format_area_label(matched) if matched else (raw_name or f"区域#{raw_id}")
        return AreaTarget(area_id=raw_id, label=label, preferred_seats=per_seats)

    if not raw_name:
        return None

    target_norm = normalize_area_text(raw_name)
    hint_norm = normalize_area_text(premises_hint)

    def _entry_keys(a: dict[str, Any]) -> list[str]:
        p = str(a.get("premisesName") or "")
        st = str(a.get("storeyName") or "")
        nm = str(a.get("name") or "")
        mg = str(a.get("nameMerge") or "")
        return [
            normalize_area_text(mg),
            normalize_area_text(f"{p}{st}{nm}"),
            normalize_area_text(f"{p}{nm}"),
            normalize_area_text(nm),
        ]

    exact_matches = [a for a in catalog if target_norm in _entry_keys(a)]
    candidates = exact_matches or [
        a for a in catalog if any(target_norm in k for k in _entry_keys(a) if k)
    ]
    if not candidates:
        return None

    if len(candidates) > 1 and hint_norm:
        hinted = [a for a in candidates if hint_norm in normalize_area_text(format_area_label(a))]
        if hinted:
            candidates = hinted

    if len(candidates) > 1:
        desc = ", ".join(f"{format_area_label(c)}(id={c.get('id')})" for c in candidates)
        _log(f"提示: 区域名 '{raw_name}' 匹配到多个空间 [{desc}]，将优先选用 {format_area_label(candidates[0])} (id={candidates[0].get('id')})")

    chosen = candidates[0]
    return AreaTarget(
        area_id=int(chosen["id"]),
        label=format_area_label(chosen),
        preferred_seats=per_seats,
    )


def resolve_area_targets(
    client: ZJULibClient,
    area_specs: list[Any],
    date_hint: Optional[str],
    premises_hint: str = "",
) -> tuple[list[AreaTarget], list[dict[str, Any]]]:
    """Resolve configured area specs (IDs or names) to ordered `AreaTarget`s."""
    needs_catalog = any(
        not (
            isinstance(s, int)
            or (isinstance(s, str) and s.strip().isdigit())
            or (isinstance(s, dict) and s.get("id") is not None and str(s.get("id")).strip() != "")
        )
        for s in area_specs
    )

    catalog: list[dict[str, Any]] = []
    try:
        catalog = client.list_areas(date_str=date_hint)
    except AuthExpiredError:
        raise
    except Exception as exc:
        if needs_catalog:
            raise LibError(f"无法查询空间列表以解析区域名称: {exc}") from exc

    targets: list[AreaTarget] = []
    seen_ids: set[int] = set()
    for spec in area_specs:
        target = match_area_from_catalog(spec, catalog, premises_hint=premises_hint)
        if target is None:
            raise LibError(
                f"未在空间列表中找到匹配区域 '{spec}'。请运行 --list-areas 查看准确的区域名称与 ID。"
            )
        if target.area_id not in seen_ids:
            seen_ids.add(target.area_id)
            targets.append(target)
    return targets, catalog


def ensure_authenticated(
    client: ZJULibClient,
    username: str,
    password: str,
    allow_prompt: bool = True,
) -> None:
    if client.token:
        return
    if client.load_cached_token():
        _log("已加载本地缓存的登录 Token。")
        return

    if not username and allow_prompt and sys.stdin.isatty():
        username = input("请输入浙大统一身份认证学号/账号: ").strip()
    if username and not password and allow_prompt and sys.stdin.isatty():
        password = getpass.getpass("请输入浙大统一身份认证密码 (输入不回显): ")

    if username and password:
        _log("正在通过浙大统一身份认证 (CAS) 登录...")
        client.login_cas(username, password)
        member_name = client.member.get("name") or client.member.get("card") or ""
        _log(f"CAS 登录成功{'，欢迎 ' + str(member_name) if member_name else ''}。")
        return

    raise AuthError(
        "未配置 token 且未提供浙大统一身份认证账号密码。\n"
        "请在 config.json 中填写 token（或 username + password），或通过 --token / 环境变量传入。"
    )


def with_reauth(
    client: ZJULibClient,
    username: str,
    password: str,
    fn: Any,
) -> Any:
    try:
        return fn()
    except AuthExpiredError:
        _log("Token 已失效 (code=10001)，尝试重新认证...")
        client.clear_cached_token()
        client.token = ""
        if username and password:
            client.login_cas(username, password)
            _log("重新认证成功。")
            return fn()
        raise


def print_areas(client: ZJULibClient, date_hint: Optional[str]) -> None:
    try:
        areas = client.list_areas(date_str=date_hint)
    except Exception:
        areas = []

    if areas:
        print(f"当前可预约空间列表 (共 {len(areas)} 个):")
        for a in areas:
            aid = a.get("id", "")
            label = format_area_label(a)
            free_num = a.get("free_num", "-")
            total_num = a.get("total_num", "-")
            print(f"  id={str(aid):>4}  {label:<24}  空闲 {free_num} / 总数 {total_num}")
        return

    tree = client.get_seat_tree()

    def _walk(nodes: Any, depth: int = 0) -> None:
        if not isinstance(nodes, list):
            return
        for node in nodes:
            if not isinstance(node, dict):
                continue
            indent = "  " * depth
            print(f"{indent}- id={node.get('id', '')}  {node.get('name') or node.get('title') or ''}")
            _walk(node.get("children") or node.get("child") or [], depth + 1)

    _walk(tree)


def print_seats_summary(
    client: ZJULibClient,
    targets: list[AreaTarget],
    date_spec: str,
    prefer_start: Optional[str],
    prefer_end: Optional[str],
) -> None:
    for target in targets:
        dates_data = client.get_seat_dates(target.area_id)
        print(f"\n=== {target.label} (area_id={target.area_id}) ===")
        if not dates_data:
            print("  当前区域暂无可预约日期。")
            continue

        target_day = resolve_target_date(date_spec, client.server_now(), dates_data)
        for d in dates_data:
            day_str = d.get("day", "")
            times_desc = ", ".join(
                f"{t.get('start')}-{t.get('end')}(id={t.get('id')}, status={t.get('status')})"
                for t in (d.get("times") or [])
            )
            mark = " <-- 目标" if str(day_str) == target_day else ""
            print(f"  {day_str}{mark}: {times_desc}")

        day_entry = next((d for d in dates_data if str(d.get("day")) == target_day), None)
        if not day_entry:
            print(f"  未找到日期 {target_day}。")
            continue

        seg = pick_segment(day_entry, prefer_start, prefer_end)
        if not seg:
            print(f"  日期 {target_day} 当前暂无可预约时间段。")
            continue

        seats = client.get_seats(
            area_id=target.area_id,
            segment_id=seg["id"],
            day=target_day,
            start_time=seg["start"],
            end_time=seg["end"],
        )
        free_seats = [s for s in seats if str(s.get("status", "")) == "1"]
        print(
            f"  日期 {target_day} 时段 {seg['start']}-{seg['end']} (segment={seg['id']}) "
            f"共 {len(seats)} 个座位，当前空闲 {len(free_seats)} 个:"
        )
        if free_seats:
            print("  空闲座位号:", ", ".join(str(s.get("name")) for s in free_seats))
        else:
            print("  暂无空闲座位。")


def print_my_seats(client: ZJULibClient) -> None:
    data = client.get_my_seats(page=1, limit=20)
    records = data.get("data") if isinstance(data, dict) else data
    if not records:
        print("当前没有座位预约记录。")
        return
    for item in records:
        bid = item.get("id", "")
        loc = item.get("nameMerge", "")
        seat = item.get("name", "")
        day = item.get("day", "")
        start = item.get("start", "")
        end = item.get("end", "")
        status_name = item.get("statusName", item.get("status", ""))
        oksign = item.get("oksign", 0)
        cancel_note = "可取消" if str(oksign) == "1" else "不可取消"
        print(f"  [id={bid}] {day} {start}-{end} | {loc}：{seat} | {status_name} ({cancel_note})")


def find_existing_booking_conflict(
    client: ZJULibClient,
    date_spec: str,
    first_area_id: int,
) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    """Inspect whether user already holds an active seat on the target day."""
    target_day: Optional[str] = None
    try:
        dates_data = client.get_seat_dates(first_area_id)
        target_day = resolve_target_date(date_spec, client.server_now(), dates_data)
    except Exception:
        if date_spec.lower() in {"today", "tomorrow"} or re.match(r"^\d{4}-\d{2}-\d{2}$", date_spec):
            target_day = resolve_target_date(date_spec, client.server_now(), None)

    active = client.get_active_seat_bookings(day=target_day)
    return (active[0] if active else None), target_day


def filter_higher_priority_targets(
    targets: list[AreaTarget],
    existing_booking: dict[str, Any],
) -> tuple[list[AreaTarget], Optional[int]]:
    """When replacing an existing seat, only monitor strictly higher-priority areas."""
    existing_merge = normalize_area_text(str(existing_booking.get("nameMerge") or ""))
    if not existing_merge:
        return targets, None

    for idx, t in enumerate(targets):
        t_norm = normalize_area_text(t.label)
        if t_norm and (t_norm == existing_merge or t_norm in existing_merge or existing_merge in t_norm):
            return targets[:idx], idx
    return targets, None


def _is_in_use_booking(booking: dict[str, Any]) -> bool:
    status_str = str(booking.get("status", ""))
    status_name = str(booking.get("statusName", ""))
    return status_str in {"2", "3", "9"} or any(w in status_name for w in ("使用中", "暂离"))


def _is_releasable_booking(booking: dict[str, Any]) -> bool:
    return str(booking.get("oksign", "")) == "1" or _is_in_use_booking(booking)


def resolve_rollback_seat(
    client: ZJULibClient,
    existing_booking: dict[str, Any],
    catalog: list[dict[str, Any]],
    date_spec: str,
    premises_hint: str,
    prefer_start: Optional[str],
    prefer_end: Optional[str],
) -> Optional[dict[str, Any]]:
    """Pre-resolve `(seat_id, segment_id)` for the currently held seat before releasing it."""
    old_area_name = str(existing_booking.get("nameMerge") or "").strip()
    old_seat_name = str(existing_booking.get("name") or "").strip()
    if not old_area_name or not old_seat_name:
        return None

    area = match_area_from_catalog(old_area_name, catalog, premises_hint=premises_hint)
    if area is None:
        return None

    dates_data = client.get_seat_dates(area.area_id)
    if not dates_data:
        return None
    target_day = resolve_target_date(date_spec, client.server_now(), dates_data)
    day_entry = next((d for d in dates_data if str(d.get("day")) == target_day), None)
    if not day_entry:
        return None
    seg = pick_segment(day_entry, prefer_start, prefer_end)
    if not seg:
        return None
    seats = client.get_seats(
        area_id=area.area_id,
        segment_id=seg["id"],
        day=target_day,
        start_time=seg["start"],
        end_time=seg["end"],
    )
    old_norm = _normalize_seat_name(old_seat_name)
    matched_seat = next(
        (s for s in seats if str(s.get("name", "")).strip() == old_seat_name),
        None,
    ) or next(
        (s for s in seats if _normalize_seat_name(str(s.get("name", ""))) == old_norm),
        None,
    )
    if not matched_seat:
        return None
    return {
        "area_id": area.area_id,
        "label": area.label,
        "seat_id": matched_seat["id"],
        "seat_name": str(matched_seat.get("name", old_seat_name)),
        "segment_id": seg["id"],
        "day": target_day,
    }


def _release_existing_booking(
    client: ZJULibClient,
    existing_booking: dict[str, Any],
) -> tuple[bool, str]:
    old_id = existing_booking.get("id")
    if str(existing_booking.get("oksign", "")) == "1":
        action_name = "取消原预约"
        res = client.cancel_booking(old_id)
    elif _is_in_use_booking(existing_booking):
        action_name = "签退释放使用中座位"
        res = client.checkout_booking(old_id)
    else:
        return False, "当前已有预约既不可取消也不在可使用签退状态，无法自动换座。"

    if str(res.get("code", "")) != "1":
        return False, f"{action_name}失败: {res.get('msg') or res}"
    return True, action_name


def _try_rollback_original_seat(
    client: ZJULibClient,
    rollback_target: Optional[dict[str, Any]],
    existing_booking: dict[str, Any],
    target_day: str,
) -> None:
    if not rollback_target:
        _log("未能自动抢回原座位：未缓存原座位的 seat_id/segment_id，将继续尝试目标区域空座。")
        return

    rb_label = rollback_target["label"]
    rb_seat_name = rollback_target["seat_name"]
    _log(f"正在火速抢回原座位 [{rb_label}：{rb_seat_name}]...")
    try:
        rb_res = client.confirm_seat(
            seat_id=rollback_target["seat_id"],
            segment_id=rollback_target["segment_id"],
        )
    except Exception as exc:
        _log(f"抢回原座位异常: {exc}，当前处于无座状态，将继续尝试抢占目标区域...")
        return

    if str(rb_res.get("code", "")) == "1":
        _log(f"已成功抢回原座位 [{rb_label}：{rb_seat_name}] -> {rb_res.get('msg', '成功')}（提示: 原座已变为待签到状态，若继续在此就座请注意及时扫码签到）。")
        try:
            refreshed = client.get_active_seat_bookings(day=target_day)
            if refreshed:
                existing_booking.update(refreshed[0])
        except Exception as exc:
            _log(f"提示: 刷新已抢回座位记录失败 ({exc})。")
    else:
        _log(
            f"未能抢回原座位 [{rb_label}：{rb_seat_name}] (code={rb_res.get('code')}: {rb_res.get('msg')})，"
            "当前处于无座状态，将继续监控目标区域空座..."
        )


def _is_duplicate_booking_msg(msg: str) -> bool:
    return any(kw in msg for kw in _DUPLICATE_BOOKING_KEYWORDS)


def attempt_book_area(
    client: ZJULibClient,
    target: AreaTarget,
    date_spec: str,
    default_preferred_seats: list[str],
    fallback_any_seat: bool,
    prefer_start: Optional[str],
    prefer_end: Optional[str],
    dry_run: bool = False,
    existing_booking: Optional[dict[str, Any]] = None,
    replace_existing: bool = False,
    rollback_target: Optional[dict[str, Any]] = None,
) -> tuple[str, str]:
    """Try booking one seat in `target`.

    Returns `(outcome, message)` where outcome is one of:
    - `"booked"`: Reservation succeeded (or dry-run matched a seat)
    - `"duplicate_stop"`: Blocked by existing reservation when `replace_existing=False`
    - `"fatal_stop"`: Existing reservation cannot be canceled (`oksign!=1`)
    - `"retry"`: No eligible seat or transient submit failure
    """
    dates_data = client.get_seat_dates(target.area_id)
    if not dates_data:
        return "retry", f"[{target.label}] 暂未获取到可预约日期"

    target_day = resolve_target_date(date_spec, client.server_now(), dates_data)
    day_entry = next((d for d in dates_data if str(d.get("day")) == target_day), None)
    if not day_entry:
        avail_days = [str(d.get("day")) for d in dates_data]
        return "retry", f"[{target.label}] 目标日期 {target_day} 暂未开放（可查: {avail_days}）"

    seg = pick_segment(day_entry, prefer_start, prefer_end)
    if not seg:
        return "retry", f"[{target.label}] {target_day} 暂无可用时间段"

    seats = client.get_seats(
        area_id=target.area_id,
        segment_id=seg["id"],
        day=target_day,
        start_time=seg["start"],
        end_time=seg["end"],
    )
    seat_prefs = target.preferred_seats if target.preferred_seats is not None else default_preferred_seats
    chosen = pick_seat(seats, seat_prefs, fallback_any_seat)
    if not chosen:
        free_count = sum(1 for s in seats if str(s.get("status", "")) == "1")
        return "retry", f"[{target.label}] {target_day} {seg['start']}-{seg['end']} 无符合条件空座（总空余 {free_count}）"

    seat_id = chosen["id"]
    seat_name = chosen.get("name", seat_id)
    seg_id = seg["id"]

    if dry_run:
        raw_payload = {"seat_id": seat_id, "segment": seg_id}
        encrypted = aes_encrypt_json(raw_payload, now=client.server_now())
        _log(
            f"[DRY-RUN] 命中优先区域 [{target.label} (id={target.area_id})], "
            f"座位={seat_name} (seat_id={seat_id}), 日期={target_day}, 时段={seg['start']}-{seg['end']} (segment={seg_id})"
        )
        if existing_booking and replace_existing:
            mode_desc = "取消原预约" if str(existing_booking.get("oksign", "")) == "1" else "签退使用中座位"
            rb_desc = (
                f"{rollback_target['label']}：{rollback_target['seat_name']} (seat_id={rollback_target['seat_id']}, segment={rollback_target['segment_id']})"
                if rollback_target
                else "未缓存"
            )
            _log(f"[DRY-RUN] 换座计划: 先{mode_desc}，再预约新座；若失败则回退至 {rb_desc}")
        _log(f"[DRY-RUN] 未加密参数: {json.dumps(raw_payload, ensure_ascii=False)}")
        _log(f"[DRY-RUN] 加密后 aesjson 长度={len(encrypted)} (未提交预约)")
        return "booked", "dry-run 完成"

    released_existing = False
    if existing_booking and replace_existing:
        if not _is_releasable_booking(existing_booking):
            return "fatal_stop", "当前已有预约既不可取消也不在可使用签退状态，无法自动换座。"
        old_id = existing_booking.get("id")
        old_desc = f"{existing_booking.get('nameMerge', '')}：{existing_booking.get('name', '')}"
        _log(
            f"命中目标区域 [{target.label}] 空座 {seat_name}，正在释放当前座位 ({old_desc}, id={old_id}) 以换座..."
        )
        ok_release, release_msg = _release_existing_booking(client, existing_booking)
        if not ok_release:
            return "fatal_stop", release_msg
        existing_booking.clear()
        released_existing = True
        _log(f"{release_msg}成功，立即提交新座位 {target.label}：{seat_name}...")
    else:
        _log(f"命中 [{target.label}] 空闲座位 {seat_name} (seat_id={seat_id}, segment={seg_id})，正在提交预约...")

    res = client.confirm_seat(seat_id=seat_id, segment_id=seg_id)
    code = str(res.get("code", ""))
    msg = str(res.get("msg", ""))
    if code == "1":
        _log(f"抢座成功! [{target.label}] 座位 {seat_name} ({target_day} {seg['start']}-{seg['end']}) -> {msg}")
        return "booked", msg

    if released_existing and existing_booking is not None:
        _log(f"[{target.label}] 提交新座位失败 (code={code}: {msg})")
        _try_rollback_original_seat(client, rollback_target, existing_booking, target_day)
        return "retry", f"[{target.label}] 换座失败并已尝试回退: {msg}"

    if _is_duplicate_booking_msg(msg) and not (existing_booking and replace_existing):
        return "duplicate_stop", f"[{target.label}] {msg}（请运行 --my-seats 查看当前占用预约）"
    return "retry", f"[{target.label}] 提交未成功 (code={code}): {msg}"


def attempt_book_multi(
    client: ZJULibClient,
    targets: list[AreaTarget],
    date_spec: str,
    default_preferred_seats: list[str],
    fallback_any_seat: bool,
    fallback_any_area: bool,
    fallback_premises: str,
    prefer_start: Optional[str],
    prefer_end: Optional[str],
    dry_run: bool = False,
    existing_booking: Optional[dict[str, Any]] = None,
    replace_existing: bool = False,
    rollback_target: Optional[dict[str, Any]] = None,
) -> tuple[str, str]:
    """Attempt booking across prioritized areas, optionally falling back to other areas."""
    messages: list[str] = []

    for target in targets:
        outcome, msg = attempt_book_area(
            client=client,
            target=target,
            date_spec=date_spec,
            default_preferred_seats=default_preferred_seats,
            fallback_any_seat=fallback_any_seat,
            prefer_start=prefer_start,
            prefer_end=prefer_end,
            dry_run=dry_run,
            existing_booking=existing_booking,
            replace_existing=replace_existing,
            rollback_target=rollback_target,
        )
        if outcome in {"booked", "duplicate_stop", "fatal_stop"}:
            return outcome, msg
        messages.append(msg)

    if fallback_any_area and not (existing_booking and replace_existing):
        day_hint: Optional[str] = None
        if date_spec.lower() in {"today", "tomorrow"} or re.match(r"^\d{4}-\d{2}-\d{2}$", date_spec):
            day_hint = resolve_target_date(date_spec, client.server_now(), None)
        try:
            catalog = client.list_areas(date_str=day_hint)
        except Exception:
            catalog = []

        checked_ids = {t.area_id for t in targets}
        hint_norm = normalize_area_text(fallback_premises)
        for item in catalog:
            aid = int(item.get("id", -1))
            if aid < 0 or aid in checked_ids:
                continue
            label = format_area_label(item)
            if hint_norm and hint_norm not in normalize_area_text(label):
                continue
            if item.get("free_num") is not None and int(item.get("free_num") or 0) <= 0:
                continue

            fb_target = AreaTarget(area_id=aid, label=label)
            outcome, msg = attempt_book_area(
                client=client,
                target=fb_target,
                date_spec=date_spec,
                default_preferred_seats=default_preferred_seats,
                fallback_any_seat=fallback_any_seat,
                prefer_start=prefer_start,
                prefer_end=prefer_end,
                dry_run=dry_run,
                existing_booking=existing_booking,
                replace_existing=replace_existing,
                rollback_target=rollback_target,
            )
            if outcome in {"booked", "duplicate_stop", "fatal_stop"}:
                return outcome, msg
            messages.append(msg)

    return "retry", " | ".join(messages) if messages else "未找到可尝试的区域"


def wait_until_server_time(
    client: ZJULibClient,
    target_server_dt: _dt.datetime,
    lead_ms: int,
    username: str,
    password: str,
) -> None:
    target_ts = target_server_dt.timestamp() - (lead_ms / 1000.0)
    resynced_before_open = False

    while not _STOP_REQUESTED:
        remaining = target_ts - (time.time() + client.time_offset_sec)
        if remaining <= 0:
            return

        if not resynced_before_open and 15.0 < remaining <= 30.0:
            resynced_before_open = True
            try:
                _, offset = client.sync_time()
                _log(f"开抢前校准服务器时钟完成，时间偏差={offset:+.3f}s")
                with_reauth(client, username, password, lambda: client.get_my_seats(page=1, limit=5))
            except Exception as exc:
                _log(f"开抢前预热检查提示: {exc}")

        if remaining > 10.0:
            _log(
                f"距离开抢时间 {target_server_dt.strftime('%Y-%m-%d %H:%M:%S')} "
                f"还有 {remaining:.1f}s..."
            )
            time.sleep(min(5.0, remaining - 5.0))
        elif remaining > 0.5:
            time.sleep(min(0.2, remaining - 0.1))
        else:
            time.sleep(remaining)
            return


def run_schedule(
    client: ZJULibClient,
    targets: list[AreaTarget],
    date_spec: str,
    preferred_seats: list[str],
    fallback_any_seat: bool,
    fallback_any_area: bool,
    fallback_premises: str,
    prefer_start: Optional[str],
    prefer_end: Optional[str],
    open_dt: _dt.datetime,
    lead_ms: int,
    open_retries: int,
    retry_interval: float,
    username: str,
    password: str,
    dry_run: bool,
    existing_booking: Optional[dict[str, Any]],
    replace_existing: bool,
    rollback_target: Optional[dict[str, Any]] = None,
) -> str:
    area_desc = " -> ".join(f"{t.label}(id={t.area_id})" for t in targets)
    _log(
        f"定时开抢模式启动: 优先区域=[{area_desc}], 日期={date_spec}, "
        f"开抢时刻={open_dt.strftime('%Y-%m-%d %H:%M:%S')} (提前 {lead_ms}ms 触发)"
    )
    wait_until_server_time(client, open_dt, lead_ms, username, password)
    if _STOP_REQUESTED:
        return "stopped"

    for attempt in range(1, max(1, open_retries) + 1):
        if _STOP_REQUESTED:
            return "stopped"
        try:
            outcome, msg = with_reauth(
                client,
                username,
                password,
                lambda: attempt_book_multi(
                    client,
                    targets,
                    date_spec,
                    preferred_seats,
                    fallback_any_seat,
                    fallback_any_area,
                    fallback_premises,
                    prefer_start,
                    prefer_end,
                    dry_run=dry_run,
                    existing_booking=existing_booking,
                    replace_existing=replace_existing,
                    rollback_target=rollback_target,
                ),
            )
            if outcome == "booked":
                return "booked"
            if outcome in {"duplicate_stop", "fatal_stop"}:
                _log(f"停止开抢: {msg}")
                return outcome
            _log(f"[开抢第 {attempt}/{open_retries} 次] {msg}")
        except Exception as exc:
            _log(f"[开抢第 {attempt}/{open_retries} 次异常] {exc}")

        if attempt < open_retries:
            time.sleep(retry_interval)
    return "exhausted"


def run_snipe(
    client: ZJULibClient,
    targets: list[AreaTarget],
    date_spec: str,
    preferred_seats: list[str],
    fallback_any_seat: bool,
    fallback_any_area: bool,
    fallback_premises: str,
    prefer_start: Optional[str],
    prefer_end: Optional[str],
    interval: float,
    max_attempts: int,
    username: str,
    password: str,
    dry_run: bool,
    existing_booking: Optional[dict[str, Any]],
    replace_existing: bool,
    rollback_target: Optional[dict[str, Any]] = None,
) -> str:
    area_desc = " -> ".join(f"{t.label}(id={t.area_id})" for t in targets)
    _log(
        f"捡漏轮询模式启动: 优先区域=[{area_desc}]"
        f"{' + 其余空座区域兜底' if fallback_any_area and not (existing_booking and replace_existing) else ''}, "
        f"日期={date_spec}, 优选座位={preferred_seats or '任意空座'}, 轮询间隔={interval}s"
    )
    attempt = 0
    while not _STOP_REQUESTED:
        attempt += 1
        try:
            outcome, msg = with_reauth(
                client,
                username,
                password,
                lambda: attempt_book_multi(
                    client,
                    targets,
                    date_spec,
                    preferred_seats,
                    fallback_any_seat,
                    fallback_any_area,
                    fallback_premises,
                    prefer_start,
                    prefer_end,
                    dry_run=dry_run,
                    existing_booking=existing_booking,
                    replace_existing=replace_existing,
                    rollback_target=rollback_target,
                ),
            )
            if outcome == "booked":
                return "booked"
            if outcome in {"duplicate_stop", "fatal_stop"}:
                _log(f"停止轮询: {msg}")
                return outcome
            _log(f"[捡漏第 {attempt} 次] {msg}")
        except CaptchaRequiredError as exc:
            _log(f"停止轮询: {exc}")
            return "fatal_stop"
        except Exception as exc:
            _log(f"[捡漏第 {attempt} 次异常] {exc}")

        if max_attempts > 0 and attempt >= max_attempts:
            _log(f"已达到最大轮询次数 ({max_attempts})，停止捡漏。")
            return "exhausted"
        time.sleep(max(0.2, interval))
    return "stopped"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="浙江大学图书馆抢座脚本 (支持多区域优先级队列、定时开抢、捡漏与换座)"
    )
    parser.add_argument(
        "-c",
        "--config",
        type=Path,
        default=DEFAULT_CONFIG_PATH,
        help=f"配置文件路径 (默认: {DEFAULT_CONFIG_PATH.name})",
    )
    parser.add_argument(
        "--mode",
        choices=("auto", "schedule", "snipe"),
        default=None,
        help="运行模式: schedule=定时开抢, snipe=捡漏轮询, auto=先定时再捡漏",
    )
    parser.add_argument("--area", type=int, default=None, help="单个区域 ID 快捷参数 (如 59)")
    parser.add_argument(
        "--areas",
        default=None,
        help="按优先级排序的区域列表，逗号分隔，支持名称或 ID (如 主馆-二层-二层北,主馆-二层-二层南)",
    )
    parser.add_argument(
        "--any-area",
        action="store_true",
        default=None,
        help="所有优先区域均无空座时，是否尝试同一馆舍/其他可用区域兜底",
    )
    parser.add_argument(
        "--premises",
        default=None,
        help="兜底或消歧时优先匹配的馆舍名称 (如 主馆)",
    )
    parser.add_argument(
        "--date",
        default=None,
        help="目标日期: YYYY-MM-DD / today / tomorrow / latest",
    )
    parser.add_argument(
        "--seats",
        default=None,
        help="优先座位号列表，逗号分隔 (如 001,002,015)",
    )
    parser.add_argument(
        "--any-seat",
        action="store_true",
        default=None,
        help="优选座位都被占用时，是否抢占该区域任意可用空座",
    )
    parser.add_argument("--start-time", default=None, help="指定开始时间过滤 (如 08:30)")
    parser.add_argument("--end-time", default=None, help="指定结束时间过滤 (如 22:30)")
    parser.add_argument(
        "--open-time",
        default=None,
        help="开抢时刻 (如 07:00:00 或 2026-12-06 07:00:00；默认读取系统配置 config.new)",
    )
    parser.add_argument("--lead-ms", type=int, default=None, help="定时开抢提前唤醒毫秒数 (默认 150)")
    parser.add_argument("--open-retries", type=int, default=None, help="开抢瞬间连续重试次数 (默认 12)")
    parser.add_argument("--retry-interval", type=float, default=None, help="开抢重试间隔秒数 (默认 0.25)")
    parser.add_argument("--interval", type=float, default=None, help="捡漏轮询间隔秒数 (默认 1.5)")
    parser.add_argument("--max-attempts", type=int, default=None, help="捡漏最大轮询次数 (0=不限)")
    parser.add_argument(
        "--replace-existing",
        action="store_true",
        default=None,
        help="已有当日预约或使用中座位时，发现更高优先级区域空座后先取消/签退当前座位再抢新座；若新座抢占失败会自动尝试抢回原座",
    )
    parser.add_argument("--token", default=None, help="直接指定登录 Token (无需账号密码)")
    parser.add_argument("--username", default=None, help="浙大统一身份认证学号/账号")
    parser.add_argument("--list-areas", action="store_true", help="列出图书馆各区域 ID/名称/空余数并退出")
    parser.add_argument("--list-seats", action="store_true", help="查看优先区域的日期与空闲座位并退出")
    parser.add_argument("--my-seats", action="store_true", help="查看我的当前座位预约并退出")
    parser.add_argument("--dry-run", action="store_true", help="演练模式：只生成加密报文，不实际提交或取消预约")
    return parser


def main() -> int:
    signal.signal(signal.SIGINT, _handle_sigint)
    signal.signal(signal.SIGTERM, _handle_sigint)

    parser = build_parser()
    args = parser.parse_args()

    cfg = load_config(args.config)

    cfg_token = str(cfg.get("token") or "")
    token = args.token or os.environ.get("ZJU_LIB_TOKEN") or ""
    if not token and cfg_token:
        use_cache_over_cfg = (
            DEFAULT_TOKEN_CACHE.exists()
            and args.config.exists()
            and DEFAULT_TOKEN_CACHE.stat().st_mtime > args.config.stat().st_mtime
        )
        if not use_cache_over_cfg:
            token = cfg_token
    username = args.username or os.environ.get("ZJU_USERNAME") or str(cfg.get("username") or "")
    password = os.environ.get("ZJU_PASSWORD") or str(cfg.get("password") or "")

    mode = str(args.mode or cfg.get("mode", "auto"))
    date_spec = str(args.date or cfg.get("date", "latest"))
    fallback_premises = str(
        args.premises if args.premises is not None else cfg.get("fallback_premises", "主馆")
    )

    if args.areas is not None:
        raw_area_specs: list[Any] = [x.strip() for x in args.areas.split(",") if x.strip()]
    elif args.area is not None:
        raw_area_specs = [int(args.area)]
    elif cfg.get("preferred_areas"):
        raw_area_specs = list(cfg["preferred_areas"])
    else:
        raw_area_specs = [int(cfg.get("area_id", 59))]

    if args.any_area is not None:
        fallback_any_area = bool(args.any_area)
    else:
        fallback_any_area = bool(cfg.get("fallback_any_area", False))

    if args.seats is not None:
        preferred_seats = [x.strip() for x in args.seats.split(",") if x.strip()]
    else:
        raw_seats = cfg.get("preferred_seats") or []
        preferred_seats = [str(x).strip() for x in raw_seats if str(x).strip()]

    if args.any_seat is not None:
        fallback_any_seat = bool(args.any_seat)
    elif "fallback_any" in cfg:
        fallback_any_seat = bool(cfg["fallback_any"])
    else:
        fallback_any_seat = not bool(preferred_seats)

    prefer_start = args.start_time if args.start_time is not None else cfg.get("start_time")
    prefer_end = args.end_time if args.end_time is not None else cfg.get("end_time")

    lead_ms = int(args.lead_ms if args.lead_ms is not None else cfg.get("lead_ms", 150))
    open_retries = int(args.open_retries if args.open_retries is not None else cfg.get("open_retries", 12))
    retry_interval = float(
        args.retry_interval if args.retry_interval is not None else cfg.get("retry_interval", 0.25)
    )
    interval = float(args.interval if args.interval is not None else cfg.get("interval", 1.5))
    max_attempts = int(args.max_attempts if args.max_attempts is not None else cfg.get("max_attempts", 0))
    snipe_on_fail = bool(cfg.get("snipe_on_fail", True))
    replace_existing = bool(
        args.replace_existing if args.replace_existing is not None else cfg.get("replace_existing", False)
    )

    client = ZJULibClient(
        token=token or None,
        token_cache_path=DEFAULT_TOKEN_CACHE,
    )

    try:
        server_dt, offset = client.sync_time()
        _log(f"服务器时间同步完成: {server_dt.strftime('%Y-%m-%d %H:%M:%S')} (本地偏差 {offset:+.3f}s)")
    except Exception as exc:
        _log(f"警告: 同步服务器时间失败，将使用本地时间 ({exc})")

    sys_config: dict[str, Any] = {}
    try:
        sys_config = client.get_config()
    except Exception as exc:
        _log(f"警告: 获取系统配置失败 ({exc})")

    try:
        ensure_authenticated(client, username=username, password=password)
    except AuthError as exc:
        _log(f"认证失败: {exc}")
        return 1

    server_now = client.server_now()
    date_hint: Optional[str] = None
    if date_spec.lower() in {"today", "tomorrow"} or re.match(r"^\d{4}-\d{2}-\d{2}$", date_spec):
        date_hint = resolve_target_date(date_spec, server_now, None)

    if args.list_areas:
        with_reauth(client, username, password, lambda: print_areas(client, date_hint))
        return 0

    if args.my_seats:
        with_reauth(client, username, password, lambda: print_my_seats(client))
        return 0

    try:
        targets, areas_catalog = with_reauth(
            client,
            username,
            password,
            lambda: resolve_area_targets(
                client,
                raw_area_specs,
                date_hint=date_hint,
                premises_hint=fallback_premises,
            ),
        )
    except LibError as exc:
        _log(f"解析目标区域失败: {exc}")
        return 1

    _log("已确定优先区域顺序: " + " -> ".join(f"{t.label}(id={t.area_id})" for t in targets))

    if args.list_seats:
        with_reauth(
            client,
            username,
            password,
            lambda: print_seats_summary(client, targets, date_spec, prefer_start, prefer_end),
        )
        return 0

    open_time_str = (
        args.open_time
        or cfg.get("open_time")
        or ((sys_config.get("config") or {}).get("new") if isinstance(sys_config, dict) else None)
        or "07:00:00"
    )
    open_dt = parse_open_datetime(str(open_time_str), server_now)
    if len(str(open_time_str).strip()) <= 8 and mode == "schedule" and open_dt <= server_now:
        open_dt = open_dt + _dt.timedelta(days=1)

    conflict_date_spec = date_spec
    is_future_opening = (mode == "schedule" or mode == "auto") and open_dt > server_now
    if is_future_opening and date_spec.lower() in {"latest", "tomorrow"}:
        conflict_date_spec = (open_dt + _dt.timedelta(days=1)).strftime("%Y-%m-%d")

    existing_booking: Optional[dict[str, Any]] = None
    try:
        existing_booking, resolved_day = with_reauth(
            client,
            username,
            password,
            lambda: find_existing_booking_conflict(client, conflict_date_spec, targets[0].area_id),
        )
    except Exception as exc:
        resolved_day = date_hint
        _log(f"提示: 检查已有预约状态时出错 ({exc})，将继续运行。")

    rollback_target: Optional[dict[str, Any]] = None
    if existing_booking:
        desc = (
            f"{existing_booking.get('nameMerge', '')}：{existing_booking.get('name', '')} "
            f"({existing_booking.get('day', '')} {existing_booking.get('start', '')}-{existing_booking.get('end', '')}, "
            f"状态={existing_booking.get('statusName', existing_booking.get('status', ''))}, "
            f"oksign={existing_booking.get('oksign', '')})"
        )
        if not replace_existing:
            if args.dry_run:
                _log(f"[DRY-RUN] 检测到已有预约 {desc}，演练模式将继续测试选座与报文加密。")
            else:
                _log(f"检测到你在 {resolved_day or '目标日期'} 已有座位预约: {desc}")
                _log("每人同一日期/时段只能保留一个座位，直接提交将会失败。")
                _log("可选操作: 1) 加 --dry-run 仅测试选座逻辑；2) 加 --replace-existing 在抢到更高优先级区域后先退掉当前座再抢（支持未签到取消及使用中签退，失败时自动尝试拿回原座）；3) 加 --date tomorrow 预约明天。")
                return 1
        else:
            if not _is_releasable_booking(existing_booking):
                _log(f"检测到已有预约 {desc}，当前状态既不可取消也不在使用中，无法自动换座。")
                return 1
            higher_targets, current_idx = filter_higher_priority_targets(targets, existing_booking)
            if current_idx == 0:
                _log(f"当前预约已在最高优先级区域 ({targets[0].label})，无需换座。")
                return 0
            if not higher_targets:
                _log("没有比当前位置更高优先级的目标区域，无需换座。")
                return 0
            targets = higher_targets

            try:
                rollback_target = with_reauth(
                    client,
                    username,
                    password,
                    lambda: resolve_rollback_seat(
                        client,
                        existing_booking,
                        areas_catalog,
                        conflict_date_spec,
                        fallback_premises,
                        prefer_start,
                        prefer_end,
                    ),
                )
            except Exception as exc:
                _log(f"提示: 预解析原座位回退信息失败 ({exc})，若换座竞争失败可能无法自动抢回原座。")

            release_mode = "取消预约" if str(existing_booking.get("oksign", "")) == "1" else "签退释放"
            rb_note = (
                f"，失败回退目标: {rollback_target['label']}：{rollback_target['seat_name']} (seat_id={rollback_target['seat_id']})"
                if rollback_target
                else "（未解析到原座位回退信息）"
            )
            _log(
                f"已开启自动换座 (--replace-existing，释放方式={release_mode})，当前已有预约: {desc}{rb_note}；"
                f"将仅监控更高优先级区域: " + " -> ".join(f"{t.label}(id={t.area_id})" for t in targets)
            )

    if mode == "schedule":
        outcome = run_schedule(
            client,
            targets,
            date_spec,
            preferred_seats,
            fallback_any_seat,
            fallback_any_area,
            fallback_premises,
            prefer_start,
            prefer_end,
            open_dt,
            lead_ms,
            open_retries,
            retry_interval,
            username,
            password,
            args.dry_run,
            existing_booking,
            replace_existing,
            rollback_target=rollback_target,
        )
        return 0 if outcome == "booked" else 1

    if mode == "snipe":
        outcome = run_snipe(
            client,
            targets,
            date_spec,
            preferred_seats,
            fallback_any_seat,
            fallback_any_area,
            fallback_premises,
            prefer_start,
            prefer_end,
            interval,
            max_attempts,
            username,
            password,
            args.dry_run,
            existing_booking,
            replace_existing,
            rollback_target=rollback_target,
        )
        return 0 if outcome == "booked" else 1

    # mode == "auto"
    if open_dt > server_now:
        outcome = run_schedule(
            client,
            targets,
            date_spec,
            preferred_seats,
            fallback_any_seat,
            fallback_any_area,
            fallback_premises,
            prefer_start,
            prefer_end,
            open_dt,
            lead_ms,
            open_retries,
            retry_interval,
            username,
            password,
            args.dry_run,
            existing_booking,
            replace_existing,
            rollback_target=rollback_target,
        )
        if outcome == "booked":
            return 0
        if outcome in {"stopped", "duplicate_stop", "fatal_stop"} or not snipe_on_fail:
            return 1
        _log("开抢阶段暂未成功，自动切换为捡漏轮询模式...")

    outcome = run_snipe(
        client,
        targets,
        date_spec,
        preferred_seats,
        fallback_any_seat,
        fallback_any_area,
        fallback_premises,
        prefer_start,
        prefer_end,
        interval,
        max_attempts,
        username,
        password,
        args.dry_run,
        existing_booking,
        replace_existing,
        rollback_target=rollback_target,
    )
    return 0 if outcome == "booked" else 1


if __name__ == "__main__":
    sys.exit(main())
