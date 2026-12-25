#!/usr/bin/env python3
"""
abema_slot_extractor.py — v6 (per-channel JSON files in folder + split state)
- Output data dipecah per channel: <out-dir>/<channel_id>.json + <out-dir>/_index.json
- State terpisah di --state-file (cursor, progress, _retry_state, _errors)
- Tanpa migrasi otomatis di extractor (gunakan migrate_bundle_to_dir.py)
- Tanpa timeout pada requests, log lengkap aktif
- Deduplikasi slot lintas channel & hari, guard end_at, skip chase jika slot dapat KID
"""

from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import hmac
import json
import logging
import os
import re
import sys
import time
import uuid
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import requests

try:
    from decryption import decrypt_key, guest_web
except ImportError as e:
    print(f"[fatal] Gagal import 'decryption': {e}", file=sys.stderr)
    sys.exit(1)

# --- LOGGING ---
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("abema-slot")

# --- CONSTANTS ---
ABEMA_IO_BASE = "https://api.abema.io"
P3_TOKEN_URL = "https://api.p-c3-e.abema-tv.com/v1/media/token"
P3_LICENSE_URL = "https://license.p-c3-e.abema-tv.com/abematv-dash"
DEFAULT_SCHEDULE_URL = (
    "https://raw.githubusercontent.com/herycp/epg-Abema/refs/heads/main/dist/epg/catchup_slots.json"
)
AKS_SECRET = (
    b"v+Gjs=25Aw5erR!J8ZuvRrCx*rGswhB&qdHd_SYerEWdU&a?3DzN9BRbp5KwY4hEmcj5#fykMjJ="
    b"AuWz5GSMY-d@H7DMEh3M@9n2G552Us$$k9cD=3TxwWe86!x#Zyhe"
)
KEY_PARAMS = {
    "osName": "pc", "osVersion": "1.0.0", "osLand": "ja",
    "osTimezone": "Asia/Tokyo", "appVersion": "v25.1009.2",
}
ZERO_UUID_HEX = "00000000000000000000000000000000"
INDEX_FILENAME = "_index.json"


# ===========================================================================
# CLI
# ===========================================================================

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Gradual multi-KID & ClearKey extractor (v6 per-channel dir)."
    )
    p.add_argument("--schedule-url", default=os.getenv("SCHEDULE_URL", DEFAULT_SCHEDULE_URL))
    p.add_argument("--schedule-file", default=os.getenv("SCHEDULE_FILE", ""))
    p.add_argument("--out-dir", default=os.getenv("SLOT_BUNDLE_DIR", "bundles"),
                   help="Folder output per channel (<channel_id>.json + _index.json).")
    p.add_argument("--state-file", default=os.getenv("SLOT_STATE_OUT", "slot_state.json"),
                   help="File khusus progress, antrian, cursor, backoff & error.")
    p.add_argument("--workers", type=int, default=8)
    p.add_argument("--limit-slots", type=int,
                   default=int(os.getenv("LIMIT_SLOTS", "50") or "50"))
    p.add_argument("--timezone", default=os.getenv("SCHEDULE_TZ", "Asia/Tokyo"))
    p.add_argument("--include-undated", action="store_true")
    p.add_argument("--all-dates", action="store_true",
                   help="Ambil semua slot lintas hari termasuk jadwal masa depan (abaikan cutoff_ts).")
    p.add_argument("--end-grace-sec", type=int,
                   default=int(os.getenv("END_GRACE_SEC", "0") or "0"),
                   help="Toleransi detik setelah end_at sebelum slot dianggap selesai.")
    p.add_argument("--refresh-existing", action="store_true")
    p.add_argument("--retry-errors", action="store_true",
                   help="Abaikan cooldown/quarantine dan coba ulang slot yang gagal.")
    p.add_argument("--max-retries", type=int,
                   default=int(os.getenv("MAX_SLOT_RETRIES", "5") or "5"))
    p.add_argument("--retry-backoff-base", type=int,
                   default=int(os.getenv("RETRY_BACKOFF_BASE_SEC", "3600") or "3600"))
    p.add_argument("--retry-backoff-max", type=int,
                   default=int(os.getenv("RETRY_BACKOFF_MAX_SEC", "86400") or "86400"))
    p.add_argument("--reset-cursor", action="store_true")
    p.add_argument("--skip-keys", action="store_true")
    p.add_argument("--bearer-token", default=os.getenv("ABEMA_BEARER_TOKEN", ""))
    p.add_argument("--checkpoint-every", type=int,
                   default=int(os.getenv("CHECKPOINT_EVERY", "10") or "10"))
    return p.parse_args()


# ===========================================================================
# Utils
# ===========================================================================

def atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(path)


def safe_channel_filename(channel_id: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", str(channel_id or "unknown").strip())
    return f"{cleaned or 'unknown'}.json"


def get_end_of_today_ts(tz_name: str) -> tuple[str, int]:
    try:
        tz = ZoneInfo(tz_name)
    except Exception:
        tz = datetime.timezone(datetime.timedelta(hours=9))
    now_local = datetime.datetime.now(tz)
    end_local = now_local.replace(hour=23, minute=59, second=59, microsecond=999999)
    return now_local.strftime("%Y-%m-%d"), int(end_local.timestamp())


def normalize_kid_hex(raw: str) -> str:
    cleaned = str(raw or "").strip().lower().replace("-", "")
    if len(cleaned) == 32 and all(c in "0123456789abcdef" for c in cleaned):
        return cleaned
    padded = str(raw or "").strip().replace("-", "+").replace("_", "/")
    padded += "=" * ((4 - len(padded) % 4) % 4)
    try:
        hx = base64.b64decode(padded, validate=False).hex().lower()
        return hx if len(hx) == 32 else ""
    except Exception:
        return ""


def b64url_norm(val: str) -> str:
    s = str(val or "").strip()
    hx = s.replace("-", "")
    if len(hx) == 32 and all(c in "0123456789abcdefABCDEF" for c in hx):
        return base64.urlsafe_b64encode(bytes.fromhex(hx)).decode("ascii").rstrip("=")
    padded = s.replace("-", "+").replace("_", "/")
    padded += "=" * ((4 - len(padded) % 4) % 4)
    try:
        return base64.urlsafe_b64encode(base64.b64decode(padded)).decode("ascii").rstrip("=")
    except Exception:
        return s.rstrip("=")


def normalize_kid_to_b64(raw: str) -> str:
    hx = normalize_kid_hex(raw)
    if not hx or hx == ZERO_UUID_HEX:
        return ""
    return b64url_norm(hx)


def gen_aks(device_id: str) -> str:
    dev_b = device_id.encode("utf-8")
    ts_1h = int((time.time() // 3600 + 1) * 3600)
    t = time.gmtime(ts_1h)
    ts_b = str(ts_1h).encode("utf-8")
    tmp = b""

    def mix(data: bytes) -> None:
        nonlocal tmp
        tmp = hmac.new(AKS_SECRET, data, hashlib.sha256).digest()

    def mix_n(n: int) -> None:
        for _ in range(max(0, n)):
            mix(tmp)

    def mix_twist(nonce: bytes) -> None:
        mix(base64.urlsafe_b64encode(tmp).rstrip(b"=") + nonce)

    mix(AKS_SECRET)
    mix_n(t.tm_mon)
    mix_twist(dev_b)
    mix_n(t.tm_mday % 5)
    mix_twist(ts_b)
    mix_n(t.tm_hour % 5)
    return base64.urlsafe_b64encode(tmp).rstrip(b"=").decode("utf-8")


def is_slot_ended(entry: dict[str, Any], now_ts: int, grace_sec: int) -> bool:
    end_at = int(entry.get("end_at") or 0)
    if end_at <= 0:
        return True
    return (end_at + max(0, grace_sec)) <= now_ts


# ===========================================================================
# Auth (tanpa timeout)
# ===========================================================================

def init_auth_context(explicit_token: str, need_keys: bool) -> dict[str, Any]:
    session = requests.Session()
    session.headers.update({
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36",
        "Origin": "https://abema.tv",
        "Referer": "https://abema.tv/",
    })

    log.info("[auth] init start (explicit_token=%s, need_keys=%s)",
             bool(explicit_token), need_keys)

    tok = explicit_token.strip()
    if tok:
        bearer = tok if tok.lower().startswith("bearer ") else f"bearer {tok}"
        log.info("[auth] using explicit bearer token (len=%d)", len(bearer))
    else:
        dev_id = str(uuid.uuid4())
        log.debug("[auth] registering device %s", dev_id)
        resp = session.post(
            f"{ABEMA_IO_BASE}/v1/users",
            json={"deviceId": dev_id, "applicationKeySecret": gen_aks(dev_id)},
        )
        resp.raise_for_status()
        raw = str(resp.json().get("token") or "").strip()
        if not raw:
            raise RuntimeError("Gagal mendapat token dari /v1/users")
        bearer = raw if raw.lower().startswith("bearer ") else f"bearer {raw}"
        log.info("[auth] device registered, bearer len=%d", len(bearer))

    media_token = ""
    member_id: Any = None

    if need_keys and guest_web is not None and decrypt_key is not None:
        try:
            log.info("[auth] calling guest_web...")
            ok_g, info_g = guest_web(session)
            member_id = info_g.get("field_1") if ok_g else None
            log.info("[auth] guest_web ok=%s member_id=%s", ok_g, member_id)

            n_cookies = len(session.cookies)
            log.info("[auth] cookies after guest_web: %d", n_cookies)
            if n_cookies == 0:
                log.warning("[auth] guest_web set 0 cookies — license WILL likely fail!")

            log.info("[auth] fetching media_token...")
            tok_res = session.get(P3_TOKEN_URL, params=KEY_PARAMS)
            tok_res.raise_for_status()
            tdata = tok_res.json() or {}
            media_token = str(tdata.get("token") or tdata.get("mediaToken") or "").strip()
            log.info("[auth] media_token len=%d", len(media_token))
            if not media_token:
                log.error("[auth] media_token empty! response=%s", json.dumps(tdata)[:200])
        except Exception as exc:
            log.exception("[auth] init media_token/guest_web failed: %s", exc)
    elif need_keys:
        log.error("[auth] need_keys=True but guest_web/decrypt_key not importable!")

    return {
        "session": session,
        "bearer": bearer,
        "media_token": media_token,
        "member_id": member_id,
    }


# ===========================================================================
# Load schedule (dedup lintas channel & hari + ascending: oldest -> latest)
# ===========================================================================

def load_slot_entries(
    schedule_file: str,
    schedule_url: str,
    cutoff_ts: int,
    include_undated: bool,
    all_dates: bool,
    timezone_name: str = "Asia/Tokyo",
) -> list[dict[str, Any]]:
    data: dict[str, Any] | None = None
    if schedule_file and Path(schedule_file).exists():
        log.info("[schedule] loading from file %s", schedule_file)
        data = json.loads(Path(schedule_file).read_text(encoding="utf-8"))
    elif schedule_url:
        log.info("[schedule] fetching from URL %s", schedule_url)
        resp = requests.get(schedule_url)
        resp.raise_for_status()
        data = resp.json()
    if not isinstance(data, dict):
        raise RuntimeError("Format jadwal tidak valid.")

    entries: list[dict[str, Any]] = []
    skipped_future = 0
    skipped_undated = 0
    total_rows = 0

    channels = data.get("channels") or {}
    if isinstance(channels, dict):
        for ch_id, rows in channels.items():
            if not isinstance(rows, list):
                continue
            for row in rows:
                if not isinstance(row, list) or len(row) < 3:
                    continue
                total_rows += 1
                slot_id = str(row[2] or "").strip()
                if not slot_id:
                    continue
                start_at = int(row[0] or 0)
                end_at = int(row[1] or 0)
                if start_at <= 0 and end_at <= 0:
                    if not include_undated:
                        skipped_undated += 1
                        continue
                elif (not all_dates) and start_at > cutoff_ts:
                    skipped_future += 1
                    continue
                entries.append({
                    "channel_id": str(ch_id),
                    "start_at": start_at,
                    "end_at": end_at,
                    "slot_id": slot_id,
                })

    dedup_map: dict[str, dict[str, Any]] = {}
    dup_count = 0
    for e in entries:
        sid = e["slot_id"]
        if sid not in dedup_map:
            dedup_map[sid] = e
        else:
            dup_count += 1
            cur = dedup_map[sid]
            cur_rank = cur["start_at"] if cur["start_at"] > 0 else float("inf")
            e_rank = e["start_at"] if e["start_at"] > 0 else float("inf")
            if e_rank < cur_rank:
                dedup_map[sid] = e

    unique_entries = list(dedup_map.values())
    unique_entries.sort(
        key=lambda e: (e["start_at"] == 0, e["start_at"],
                        e["end_at"], e["channel_id"], e["slot_id"])
    )

    try:
        tz = ZoneInfo(timezone_name)
    except Exception:
        tz = datetime.timezone(datetime.timedelta(hours=9))
    by_day: dict[str, int] = {}
    for e in unique_entries:
        if e["start_at"] > 0:
            try:
                day = datetime.datetime.fromtimestamp(e["start_at"], tz=tz).strftime("%Y-%m-%d")
            except Exception:
                day = "unknown"
        else:
            day = "undated"
        by_day[day] = by_day.get(day, 0) + 1

    log.info(
        "[schedule] rows=%d eligible=%d (dedup=%d, skipped_future=%d, skipped_undated=%d, all_dates=%s)",
        total_rows, len(unique_entries), dup_count, skipped_future, skipped_undated, all_dates,
    )
    if by_day:
        ordered = sorted(d for d in by_day if d != "undated")
        day_summary = " -> ".join(f"{d}={by_day[d]}" for d in ordered)
        if "undated" in by_day:
            day_summary += f" | undated={by_day['undated']}"
        log.info("[schedule] urutan proses: %s", day_summary)

    return unique_entries


# ===========================================================================
# Load data per-channel dari folder & state terpisah
# ===========================================================================

def load_channel_dir(out_dir: Path) -> dict[str, dict[str, Any]]:
    """Baca semua <channel_id>.json di out_dir -> prev_by_slot[sid] = {channel_id, keys}."""
    if not out_dir.exists():
        log.info("[data] folder %s belum ada, mulai kosong", out_dir)
        return {}

    prev_by_slot: dict[str, dict[str, Any]] = {}
    ch_files = 0
    for fp in sorted(out_dir.glob("*.json")):
        if fp.name == INDEX_FILENAME or fp.name.endswith(".tmp"):
            continue
        try:
            doc = json.loads(fp.read_text(encoding="utf-8"))
        except Exception as e:
            log.warning("[data] gagal membaca %s: %s", fp, e)
            continue
        if not isinstance(doc, dict):
            continue
        cid = str(doc.get("channel_id") or fp.stem)
        slots = doc.get("slots") or {}
        if not isinstance(slots, dict):
            continue
        ch_files += 1
        for sid, srec in slots.items():
            if not isinstance(srec, dict):
                continue
            kmap: dict[str, str] = {}
            for k in (srec.get("keys") or []):
                if not isinstance(k, dict) or not k.get("kid") or not k.get("k"):
                    continue
                kid_n = normalize_kid_to_b64(str(k["kid"]))
                if kid_n:
                    kmap[kid_n] = str(k["k"])
            if kmap:
                prev_by_slot[str(sid)] = {
                    "channel_id": cid,
                    "keys": [{"kid": k, "k": v} for k, v in kmap.items()],
                }

    log.info("[data] loaded %d slot(s) dari %d file channel di %s",
             len(prev_by_slot), ch_files, out_dir)
    return prev_by_slot


def load_state_file(
    state_path: Path,
    done_slot_ids: set[str],
) -> tuple[int, dict[str, dict[str, Any]]]:
    if not state_path.exists():
        log.info("[state] %s belum ada, cursor=0", state_path)
        return 0, {}
    try:
        doc = json.loads(state_path.read_text(encoding="utf-8"))
    except Exception as e:
        log.warning("[state] gagal membaca %s: %s", state_path, e)
        return 0, {}
    if not isinstance(doc, dict):
        return 0, {}

    cursor = int(doc.get("cursor") or 0)
    retry_state: dict[str, dict[str, Any]] = {}
    raw_retry = doc.get("_retry_state") or {}
    if isinstance(raw_retry, dict):
        for sid, st in raw_retry.items():
            if not isinstance(st, dict) or str(sid) in done_slot_ids:
                continue
            retry_state[str(sid)] = {
                "channel_id": str(st.get("channel_id") or "unknown"),
                "attempts": int(st.get("attempts") or 0),
                "last_error": str(st.get("last_error") or "")[:200],
                "last_try_ts": int(st.get("last_try_ts") or 0),
                "next_retry_ts": int(st.get("next_retry_ts") or 0),
                "quarantined": bool(st.get("quarantined", False)),
            }

    log.info("[state] loaded cursor=%d retry_tracked=%d dari %s",
             cursor, len(retry_state), state_path)
    return cursor, retry_state


def _is_slot_eligible_for_retry(
    sid: str,
    retry_state: dict[str, dict[str, Any]],
    now_ts: int,
    retry_errors: bool,
) -> tuple[bool, str]:
    st = retry_state.get(sid)
    if not st:
        return True, "new"
    if retry_errors:
        return True, "forced_retry"
    if st.get("quarantined"):
        return False, "quarantined"
    next_ts = int(st.get("next_retry_ts") or 0)
    if next_ts > now_ts:
        return False, "cooldown"
    return True, "backoff_ready"


def _record_slot_failure(
    retry_state: dict[str, dict[str, Any]],
    sid: str,
    channel_id: str,
    error_msg: str,
    now_ts: int,
    max_retries: int,
    backoff_base: int,
    backoff_max: int,
) -> None:
    prev = retry_state.get(sid) or {}
    attempts = int(prev.get("attempts") or 0) + 1
    quarantined = max_retries > 0 and attempts >= max_retries
    delay = min(backoff_max, max(60, backoff_base * (2 ** max(0, attempts - 1))))
    retry_state[sid] = {
        "channel_id": channel_id or prev.get("channel_id") or "unknown",
        "attempts": attempts,
        "last_error": str(error_msg or "unknown error")[:200],
        "last_try_ts": now_ts,
        "next_retry_ts": 0 if quarantined else (now_ts + delay),
        "quarantined": quarantined,
    }
    if quarantined:
        log.warning("[retry] slot=%s QUARANTINED setelah %d percobaan (%s)",
                    sid, attempts, error_msg[:120])
    else:
        log.info("[retry] slot=%s gagal ke-%d/%d, cooldown %ds",
                 sid, attempts, max_retries, delay)


# ===========================================================================
# MPD & License (tanpa timeout)
# ===========================================================================

def extract_kids_from_mpd(session: requests.Session, mpd_url: str) -> list[str]:
    if not mpd_url:
        raise ValueError("empty mpd url")
    log.debug("[mpd] GET %s", mpd_url[:120])
    resp = session.get(mpd_url)
    log.debug("[mpd] HTTP %s", resp.status_code)
    resp.raise_for_status()
    root = ET.fromstring(resp.text)
    ns = "urn:mpeg:cenc:2013"
    kids: list[str] = []
    for el in root.iter():
        raw_kid = el.attrib.get(f"{{{ns}}}default_KID") or el.attrib.get("default_KID")
        if not raw_kid:
            continue
        for token in raw_kid.split():
            b64 = normalize_kid_to_b64(token)
            if b64 and b64 not in kids:
                kids.append(b64)
    log.info("[mpd] extracted %d KID(s)", len(kids))
    return kids


def fetch_license_keys_for_slot(
    session: requests.Session, media_token: str, member_id: Any,
    slot_id: str, kids_b64url: list[str],
) -> list[dict[str, str]]:
    if not media_token or member_id is None or decrypt_key is None or not kids_b64url:
        if not media_token:
            log.error("[license] media_token empty — abort")
        elif member_id is None:
            log.error("[license] member_id None — abort (guest_web failed?)")
        elif decrypt_key is None:
            log.error("[license] decrypt_key None — decryption module missing")
        else:
            log.warning("[license] no kids to request")
        return []

    kids_b64: list[str] = []
    for k in kids_b64url:
        nb = normalize_kid_to_b64(k)
        if nb and nb not in kids_b64:
            kids_b64.append(nb)
    if not kids_b64:
        log.error("[license] all kids invalid after normalization")
        return []

    log.info("[license] POST slot=%s kids=%d cookies=%d",
             slot_id, len(kids_b64), len(session.cookies))

    payload = {"kids": kids_b64, "type": "temporary"}
    try:
        resp = session.post(
            P3_LICENSE_URL,
            params={"t": media_token, "cid": slot_id, "ct": "slot"},
            json=payload,
            headers={"Content-Type": "application/json"},
        )
    except Exception as e:
        log.error("[license] network error: %s", e)
        return []

    log.info("[license] HTTP %d", resp.status_code)
    if resp.status_code != 200:
        log.error("[license] FAILED status=%d body[:400]=%s",
                  resp.status_code, resp.text[:400])
        return []

    try:
        data = resp.json() or {}
    except ValueError:
        log.error("[license] invalid JSON response")
        return []

    raw_items = data.get("keys") or []
    log.info("[license] response has %d raw key item(s)", len(raw_items))
    if not raw_items:
        log.warning("[license] empty keys array — payload=%s", json.dumps(data)[:300])
        return []

    base_resp = {k: v for k, v in data.items() if k != "keys"}
    out: list[dict[str, str]] = []
    decrypt_fail = 0

    for it in raw_items:
        if not isinstance(it, dict) or "kid" not in it or "k" not in it:
            continue
        kid_v = str(it["kid"]).strip()
        k_v = str(it["k"]).strip()
        norm_kid = normalize_kid_to_b64(kid_v)
        if not norm_kid:
            continue

        if k_v.count(".") >= 2:
            parts = k_v.split(".")
            single_resp = {**base_resp, "keys": [dict(it)]}
            try:
                dec = decrypt_key(single_resp, parts[0], parts[1], parts[2], kid_v, member_id)
                dec_list = (dec.get("keys")
                            if isinstance(dec, dict) and isinstance(dec.get("keys"), list)
                            else [])
                matched = next(
                    (c for c in dec_list
                     if normalize_kid_to_b64(str(c.get("kid", ""))) == norm_kid),
                    None,
                )
                if not matched and len(dec_list) == 1:
                    matched = dec_list[0]
                if not matched:
                    decrypt_fail += 1
                    continue
                norm_k = b64url_norm(str(matched.get("k", "")))
            except Exception as e:
                decrypt_fail += 1
                log.error("[license] decrypt failed kid=%s: %s", norm_kid, e)
                continue
        else:
            norm_k = b64url_norm(k_v)

        if norm_k:
            out.append({"kid": norm_kid, "k": norm_k})

    dedup: dict[str, dict[str, str]] = {}
    for item in out:
        dedup[item["kid"]] = item
    result = list(dedup.values())

    log.info("[license] decrypted=%d deduped=%d decrypt_fail=%d",
             len(out), len(result), decrypt_fail)
    return result


# ===========================================================================
# Session & Fetch one slot (tanpa timeout, skip chase jika slot dapat KID)
# ===========================================================================

def _make_slot_session(auth_ctx: dict[str, Any]) -> requests.Session:
    session = requests.Session()
    session.headers.update({
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36",
        "Authorization": auth_ctx["bearer"],
        "Origin": "https://abema.tv",
        "Referer": "https://abema.tv/",
    })
    auth_session = auth_ctx.get("session")
    if auth_session is not None:
        try:
            for cookie in auth_session.cookies:
                session.cookies.set_cookie(cookie)
        except Exception as e:
            log.error("[session] cookie copy failed: %s", e)
    return session


def fetch_one_slot(
    entry: dict[str, Any], auth_ctx: dict[str, Any],
    prev_keys: list[dict[str, str]], fetch_keys: bool,
) -> dict[str, Any]:
    slot_id = entry["slot_id"]
    channel_id = entry["channel_id"]
    tag = f"[slot={slot_id}]"

    log.info("%s START (channel=%s)", tag, channel_id)

    prev_key_map: dict[str, str] = {}
    for item in (prev_keys or []):
        if isinstance(item, dict) and item.get("kid") and item.get("k"):
            kid_n = normalize_kid_to_b64(str(item["kid"]))
            if kid_n:
                prev_key_map[kid_n] = str(item["k"])

    session = _make_slot_session(auth_ctx)
    record: dict[str, Any] = {
        "slot_id": slot_id,
        "channel_id": channel_id,
        "kids": [],
        "keys": [{"kid": k, "k": v} for k, v in prev_key_map.items()],
    }

    try:
        log.info("%s GET slot info", tag)
        resp = session.get(f"{ABEMA_IO_BASE}/v1/media/slots/{slot_id}")
        log.info("%s slot info HTTP %d", tag, resp.status_code)
        resp.raise_for_status()

        slot_obj = (resp.json() or {}).get("slot") or {}
        playback = slot_obj.get("playback") or {}
        chase = slot_obj.get("chasePlayback") or {}

        merged_kids: list[str] = []
        mpd_errors: list[str] = []

        if playback.get("dash"):
            try:
                slot_kids = extract_kids_from_mpd(session, str(playback["dash"]))
                log.info("%s MPD(slot) -> %d kid(s)", tag, len(slot_kids))
                for k in slot_kids:
                    if k not in merged_kids:
                        merged_kids.append(k)
            except Exception as e:
                mpd_errors.append(f"slot: {e}")
                log.error("%s MPD(slot) failed: %s", tag, e)

        if merged_kids:
            log.info("%s skip MPD(chase) karena slot sudah dapat %d KID", tag, len(merged_kids))
        elif chase.get("dash"):
            try:
                chase_kids = extract_kids_from_mpd(session, str(chase["dash"]))
                log.info("%s MPD(chase fallback) -> %d kid(s)", tag, len(chase_kids))
                for k in chase_kids:
                    if k not in merged_kids:
                        merged_kids.append(k)
            except Exception as e:
                mpd_errors.append(f"chase: {e}")
                log.error("%s MPD(chase) failed: %s", tag, e)
        else:
            log.info("%s tidak ada MPD slot maupun chase", tag)

        record["kids"] = merged_kids
        log.info("%s total unique kids: %d", tag, len(merged_kids))

        if fetch_keys and merged_kids:
            log.info("%s requesting license...", tag)
            extracted = fetch_license_keys_for_slot(
                session=session,
                media_token=auth_ctx.get("media_token") or "",
                member_id=auth_ctx.get("member_id"),
                slot_id=slot_id,
                kids_b64url=merged_kids,
            )
            log.info("%s license yielded %d key(s)", tag, len(extracted))
            if extracted:
                for item in extracted:
                    prev_key_map[item["kid"]] = item["k"]
                record["keys"] = [{"kid": k, "k": v} for k, v in prev_key_map.items()]

        if not record["keys"] and merged_kids:
            record["error"] = "kids extracted but no keys returned (see logs)"
        elif not merged_kids:
            record["error"] = (
                f"no kids; MPD errors: {mpd_errors[:2]}"
                if mpd_errors else "no kids (unencrypted or empty MPD)"
            )

        log.info("%s DONE kids=%d keys=%d", tag, len(record["kids"]), len(record["keys"]))

    except Exception as exc:
        log.exception("%s FAILED: %s", tag, exc)
        record["error"] = f"{type(exc).__name__}: {exc}"

    return record


# ===========================================================================
# Gradual batch
# ===========================================================================

def select_gradual_batch(
    entries: list[dict[str, Any]],
    prev_by_slot: dict[str, dict[str, Any]],
    retry_state: dict[str, dict[str, Any]],
    cursor: int,
    limit_slots: int,
    refresh_existing: bool,
    retry_errors: bool,
    fetch_keys: bool,
    now_ts: int,
    grace_sec: int,
) -> tuple[list[dict[str, Any]], int, dict[str, int]]:
    total = len(entries)
    stats = {"not_ended": 0, "quarantined": 0, "cooldown": 0, "eligible_work": 0}
    if total == 0:
        return [], 0, stats

    start_idx = 0 if cursor < 0 else (cursor % total)
    rotated = entries[start_idx:] + entries[:start_idx]

    if refresh_existing:
        ended = [e for e in rotated if is_slot_ended(e, now_ts, grace_sec)]
        stats["not_ended"] = len(rotated) - len(ended)
        selected = ended if limit_slots <= 0 else ended[:limit_slots]
        next_cursor = 0 if limit_slots <= 0 else (start_idx + len(selected)) % total
        stats["eligible_work"] = len(selected)
        return selected, next_cursor, stats

    needs_work: list[tuple[int, dict[str, Any]]] = []
    for offset, entry in enumerate(rotated):
        orig_idx = (start_idx + offset) % total
        sid = entry["slot_id"]

        if not is_slot_ended(entry, now_ts, grace_sec):
            stats["not_ended"] += 1
            continue

        has_keys = bool(prev_by_slot.get(sid))
        already_done = has_keys if fetch_keys else (sid in prev_by_slot)
        if already_done:
            continue

        allowed, reason = _is_slot_eligible_for_retry(sid, retry_state, now_ts, retry_errors)
        if not allowed:
            if reason == "quarantined":
                stats["quarantined"] += 1
            elif reason == "cooldown":
                stats["cooldown"] += 1
            continue

        needs_work.append((orig_idx, entry))

    stats["eligible_work"] = len(needs_work)
    if not needs_work:
        return [], 0, stats

    batch_pairs = needs_work if limit_slots <= 0 else needs_work[:limit_slots]
    selected = [entry for _, entry in batch_pairs]
    last_orig_idx = batch_pairs[-1][0]
    next_cursor = (last_orig_idx + 1) % total
    return selected, next_cursor, stats


# ===========================================================================
# Writers: per-channel dir + state file
# ===========================================================================

def write_channel_outputs(
    out_dir: Path,
    results: dict[str, dict[str, Any]],
    now_utc: str,
) -> tuple[int, int, int]:
    out_dir.mkdir(parents=True, exist_ok=True)
    grouped: dict[str, dict[str, dict[str, Any]]] = {}

    for sid in sorted(results.keys()):
        rec = results[sid]
        cid = str(rec.get("channel_id") or "unknown")
        key_map: dict[str, str] = {}
        for k in (rec.get("keys") or []):
            if isinstance(k, dict) and k.get("kid") and k.get("k"):
                kid_n = normalize_kid_to_b64(str(k["kid"]))
                if kid_n:
                    key_map[kid_n] = str(k["k"])
        keys_out = [{"kid": k, "k": v} for k, v in key_map.items()]
        if keys_out:
            grouped.setdefault(cid, {})[sid] = {"slot_id": sid, "keys": keys_out}

    expected_files: set[str] = set()
    index_channels: dict[str, dict[str, Any]] = {}
    total_slots = 0
    total_keys = 0

    for cid in sorted(grouped.keys()):
        slots = grouped[cid]
        fname = safe_channel_filename(cid)
        expected_files.add(fname)
        ch_keys = sum(len(s["keys"]) for s in slots.values())
        ch_doc = {
            "channel_id": cid,
            "updated_at_utc": now_utc,
            "total_slots": len(slots),
            "total_keys": ch_keys,
            "slots": slots,
        }
        atomic_write_json(out_dir / fname, ch_doc)
        index_channels[cid] = {
            "file": fname,
            "total_slots": len(slots),
            "total_keys": ch_keys,
        }
        total_slots += len(slots)
        total_keys += ch_keys

    # Hapus file channel lama yang sudah kosong
    for fp in out_dir.glob("*.json"):
        if fp.name in ({INDEX_FILENAME} | expected_files) or fp.name.endswith(".tmp"):
            continue
        try:
            fp.unlink()
        except Exception as e:
            log.warning("[data] gagal hapus file channel kosong %s: %s", fp, e)

    index_doc = {
        "updated_at_utc": now_utc,
        "total_channels": len(index_channels),
        "total_slots": total_slots,
        "total_keys": total_keys,
        "channels": index_channels,
    }
    atomic_write_json(out_dir / INDEX_FILENAME, index_doc)
    return len(index_channels), total_slots, total_keys


def build_state_doc(
    results: dict[str, dict[str, Any]],
    entries: list[dict[str, Any]],
    retry_state: dict[str, dict[str, Any]],
    next_cursor: int,
    date_label: str,
    tz_name: str,
    now_utc: str,
    now_ts: int,
    processed_count: int,
    not_ended_count: int,
    partial: bool = False,
) -> dict[str, Any]:
    errors_out: list[dict[str, Any]] = []
    done_slots_all = 0

    for sid in sorted(results.keys()):
        rec = results[sid]
        cid = str(rec.get("channel_id") or "unknown")
        keys = rec.get("keys") or []
        if keys:
            retry_state.pop(sid, None)
            done_slots_all += 1
            continue

        has_error = bool(rec.get("error"))
        missing_keys = bool(rec.get("kids"))
        if has_error or missing_keys:
            batch_kids: list[str] = []
            seen_k: set[str] = set()
            for k in (rec.get("kids") or []):
                nb = normalize_kid_to_b64(str(k))
                if nb and nb not in seen_k:
                    seen_k.add(nb)
                    batch_kids.append(nb)
            st = retry_state.get(sid) or {}
            errors_out.append({
                "slot_id": sid,
                "channel_id": cid,
                "error": str(rec.get("error") or "kids present but no keys extracted")[:200],
                "attempts": int(st.get("attempts") or 0),
                "quarantined": bool(st.get("quarantined", False)),
                "next_retry_ts": int(st.get("next_retry_ts") or 0),
                "kids": batch_kids,
                "keys_extracted": 0,
            })

    if entries:
        done_count = sum(
            1 for e in entries
            if e["slot_id"] in results and results[e["slot_id"]].get("keys")
        )
        quarantined_count = sum(
            1 for e in entries
            if retry_state.get(e["slot_id"], {}).get("quarantined")
        )
        cooldown_count = sum(
            1 for e in entries
            if (not retry_state.get(e["slot_id"], {}).get("quarantined"))
            and int(retry_state.get(e["slot_id"], {}).get("next_retry_ts") or 0) > now_ts
        )
        remaining = max(0, len(entries) - done_count - quarantined_count - not_ended_count)
    else:
        done_count = done_slots_all
        quarantined_count = 0
        cooldown_count = 0
        remaining = 0

    return {
        "updated_at_utc": now_utc,
        "cutoff_date": date_label,
        "cutoff_timezone": tz_name,
        "cursor": next_cursor,
        "progress": {
            "eligible_slots": len(entries) if entries else done_count,
            "done_slots": done_count,
            "not_ended_slots": not_ended_count,
            "quarantined_slots": quarantined_count,
            "cooldown_slots": cooldown_count,
            "remaining_slots": remaining,
            "processed_in_this_run": processed_count,
            "partial": partial,
            "last_run_at_utc": now_utc,
        },
        "_retry_state": retry_state,
        "_errors": errors_out,
    }


# ===========================================================================
# Main
# ===========================================================================

def main() -> int:
    args = parse_args()
    out_dir = Path(args.out_dir)
    state_path = Path(args.state_file)
    date_label, cutoff_ts = get_end_of_today_ts(args.timezone)
    now_ts = int(time.time())

    log.info("=== abema_slot_extractor v6 starting ===")
    log.info("out_dir=%s state=%s cutoff=%s tz=%s workers=%d limit=%d grace=%ds",
             out_dir, state_path, date_label, args.timezone,
             args.workers, args.limit_slots, args.end_grace_sec)

    prev_by_slot = load_channel_dir(out_dir)
    prev_cursor, retry_state = load_state_file(state_path, set(prev_by_slot.keys()))

    if args.reset_cursor:
        prev_cursor = 0
        log.info("[state] cursor reset ke 0")

    entries = load_slot_entries(
        schedule_file=args.schedule_file,
        schedule_url=args.schedule_url,
        cutoff_ts=cutoff_ts,
        include_undated=args.include_undated,
        all_dates=args.all_dates,
        timezone_name=args.timezone,
    )

    done_set_prev = set(prev_by_slot.keys())
    done_count_prev = sum(1 for e in entries if e["slot_id"] in done_set_prev)
    log.info("[progress] eligible=%d done=%d remaining=%d cursor=%d retry_tracked=%d",
             len(entries), done_count_prev, len(entries) - done_count_prev,
             prev_cursor, len(retry_state))

    fetch_keys = not args.skip_keys
    batch, next_cursor, batch_stats = select_gradual_batch(
        entries=entries,
        prev_by_slot=prev_by_slot,
        retry_state=retry_state,
        cursor=prev_cursor,
        limit_slots=args.limit_slots,
        refresh_existing=args.refresh_existing,
        retry_errors=args.retry_errors,
        fetch_keys=fetch_keys,
        now_ts=now_ts,
        grace_sec=args.end_grace_sec,
    )
    log.info(
        "[batch] selected=%d work_pool=%d skipped_not_ended=%d "
        "skipped_cooldown=%d skipped_quarantined=%d next_cursor=%d",
        len(batch), batch_stats["eligible_work"], batch_stats["not_ended"],
        batch_stats["cooldown"], batch_stats["quarantined"], next_cursor,
    )

    results: dict[str, dict[str, Any]] = {
        sid: {
            "slot_id": sid,
            "channel_id": data["channel_id"],
            "kids": [],
            "keys": data["keys"],
            "error": None,
        }
        for sid, data in prev_by_slot.items()
    }

    if batch:
        auth_ctx = init_auth_context(args.bearer_token, need_keys=fetch_keys)
        completed = 0
        checkpoint_every = max(0, args.checkpoint_every)
        now_utc_partial_ts = datetime.datetime.now(datetime.timezone.utc).isoformat()

        with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
            futures = {
                pool.submit(
                    fetch_one_slot, entry, auth_ctx,
                    prev_by_slot.get(entry["slot_id"], {}).get("keys", []),
                    fetch_keys,
                ): entry
                for entry in batch
            }
            for fut in as_completed(futures):
                entry = futures[fut]
                sid = entry["slot_id"]
                try:
                    rec = fut.result()
                except Exception as e:
                    log.exception("[worker] slot=%s crashed: %s", sid, e)
                    rec = {
                        "slot_id": sid, "channel_id": entry["channel_id"],
                        "kids": [], "keys": [], "error": str(e),
                    }
                results[sid] = rec

                ts_now = int(time.time())
                if rec.get("keys"):
                    retry_state.pop(sid, None)
                elif not is_slot_ended(entry, ts_now, args.end_grace_sec):
                    log.info("[skip-fail] slot=%s belum melewati end_at (%d), tidak dihitung gagal",
                             sid, int(entry.get("end_at") or 0))
                else:
                    _record_slot_failure(
                        retry_state=retry_state,
                        sid=sid,
                        channel_id=entry["channel_id"],
                        error_msg=str(rec.get("error") or "no keys"),
                        now_ts=ts_now,
                        max_retries=args.max_retries,
                        backoff_base=args.retry_backoff_base,
                        backoff_max=args.retry_backoff_max,
                    )

                completed += 1
                if checkpoint_every > 0 and (completed % checkpoint_every == 0):
                    try:
                        write_channel_outputs(out_dir, results, now_utc_partial_ts)
                        state_doc = build_state_doc(
                            results=results, entries=entries, retry_state=retry_state,
                            next_cursor=next_cursor, date_label=date_label,
                            tz_name=args.timezone, now_utc=now_utc_partial_ts,
                            now_ts=int(time.time()), processed_count=completed,
                            not_ended_count=batch_stats["not_ended"], partial=True,
                        )
                        atomic_write_json(state_path, state_doc)
                        log.info("[checkpoint] flushed %d/%d slots -> %s & %s",
                                 completed, len(batch), out_dir, state_path)
                    except Exception as e:
                        log.error("[checkpoint] flush failed: %s", e)

    now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
    n_ch, n_slots, n_keys = write_channel_outputs(out_dir, results, now_utc)
    state_doc = build_state_doc(
        results=results, entries=entries, retry_state=retry_state,
        next_cursor=next_cursor, date_label=date_label,
        tz_name=args.timezone, now_utc=now_utc,
        now_ts=int(time.time()), processed_count=len(batch),
        not_ended_count=batch_stats["not_ended"], partial=False,
    )
    atomic_write_json(state_path, state_doc)

    prog = state_doc["progress"]
    log.info(
        "=== DONE cutoff=%s eligible=%d processed=%d cursor=%d "
        "channels=%d slots_with_keys=%d keys=%d done=%d not_ended=%d remaining=%d "
        "cooldown=%d quarantined=%d errors=%d ===",
        date_label, len(entries), len(batch), next_cursor,
        n_ch, n_slots, n_keys,
        prog["done_slots"], prog["not_ended_slots"], prog["remaining_slots"],
        prog["cooldown_slots"], prog["quarantined_slots"],
        len(state_doc["_errors"]),
    )
    log.info("out_dir=%s | state_file=%s", out_dir, state_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())