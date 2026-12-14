#!/usr/bin/env python3
"""
tproxy-cdn-bridge: HTTP GET-only adapter, real-time client/GeoIP/UA monitor,
and per-device / per-profile traffic quota enforcer (daily / monthly / total / unlimited)
between CDNs (e.g. Yandex Cloud CDN / Cloudflare) and telegramdesktop/tproxy-server.
"""
import atexit
import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import queue
import re
import select
import socket
import threading
import time
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlparse
from urllib.request import Request, urlopen

LISTEN_HOST = os.environ.get("BRIDGE_LISTEN_HOST", "127.0.0.1")
LISTEN_PORT = int(os.environ.get("BRIDGE_LISTEN_PORT", "8089"))
ADMIN_LISTEN_HOST = os.environ.get("BRIDGE_ADMIN_HOST", "127.0.0.1")
ADMIN_LISTEN_PORT = int(os.environ.get("BRIDGE_ADMIN_PORT", "8090"))
UPSTREAM_HOST = os.environ.get("TPROXY_UPSTREAM_HOST", "")
UPSTREAM_PORT = int(os.environ.get("TPROXY_UPSTREAM_PORT", "0") or "0")
PUBLIC_HOST = os.environ.get("TPROXY_PUBLIC_HOST", "")
TPROXY_CONFIG_FILE = os.environ.get("TPROXY_CONFIG_FILE", "/etc/tproxy-server/config.json")
TPROXY_PROFILES_FILE = os.environ.get("TPROXY_PROFILES_FILE", "/etc/tproxy-server/profiles.json")
TPROXY_PATHS_FILE = os.environ.get("TPROXY_PATHS_FILE", "/etc/tproxy-server/profile_paths.json")
TPROXY_QUOTAS_FILE = os.environ.get("TPROXY_QUOTAS_FILE", "/etc/tproxy-server/profile_quotas.json")
DATA_DIR = os.environ.get(
    "BRIDGE_DATA_DIR",
    "/var/lib/tproxy-cdn-bridge" if os.name != "nt" else os.path.join(os.path.dirname(__file__), "data")
)
SETTINGS_FILE = os.path.join(DATA_DIR, "settings.json")
STATS_FILE = os.path.join(DATA_DIR, "stats.json")

STARTED_AT = time.time()
CHUNK_LOCK = threading.Lock()
CHUNK_STORE = {}  # cid -> {"ts": float, "parts": {idx: bytes}, "tot": int}
THREAD_LOCAL = threading.local()

STATS_LOCK = threading.Lock()
STATS_DIRTY = False
CAMOUFLAGE_HITS = 0
CLIENT_STATS = {}       # key -> dict
GEO_CACHE = {}          # ip -> {"cc": str, "country": str, "city": str, "isp": str, "summary": str, "ts": float}
GEO_PENDING = set()
GEO_QUEUE = queue.Queue(maxsize=512)
TOKEN_TO_CLIENT = {}    # bearer_token -> {"key": str, "profile": str, "ts": float}
RECENT_BOOTSTRAP = {}   # (ip, ua_hash) -> {"profile": str, "ts": float}

VALID_PERIODS = ("daily", "monthly", "total", "unlimited")

DEFAULT_SETTINGS = {
    "max_chunk": 6500,
    "real_ip_header": "auto",
    "session_ttl_sec": 45,
    "default_quota_bytes": 0,          # 0 = unlimited
    "default_quota_period": "daily",   # daily | monthly | total | unlimited
    "ip_quota_gb": 0.0,                # legacy compat mirror
    "banned_ips": [],
    "banned_keys": [],
    "client_overrides": {}             # key -> {"label": str, "mode": "inherit"|"unlimited"|"custom", "quota_bytes": int, "period": str}
}
SETTINGS = dict(DEFAULT_SETTINGS)

_META_CACHE = {
    "mtime": 0.0, "profiles": [],
    "cfg_mtime": 0.0, "cfg": {},
    "paths_mtime": 0.0, "paths": {},
    "quotas_mtime": 0.0, "quotas": {}
}


def ensure_data_dir():
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
    except OSError:
        pass


def current_day_and_month():
    now_dt = datetime.now()
    return now_dt.strftime("%Y-%m-%d"), now_dt.strftime("%Y-%m")


def seconds_until_midnight():
    now_dt = datetime.now()
    tomorrow = (now_dt + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    return max(1, int((tomorrow - now_dt).total_seconds()))


def load_settings():
    ensure_data_dir()
    if os.path.exists(SETTINGS_FILE):
        try:
            with open(SETTINGS_FILE, "r", encoding="utf-8") as f:
                raw = json.load(f)
            if isinstance(raw, dict):
                SETTINGS["max_chunk"] = max(1500, min(14000, int(raw.get("max_chunk", 6500))))
                hdr = str(raw.get("real_ip_header", "auto")).strip()
                SETTINGS["real_ip_header"] = hdr if hdr in (
                    "auto", "X-Forwarded-For", "CF-Connecting-IP", "True-Client-IP", "X-Real-IP"
                ) else "auto"
                SETTINGS["session_ttl_sec"] = max(15, min(300, int(raw.get("session_ttl_sec", 45))))

                if "default_quota_bytes" in raw:
                    SETTINGS["default_quota_bytes"] = max(0, int(raw.get("default_quota_bytes", 0) or 0))
                elif float(raw.get("ip_quota_gb", 0.0) or 0.0) > 0:
                    SETTINGS["default_quota_bytes"] = int(float(raw["ip_quota_gb"]) * (1024 ** 3))

                per = str(raw.get("default_quota_period", "daily")).strip().lower()
                SETTINGS["default_quota_period"] = per if per in VALID_PERIODS else "daily"
                SETTINGS["ip_quota_gb"] = round(SETTINGS["default_quota_bytes"] / (1024 ** 3), 4)

                banned = raw.get("banned_ips", [])
                if isinstance(banned, list):
                    SETTINGS["banned_ips"] = sorted(set(str(x).strip() for x in banned if str(x).strip()))
                bkeys = raw.get("banned_keys", [])
                if isinstance(bkeys, list):
                    SETTINGS["banned_keys"] = sorted(set(str(x).strip() for x in bkeys if str(x).strip()))
                cov = raw.get("client_overrides", {})
                if isinstance(cov, dict):
                    SETTINGS["client_overrides"] = cov
        except Exception:
            pass


def save_settings():
    ensure_data_dir()
    SETTINGS["ip_quota_gb"] = round(int(SETTINGS.get("default_quota_bytes", 0)) / (1024 ** 3), 4)
    tmp = SETTINGS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(SETTINGS, f, ensure_ascii=False, indent=2)
    os.replace(tmp, SETTINGS_FILE)


def load_stats():
    global CAMOUFLAGE_HITS
    ensure_data_dir()
    if not os.path.exists(STATS_FILE):
        return
    try:
        with open(STATS_FILE, "r", encoding="utf-8") as f:
            raw = json.load(f)
        if not isinstance(raw, dict):
            return
        with STATS_LOCK:
            CAMOUFLAGE_HITS = int(raw.get("camouflage_hits", 0) or 0)
            saved_geo = raw.get("geo_cache", {})
            if isinstance(saved_geo, dict):
                GEO_CACHE.update(saved_geo)
            saved_clients = raw.get("clients", {})
            if isinstance(saved_clients, dict):
                for k, v in saved_clients.items():
                    if not isinstance(v, dict):
                        continue
                    v["in_flight"] = 0
                    CLIENT_STATS[k] = v
    except Exception:
        pass


def save_stats_now(force=False):
    global STATS_DIRTY
    with STATS_LOCK:
        if not STATS_DIRTY and not force:
            return
        if len(CLIENT_STATS) > 2500:
            overrides = SETTINGS.get("client_overrides", {})
            bkeys = set(SETTINGS.get("banned_keys", ()))
            sorted_keys = sorted(
                CLIENT_STATS.keys(),
                key=lambda k: (
                    1 if (k in overrides or k in bkeys) else 0,
                    CLIENT_STATS[k].get("bytes_down", 0) + CLIENT_STATS[k].get("bytes_up", 0),
                    CLIENT_STATS[k].get("last_seen", 0)
                )
            )
            for k in sorted_keys[:len(CLIENT_STATS) - 1800]:
                if CLIENT_STATS[k].get("in_flight", 0) <= 0 and k not in overrides and k not in bkeys:
                    CLIENT_STATS.pop(k, None)
        snapshot = {
            "updated_at": time.time(),
            "camouflage_hits": CAMOUFLAGE_HITS,
            "geo_cache": dict(GEO_CACHE),
            "clients": {
                k: {ck: cv for ck, cv in v.items() if ck != "in_flight"}
                for k, v in CLIENT_STATS.items()
            }
        }
        STATS_DIRTY = False
    try:
        ensure_data_dir()
        tmp = STATS_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(snapshot, f, ensure_ascii=False)
        os.replace(tmp, STATS_FILE)
    except Exception:
        pass


def _is_private_or_local_ip(ip_str):
    if not ip_str:
        return True
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved
    except ValueError:
        return True


def schedule_geo_lookup(ip_str):
    if not ip_str or _is_private_or_local_ip(ip_str):
        return
    now = time.time()
    with STATS_LOCK:
        cached = GEO_CACHE.get(ip_str)
        if cached and (now - float(cached.get("ts", 0))) < 7 * 86400:
            return
        if ip_str in GEO_PENDING:
            return
        GEO_PENDING.add(ip_str)
    try:
        GEO_QUEUE.put_nowait(ip_str)
    except queue.Full:
        with STATS_LOCK:
            GEO_PENDING.discard(ip_str)


def _fetch_geo_for_ip(ip_str):
    # Provider 1: ip-api.com (fast, supports Russian city/country names + ISP)
    try:
        req = Request(
            f"http://ip-api.com/json/{ip_str}?fields=status,country,countryCode,city,isp,org&lang=ru",
            headers={"User-Agent": "tproxy-cdn-bridge/2.0"}
        )
        with urlopen(req, timeout=2.5) as resp:
            data = json.loads(resp.read(16384).decode("utf-8", "replace"))
        if data.get("status") == "success":
            cc = str(data.get("countryCode", "")).strip().upper()
            country = str(data.get("country", "")).strip()
            city = str(data.get("city", "")).strip()
            isp = str(data.get("isp") or data.get("org") or "").strip()
            parts = [x for x in (cc or country, city, isp[:28] if isp else "") if x]
            return {
                "cc": cc,
                "country": country,
                "city": city,
                "isp": isp[:48],
                "summary": " · ".join(parts) if parts else country,
                "ts": time.time()
            }
    except Exception:
        pass

    # Provider 2: ipwho.is (HTTPS fallback)
    try:
        req = Request(
            f"https://ipwho.is/{ip_str}?lang=ru",
            headers={"User-Agent": "tproxy-cdn-bridge/2.0"}
        )
        with urlopen(req, timeout=2.5) as resp:
            data = json.loads(resp.read(16384).decode("utf-8", "replace"))
        if data.get("success"):
            cc = str(data.get("country_code", "")).strip().upper()
            country = str(data.get("country", "")).strip()
            city = str(data.get("city", "")).strip()
            conn = data.get("connection") or {}
            isp = str(conn.get("isp") or conn.get("org") or "").strip()
            parts = [x for x in (cc or country, city, isp[:28] if isp else "") if x]
            return {
                "cc": cc,
                "country": country,
                "city": city,
                "isp": isp[:48],
                "summary": " · ".join(parts) if parts else country,
                "ts": time.time()
            }
    except Exception:
        pass
    return None


def geo_lookup_worker():
    global STATS_DIRTY
    while True:
        ip_str = GEO_QUEUE.get()
        try:
            info = _fetch_geo_for_ip(ip_str)
            with STATS_LOCK:
                GEO_PENDING.discard(ip_str)
                if info:
                    GEO_CACHE[ip_str] = info
                    STATS_DIRTY = True
        except Exception:
            with STATS_LOCK:
                GEO_PENDING.discard(ip_str)
        time.sleep(1.5)


def get_geo_info(ip_str):
    if not ip_str:
        return {"cc": "", "country": "", "city": "", "isp": "", "summary": ""}
    if _is_private_or_local_ip(ip_str):
        return {"cc": "LAN", "country": "Локальная сеть", "city": "", "isp": "", "summary": "Локальная сеть"}
    with STATS_LOCK:
        cached = GEO_CACHE.get(ip_str)
    if cached:
        return cached
    schedule_geo_lookup(ip_str)
    return {"cc": "", "country": "", "city": "", "isp": "", "summary": ""}


def stats_autosave_worker():
    while True:
        time.sleep(12)
        save_stats_now(force=False)
        now = time.time()
        with STATS_LOCK:
            old_toks = [t for t, info in TOKEN_TO_CLIENT.items() if now - info["ts"] > 7200]
            for t in old_toks:
                TOKEN_TO_CLIENT.pop(t, None)
            old_boot = [bk for bk, info in RECENT_BOOTSTRAP.items() if now - info["ts"] > 180]
            for bk in old_boot:
                RECENT_BOOTSTRAP.pop(bk, None)


def _load_tproxy_metadata():
    for path, mt_key, val_key, default_val, extract_fn in (
        (TPROXY_CONFIG_FILE, "cfg_mtime", "cfg", {}, lambda d: d if isinstance(d, dict) else {}),
        (TPROXY_PROFILES_FILE, "mtime", "profiles", [], lambda d: d.get("profiles", []) if isinstance(d, dict) else []),
        (TPROXY_PATHS_FILE, "paths_mtime", "paths", {}, lambda d: d if isinstance(d, dict) else {}),
        (TPROXY_QUOTAS_FILE, "quotas_mtime", "quotas", {}, lambda d: d if isinstance(d, dict) else {}),
    ):
        try:
            if os.path.exists(path):
                mt = os.path.getmtime(path)
                if mt != _META_CACHE[mt_key]:
                    with open(path, "r", encoding="utf-8") as f:
                        _META_CACHE[val_key] = extract_fn(json.load(f))
                    _META_CACHE[mt_key] = mt
            else:
                _META_CACHE[val_key] = default_val
        except Exception:
            pass
    return _META_CACHE["cfg"], _META_CACHE["profiles"], _META_CACHE["paths"], _META_CACHE["quotas"]


def detect_upstream_from_config():
    cfg, _, _, _ = _load_tproxy_metadata()
    u_host = UPSTREAM_HOST or "127.0.0.1"
    u_port = UPSTREAM_PORT or 8082
    pub_host = PUBLIC_HOST or str(cfg.get("public_hostname", ""))
    listen = str(cfg.get("listen", ""))
    if not UPSTREAM_PORT and ":" in listen:
        try:
            h, p = listen.rsplit(":", 1)
            u_host = h or u_host
            u_port = int(p)
        except ValueError:
            pass
    return u_host, u_port, pub_host


def b64u_encode(raw_bytes):
    return base64.urlsafe_b64encode(raw_bytes).rstrip(b"=").decode("ascii")


def b64u_decode(s):
    if not s:
        return b""
    s = s.replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s)


def match_bridge_profile(bridge_token, host_header, req_path):
    cfg, profiles, custom_paths, _ = _load_tproxy_metadata()
    if not profiles:
        return ""
    if len(profiles) == 1:
        return str(profiles[0].get("name", ""))

    clean_req_path = (req_path or "").strip("/")
    for pname, cpath in custom_paths.items():
        if clean_req_path and str(cpath or "").strip("/") == clean_req_path:
            return str(pname)

    hosts = []
    pub_h = str(cfg.get("public_hostname", "")).strip().lower()
    if pub_h:
        hosts.append(pub_h)
    req_h = str(host_header or "").split(":", 1)[0].strip().lower()
    if req_h and req_h not in hosts:
        hosts.append(req_h)

    bp = str(cfg.get("base_path", "")).strip("/")
    paths_to_try = [""]
    for cand_p in (bp, clean_req_path):
        if cand_p and cand_p not in paths_to_try:
            paths_to_try.append(cand_p)

    for p in profiles:
        pname = str(p.get("name", ""))
        sec_hex = str(p.get("secret", "")).strip().lower()
        if not sec_hex:
            continue
        key_candidates = []
        try:
            key_candidates.append(bytes.fromhex(sec_hex))
            if sec_hex.startswith("dd") and len(sec_hex) == 34:
                key_candidates.append(bytes.fromhex(sec_hex[2:]))
        except ValueError:
            continue

        for h in hosts:
            contexts = [f"tdesktop-web-proxy-bridge-v1\n{h}".encode("utf-8")]
            for pt in paths_to_try:
                if pt:
                    contexts.append(f"tdesktop-web-proxy-bridge-v2\n{h}\n{pt}".encode("utf-8"))
                    contexts.append(f"tdesktop-web-proxy-bridge-v2\n{h}\n/{pt}".encode("utf-8"))
            for kbytes in key_candidates:
                for ctx in contexts:
                    calc = b64u_encode(hmac.new(kbytes, ctx, hashlib.sha256).digest())
                    if hmac.compare_digest(calc, bridge_token):
                        return pname
    return ""


def parse_device_ua(ua):
    if not ua or not str(ua).strip():
        return ""
    u = str(ua)
    m_and = re.search(r"Android\s+([0-9.]+)(?:;\s*([^;)]+?))?(?:\s+Build/|\)|;)", u, re.IGNORECASE)
    if m_and:
        ver = m_and.group(1)
        model = (m_and.group(2) or "").strip()
        if model.lower() in ("wv", "k", "linux", "mobile", "") or len(model) < 2:
            return f"Android {ver}"
        model = re.sub(r";\s*wv$", "", model, flags=re.IGNORECASE).strip()
        return f"Android {ver} · {model[:28]}"
    if "iPhone" in u:
        m_ios = re.search(r"OS\s+([0-9_]+)", u)
        ver = m_ios.group(1).replace("_", ".") if m_ios else ""
        return f"iPhone · iOS {ver}".strip(" ·")
    if "iPad" in u:
        m_ios = re.search(r"OS\s+([0-9_]+)", u)
        ver = m_ios.group(1).replace("_", ".") if m_ios else ""
        return f"iPad · iPadOS {ver}".strip(" ·")
    if "Windows NT" in u:
        return "Windows · Desktop"
    if "Macintosh" in u or "Mac OS X" in u:
        m_mac = re.search(r"Mac OS X\s+([0-9_]+)", u)
        ver = m_mac.group(1).replace("_", ".") if m_mac else ""
        return f"macOS {ver} · Desktop".strip()
    if "Linux" in u:
        return "Linux · Desktop"
    if "Telegram" in u:
        return u[:36]
    return u.split(" ")[0][:32]


def _is_loopback_ip(ip_str):
    return ip_str in ("127.0.0.1", "::1", "localhost", "") or ip_str.startswith("127.")


def extract_network_info(headers, client_addr, is_tunneled=False, is_ws=False):
    h_lower = {k.lower(): v for k, v in headers.items()}
    pref = SETTINGS.get("real_ip_header", "auto")

    xff_raw = h_lower.get("x-forwarded-for", "")
    xff_list = [x.strip() for x in xff_raw.split(",") if x.strip()]
    x_real = h_lower.get("x-real-ip", "").strip()
    cf_ip = h_lower.get("cf-connecting-ip", "").strip()
    true_ip = h_lower.get("true-client-ip", "").strip()
    yc_xff = h_lower.get("x-forwarded-for-y", "").strip()
    sock_ip = client_addr[0] if client_addr else "127.0.0.1"

    real_ip = ""
    if pref != "auto":
        val = h_lower.get(pref.lower(), "").strip()
        if val:
            real_ip = val.split(",")[0].strip()

    if not real_ip:
        for cand in (cf_ip, true_ip, yc_xff):
            if cand and not _is_loopback_ip(cand):
                real_ip = cand.split(",")[0].strip()
                break
    if not real_ip and xff_list:
        for ip_item in xff_list:
            if not _is_loopback_ip(ip_item):
                real_ip = ip_item
                break
    if not real_ip and x_real and not _is_loopback_ip(x_real):
        real_ip = x_real
    if not real_ip:
        real_ip = xff_list[0] if xff_list else (x_real or sock_ip)

    edge_ip = ""
    if len(xff_list) >= 2:
        last_non_local = [x for x in xff_list if not _is_loopback_ip(x)]
        if len(last_non_local) >= 2:
            edge_ip = last_non_local[-1]
    if not edge_ip and x_real and not _is_loopback_ip(x_real) and x_real != real_ip:
        edge_ip = x_real

    cdn_markers = ("cdn-loop", "cf-ray", "cf-connecting-ip", "x-forwarded-for-y", "via", "x-cdn", "x-yc-cdn")
    has_cdn_hdr = any(m in h_lower for m in cdn_markers)
    via_cdn = bool(edge_ip and edge_ip != real_ip) or has_cdn_hdr

    if is_ws:
        transport = "CDN (WS)" if via_cdn else "WebSocket"
    elif via_cdn:
        transport = "CDN (GET)" if is_tunneled else "CDN (HTTPS)"
    else:
        transport = "HTTPS (GET-мост)" if is_tunneled else "HTTPS"

    return real_ip, edge_ip, via_cdn, transport


def make_client_key(real_ip, ua, did="", bearer_token=""):
    if bearer_token:
        with STATS_LOCK:
            existing = TOKEN_TO_CLIENT.get(bearer_token)
            if existing and existing.get("key") in CLIENT_STATS:
                return existing["key"]
    sig = re.sub(r"[^0-9a-zA-Z_-]", "", (did or "").strip())[:16]
    if not sig:
        seed = parse_device_ua(ua) or (ua or "") or real_ip
        sig = hashlib.sha1(f"{real_ip}:{seed}".encode("utf-8", "replace")).hexdigest()[:8]
    return f"{real_ip}|{sig}"


def extract_device_id(client_key):
    if "|" in client_key:
        return client_key.split("|", 1)[1][:12]
    return hashlib.sha1(client_key.encode("utf-8", "replace")).hexdigest()[:8]


def _get_period_usage(rec, cur_day, cur_month):
    day_down = int(rec.get("day_down", 0)) if rec.get("period_day") == cur_day else 0
    day_up = int(rec.get("day_up", 0)) if rec.get("period_day") == cur_day else 0
    month_down = int(rec.get("month_down", 0)) if rec.get("period_month") == cur_month else 0
    month_up = int(rec.get("month_up", 0)) if rec.get("period_month") == cur_month else 0
    tot_down = int(rec.get("bytes_down", 0))
    tot_up = int(rec.get("bytes_up", 0))
    pack_down = int(rec.get("pack_down", tot_down))
    pack_up = int(rec.get("pack_up", tot_up))
    return {
        "day_down": day_down, "day_up": day_up, "day_used": day_down + day_up,
        "month_down": month_down, "month_up": month_up, "month_used": month_down + month_up,
        "pack_down": pack_down, "pack_up": pack_up, "pack_used": pack_down + pack_up,
        "total_down": tot_down, "total_up": tot_up, "total_used": tot_down + tot_up
    }


def evaluate_client_quota(rec, profile_quotas=None, cur_day="", cur_month=""):
    if not cur_day or not cur_month:
        cur_day, cur_month = current_day_and_month()
    if profile_quotas is None:
        _, _, _, profile_quotas = _load_tproxy_metadata()

    usage = _get_period_usage(rec, cur_day, cur_month)
    ckey = rec.get("key", "")
    prof = rec.get("profile", "")
    overrides = SETTINGS.get("client_overrides", {})
    ov = overrides.get(ckey) if isinstance(overrides, dict) else None
    ov_mode = str((ov or {}).get("mode", "inherit")).lower()

    quota_bytes = 0
    period = "unlimited"
    source = "global"

    if ov and ov_mode == "unlimited":
        quota_bytes = 0
        period = "unlimited"
        source = "personal_unlimited"
    elif ov and ov_mode == "custom":
        quota_bytes = max(0, int(ov.get("quota_bytes", 0) or 0))
        per = str(ov.get("period", "daily")).lower()
        period = per if (per in VALID_PERIODS and quota_bytes > 0) else "unlimited"
        if period == "unlimited":
            quota_bytes = 0
        source = "personal"
    elif prof and isinstance(profile_quotas, dict) and prof in profile_quotas:
        pq = profile_quotas.get(prof) or {}
        qb = max(0, int(pq.get("quota_bytes", 0) or 0))
        per = str(pq.get("period", "daily")).lower()
        if per != "unlimited" and qb > 0:
            quota_bytes = qb
            period = per if per in VALID_PERIODS else "daily"
            source = "profile"
        elif per == "unlimited" and pq.get("override_global"):
            quota_bytes = 0
            period = "unlimited"
            source = "profile_unlimited"
        else:
            dq = max(0, int(SETTINGS.get("default_quota_bytes", 0) or 0))
            dp = str(SETTINGS.get("default_quota_period", "daily")).lower()
            if dp != "unlimited" and dq > 0:
                quota_bytes = dq
                period = dp if dp in VALID_PERIODS else "daily"
                source = "global"
    else:
        dq = max(0, int(SETTINGS.get("default_quota_bytes", 0) or 0))
        dp = str(SETTINGS.get("default_quota_period", "daily")).lower()
        if dp != "unlimited" and dq > 0:
            quota_bytes = dq
            period = dp if dp in VALID_PERIODS else "daily"
            source = "global"

    if period == "daily" and quota_bytes > 0:
        used = usage["day_used"]
    elif period == "monthly" and quota_bytes > 0:
        used = usage["month_used"]
    elif period == "total" and quota_bytes > 0:
        used = usage["pack_used"]
    else:
        period = "unlimited"
        quota_bytes = 0
        used = usage["day_used"]

    if quota_bytes > 0:
        remaining = max(0, quota_bytes - used)
        exceeded = used >= quota_bytes
        pct = min(100.0, round((used * 100.0) / quota_bytes, 1))
    else:
        remaining = -1
        exceeded = False
        pct = 0.0

    return {
        "quota_bytes": quota_bytes,
        "quota_period": period,
        "quota_source": source,
        "override_mode": ov_mode if ov else "inherit",
        "label": str((ov or {}).get("label", "")).strip(),
        "quota_used": used,
        "quota_remaining": remaining,
        "quota_pct": pct,
        "quota_exceeded": exceeded,
        "usage": usage
    }


def check_client_access(real_ip, client_key=""):
    """Returns (allowed: bool, status_code: int, reason: str)."""
    if real_ip in SETTINGS.get("banned_ips", ()):
        return False, 403, "IP blocked by administrator"
    if client_key and client_key in SETTINGS.get("banned_keys", ()):
        return False, 403, "Device blocked by administrator"

    _, _, _, profile_quotas = _load_tproxy_metadata()
    cur_day, cur_month = current_day_and_month()
    rec_copy = None
    with STATS_LOCK:
        if client_key and client_key in CLIENT_STATS:
            rec_copy = dict(CLIENT_STATS[client_key])
        else:
            # Check if any banned/exceeded record matches this IP when client_key is not yet resolved
            for k, r in CLIENT_STATS.items():
                if r.get("ip") == real_ip and k in SETTINGS.get("banned_keys", ()):
                    if not client_key:
                        return False, 403, "Device blocked by administrator"
    if rec_copy:
        qinfo = evaluate_client_quota(rec_copy, profile_quotas=profile_quotas, cur_day=cur_day, cur_month=cur_month)
        if qinfo["quota_exceeded"]:
            return False, 429, "Traffic quota exceeded"
    return True, 200, ""


def _roll_periods_locked(rec, cur_day, cur_month):
    if rec.get("period_day") != cur_day:
        rec["period_day"] = cur_day
        rec["day_down"] = 0
        rec["day_up"] = 0
    if rec.get("period_month") != cur_month:
        rec["period_month"] = cur_month
        rec["month_down"] = 0
        rec["month_up"] = 0
    if "pack_down" not in rec:
        rec["pack_down"] = int(rec.get("bytes_down", 0))
    if "pack_up" not in rec:
        rec["pack_up"] = int(rec.get("bytes_up", 0))


def _add_bytes_locked(rec, b_up, b_down, cur_day, cur_month):
    _roll_periods_locked(rec, cur_day, cur_month)
    u = max(0, int(b_up))
    d = max(0, int(b_down))
    rec["bytes_up"] = int(rec.get("bytes_up", 0)) + u
    rec["bytes_down"] = int(rec.get("bytes_down", 0)) + d
    rec["day_up"] = int(rec.get("day_up", 0)) + u
    rec["day_down"] = int(rec.get("day_down", 0)) + d
    rec["month_up"] = int(rec.get("month_up", 0)) + u
    rec["month_down"] = int(rec.get("month_down", 0)) + d
    rec["pack_up"] = int(rec.get("pack_up", 0)) + u
    rec["pack_down"] = int(rec.get("pack_down", 0)) + d


def begin_client_activity(client_key, real_ip, edge_ip, via_cdn, transport, ua, profile="", bearer_token="", is_new_session=False):
    global STATS_DIRTY
    now = time.time()
    cur_day, cur_month = current_day_and_month()
    ua_hash = hashlib.sha1((ua or "").encode("utf-8", "replace")).hexdigest()[:10]
    schedule_geo_lookup(real_ip)

    with STATS_LOCK:
        if not profile and bearer_token and bearer_token in TOKEN_TO_CLIENT:
            profile = TOKEN_TO_CLIENT[bearer_token].get("profile", "")
        if not profile:
            boot = RECENT_BOOTSTRAP.get((real_ip, ua_hash))
            if boot and now - boot["ts"] < 180:
                profile = boot.get("profile", "")
        if not profile:
            _, profs, _, _ = _load_tproxy_metadata()
            if len(profs) == 1:
                profile = str(profs[0].get("name", ""))

        dev_parsed = parse_device_ua(ua)
        dev_id = extract_device_id(client_key)
        rec = CLIENT_STATS.get(client_key)
        if rec is None:
            rec = {
                "key": client_key,
                "device_id": dev_id,
                "ip": real_ip,
                "edge_ip": edge_ip,
                "via_cdn": via_cdn,
                "transport": transport,
                "device": dev_parsed or f"ID #{dev_id}",
                "ua": (ua or "")[:240],
                "profile": profile or "—",
                "bytes_down": 0,
                "bytes_up": 0,
                "period_day": cur_day,
                "day_down": 0,
                "day_up": 0,
                "period_month": cur_month,
                "month_down": 0,
                "month_up": 0,
                "pack_down": 0,
                "pack_up": 0,
                "requests": 0,
                "sessions": 1 if is_new_session else 0,
                "first_seen": now,
                "last_seen": now,
                "in_flight": 1
            }
            CLIENT_STATS[client_key] = rec
        else:
            _roll_periods_locked(rec, cur_day, cur_month)
            rec["device_id"] = dev_id
            rec["ip"] = real_ip
            if edge_ip:
                rec["edge_ip"] = edge_ip
            rec["via_cdn"] = bool(via_cdn or rec.get("via_cdn"))
            rec["transport"] = transport
            if dev_parsed:
                rec["device"] = dev_parsed
            elif not rec.get("device"):
                rec["device"] = f"ID #{dev_id}"
            if ua:
                rec["ua"] = ua[:240]
            if profile:
                rec["profile"] = profile
            if is_new_session:
                rec["sessions"] = int(rec.get("sessions", 0)) + 1
            rec["last_seen"] = now
            rec["in_flight"] = max(0, int(rec.get("in_flight", 0))) + 1

        if bearer_token:
            TOKEN_TO_CLIENT[bearer_token] = {"key": client_key, "profile": rec["profile"], "ts": now}
        STATS_DIRTY = True


def finish_client_activity(client_key, bytes_up=0, bytes_down=0, bearer_token="", valid=True):
    global STATS_DIRTY
    now = time.time()
    cur_day, cur_month = current_day_and_month()
    with STATS_LOCK:
        rec = CLIENT_STATS.get(client_key)
        if not rec:
            return
        rec["in_flight"] = max(0, int(rec.get("in_flight", 1)) - 1)
        if not valid:
            if rec.get("requests", 0) == 0 and rec.get("bytes_down", 0) == 0 and rec.get("bytes_up", 0) == 0:
                CLIENT_STATS.pop(client_key, None)
            return
        _add_bytes_locked(rec, bytes_up, bytes_down, cur_day, cur_month)
        rec["requests"] = int(rec.get("requests", 0)) + 1
        rec["last_seen"] = now
        if bearer_token:
            TOKEN_TO_CLIENT[bearer_token] = {"key": client_key, "profile": rec.get("profile", ""), "ts": now}
        STATS_DIRTY = True


def add_streaming_bytes(client_key, bytes_up=0, bytes_down=0):
    global STATS_DIRTY
    now = time.time()
    cur_day, cur_month = current_day_and_month()
    with STATS_LOCK:
        rec = CLIENT_STATS.get(client_key)
        if not rec:
            return
        _add_bytes_locked(rec, bytes_up, bytes_down, cur_day, cur_month)
        rec["last_seen"] = now
        STATS_DIRTY = True


def cleanup_chunks():
    now = time.time()
    with CHUNK_LOCK:
        expired = [k for k, v in CHUNK_STORE.items() if now - v["ts"] > 60]
        for k in expired:
            CHUNK_STORE.pop(k, None)


def build_js_shim(profile_name="", nonce=""):
    max_chunk = int(SETTINGS.get("max_chunk", 6500))
    prof_b64 = b64u_encode(profile_name.encode("utf-8")) if profile_name else ""
    open_tag = f'<script nonce="{nonce}">' if nonce else "<script>"
    return open_tag + r"""
(function(){
  if (window.__tproxyCdnShim) return;
  window.__tproxyCdnShim = true;
  var origFetch = window.fetch.bind(window);
  var MAX_CHUNK = """ + str(max_chunk) + r""";
  var PROF_TAG = """ + json.dumps(prof_b64) + r""";
  var DEV_ID = "";
  try {
    DEV_ID = localStorage.getItem("__tp_did") || "";
    if (!DEV_ID) {
      DEV_ID = Math.random().toString(36).slice(2, 10);
      localStorage.setItem("__tp_did", DEV_ID);
    }
  } catch (e) {
    DEV_ID = Math.random().toString(36).slice(2, 10);
  }

  async function fetchRetry(url, opts) {
    try {
      var r = await origFetch(url, opts);
      if (r.status === 502 || r.status === 503 || r.status === 504) {
        await new Promise(function(res){ setTimeout(res, 120); });
        return origFetch(url, opts);
      }
      return r;
    } catch (e) {
      await new Promise(function(res){ setTimeout(res, 120); });
      return origFetch(url, opts);
    }
  }

  function toB64u(buf) {
    var bytes = new Uint8Array(buf);
    var bin = "";
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  async function bodyToBytes(body) {
    if (!body) return new Uint8Array(0);
    if (typeof body === "string") return new TextEncoder().encode(body);
    if (body instanceof ArrayBuffer) return new Uint8Array(body);
    if (ArrayBuffer.isView(body)) return new Uint8Array(body.buffer, body.byteOffset, body.byteLength);
    if (typeof Blob !== "undefined" && body instanceof Blob) return new Uint8Array(await body.arrayBuffer());
    return new TextEncoder().encode(String(body));
  }

  function metaSuffix() {
    var s = "&_did=" + encodeURIComponent(DEV_ID);
    if (PROF_TAG) s += "&_p=" + encodeURIComponent(PROF_TAG);
    return s;
  }

  window.fetch = async function(input, init) {
    var url = typeof input === "string" ? input : (input && input.url ? input.url : String(input));
    var method = ((init && init.method) || (typeof input === "object" && input.method) || "GET").toUpperCase();

    if (url.indexOf("/api/v1/") === -1) {
      return origFetch(input, init);
    }

    var sep = url.indexOf("?") === -1 ? "?" : "&";
    var rnd = Date.now().toString(36) + Math.random().toString(36).slice(2, 6);

    if (method === "GET" || method === "HEAD") {
      var getInit = Object.assign({}, init || {}, { cache: "no-store" });
      return origFetch(url + sep + "_t=" + rnd + metaSuffix(), getInit);
    }

    var rawBody = (init && init.body !== undefined) ? init.body : null;
    var bytes = await bodyToBytes(rawBody);
    var b64 = bytes.length ? toB64u(bytes) : "";

    var fwdHeaders = new Headers((init && init.headers) || {});
    var ct = fwdHeaders.get("content-type") || "";

    if (b64.length <= MAX_CHUNK) {
      var q = "_m=" + encodeURIComponent(method) + "&_d=" + encodeURIComponent(b64) + "&_t=" + rnd + metaSuffix();
      if (ct) q += "&_ct=" + encodeURIComponent(ct);
      return fetchRetry(url + sep + q, {
        method: "GET",
        credentials: (init && init.credentials) || "same-origin",
        cache: "no-store",
        headers: fwdHeaders
      });
    }

    var cid = rnd;
    var parts = [];
    for (var off = 0; off < b64.length; off += MAX_CHUNK) {
      parts.push(b64.slice(off, off + MAX_CHUNK));
    }
    var lastResp = null;
    for (var idx = 0; idx < parts.length; idx++) {
      var cq = "_m=" + encodeURIComponent(method) +
        "&_cid=" + encodeURIComponent(cid) +
        "&_idx=" + idx +
        "&_tot=" + parts.length +
        "&_d=" + encodeURIComponent(parts[idx]) +
        "&_t=" + rnd + "_" + idx + metaSuffix();
      if (ct && idx === parts.length - 1) cq += "&_ct=" + encodeURIComponent(ct);
      lastResp = await fetchRetry(url + sep + cq, {
        method: "GET",
        credentials: (init && init.credentials) || "same-origin",
        cache: "no-store",
        headers: fwdHeaders
      });
      if (idx < parts.length - 1 && !lastResp.ok) return lastResp;
    }
    return lastResp;
  };
})();
</script>"""


def _extract_bearer(headers, body_bytes=None):
    auth = headers.get("Authorization") or headers.get("authorization") or ""
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()[:80]
    if body_bytes and len(body_bytes) < 4096 and body_bytes.startswith(b"{"):
        try:
            obj = json.loads(body_bytes.decode("utf-8", "ignore"))
            for k in ("token", "session_token", "sessionToken"):
                if isinstance(obj.get(k), str) and obj[k]:
                    return obj[k][:80]
        except Exception:
            pass
    return ""


class BridgeHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        return

    def _forward(self, method, path_and_query, headers, body):
        u_host, u_port, pub_host = detect_upstream_from_config()
        fwd_headers = {}
        for k, v in headers.items():
            kl = k.lower()
            if kl in (
                "host", "content-length", "transfer-encoding", "connection", "accept-encoding",
                "x-forwarded-host", "x-host", "forwarded", "x-forwarded-for", "x-real-ip",
                "x-forwarded-for-y", "x-forwarded-proto", "via", "cdn-loop", "x-request-id"
            ):
                continue
            fwd_headers[k] = v
        fwd_headers["Host"] = pub_host or headers.get("Host", f"{u_host}:{u_port}")
        fwd_headers["Connection"] = "keep-alive"
        if body is not None:
            fwd_headers["Content-Length"] = str(len(body))

        conn = getattr(THREAD_LOCAL, "conn", None)
        for attempt in range(2):
            try:
                if conn is None or conn.host != u_host or conn.port != u_port:
                    if conn is not None:
                        try:
                            conn.close()
                        except Exception:
                            pass
                    conn = http.client.HTTPConnection(u_host, u_port, timeout=75)
                    THREAD_LOCAL.conn = conn
                conn.request(method, path_and_query, body=body, headers=fwd_headers)
                resp = conn.getresponse()
                resp_body = resp.read()
                resp_headers = resp.getheaders()
                status = resp.status
                return status, resp_headers, resp_body
            except Exception:
                try:
                    if conn is not None:
                        conn.close()
                except Exception:
                    pass
                conn = None
                THREAD_LOCAL.conn = None
                if attempt == 1:
                    raise

    def _send_response(self, status, resp_headers, resp_body, force_no_cache=False):
        self.send_response(status)
        skip = {"transfer-encoding", "connection", "content-length"}
        if force_no_cache:
            skip.update({"cache-control", "pragma", "expires"})
        for k, v in resp_headers:
            if k.lower() in skip:
                continue
            self.send_header(k, v)
        if force_no_cache:
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
            self.send_header("Pragma", "no-cache")
        self.send_header("Content-Length", str(len(resp_body)))
        self.end_headers()
        if resp_body:
            self.wfile.write(resp_body)

    def _handle_websocket(self):
        ua = self.headers.get("User-Agent", "")
        real_ip, edge_ip, via_cdn, transport = extract_network_info(
            self.headers, self.client_address, is_tunneled=False, is_ws=True
        )
        client_key = make_client_key(real_ip, ua)
        allowed, code, reason = check_client_access(real_ip, client_key)
        if not allowed:
            self.send_error(code, reason)
            return

        u_host, u_port, pub_host = detect_upstream_from_config()
        upstream_sock = None
        started_tracking = False
        last_quota_chk = time.time()
        try:
            upstream_sock = socket.create_connection((u_host, u_port), timeout=10)
            req_lines = [f"GET {self.path} HTTP/1.1"]
            skip_hdrs = {
                "host", "x-forwarded-host", "x-host", "forwarded", "x-forwarded-for",
                "x-real-ip", "x-forwarded-for-y", "x-forwarded-proto", "via", "cdn-loop"
            }
            for k, v in self.headers.items():
                if k.lower() in skip_hdrs:
                    continue
                req_lines.append(f"{k}: {v}")
            req_lines.append(f"Host: {pub_host or self.headers.get('Host', f'{u_host}:{u_port}')}")
            req_lines.append("\r\n")
            upstream_sock.sendall("\r\n".join(req_lines).encode("utf-8"))

            resp_buf = b""
            while b"\r\n\r\n" not in resp_buf and len(resp_buf) < 32768:
                chunk = upstream_sock.recv(4096)
                if not chunk:
                    break
                resp_buf += chunk

            first_line = resp_buf.split(b"\r\n", 1)[0].decode("latin1", "ignore")
            is_101 = " 101 " in first_line
            self.connection.sendall(resp_buf)
            if not is_101:
                self.close_connection = True
                return

            begin_client_activity(
                client_key, real_ip, edge_ip, via_cdn, transport, ua, is_new_session=True
            )
            started_tracking = True
            hdr_end = resp_buf.find(b"\r\n\r\n")
            extra_down = len(resp_buf) - (hdr_end + 4) if hdr_end != -1 else 0
            if extra_down > 0:
                add_streaming_bytes(client_key, bytes_down=extra_down)

            cl_sock = self.connection
            sockets = [cl_sock, upstream_sock]
            while True:
                rlist, _, xlist = select.select(sockets, [], sockets, 15.0)
                if xlist:
                    break
                now_t = time.time()
                if now_t - last_quota_chk >= 2.5:
                    last_quota_chk = now_t
                    allowed_now, _, _ = check_client_access(real_ip, client_key)
                    if not allowed_now:
                        break
                if not rlist:
                    add_streaming_bytes(client_key, 0, 0)
                    continue
                if cl_sock in rlist:
                    data = cl_sock.recv(65536)
                    if not data:
                        break
                    upstream_sock.sendall(data)
                    add_streaming_bytes(client_key, bytes_up=len(data))
                if upstream_sock in rlist:
                    data = upstream_sock.recv(65536)
                    if not data:
                        break
                    cl_sock.sendall(data)
                    add_streaming_bytes(client_key, bytes_down=len(data))
        except Exception:
            pass
        finally:
            if started_tracking:
                finish_client_activity(client_key, valid=True)
            if upstream_sock:
                try:
                    upstream_sock.close()
                except Exception:
                    pass
            self.close_connection = True

    def _handle_any(self, method):
        global CAMOUFLAGE_HITS
        if self.headers.get("Upgrade", "").lower() == "websocket":
            self._handle_websocket()
            return

        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query, keep_blank_values=True)
        is_tunneled = (method == "GET" and "_m" in qs)
        is_api = "/api/v1/" in parsed.path
        has_bridge_q = "bridge" in qs

        ua = self.headers.get("User-Agent", "")
        real_ip, edge_ip, via_cdn, transport = extract_network_info(
            self.headers, self.client_address, is_tunneled=is_tunneled, is_ws=False
        )

        did = qs.get("_did", [""])[0]
        prof_from_q = ""
        if "_p" in qs and qs["_p"][0]:
            try:
                prof_from_q = b64u_decode(qs["_p"][0]).decode("utf-8", "ignore")
            except Exception:
                prof_from_q = ""
        bearer_in = _extract_bearer(self.headers)
        ckey = make_client_key(real_ip, ua, did=did, bearer_token=bearer_in) if (is_api or has_bridge_q or is_tunneled) else ""

        if is_api or has_bridge_q or is_tunneled:
            allowed, code, reason = check_client_access(real_ip, ckey if is_api else "")
            if not allowed:
                self._send_response(code, [("Content-Type", "text/plain; charset=utf-8")], reason.encode("utf-8"), force_no_cache=True)
                return

        SHIM_PARAMS = ("_m", "_d", "_t", "_cid", "_idx", "_tot", "_ct", "_did", "_p")

        if is_tunneled:
            target_method = qs["_m"][0].upper()
            if target_method not in ("POST", "DELETE", "PUT"):
                self.send_error(400, "Unsupported tunneled method")
                return

            chunk_data = b64u_decode(qs.get("_d", [""])[0])
            if "_cid" in qs and "_idx" in qs and "_tot" in qs:
                cleanup_chunks()
                cid = f"{real_ip}:{qs['_cid'][0]}"
                idx = int(qs["_idx"][0])
                tot = int(qs["_tot"][0])
                with CHUNK_LOCK:
                    entry = CHUNK_STORE.setdefault(cid, {"ts": time.time(), "parts": {}, "tot": tot})
                    entry["ts"] = time.time()
                    entry["parts"][idx] = chunk_data
                    if len(entry["parts"]) < tot:
                        self._send_response(202, [("Content-Type", "application/json")], b'{"chunk":"ok"}', force_no_cache=True)
                        return
                    full_body = b"".join(entry["parts"][i] for i in range(tot))
                    CHUNK_STORE.pop(cid, None)
            else:
                full_body = chunk_data

            clean_q = {k: v for k, v in qs.items() if k not in SHIM_PARAMS}
            q_str = urlencode(clean_q, doseq=True)
            target_path = f"{parsed.path}?{q_str}" if q_str else parsed.path

            req_headers = dict(self.headers)
            if "_ct" in qs and qs["_ct"][0]:
                req_headers["Content-Type"] = qs["_ct"][0]

            is_new_sess = target_method == "POST" and parsed.path.endswith("/api/v1/session")
            track_key = ckey if is_api else ""
            if track_key:
                begin_client_activity(
                    track_key, real_ip, edge_ip, via_cdn, transport, ua,
                    profile=prof_from_q, bearer_token=bearer_in, is_new_session=is_new_sess
                )
            try:
                status, r_headers, r_body = self._forward(target_method, target_path, req_headers, full_body)
            except Exception:
                if track_key:
                    finish_client_activity(track_key, valid=False)
                raise

            if track_key:
                tok_out = bearer_in or (_extract_bearer({}, r_body) if is_new_sess else "")
                is_valid = 200 <= status < 300
                finish_client_activity(
                    track_key, bytes_up=len(full_body), bytes_down=len(r_body),
                    bearer_token=tok_out, valid=is_valid
                )
            self._send_response(status, r_headers, r_body, force_no_cache=True)
            return

        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length) if length > 0 else None

        if any(k in qs for k in ("_t", "_did", "_p")):
            clean_q = {k: v for k, v in qs.items() if k not in ("_t", "_did", "_p")}
            q_str = urlencode(clean_q, doseq=True)
            fwd_path = f"{parsed.path}?{q_str}" if q_str else parsed.path
        else:
            fwd_path = self.path

        is_new_sess = (method == "POST" and parsed.path.endswith("/api/v1/session"))
        track_key = ckey if is_api else ""
        if track_key:
            begin_client_activity(
                track_key, real_ip, edge_ip, via_cdn, transport, ua,
                profile=prof_from_q, bearer_token=bearer_in, is_new_session=is_new_sess
            )
        try:
            status, r_headers, r_body = self._forward(method, fwd_path, dict(self.headers), body)
        except Exception:
            if track_key:
                finish_client_activity(track_key, valid=False)
            raise

        if track_key:
            tok_out = bearer_in or (_extract_bearer({}, r_body) if is_new_sess else "")
            finish_client_activity(
                track_key, bytes_up=len(body) if body else 0, bytes_down=len(r_body),
                bearer_token=tok_out, valid=(200 <= status < 300)
            )

        is_bridge_html = has_bridge_q and status == 200
        ct_val = ""
        for k, v in r_headers:
            if k.lower() == "content-type":
                ct_val = v.lower()
                break

        if is_bridge_html and "text/html" in ct_val:
            matched_prof = match_bridge_profile(qs["bridge"][0], self.headers.get("Host", ""), parsed.path)
            ua_hash = hashlib.sha1((ua or "").encode("utf-8", "replace")).hexdigest()[:10]
            schedule_geo_lookup(real_ip)
            with STATS_LOCK:
                RECENT_BOOTSTRAP[(real_ip, ua_hash)] = {"profile": matched_prof, "ts": time.time()}

            nonce = ""
            for k, v in r_headers:
                if k.lower() == "content-security-policy":
                    m = re.search(r"'nonce-([^']+)'", v)
                    if m:
                        nonce = m.group(1)
                    break
            shim = build_js_shim(profile_name=matched_prof, nonce=nonce)
            html = r_body.decode("utf-8", "replace")
            if "<head>" in html:
                html = html.replace("<head>", "<head>" + shim, 1)
            else:
                html = shim + html
            r_body = html.encode("utf-8")
        elif not is_api and not has_bridge_q:
            with STATS_LOCK:
                CAMOUFLAGE_HITS += 1

        no_cache = is_api or is_bridge_html
        self._send_response(status, r_headers, r_body, force_no_cache=no_cache)

    def do_GET(self):
        self._handle_any("GET")

    def do_HEAD(self):
        self._handle_any("HEAD")

    def do_POST(self):
        self._handle_any("POST")

    def do_DELETE(self):
        self._handle_any("DELETE")

    def do_PUT(self):
        self._handle_any("PUT")

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Allow", "GET, HEAD, OPTIONS")
        self.send_header("Content-Length", "0")
        self.end_headers()


def build_stats_snapshot():
    now = time.time()
    cur_day, cur_month = current_day_and_month()
    ttl = int(SETTINGS.get("session_ttl_sec", 45))
    banned_ips_set = set(SETTINGS.get("banned_ips", ()))
    banned_keys_set = set(SETTINGS.get("banned_keys", ()))
    u_host, u_port, pub_host = detect_upstream_from_config()
    _, _, _, profile_quotas = _load_tproxy_metadata()

    clients_out = []
    online_devices = 0
    online_ips = set()
    online_cdn = 0
    total_down = 0
    total_up = 0
    today_down = 0
    today_up = 0
    profile_traffic = {}

    with STATS_LOCK:
        cam_hits = CAMOUFLAGE_HITS
        items = [dict(v) for v in CLIENT_STATS.values()]

    for rec in items:
        ckey = rec.get("key", "")
        dev_id = rec.get("device_id") or extract_device_id(ckey)
        in_flight = int(rec.get("in_flight", 0))
        last_seen = float(rec.get("last_seen", 0))
        is_online = (in_flight > 0) or ((now - last_seen) <= ttl)
        ip = rec.get("ip", "")
        prof = rec.get("profile") or "—"

        qinfo = evaluate_client_quota(rec, profile_quotas=profile_quotas, cur_day=cur_day, cur_month=cur_month)
        usage = qinfo["usage"]
        b_down = usage["total_down"]
        b_up = usage["total_up"]
        tot = usage["total_used"]
        d_down = usage["day_down"]
        d_up = usage["day_up"]

        total_down += b_down
        total_up += b_up
        today_down += d_down
        today_up += d_up

        if is_online:
            online_devices += 1
            if ip:
                online_ips.add(ip)
            if rec.get("via_cdn"):
                online_cdn += 1

        if prof and prof != "—":
            ps = profile_traffic.setdefault(prof, {
                "online_devices": 0, "total_devices": 0,
                "bytes_down": 0, "bytes_up": 0,
                "day_down": 0, "day_up": 0,
                "ips": []
            })
            ps["total_devices"] += 1
            ps["bytes_down"] += b_down
            ps["bytes_up"] += b_up
            ps["day_down"] += d_down
            ps["day_up"] += d_up
            if is_online:
                ps["online_devices"] += 1
                if ip and ip not in ps["ips"]:
                    ps["ips"].append(ip)

        geo = get_geo_info(ip)
        ip_banned = ip in banned_ips_set
        dev_banned = ckey in banned_keys_set
        ua_str = rec.get("ua", "")
        dev_name = rec.get("device") or parse_device_ua(ua_str) or f"ID #{dev_id}"

        clients_out.append({
            "key": ckey,
            "device_id": dev_id,
            "label": qinfo["label"],
            "ip": ip,
            "edge_ip": rec.get("edge_ip", ""),
            "geo": geo.get("summary", ""),
            "geo_cc": geo.get("cc", ""),
            "geo_city": geo.get("city", ""),
            "geo_isp": geo.get("isp", ""),
            "via_cdn": bool(rec.get("via_cdn")),
            "transport": rec.get("transport", "HTTPS"),
            "device": dev_name,
            "has_ua": bool(ua_str.strip()),
            "ua": ua_str,
            "profile": prof,
            "bytes_down": b_down,
            "bytes_up": b_up,
            "total_bytes": tot,
            "day_down": d_down,
            "day_up": d_up,
            "day_bytes": usage["day_used"],
            "month_bytes": usage["month_used"],
            "quota_bytes": qinfo["quota_bytes"],
            "quota_period": qinfo["quota_period"],
            "quota_source": qinfo["quota_source"],
            "override_mode": qinfo["override_mode"],
            "quota_used": qinfo["quota_used"],
            "quota_remaining": qinfo["quota_remaining"],
            "quota_pct": qinfo["quota_pct"],
            "quota_exceeded": qinfo["quota_exceeded"],
            "requests": int(rec.get("requests", 0)),
            "sessions": int(rec.get("sessions", 0)),
            "first_seen": int(rec.get("first_seen", now)),
            "last_seen": int(last_seen),
            "ago_sec": max(0, int(now - last_seen)),
            "in_flight": in_flight,
            "online": is_online,
            "ip_banned": ip_banned,
            "device_banned": dev_banned,
            "banned": ip_banned or dev_banned
        })

    clients_out.sort(key=lambda c: (1 if c["online"] else 0, c["day_bytes"], c["total_bytes"], c["last_seen"]), reverse=True)

    return {
        "ok": True,
        "server_date": cur_day,
        "next_daily_reset_sec": seconds_until_midnight(),
        "uptime_sec": int(now - STARTED_AT),
        "listen": f"{LISTEN_HOST}:{LISTEN_PORT}",
        "upstream": f"{u_host}:{u_port}",
        "public_host": pub_host,
        "online_devices": online_devices,
        "online_ips": len(online_ips),
        "online_cdn": online_cdn,
        "total_devices_seen": len(clients_out),
        "total_bytes_down": total_down,
        "total_bytes_up": total_up,
        "total_bytes": total_down + total_up,
        "today_bytes_down": today_down,
        "today_bytes_up": today_up,
        "today_bytes": today_down + today_up,
        "camouflage_hits": cam_hits,
        "profile_traffic": profile_traffic,
        "profile_quotas": profile_quotas,
        "settings": {
            "max_chunk": SETTINGS["max_chunk"],
            "real_ip_header": SETTINGS["real_ip_header"],
            "session_ttl_sec": SETTINGS["session_ttl_sec"],
            "default_quota_bytes": SETTINGS["default_quota_bytes"],
            "default_quota_period": SETTINGS["default_quota_period"],
            "banned_ips": SETTINGS["banned_ips"],
            "banned_keys": SETTINGS["banned_keys"]
        },
        "clients": clients_out
    }


def _reset_client_period_locked(rec):
    cur_day, cur_month = current_day_and_month()
    rec["period_day"] = cur_day
    rec["day_down"] = 0
    rec["day_up"] = 0
    rec["period_month"] = cur_month
    rec["month_down"] = 0
    rec["month_up"] = 0
    rec["pack_down"] = 0
    rec["pack_up"] = 0


def _reset_client_all_locked(rec):
    _reset_client_period_locked(rec)
    rec["bytes_down"] = 0
    rec["bytes_up"] = 0
    rec["requests"] = 0


class AdminApiHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        return

    def _send_json(self, code, data):
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_GET(self):
        p = urlparse(self.path).path.rstrip("/") or "/"
        if p in ("/", "/stats"):
            self._send_json(200, build_stats_snapshot())
        elif p == "/settings":
            self._send_json(200, {"ok": True, "settings": dict(SETTINGS)})
        else:
            self._send_json(404, {"error": "Not found"})

    def do_POST(self):
        global STATS_DIRTY, CAMOUFLAGE_HITS
        p = urlparse(self.path).path.rstrip("/") or "/"
        try:
            data = self._read_json()
            if p == "/settings":
                if "max_chunk" in data:
                    SETTINGS["max_chunk"] = max(1500, min(14000, int(data["max_chunk"])))
                if "real_ip_header" in data:
                    hdr = str(data["real_ip_header"]).strip()
                    if hdr in ("auto", "X-Forwarded-For", "CF-Connecting-IP", "True-Client-IP", "X-Real-IP"):
                        SETTINGS["real_ip_header"] = hdr
                if "session_ttl_sec" in data:
                    SETTINGS["session_ttl_sec"] = max(15, min(300, int(data["session_ttl_sec"])))
                if "default_quota_bytes" in data:
                    SETTINGS["default_quota_bytes"] = max(0, int(data["default_quota_bytes"] or 0))
                elif "ip_quota_gb" in data:
                    SETTINGS["default_quota_bytes"] = max(0, int(float(data["ip_quota_gb"] or 0.0) * (1024 ** 3)))
                if "default_quota_period" in data:
                    per = str(data["default_quota_period"]).strip().lower()
                    if per in VALID_PERIODS:
                        SETTINGS["default_quota_period"] = per
                if SETTINGS["default_quota_period"] == "unlimited":
                    SETTINGS["default_quota_bytes"] = 0
                if "banned_ips" in data and isinstance(data["banned_ips"], list):
                    SETTINGS["banned_ips"] = sorted(set(str(x).strip() for x in data["banned_ips"] if str(x).strip()))
                if "banned_keys" in data and isinstance(data["banned_keys"], list):
                    SETTINGS["banned_keys"] = sorted(set(str(x).strip() for x in data["banned_keys"] if str(x).strip()))
                save_settings()
                self._send_json(200, {"ok": True, "settings": dict(SETTINGS)})

            elif p == "/client":
                ckey = str(data.get("key", "")).strip()
                if not ckey:
                    raise ValueError("Ключ устройства (key) не указан")
                overrides = SETTINGS.setdefault("client_overrides", {})
                cur_ov = dict(overrides.get(ckey) or {})

                if "label" in data:
                    cur_ov["label"] = str(data.get("label") or "").strip()[:48]
                if "mode" in data:
                    mode = str(data.get("mode") or "inherit").strip().lower()
                    if mode not in ("inherit", "unlimited", "custom"):
                        mode = "inherit"
                    cur_ov["mode"] = mode
                if "quota_bytes" in data:
                    cur_ov["quota_bytes"] = max(0, int(data.get("quota_bytes") or 0))
                if "period" in data:
                    per = str(data.get("period") or "daily").strip().lower()
                    cur_ov["period"] = per if per in VALID_PERIODS else "daily"

                if cur_ov.get("mode", "inherit") == "inherit" and not cur_ov.get("label"):
                    overrides.pop(ckey, None)
                else:
                    overrides[ckey] = cur_ov

                if "device_banned" in data:
                    bkeys = set(SETTINGS.get("banned_keys", ()))
                    if bool(data["device_banned"]):
                        bkeys.add(ckey)
                    else:
                        bkeys.discard(ckey)
                    SETTINGS["banned_keys"] = sorted(bkeys)

                if "ip_banned" in data:
                    with STATS_LOCK:
                        ip_val = str(data.get("ip") or (CLIENT_STATS.get(ckey) or {}).get("ip") or "").strip()
                    if ip_val:
                        bips = set(SETTINGS.get("banned_ips", ()))
                        if bool(data["ip_banned"]):
                            bips.add(ip_val)
                        else:
                            bips.discard(ip_val)
                        SETTINGS["banned_ips"] = sorted(bips)

                save_settings()

                if data.get("reset_period_usage"):
                    with STATS_LOCK:
                        if ckey in CLIENT_STATS:
                            _reset_client_period_locked(CLIENT_STATS[ckey])
                            STATS_DIRTY = True
                    save_stats_now(force=True)

                self._send_json(200, {"ok": True})

            elif p == "/ban":
                ip = str(data.get("ip", "")).strip()
                ckey = str(data.get("key", "")).strip()
                ban_flag = bool(data.get("banned", True))
                if not ip and not ckey:
                    raise ValueError("Укажите IP или ключ устройства")
                if ckey:
                    bkeys = set(SETTINGS.get("banned_keys", ()))
                    if ban_flag:
                        bkeys.add(ckey)
                    else:
                        bkeys.discard(ckey)
                    SETTINGS["banned_keys"] = sorted(bkeys)
                if ip:
                    banned = set(SETTINGS.get("banned_ips", ()))
                    if ban_flag:
                        banned.add(ip)
                    else:
                        banned.discard(ip)
                    SETTINGS["banned_ips"] = sorted(banned)
                save_settings()
                self._send_json(200, {
                    "ok": True,
                    "banned_ips": SETTINGS["banned_ips"],
                    "banned_keys": SETTINGS["banned_keys"]
                })

            elif p == "/reset":
                target_key = str(data.get("key", "")).strip()
                target_ip = str(data.get("ip", "")).strip()
                remove_entry = bool(data.get("remove", False))
                period_only = bool(data.get("period_only", False))
                with STATS_LOCK:
                    if data.get("all"):
                        if remove_entry:
                            CLIENT_STATS.clear()
                        else:
                            for rec in CLIENT_STATS.values():
                                if period_only:
                                    _reset_client_period_locked(rec)
                                else:
                                    _reset_client_all_locked(rec)
                        if not period_only:
                            CAMOUFLAGE_HITS = 0
                    elif target_key and target_key in CLIENT_STATS:
                        if remove_entry and CLIENT_STATS[target_key].get("in_flight", 0) <= 0:
                            CLIENT_STATS.pop(target_key, None)
                        elif period_only:
                            _reset_client_period_locked(CLIENT_STATS[target_key])
                        else:
                            _reset_client_all_locked(CLIENT_STATS[target_key])
                    elif target_ip:
                        for k in list(CLIENT_STATS.keys()):
                            if CLIENT_STATS[k].get("ip") == target_ip:
                                if remove_entry and CLIENT_STATS[k].get("in_flight", 0) <= 0:
                                    CLIENT_STATS.pop(k, None)
                                elif period_only:
                                    _reset_client_period_locked(CLIENT_STATS[k])
                                else:
                                    _reset_client_all_locked(CLIENT_STATS[k])
                    STATS_DIRTY = True
                save_stats_now(force=True)
                self._send_json(200, {"ok": True})
            else:
                self._send_json(404, {"error": "Unknown endpoint"})
        except Exception as exc:
            self._send_json(400, {"error": str(exc)})


if __name__ == "__main__":
    load_settings()
    load_stats()
    atexit.register(lambda: save_stats_now(force=True))

    saver = threading.Thread(target=stats_autosave_worker, daemon=True)
    saver.start()

    geo_thr = threading.Thread(target=geo_lookup_worker, daemon=True)
    geo_thr.start()

    admin_srv = ThreadingHTTPServer((ADMIN_LISTEN_HOST, ADMIN_LISTEN_PORT), AdminApiHandler)
    admin_thr = threading.Thread(target=admin_srv.serve_forever, daemon=True)
    admin_thr.start()

    server = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), BridgeHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        save_stats_now(force=True)
        server.server_close()
        admin_srv.server_close()
