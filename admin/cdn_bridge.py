#!/usr/bin/env python3
"""
tproxy-cdn-bridge: HTTP GET-only adapter (including automatic WebSocket-over-GET fallback),
real-time client/GeoIP/UA monitor, and per-device / per-profile traffic quota enforcer
between CDNs (e.g. Yandex Cloud CDN / Cloudflare) and telegramdesktop/tproxy-server.
"""
import atexit
import base64
import collections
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
import struct
import sys
import threading
import time
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlparse
from urllib.request import Request, urlopen


class QuietThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer that ignores client disconnects instead of spamming tracebacks."""

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionError, TimeoutError, socket.timeout)):
            return
        super().handle_error(request, client_address)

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
DEVICE_HISTORY_FILE = os.path.join(DATA_DIR, "device_history.json")
DEVICE_HISTORY_KEEP_SEC = 32 * 86400
DEVICE_PERIOD_SPANS = {
    "1h": 3600, "6h": 6 * 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400
}

STARTED_AT = time.time()
CHUNK_LOCK = threading.Lock()
CHUNK_STORE = {}  # cid -> {"ts": float, "parts": {idx: bytes}, "tot": int}
THREAD_LOCAL = threading.local()

WS_LOCK = threading.Lock()
WS_TUNNELS = {}   # wid -> tunnel dict

STATS_LOCK = threading.Lock()
STATS_DIRTY = False
CAMOUFLAGE_HITS = 0
CLIENT_STATS = {}       # key -> dict
GEO_CACHE = {}          # ip -> {"cc": str, "country": str, "city": str, "isp": str, "summary": str, "ts": float}
GEO_PENDING = set()
GEO_QUEUE = queue.Queue(maxsize=512)
TOKEN_TO_CLIENT = {}    # bearer_token -> {"key": str, "profile": str, "ts": float}
RECENT_BOOTSTRAP = {}   # (ip, ua_hash) -> {"profile": str, "host": str, "via_cdn": bool, "ts": float}

VALID_PERIODS = ("daily", "monthly", "total", "unlimited")

DEVICE_HISTORY = {"version": 1, "buckets": {}}  # hour_ts -> {client_key: [down, up]}
DEVICE_BASELINE = {}                            # client_key -> (pack_down, pack_up)
DEVICE_HISTORY_DIRTY = False
DEVICE_HISTORY_LAST_SAVE = 0.0

DEFAULT_SETTINGS = {
    "max_chunk": 3800,                 # Safe for strict 4KB URI limits on Yandex Cloud CDN & Nginx
    "real_ip_header": "auto",
    "session_ttl_sec": 45,
    "default_quota_bytes": 0,          # 0 = unlimited
    "default_quota_period": "daily",   # daily | monthly | total | unlimited
    "ip_quota_gb": 0.0,
    "cdn_only_quota": False,           # If True, enforce quota only on CDN-routed traffic
    "media_shaper_enabled": False,     # Shape heavy media/large files (> threshold MB) without delaying text messages
    "media_shaper_cdn_only": True,     # By default shape ONLY CDN connections; Direct/WiFi runs at full speed
    "media_threshold_mb": 500,         # Threshold in MB before bulk media speed limit engages
    "media_speed_limit_kbps": 1024,    # Speed limit in KB/s for heavy media on CDN once threshold exceeded
    "direct_speed_limit_kbps": 0,      # Optional speed limit in KB/s for Direct/WiFi (0 = unlimited / full speed)
    "media_fast_lane_kb": 128,         # Interactive burst allowance (KB) with 0 delay after idle gap
    "cdn_domains": [],                 # optional explicit CDN domains
    "external_routes": [],             # [{"prefix": "/RTUVPN", "upstream": "http://1.2.3.4:8080"}]
    "banned_ips": [],
    "banned_keys": [],
    "client_overrides": {}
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
                mc = int(raw.get("max_chunk", 3800))
                # Migrate old 6500 default down to 3800 so strict 4KB CDN URI limits don't drop packets
                if mc == 6500 and not raw.get("custom_chunk_set"):
                    mc = 3800
                SETTINGS["max_chunk"] = max(1500, min(14000, mc))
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
                SETTINGS["cdn_only_quota"] = bool(raw.get("cdn_only_quota", False))
                SETTINGS["media_shaper_enabled"] = bool(raw.get("media_shaper_enabled", False))
                SETTINGS["media_shaper_cdn_only"] = bool(raw.get("media_shaper_cdn_only", True))
                SETTINGS["media_threshold_mb"] = max(1, min(100000, int(raw.get("media_threshold_mb", 500) or 500)))
                SETTINGS["media_speed_limit_kbps"] = max(32, min(100000, int(raw.get("media_speed_limit_kbps", 1024) or 1024)))
                SETTINGS["direct_speed_limit_kbps"] = max(0, min(100000, int(raw.get("direct_speed_limit_kbps", 0) or 0)))
                SETTINGS["media_fast_lane_kb"] = max(16, min(4096, int(raw.get("media_fast_lane_kb", 128) or 128)))

                cdoms = raw.get("cdn_domains", [])
                if isinstance(cdoms, list):
                    SETTINGS["cdn_domains"] = sorted(set(str(x).strip().lower() for x in cdoms if str(x).strip()))
                eroutes = raw.get("external_routes", [])
                if isinstance(eroutes, list):
                    clean_er = []
                    for item in eroutes:
                        if isinstance(item, dict):
                            pref = "/" + str(item.get("prefix", "")).strip().strip("/")
                            up = str(item.get("upstream", "")).strip().rstrip("/")
                            if pref != "/" and up.startswith(("http://", "https://")):
                                clean_er.append({"prefix": pref, "upstream": up})
                    SETTINGS["external_routes"] = clean_er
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
    out = dict(SETTINGS)
    out["custom_chunk_set"] = True
    tmp = SETTINGS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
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
    try:
        req = Request(
            f"http://ip-api.com/json/{ip_str}?fields=status,country,countryCode,regionName,city,isp,org,as&lang=ru",
            headers={"User-Agent": "tproxy-cdn-bridge/2.1"}
        )
        with urlopen(req, timeout=2.5) as resp:
            data = json.loads(resp.read(16384).decode("utf-8", "replace"))
        if data.get("status") == "success":
            cc = str(data.get("countryCode", "")).strip().upper()
            country = str(data.get("country", "")).strip()
            region = str(data.get("regionName", "")).strip()
            city = str(data.get("city", "")).strip()
            isp = str(data.get("isp") or data.get("org") or "").strip()
            asn = str(data.get("as", "")).strip()
            parts = [x for x in (cc or country, city, isp[:28] if isp else "") if x]
            return {
                "cc": cc,
                "country": country,
                "region": region,
                "city": city,
                "isp": isp[:56],
                "asn": asn[:48],
                "summary": " · ".join(parts) if parts else country,
                "ts": time.time()
            }
    except Exception:
        pass

    try:
        req = Request(
            f"https://ipwho.is/{ip_str}?lang=ru",
            headers={"User-Agent": "tproxy-cdn-bridge/2.1"}
        )
        with urlopen(req, timeout=2.5) as resp:
            data = json.loads(resp.read(16384).decode("utf-8", "replace"))
        if data.get("success"):
            cc = str(data.get("country_code", "")).strip().upper()
            country = str(data.get("country", "")).strip()
            region = str(data.get("region", "")).strip()
            city = str(data.get("city", "")).strip()
            conn = data.get("connection") or {}
            isp = str(conn.get("isp") or conn.get("org") or "").strip()
            asn = f"AS{conn.get('asn')}" if conn.get("asn") else ""
            parts = [x for x in (cc or country, city, isp[:28] if isp else "") if x]
            return {
                "cc": cc,
                "country": country,
                "region": region,
                "city": city,
                "isp": isp[:56],
                "asn": asn,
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
        return {"cc": "", "country": "", "region": "", "city": "", "isp": "", "asn": "", "summary": ""}
    if _is_private_or_local_ip(ip_str):
        return {"cc": "LAN", "country": "Локальная сеть", "region": "", "city": "", "isp": "", "asn": "", "summary": "Локальная сеть"}
    with STATS_LOCK:
        cached = GEO_CACHE.get(ip_str)
    if cached:
        return cached
    schedule_geo_lookup(ip_str)
    return {"cc": "", "country": "", "region": "", "city": "", "isp": "", "asn": "", "summary": ""}


def _cleanup_ws_tunnels():
    now = time.time()
    stale = []
    with WS_LOCK:
        for wid, tun in list(WS_TUNNELS.items()):
            if now - tun.get("last_poll", 0) > 65 or (tun.get("closed") and now - tun.get("closed_at", now) > 15):
                stale.append(WS_TUNNELS.pop(wid, None))
    for tun in stale:
        if tun:
            _close_ws_tunnel_obj(tun)


def stats_autosave_worker():
    while True:
        time.sleep(12)
        save_stats_now(force=False)
        snapshot_device_history()
        save_device_history(force=False)
        _cleanup_ws_tunnels()
        now = time.time()
        with STATS_LOCK:
            old_toks = [t for t, info in TOKEN_TO_CLIENT.items() if now - info["ts"] > 7200]
            for t in old_toks:
                TOKEN_TO_CLIENT.pop(t, None)
            old_boot = [bk for bk, info in RECENT_BOOTSTRAP.items() if now - info["ts"] > 300]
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


def allowed_upstream_hosts(cfg, profiles):
    hosts = []

    def add(value):
        host = str(value or "").strip().lower().split(":", 1)[0]
        if host and host not in hosts:
            hosts.append(host)

    add(PUBLIC_HOST)
    add(cfg.get("public_hostname", ""))
    for prof in profiles:
        add(prof.get("public_host"))
    for domain in (SETTINGS.get("cdn_domains") or []):
        add(domain)
    return hosts


def resolve_upstream_host(client_host=""):
    """Pick the Host header to send to tproxy-server.

    Stock tproxy-server only accepts the configured public_hostname from
    config.json and rejects other Host headers (such as CDN domains) with 404.
    """
    cfg, _, _, _ = _load_tproxy_metadata()
    for fallback in (cfg.get("public_hostname", ""), PUBLIC_HOST):
        host = str(fallback or "").strip().lower().split(":", 1)[0]
        if host:
            return host
    return str(client_host or "").split(":", 1)[0].strip().lower()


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

    names = {str(p.get("name", "")) for p in profiles}
    clean_req_path = (req_path or "").strip("/")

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
    for pname, cpath in custom_paths.items():
        if pname in names and clean_req_path and str(cpath or "").strip("/") == clean_req_path:
            return pname
    return ""


def translate_bridge_for_upstream(bridge_token, host_header, req_path):
    """If client connected via a CDN domain or a per-profile custom_path, re-sign ?bridge=
    for tproxy-server's configured public_hostname + base_path so stock tproxy-server accepts it.
    """
    cfg, profiles, custom_paths, _ = _load_tproxy_metadata()
    pub_h = str(cfg.get("public_hostname", "") or PUBLIC_HOST).strip().lower().split(":", 1)[0]
    req_h = str(host_header or "").split(":", 1)[0].strip().lower()
    bp = str(cfg.get("base_path", "")).strip("/")
    clean_req_path = (req_path or "").strip("/")
    if not pub_h or not bridge_token or not req_h:
        return bridge_token
    if req_h == pub_h and clean_req_path == bp:
        return bridge_token

    paths_to_try = [bp] if bp else [""]
    if clean_req_path and clean_req_path not in paths_to_try:
        paths_to_try.append(clean_req_path)
    for cp in custom_paths.values():
        cps = str(cp or "").strip("/")
        if cps and cps not in paths_to_try:
            paths_to_try.append(cps)

    for p in profiles:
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
        for kbytes in key_candidates:
            for pt in paths_to_try:
                if pt:
                    in_ctxs = [
                        f"tdesktop-web-proxy-bridge-v2\n{req_h}\n{pt}".encode("utf-8"),
                        f"tdesktop-web-proxy-bridge-v2\n{req_h}\n/{pt}".encode("utf-8"),
                        f"tdesktop-web-proxy-bridge-v1\n{req_h}".encode("utf-8"),
                    ]
                else:
                    in_ctxs = [f"tdesktop-web-proxy-bridge-v1\n{req_h}".encode("utf-8")]
                out_ctx = (
                    f"tdesktop-web-proxy-bridge-v2\n{pub_h}\n{bp}".encode("utf-8")
                    if bp else
                    f"tdesktop-web-proxy-bridge-v1\n{pub_h}".encode("utf-8")
                )
                for ctx in in_ctxs:
                    calc = b64u_encode(hmac.new(kbytes, ctx, hashlib.sha256).digest())
                    if hmac.compare_digest(calc, bridge_token):
                        return b64u_encode(hmac.new(kbytes, out_ctx, hashlib.sha256).digest())
    return bridge_token


def rewrite_custom_path_to_upstream(req_path):
    """Map a per-profile custom_path (e.g. /cdn/s1/api/v1/...) onto tproxy-server's base_path."""
    cfg, _, custom_paths, _ = _load_tproxy_metadata()
    bp = str(cfg.get("base_path", "")).strip("/")
    p_clean = req_path or "/"
    for cp in custom_paths.values():
        cps = str(cp or "").strip("/")
        if not cps:
            continue
        prefix = "/" + cps
        if p_clean == prefix or p_clean.startswith(prefix + "/"):
            rest = p_clean[len(prefix):]
            if bp:
                up = "/" + bp + (rest if rest else "/")
            else:
                up = rest if rest else "/"
            return up, cps
    return req_path, ""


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


def extract_network_info(headers, client_addr, is_tunneled=False, is_ws=False, is_ws_get_tunnel=False, client_host=""):
    h_lower = {k.lower(): v for k, v in headers.items()}
    pref = SETTINGS.get("real_ip_header", "auto")
    _, _, pub_host = detect_upstream_from_config()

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

    cdn_markers = (
        "cdn-loop", "cf-ray", "cf-connecting-ip", "x-forwarded-for-y", "via",
        "x-cdn", "x-yc-cdn", "x-cache", "x-amz-cf-id", "x-edge-ip", "x-fastly-request-id"
    )
    has_cdn_hdr = any(m in h_lower for m in cdn_markers)

    chost = (client_host or h_lower.get("x-forwarded-host", "") or "").split(":", 1)[0].strip().lower()
    phost = (pub_host or "").split(":", 1)[0].strip().lower()
    cdn_doms = set(SETTINGS.get("cdn_domains", ()))
    host_indicates_cdn = bool(
        (chost and chost in cdn_doms)
        or (chost and any(sfx in chost for sfx in (".yccdn.", ".gcdn.", ".cdn.", "cdn.")))
        or (chost and phost and chost != phost)
    )

    via_cdn = bool(edge_ip and edge_ip != real_ip) or has_cdn_hdr or host_indicates_cdn or is_ws_get_tunnel

    if is_ws_get_tunnel:
        transport = "CDN (WS-GET)"
    elif is_ws:
        transport = "CDN (WS)" if via_cdn else "WebSocket"
    elif via_cdn:
        transport = "CDN (GET)" if is_tunneled else "CDN (HTTPS)"
    else:
        transport = "HTTPS (GET-мост)" if is_tunneled else "HTTPS"

    return real_ip, edge_ip, via_cdn, transport, chost or phost


def make_client_key(real_ip, ua, did="", bearer_token=""):
    """
    Deterministic per-device key:
    - Reuses active session token mapping if present.
    - When User-Agent is available, hashes (real_ip + parsed_device_ua) so ephemeral WebView
      restarts don't create duplicate rows or reset daily traffic quotas, while distinct phones/PCs
      sharing one Wi-Fi router IP remain separate devices!
    - Falls back to JS `_did` when User-Agent is completely absent.
    """
    if bearer_token:
        with STATS_LOCK:
            existing = TOKEN_TO_CLIENT.get(bearer_token)
            if existing and existing.get("key") in CLIENT_STATS:
                return existing["key"]
    dev_label = parse_device_ua(ua)
    if dev_label:
        sig = hashlib.sha1(f"{real_ip}|{dev_label}".encode("utf-8", "replace")).hexdigest()[:8]
    elif did:
        sig = re.sub(r"[^0-9a-zA-Z_-]", "", str(did).strip())[:10]
    else:
        sig = hashlib.sha1(f"{real_ip}|unknown".encode("utf-8", "replace")).hexdigest()[:8]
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


def check_client_access(real_ip, client_key="", via_cdn=None):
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
    if rec_copy:
        if SETTINGS.get("cdn_only_quota", False):
            eff_cdn = bool(rec_copy.get("via_cdn", False)) if via_cdn is None else bool(via_cdn)
            if not eff_cdn:
                return True, 200, ""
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


def begin_client_activity(
    client_key, real_ip, edge_ip, via_cdn, transport, ua,
    profile="", bearer_token="", is_new_session=False, client_host=""
):
    global STATS_DIRTY
    now = time.time()
    cur_day, cur_month = current_day_and_month()
    ua_hash = hashlib.sha1((ua or "").encode("utf-8", "replace")).hexdigest()[:10]
    schedule_geo_lookup(real_ip)

    with STATS_LOCK:
        if not profile and bearer_token and bearer_token in TOKEN_TO_CLIENT:
            profile = TOKEN_TO_CLIENT[bearer_token].get("profile", "")
        boot = RECENT_BOOTSTRAP.get((real_ip, ua_hash)) or RECENT_BOOTSTRAP.get((real_ip, "*"))
        if boot and now - boot["ts"] < 300:
            if not profile:
                profile = boot.get("profile", "")
            if not client_host:
                client_host = boot.get("host", "")
            if boot.get("via_cdn") and (not client_host or client_host == boot.get("host", "")):
                via_cdn = True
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
                "host": client_host,
                "via_cdn": bool(via_cdn),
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
            if client_host:
                rec["host"] = client_host
            rec["via_cdn"] = bool(via_cdn)
            rec["transport"] = transport
            if dev_parsed:
                rec["device"] = dev_parsed
            elif not rec.get("device"):
                rec["device"] = f"ID #{dev_id}"
            if ua:
                rec["ua"] = ua[:240]
            if profile and profile != "—":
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


def close_tunnels_for_client(client_key="", real_ip=""):
    """Immediately terminate active WS-over-GET tunnels for an over-quota or banned client."""
    to_close = []
    with WS_LOCK:
        for wid, tun in list(WS_TUNNELS.items()):
            if (client_key and tun.get("client_key") == client_key) or (real_ip and tun.get("real_ip") == real_ip):
                to_close.append(tun)
    for tun in to_close:
        try:
            _close_ws_tunnel_obj(tun)
        except Exception:
            pass


_SHAPER_LOCK = threading.Lock()
_SHAPER_STATE = {}  # client_key -> {"tokens": float, "last_t": float, "burst_used": int, "shaped": bool, "last_msg_t": float}


def apply_media_shaper(client_key, chunk_len):
    """Interactive-first token bucket shaper.
    Small packets (<= 4KB) and bursts after an idle gap (>= 150ms) pass with 0 delay so
    regular Telegram messages/typing never lag. Continuous bulk transfers exceeding
    `media_threshold_mb` are smoothly paced to `media_speed_limit_kbps` KB/s.
    """
    if not SETTINGS.get("media_shaper_enabled", False) or chunk_len <= 0 or not client_key:
        return
    thresh_bytes = max(1, int(SETTINGS.get("media_threshold_mb", 500))) * 1024 * 1024
    fast_lane_bytes = max(16, int(SETTINGS.get("media_fast_lane_kb", 128))) * 1024

    # Check if this device is CDN vs Direct/WiFi and has crossed the heavy-media threshold
    with STATS_LOCK:
        rec = CLIENT_STATS.get(client_key)
        if not rec:
            return
        via_cdn = bool(rec.get("via_cdn", False))
        cur_day, cur_month = current_day_and_month()
        usage = _get_period_usage(rec, cur_day, cur_month)
        day_bytes = int(usage.get("day_used", 0))

    if not via_cdn:
        if SETTINGS.get("media_shaper_cdn_only", True):
            return
        dir_lim = int(SETTINGS.get("direct_speed_limit_kbps", 0) or 0)
        if dir_lim <= 0:
            return
        rate_bps = max(32, dir_lim) * 1024.0
    else:
        rate_bps = max(32, int(SETTINGS.get("media_speed_limit_kbps", 1024))) * 1024.0

    if day_bytes < thresh_bytes:
        return

    now = time.monotonic()
    sleep_sec = 0.0
    with _SHAPER_LOCK:
        st = _SHAPER_STATE.get(client_key)
        if st is None:
            st = {"tokens": rate_bps, "last_t": now, "burst_used": 0, "shaped": False, "last_msg_t": now}
            _SHAPER_STATE[client_key] = st

        idle_gap = now - st["last_msg_t"]
        st["last_msg_t"] = now

        # Reset interactive fast-lane and token debt after a short quiet pause (e.g. cancelled upload or between chat messages)
        max_bucket = rate_bps * 1.5
        if idle_gap >= 0.15:
            st["burst_used"] = 0
            st["tokens"] = max_bucket

        # Small interactive frames or fast-lane burst pass with ZERO delay
        if chunk_len <= 4096 or (st["burst_used"] + chunk_len <= fast_lane_bytes):
            st["burst_used"] += chunk_len
            st["shaped"] = False
            return

        # Bulk media transfer: refill token bucket and pace (cap sleep at 0.5s so cancelled uploads recover instantly)
        dt = max(0.0, now - st["last_t"])
        st["last_t"] = now
        st["tokens"] = min(max_bucket, st["tokens"] + dt * rate_bps)
        st["tokens"] = max(-rate_bps * 0.5, st["tokens"] - chunk_len)
        st["shaped"] = True
        if st["tokens"] < 0:
            sleep_sec = min(0.5, (-st["tokens"]) / rate_bps)

    if sleep_sec > 0.002:
        time.sleep(sleep_sec)


def is_client_media_shaped(client_key):
    if not SETTINGS.get("media_shaper_enabled", False) or not client_key:
        return False
    with _SHAPER_LOCK:
        st = _SHAPER_STATE.get(client_key)
        return bool(st and st.get("shaped"))


def add_streaming_bytes(client_key, bytes_up=0, bytes_down=0):
    global STATS_DIRTY
    now = time.time()
    cur_day, cur_month = current_day_and_month()
    rec_ip = ""
    should_check = False
    with STATS_LOCK:
        rec = CLIENT_STATS.get(client_key)
        if not rec:
            return
        _add_bytes_locked(rec, bytes_up, bytes_down, cur_day, cur_month)
        rec["last_seen"] = now
        rec_ip = rec.get("ip", "")
        # Check quota on every ~64KB or when bytes are added
        rec["_qchk_acc"] = int(rec.get("_qchk_acc", 0)) + int(bytes_up) + int(bytes_down)
        if rec["_qchk_acc"] >= 65536:
            rec["_qchk_acc"] = 0
            should_check = True
        STATS_DIRTY = True
    if should_check and rec_ip:
        allowed, _, _ = check_client_access(rec_ip, client_key)
        if not allowed:
            close_tunnels_for_client(client_key=client_key, real_ip=rec_ip)


def cleanup_chunks():
    now = time.time()
    with CHUNK_LOCK:
        expired = [k for k, v in CHUNK_STORE.items() if now - v["ts"] > 60]
        for k in expired:
            CHUNK_STORE.pop(k, None)


# ─── RFC 6455 WebSocket-over-GET Tunnel (makes websocket / websocket-lanes work over Yandex CDN!) ───

def _ws_build_client_frame(payload, opcode=0x2):
    length = len(payload)
    header = bytearray([0x80 | (opcode & 0x0F)])
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", length))
    mask = os.urandom(4)
    header.extend(mask)
    if length > 0:
        m_rep = (mask * ((length // 4) + 1))[:length]
        masked = (int.from_bytes(payload, "big") ^ int.from_bytes(m_rep, "big")).to_bytes(length, "big")
        header.extend(masked)
    return bytes(header)


def _ws_recv_exact(sock, n, prebuf):
    while len(prebuf) < n:
        chunk = sock.recv(max(4096, n - len(prebuf)))
        if not chunk:
            raise EOFError("WS upstream EOF")
        prebuf.extend(chunk)
    out = bytes(prebuf[:n])
    del prebuf[:n]
    return out


def _ws_reader_loop(tun):
    sock = tun["sock"]
    buf = bytearray(tun.get("initial_buf", b""))
    frag_op = 0
    frag_data = bytearray()
    try:
        while not tun["closed"]:
            b0, b1 = _ws_recv_exact(sock, 2, buf)
            fin = (b0 & 0x80) != 0
            opcode = b0 & 0x0F
            masked = (b1 & 0x80) != 0
            plen = b1 & 0x7F
            if plen == 126:
                plen = struct.unpack("!H", _ws_recv_exact(sock, 2, buf))[0]
            elif plen == 127:
                plen = struct.unpack("!Q", _ws_recv_exact(sock, 8, buf))[0]
            if plen > 32 * 1024 * 1024:
                break
            mask_key = _ws_recv_exact(sock, 4, buf) if masked else None
            payload = _ws_recv_exact(sock, plen, buf) if plen > 0 else b""
            if masked and payload:
                m_rep = (mask_key * ((plen // 4) + 1))[:plen]
                payload = (int.from_bytes(payload, "big") ^ int.from_bytes(m_rep, "big")).to_bytes(plen, "big")

            if opcode == 0x9:  # PING -> send PONG
                try:
                    with tun["send_lock"]:
                        sock.sendall(_ws_build_client_frame(payload, opcode=0xA))
                except Exception:
                    break
            elif opcode == 0xA:  # PONG
                continue
            elif opcode == 0x8:  # CLOSE
                break
            elif opcode in (0x1, 0x2):
                if fin:
                    apply_media_shaper(tun.get("client_key", ""), len(payload))
                    with tun["cond"]:
                        tun["queue"].append((opcode, payload))
                        tun["queued_bytes"] += len(payload)
                        tun["cond"].notify_all()
                else:
                    frag_op = opcode
                    frag_data = bytearray(payload)
            elif opcode == 0x0:
                frag_data.extend(payload)
                if fin and frag_op:
                    msg = bytes(frag_data)
                    frag_data.clear()
                    op_done = frag_op
                    frag_op = 0
                    apply_media_shaper(tun.get("client_key", ""), len(msg))
                    with tun["cond"]:
                        tun["queue"].append((op_done, msg))
                        tun["queued_bytes"] += len(msg)
                        tun["cond"].notify_all()
    except Exception:
        pass
    finally:
        _close_ws_tunnel_obj(tun)


def _close_ws_tunnel_obj(tun):
    with tun["cond"]:
        was_closed = tun["closed"]
        tun["closed"] = True
        tun["closed_at"] = time.time()
        tun["cond"].notify_all()
    if not was_closed:
        try:
            tun["sock"].close()
        except Exception:
            pass
        ckey = tun.get("client_key", "")
        if ckey:
            finish_client_activity(ckey, valid=True)


def open_ws_get_tunnel(clean_path, req_headers, client_key, real_ip, edge_ip, transport, ua, profile, client_host, subproto=""):
    u_host, u_port, pub_host = detect_upstream_from_config()
    sock = socket.create_connection((u_host, u_port), timeout=10)
    sock.settimeout(None)
    ws_key = base64.b64encode(os.urandom(16)).decode("ascii")

    lines = [
        f"GET {clean_path} HTTP/1.1",
        f"Host: {resolve_upstream_host(req_headers.get('Host', '')) or f'{u_host}:{u_port}'}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        "Sec-WebSocket-Version: 13",
        f"Sec-WebSocket-Key: {ws_key}",
    ]
    if subproto:
        lines.append(f"Sec-WebSocket-Protocol: {subproto}")
    for hk in ("Authorization", "Cookie", "User-Agent", "Origin"):
        hv = req_headers.get(hk) or req_headers.get(hk.lower())
        if hv:
            lines.append(f"{hk}: {hv}")
    lines.append("\r\n")
    sock.sendall("\r\n".join(lines).encode("utf-8"))

    sock.settimeout(10.0)
    resp_buf = b""
    while b"\r\n\r\n" not in resp_buf and len(resp_buf) < 32768:
        chunk = sock.recv(4096)
        if not chunk:
            break
        resp_buf += chunk
    sock.settimeout(None)

    hdr_part, _, leftover = resp_buf.partition(b"\r\n\r\n")
    hdr_text = hdr_part.decode("latin1", "ignore")
    first_line = hdr_text.split("\r\n", 1)[0]
    if " 101 " not in first_line:
        try:
            sock.close()
        except Exception:
            pass
        raise RuntimeError(f"Upstream WS rejected: {first_line}")

    neg_proto = ""
    for line in hdr_text.split("\r\n")[1:]:
        if line.lower().startswith("sec-websocket-protocol:"):
            neg_proto = line.split(":", 1)[1].strip()
            break

    wid = b64u_encode(os.urandom(12))
    begin_client_activity(
        client_key, real_ip, edge_ip, True, transport, ua,
        profile=profile, is_new_session=True, client_host=client_host
    )
    tun = {
        "wid": wid,
        "sock": sock,
        "initial_buf": leftover,
        "client_key": client_key,
        "real_ip": real_ip,
        "protocol": neg_proto,
        "queue": collections.deque(),
        "queued_bytes": 0,
        "cond": threading.Condition(),
        "send_lock": threading.Lock(),
        "last_poll": time.time(),
        "closed": False,
        "closed_at": 0.0
    }
    with WS_LOCK:
        WS_TUNNELS[wid] = tun
    thr = threading.Thread(target=_ws_reader_loop, args=(tun,), daemon=True)
    thr.start()
    return wid, neg_proto


def build_js_shim(profile_name="", nonce=""):
    max_chunk = int(SETTINGS.get("max_chunk", 3800))
    prof_b64 = b64u_encode(profile_name.encode("utf-8")) if profile_name else ""
    open_tag = f'<script nonce="{nonce}">' if nonce else "<script>"
    return open_tag + r"""
(function(){
  if (window.__tproxyCdnShim) return;
  window.__tproxyCdnShim = true;
  var origFetch = window.fetch.bind(window);
  var OrigWS = window.WebSocket;
  var MAX_CHUNK = """ + str(max_chunk) + r""";
  var PROF_TAG = """ + json.dumps(prof_b64) + r""";
  var CUR_HOST = (window.location && window.location.hostname) ? window.location.hostname : "";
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
        if (opts && opts.signal && opts.signal.aborted) return r;
        await new Promise(function(res){ setTimeout(res, 120); });
        return origFetch(url, opts);
      }
      return r;
    } catch (e) {
      if ((e && e.name === "AbortError") || (opts && opts.signal && opts.signal.aborted)) throw e;
      await new Promise(function(res){ setTimeout(res, 120); });
      return origFetch(url, opts);
    }
  }
  function toB64u(buf) {
    var bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    var bin = "";
    var step = 0x4000;
    for (var i = 0; i < bytes.length; i += step) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + step));
    }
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
    if (CUR_HOST) s += "&_h=" + encodeURIComponent(CUR_HOST);
    return s;
  }

  function packCustomHeaders(hdrs) {
    var map = {};
    var count = 0;
    if (!hdrs || !hdrs.forEach) return "";
    hdrs.forEach(function(v, k) {
      var kl = k.toLowerCase();
      if (kl === "authorization" || kl === "content-type" || kl.indexOf("x-") === 0) {
        map[k] = v;
        count++;
      }
    });
    if (!count) return "";
    return toB64u(new TextEncoder().encode(JSON.stringify(map)));
  }

  async function sendChunkedGet(baseUrl, sep, baseParams, bytes, fwdHeaders, cred, sig) {
    var b64 = bytes.length ? toB64u(bytes) : "";
    var chunk = MAX_CHUNK;
    var finalResp = null;
    for (var attempt = 0; attempt < 5; attempt++) {
      if (sig && sig.aborted) throw new DOMException("Aborted", "AbortError");
      var rnd = Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
      var retrySmaller = false;
      if (b64.length <= chunk) {
        var q = baseParams + "&_d=" + encodeURIComponent(b64) + "&_t=" + rnd + metaSuffix();
        finalResp = await fetchRetry(baseUrl + sep + q, {
          method: "GET",
          credentials: cred || "same-origin",
          cache: "no-store",
          headers: fwdHeaders,
          signal: sig
        });
        if ((finalResp.status === 414 || finalResp.status === 431) && chunk > 1500) {
          chunk = Math.max(1500, Math.floor(chunk / 2));
          continue;
        }
        return finalResp;
      }
      var cid = rnd;
      var parts = [];
      for (var off = 0; off < b64.length; off += chunk) {
        parts.push(b64.slice(off, off + chunk));
      }
      var nparts = parts.length;
      var conc = Math.min(4, nparts);
      var nextIdx = 0;
      var sendFail = null;
      async function partWorker() {
        while (!sendFail && !retrySmaller && !(sig && sig.aborted) && nextIdx < nparts) {
          var idx = nextIdx++;
          var cq = baseParams +
            "&_cid=" + encodeURIComponent(cid) +
            "&_idx=" + idx +
            "&_tot=" + nparts +
            "&_d=" + encodeURIComponent(parts[idx]) +
            "&_t=" + rnd + "_" + idx + metaSuffix();
          var resp = await fetchRetry(baseUrl + sep + cq, {
            method: "GET",
            credentials: cred || "same-origin",
            cache: "no-store",
            headers: fwdHeaders,
            signal: sig
          });
          if (resp.status === 414 || resp.status === 431) { retrySmaller = true; return; }
          if (!resp.ok) { sendFail = resp; return; }
          finalResp = resp;
        }
      }
      var workers = [];
      for (var wi = 0; wi < conc; wi++) workers.push(partWorker());
      await Promise.all(workers);
      if (retrySmaller) break;
      if (sendFail) return sendFail;
      if (retrySmaller && chunk > 1500) {
        chunk = Math.max(1500, Math.floor(chunk / 2));
        continue;
      }
      return finalResp;
    }
    return finalResp;
  }

  window.fetch = async function(input, init) {
    var url = typeof input === "string" ? input : (input && input.url ? input.url : String(input));
    var method = ((init && init.method) || (typeof input === "object" && input.method) || "GET").toUpperCase();

    if (url.indexOf("/api/v1/") === -1) {
      return origFetch(input, init);
    }

    var sep = url.indexOf("?") === -1 ? "?" : "&";
    var rnd = Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
    var fwdHeaders = new Headers((init && init.headers) || (typeof input === "object" && input.headers) || {});
    var hdsB64 = packCustomHeaders(fwdHeaders);
    var hdsParam = hdsB64 ? ("&_hds=" + encodeURIComponent(hdsB64)) : "";

    if (method === "GET" || method === "HEAD") {
      var getInit = Object.assign({}, init || {}, { cache: "no-store", headers: fwdHeaders });
      return origFetch(url + sep + "_t=" + rnd + hdsParam + metaSuffix(), getInit);
    }

    var rawBody = (init && init.body !== undefined) ? init.body : null;
    var bytes = await bodyToBytes(rawBody);
    var ct = fwdHeaders.get("content-type") || "";
    var baseP = "_m=" + encodeURIComponent(method) + hdsParam + (ct ? "&_ct=" + encodeURIComponent(ct) : "");
    var sig = (init && init.signal) || (typeof input === "object" && input.signal) || undefined;
    return sendChunkedGet(url, sep, baseP, bytes, fwdHeaders, (init && init.credentials), sig);
  };

  // Hybrid WebSocket: always use the GET-polling tunnel for relay sockets. Telegram's
  // WebView runs this page in a sandboxed iframe and can block native WebSocket before
  // it ever reaches the network; the GET tunnel works over same-origin fetch everywhere.
  // Native WS is still used for unrelated URLs.
  if (OrigWS) {
    var forceGetWs = true;
    function HybridWebSocket(url, protocols) {
      var wsStr = String(url);
      if (wsStr.indexOf("/api/v1/") === -1) {
        return protocols !== undefined ? new OrigWS(url, protocols) : new OrigWS(url);
      }
      var self = this;
      this.url = wsStr;
      this.readyState = 0; // CONNECTING
      this.protocol = "";
      this.extensions = "";
      this.bufferedAmount = 0;
      this.binaryType = "blob";
      this.onopen = null;
      this.onmessage = null;
      this.onerror = null;
      this.onclose = null;
      var listeners = { open: [], message: [], error: [], close: [] };
      this.addEventListener = function(t, fn) { if (listeners[t]) listeners[t].push(fn); };
      this.removeEventListener = function(t, fn) {
        if (listeners[t]) listeners[t] = listeners[t].filter(function(f){ return f !== fn; });
      };
      function emit(t, ev) {
        var h = self["on" + t];
        if (typeof h === "function") { try { h.call(self, ev); } catch (e) {} }
        (listeners[t] || []).slice().forEach(function(fn){ try { fn.call(self, ev); } catch (e) {} });
      }

      var httpUrl = wsStr.replace(/^wss:/i, "https:").replace(/^ws:/i, "http:");
      var sep = wsStr.indexOf("?") === -1 ? "?" : "&";
      var wsUrlWithMeta = wsStr + sep + "_t=" + Date.now().toString(36) + metaSuffix();
      var nativeWs = null;
      var wid = "";
      var sendChain = Promise.resolve();
      var closedByClient = false;

      function deliverPayload(op, u8) {
        var outData;
        if (op === 1) {
          outData = new TextDecoder().decode(u8);
        } else if (self.binaryType === "arraybuffer") {
          outData = u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength);
        } else {
          outData = new Blob([u8]);
        }
        emit("message", { type: "message", data: outData, target: self });
      }

      async function pollLoop() {
        var hSep = httpUrl.indexOf("?") === -1 ? "?" : "&";
        while (self.readyState === 1 && wid && !closedByClient) {
          try {
            var rnd = Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
            var r = await fetchRetry(httpUrl + hSep + "_ws=poll&_wid=" + encodeURIComponent(wid) + "&_t=" + rnd + metaSuffix(), {
              method: "GET", cache: "no-store", credentials: "same-origin"
            });
            if (!r.ok) {
              if (r.status === 404 || r.status === 410 || r.status === 403 || r.status === 429) break;
              await new Promise(function(res){ setTimeout(res, 250); });
              continue;
            }
            var closedHdr = r.headers.get("x-ws-closed") === "1";
            var buf = new Uint8Array(await r.arrayBuffer());
            var off = 0;
            while (off + 5 <= buf.length) {
              var op = buf[off];
              var mlen = ((buf[off+1] << 24) >>> 0) + (buf[off+2] << 16) + (buf[off+3] << 8) + buf[off+4];
              off += 5;
              if (off + mlen > buf.length) break;
              deliverPayload(op, buf.subarray(off, off + mlen));
              off += mlen;
            }
            if (closedHdr) break;
          } catch (e) {
            await new Promise(function(res){ setTimeout(res, 300); });
          }
        }
        if (self.readyState !== 3) {
          self.readyState = 3;
          emit("close", { type: "close", code: 1000, reason: "", wasClean: true, target: self });
        }
      }

      async function startGetTunnel() {
        if (closedByClient) return;
        forceGetWs = true;
        try {
          var hSep = httpUrl.indexOf("?") === -1 ? "?" : "&";
          var protoStr = Array.isArray(protocols) ? protocols.join(",") : (protocols || "");
          var q = "_ws=open&_t=" + Date.now().toString(36) + (protoStr ? "&_wsp=" + encodeURIComponent(protoStr) : "") + metaSuffix();
          var r = await fetchRetry(httpUrl + hSep + q, { method: "GET", cache: "no-store", credentials: "same-origin" });
          if (!r.ok) throw new Error("WS open failed: " + r.status);
          var info = await r.json();
          wid = info.wid || "";
          self.protocol = info.protocol || "";
          if (!wid || closedByClient) throw new Error("No wid");
          self.readyState = 1;
          emit("open", { type: "open", target: self });
          pollLoop();
        } catch (e) {
          self.readyState = 3;
          emit("error", { type: "error", target: self });
          emit("close", { type: "close", code: 1006, reason: "", wasClean: false, target: self });
        }
      }

      if (forceGetWs) {
        startGetTunnel();
      } else {
        var opened = false;
        var fellBack = false;
        var timer = setTimeout(function() {
          if (!opened && !fellBack && !closedByClient) {
            fellBack = true;
            try { nativeWs.close(); } catch (e) {}
            nativeWs = null;
            startGetTunnel();
          }
        }, 2200);

        try {
          nativeWs = protocols !== undefined ? new OrigWS(wsUrlWithMeta, protocols) : new OrigWS(wsUrlWithMeta);
          nativeWs.binaryType = self.binaryType;
          nativeWs.onopen = function(ev) {
            if (fellBack) return;
            opened = true;
            clearTimeout(timer);
            nativeWs.binaryType = self.binaryType;
            self.protocol = nativeWs.protocol || "";
            self.readyState = 1;
            emit("open", ev);
          };
          nativeWs.onmessage = function(ev) { if (!fellBack) emit("message", ev); };
          nativeWs.onerror = function(ev) {
            if (!opened && !fellBack && !closedByClient) {
              fellBack = true;
              clearTimeout(timer);
              nativeWs = null;
              startGetTunnel();
              return;
            }
            if (!fellBack) emit("error", ev);
          };
          nativeWs.onclose = function(ev) {
            if (!opened && !fellBack && !closedByClient) {
              fellBack = true;
              clearTimeout(timer);
              nativeWs = null;
              startGetTunnel();
              return;
            }
            if (!fellBack) {
              self.readyState = 3;
              emit("close", ev);
            }
          };
        } catch (e) {
          clearTimeout(timer);
          nativeWs = null;
          startGetTunnel();
        }
      }

      this.send = function(data) {
        if (self.readyState !== 1) throw new Error("WebSocket not open");
        if (nativeWs) {
          if (nativeWs.binaryType !== self.binaryType) nativeWs.binaryType = self.binaryType;
          return nativeWs.send(data);
        }
        var isText = typeof data === "string";
        sendChain = sendChain.then(async function() {
          if (self.readyState !== 1 || !wid) return;
          var bytes = await bodyToBytes(data);
          var hSep = httpUrl.indexOf("?") === -1 ? "?" : "&";
          var bp = "_ws=send&_wid=" + encodeURIComponent(wid) + "&_op=" + (isText ? "1" : "2");
          await sendChunkedGet(httpUrl, hSep, bp, bytes, new Headers(), "same-origin");
        }).catch(function(){});
      };

      this.close = function(code, reason) {
        if (self.readyState === 3) return;
        closedByClient = true;
        self.readyState = 3;
        if (nativeWs) {
          try { nativeWs.close(code || 1000, reason || ""); } catch (e) {}
          return;
        }
        if (wid) {
          var hSep = httpUrl.indexOf("?") === -1 ? "?" : "&";
          var w = wid;
          wid = "";
          origFetch(httpUrl + hSep + "_ws=close&_wid=" + encodeURIComponent(w) + "&_t=" + Date.now().toString(36) + metaSuffix(), {
            method: "GET", cache: "no-store", credentials: "same-origin"
          }).catch(function(){});
        }
      };
    }
    HybridWebSocket.CONNECTING = 0;
    HybridWebSocket.OPEN = 1;
    HybridWebSocket.CLOSING = 2;
    HybridWebSocket.CLOSED = 3;
    // Do not inherit OrigWS.prototype: native url/readyState getters throw Illegal invocation on plain objects.
    window.WebSocket = HybridWebSocket;
  }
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


def _restore_packed_headers(req_headers, qs):
    if "_hds" in qs and qs["_hds"][0]:
        try:
            hmap = json.loads(b64u_decode(qs["_hds"][0]).decode("utf-8", "ignore"))
            if isinstance(hmap, dict):
                existing_lower = {k.lower() for k in req_headers.keys()}
                for hk, hv in hmap.items():
                    if isinstance(hk, str) and isinstance(hv, str) and hk.lower() not in existing_lower:
                        req_headers[hk] = hv
        except Exception:
            pass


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
        fwd_headers["Host"] = resolve_upstream_host(headers.get("Host", "")) or f"{u_host}:{u_port}"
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
            skip.update({"cache-control", "pragma", "expires", "surrogate-control", "x-accel-expires"})
        for k, v in resp_headers:
            if k.lower() in skip:
                continue
            self.send_header(k, v)
        if force_no_cache:
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
            self.send_header("Pragma", "no-cache")
            self.send_header("Surrogate-Control", "no-store")
            self.send_header("X-Accel-Expires", "0")
        self.send_header("Content-Length", str(len(resp_body)))
        self.end_headers()
        if resp_body:
            self.wfile.write(resp_body)

    def _handle_ws_get_tunnel(self, parsed, qs, real_ip, edge_ip, transport, ua, ckey, prof_from_q, client_host):
        ws_act = qs["_ws"][0].lower()
        SHIM_WS_PARAMS = ("_ws", "_wid", "_wsp", "_op", "_d", "_t", "_cid", "_idx", "_tot", "_did", "_p", "_h", "_hds")

        if ws_act == "open":
            clean_q = {k: v for k, v in qs.items() if k not in SHIM_WS_PARAMS}
            q_str = urlencode(clean_q, doseq=True)
            clean_path = f"{parsed.path}?{q_str}" if q_str else parsed.path
            req_headers = dict(self.headers)
            _restore_packed_headers(req_headers, qs)
            subproto = qs.get("_wsp", [""])[0]
            try:
                wid, neg_proto = open_ws_get_tunnel(
                    clean_path, req_headers, ckey, real_ip, edge_ip,
                    transport, ua, prof_from_q, client_host, subproto=subproto
                )
                payload = json.dumps({"ok": True, "wid": wid, "protocol": neg_proto}).encode("utf-8")
                self._send_response(200, [("Content-Type", "application/json")], payload, force_no_cache=True)
            except Exception as exc:
                err_b = json.dumps({"ok": False, "error": str(exc)}).encode("utf-8")
                self._send_response(502, [("Content-Type", "application/json")], err_b, force_no_cache=True)
            return

        wid = qs.get("_wid", [""])[0]
        with WS_LOCK:
            tun = WS_TUNNELS.get(wid)
        if not tun:
            self._send_response(410, [("Content-Type", "application/json"), ("X-WS-Closed", "1")], b'{"error":"ws_gone"}', force_no_cache=True)
            return

        tun["last_poll"] = time.time()

        if ws_act == "send":
            chunk_data = b64u_decode(qs.get("_d", [""])[0])
            if "_cid" in qs and "_idx" in qs and "_tot" in qs:
                cleanup_chunks()
                cid = f"ws:{wid}:{qs['_cid'][0]}"
                idx = int(qs["_idx"][0])
                tot = int(qs["_tot"][0])
                with CHUNK_LOCK:
                    entry = CHUNK_STORE.setdefault(cid, {"ts": time.time(), "parts": {}, "tot": tot})
                    entry["ts"] = time.time()
                    entry["parts"][idx] = chunk_data
                    if len(entry["parts"]) < tot:
                        self._send_response(202, [("Content-Type", "application/json")], b'{"chunk":"ok"}', force_no_cache=True)
                        return
                    full_data = b"".join(entry["parts"][i] for i in range(tot))
                    CHUNK_STORE.pop(cid, None)
            else:
                full_data = chunk_data

            opcode = 0x1 if qs.get("_op", ["2"])[0] == "1" else 0x2
            try:
                frame = _ws_build_client_frame(full_data, opcode=opcode)
                with tun["send_lock"]:
                    tun["sock"].sendall(frame)
                add_streaming_bytes(tun["client_key"], bytes_up=len(full_data))
                self._send_response(200, [("Content-Type", "application/json")], b'{"ok":true}', force_no_cache=True)
            except Exception:
                _close_ws_tunnel_obj(tun)
                self._send_response(410, [("Content-Type", "application/json"), ("X-WS-Closed", "1")], b'{"error":"closed"}', force_no_cache=True)
            return

        if ws_act == "poll":
            batch = bytearray()
            is_closed = False
            with tun["cond"]:
                if not tun["queue"] and not tun["closed"]:
                    tun["cond"].wait(timeout=18.0)
                if tun["queue"] and not tun["closed"]:
                    _coal_target = max(0, int(SETTINGS.get("ws_coalesce_bytes", 65536)))
                    _coal_ms = max(0, min(200, int(SETTINGS.get("ws_coalesce_ms", 20))))
                    _coal_deadline = time.time() + (_coal_ms / 1000.0)
                    while tun["queued_bytes"] < _coal_target and not tun["closed"]:
                        _coal_remain = _coal_deadline - time.time()
                        if _coal_remain <= 0:
                            break
                        tun["cond"].wait(timeout=_coal_remain)
                while tun["queue"] and len(batch) < 1048576:
                    op, msg = tun["queue"].popleft()
                    tun["queued_bytes"] = max(0, tun["queued_bytes"] - len(msg))
                    batch.append(1 if op == 0x1 else 2)
                    batch.extend(struct.pack("!I", len(msg)))
                    batch.extend(msg)
                is_closed = tun["closed"] and not tun["queue"]

            if batch:
                add_streaming_bytes(tun["client_key"], bytes_down=len(batch))
            else:
                add_streaming_bytes(tun["client_key"], 0, 0)
            hdrs = [("Content-Type", "application/octet-stream")]
            if is_closed:
                hdrs.append(("X-WS-Closed", "1"))
                with WS_LOCK:
                    WS_TUNNELS.pop(wid, None)
            self._send_response(200, hdrs, bytes(batch), force_no_cache=True)
            return

        if ws_act == "close":
            with WS_LOCK:
                WS_TUNNELS.pop(wid, None)
            _close_ws_tunnel_obj(tun)
            self._send_response(200, [("Content-Type", "application/json")], b'{"ok":true}', force_no_cache=True)
            return

        self.send_error(400, "Unknown ws action")

    def _handle_websocket(self):
        parsed = urlparse(self.path)
        clean_p = parsed.path.rstrip("/") or "/"
        if method == "GET" and clean_p in ("/status", "/api/public_status"):
            try:
                adm_port = int(os.environ.get("ADMIN_PORT", "9090"))
                req = Request(f"http://127.0.0.1:{adm_port}{clean_p}")
                with urlopen(req, timeout=4) as r:
                    body_b = r.read()
                    ct = r.headers.get("Content-Type", "text/html; charset=utf-8" if clean_p == "/status" else "application/json; charset=utf-8")
                    self._send_response(r.status, [("Content-Type", ct)], body_b, force_no_cache=True)
                    return
            except Exception:
                pass
        for er in (SETTINGS.get("external_routes") or []):
            pref = er.get("prefix", "")
            up_base = er.get("upstream", "")
            if pref and up_base and (clean_p == pref or clean_p.startswith(pref + "/")):
                try:
                    import ssl
                    ln = int(self.headers.get("Content-Length", "0") or "0")
                    ebody = self.rfile.read(ln) if ln > 0 else None
                    target_u = up_base + self.path
                    ehdrs = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "content-length", "connection", "accept-encoding")}
                    req = Request(target_u, data=ebody, headers=ehdrs, method=method)
                    ctx = ssl._create_unverified_context()
                    with urlopen(req, timeout=15, context=ctx) as resp:
                        rb = resp.read()
                        self._send_response(resp.status, list(resp.getheaders()), rb, force_no_cache=False)
                        return
                except urllib.error.HTTPError as he:
                    self._send_response(he.code, list(he.headers.items()), he.read(), force_no_cache=False)
                    return
                except Exception as ex:
                    self.send_error(502, f"External upstream error: {ex}")
                    return
        qs = parse_qs(parsed.query, keep_blank_values=True)
        did = qs.get("_did", [""])[0]
        client_host_q = qs.get("_h", [""])[0]
        prof_from_q = ""
        if "_p" in qs and qs["_p"][0]:
            try:
                prof_from_q = b64u_decode(qs["_p"][0]).decode("utf-8", "ignore")
            except Exception:
                prof_from_q = ""

        ua = self.headers.get("User-Agent", "")
        real_ip, edge_ip, via_cdn, transport, chost = extract_network_info(
            self.headers, self.client_address, is_tunneled=False, is_ws=True, client_host=client_host_q
        )
        client_key = make_client_key(real_ip, ua, did=did)
        allowed, code, reason = check_client_access(real_ip, client_key)
        if not allowed:
            self.send_error(code, reason)
            return

        clean_q = {k: v for k, v in qs.items() if k not in ("_t", "_did", "_p", "_h", "_hds")}
        q_str = urlencode(clean_q, doseq=True)
        fwd_ws_path = f"{parsed.path}?{q_str}" if q_str else parsed.path

        u_host, u_port, pub_host = detect_upstream_from_config()
        upstream_sock = None
        started_tracking = False
        last_quota_chk = time.time()
        try:
            upstream_sock = socket.create_connection((u_host, u_port), timeout=10)
            req_lines = [f"GET {fwd_ws_path} HTTP/1.1"]
            skip_hdrs = {
                "host", "x-forwarded-host", "x-host", "forwarded", "x-forwarded-for",
                "x-real-ip", "x-forwarded-for-y", "x-forwarded-proto", "via", "cdn-loop"
            }
            for k, v in self.headers.items():
                if k.lower() in skip_hdrs:
                    continue
                req_lines.append(f"{k}: {v}")
            req_lines.append(f"Host: {resolve_upstream_host(self.headers.get('Host', '')) or f'{u_host}:{u_port}'}")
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
                client_key, real_ip, edge_ip, via_cdn, transport, ua,
                profile=prof_from_q, is_new_session=True, client_host=chost
            )
            started_tracking = True
            hdr_end = resp_buf.find(b"\r\n\r\n")
            extra_down = len(resp_buf) - (hdr_end + 4) if hdr_end != -1 else 0
            if extra_down > 0:
                add_streaming_bytes(client_key, bytes_down=extra_down)

            cl_sock = self.connection
            sockets = [cl_sock, upstream_sock]
            while True:
                rlist, _, xlist = select.select(sockets, [], sockets, 5.0)
                if xlist:
                    break
                now_t = time.time()
                if now_t - last_quota_chk >= 0.5:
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
                    apply_media_shaper(client_key, len(data))
                    upstream_sock.sendall(data)
                    add_streaming_bytes(client_key, bytes_up=len(data))
                if upstream_sock in rlist:
                    data = upstream_sock.recv(65536)
                    if not data:
                        break
                    apply_media_shaper(client_key, len(data))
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
        clean_p = parsed.path.rstrip("/") or "/"
        if method == "GET" and clean_p in ("/status", "/api/public_status"):
            try:
                adm_port = int(os.environ.get("ADMIN_PORT", "9090"))
                req = Request(f"http://127.0.0.1:{adm_port}{clean_p}")
                with urlopen(req, timeout=4) as r:
                    body_b = r.read()
                    ct = r.headers.get("Content-Type", "text/html; charset=utf-8" if clean_p == "/status" else "application/json; charset=utf-8")
                    self._send_response(r.status, [("Content-Type", ct)], body_b, force_no_cache=True)
                    return
            except Exception:
                pass
        for er in (SETTINGS.get("external_routes") or []):
            pref = er.get("prefix", "")
            up_base = er.get("upstream", "")
            if pref and up_base and (clean_p == pref or clean_p.startswith(pref + "/")):
                try:
                    import ssl
                    ln = int(self.headers.get("Content-Length", "0") or "0")
                    ebody = self.rfile.read(ln) if ln > 0 else None
                    target_u = up_base + self.path
                    ehdrs = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "content-length", "connection", "accept-encoding")}
                    req = Request(target_u, data=ebody, headers=ehdrs, method=method)
                    ctx = ssl._create_unverified_context()
                    with urlopen(req, timeout=15, context=ctx) as resp:
                        rb = resp.read()
                        self._send_response(resp.status, list(resp.getheaders()), rb, force_no_cache=False)
                        return
                except urllib.error.HTTPError as he:
                    self._send_response(he.code, list(he.headers.items()), he.read(), force_no_cache=False)
                    return
                except Exception as ex:
                    self.send_error(502, f"External upstream error: {ex}")
                    return
        qs = parse_qs(parsed.query, keep_blank_values=True)
        is_ws_get = (method == "GET" and "_ws" in qs)
        is_tunneled = (method == "GET" and "_m" in qs)
        is_api = "/api/v1/" in parsed.path
        has_bridge_q = "bridge" in qs

        did = qs.get("_did", [""])[0]
        client_host_q = qs.get("_h", [""])[0]
        prof_from_q = ""
        if "_p" in qs and qs["_p"][0]:
            try:
                prof_from_q = b64u_decode(qs["_p"][0]).decode("utf-8", "ignore")
            except Exception:
                prof_from_q = ""

        ua = self.headers.get("User-Agent", "")
        real_ip, edge_ip, via_cdn, transport, chost = extract_network_info(
            self.headers, self.client_address,
            is_tunneled=is_tunneled, is_ws=False,
            is_ws_get_tunnel=is_ws_get, client_host=client_host_q
        )

        req_headers_for_auth = dict(self.headers)
        _restore_packed_headers(req_headers_for_auth, qs)
        bearer_in = _extract_bearer(req_headers_for_auth)
        ckey = make_client_key(real_ip, ua, did=did, bearer_token=bearer_in) if (is_api or has_bridge_q or is_tunneled or is_ws_get) else ""

        if is_api or has_bridge_q or is_tunneled or is_ws_get:
            allowed, code, reason = check_client_access(real_ip, ckey if (is_api or is_ws_get) else "")
            if not allowed:
                hdrs = [("Content-Type", "text/plain; charset=utf-8")]
                if is_ws_get:
                    hdrs.append(("X-WS-Closed", "1"))
                self._send_response(code, hdrs, reason.encode("utf-8"), force_no_cache=True)
                return

        if is_ws_get:
            self._handle_ws_get_tunnel(parsed, qs, real_ip, edge_ip, transport, ua, ckey, prof_from_q, chost)
            return

        SHIM_PARAMS = ("_m", "_d", "_t", "_cid", "_idx", "_tot", "_ct", "_did", "_p", "_h", "_hds")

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
            up_path, _ = rewrite_custom_path_to_upstream(parsed.path)
            target_path = f"{up_path}?{q_str}" if q_str else up_path

            req_headers = dict(req_headers_for_auth)
            if "_ct" in qs and qs["_ct"][0]:
                req_headers["Content-Type"] = qs["_ct"][0]

            is_new_sess = target_method == "POST" and parsed.path.endswith("/api/v1/session")
            track_key = ckey if is_api else ""
            if track_key:
                begin_client_activity(
                    track_key, real_ip, edge_ip, via_cdn, transport, ua,
                    profile=prof_from_q, bearer_token=bearer_in,
                    is_new_session=is_new_sess, client_host=chost
                )
            try:
                status, r_headers, r_body = self._forward(target_method, target_path, req_headers, full_body)
            except Exception:
                if track_key:
                    finish_client_activity(track_key, valid=False)
                raise

            if track_key:
                tok_out = bearer_in
                if is_new_sess:
                    for hk, hv in r_headers:
                        if hk.lower() == "x-session-token" and hv:
                            tok_out = hv.strip()[:80]
                            break
                    if not tok_out:
                        tok_out = _extract_bearer({}, r_body)
                is_valid = 200 <= status < 300
                finish_client_activity(
                    track_key, bytes_up=len(full_body), bytes_down=len(r_body),
                    bearer_token=tok_out, valid=is_valid
                )
            self._send_response(status, r_headers, r_body, force_no_cache=True)
            return

        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length) if length > 0 else None

        up_path, matched_cp = rewrite_custom_path_to_upstream(parsed.path)
        if has_bridge_q and qs.get("bridge"):
            clean_q = {k: v for k, v in qs.items() if k not in ("_t", "_did", "_p", "_h", "_hds")}
            clean_q["bridge"] = [translate_bridge_for_upstream(qs["bridge"][0], self.headers.get("Host", ""), parsed.path)]
            fwd_base_p = up_path if up_path.endswith("/") else (up_path + "/")
            q_str = urlencode(clean_q, doseq=True)
            fwd_path = f"{fwd_base_p}?{q_str}" if q_str else fwd_base_p
        elif any(k in qs for k in ("_t", "_did", "_p", "_h", "_hds")) or matched_cp:
            clean_q = {k: v for k, v in qs.items() if k not in ("_t", "_did", "_p", "_h", "_hds")}
            q_str = urlencode(clean_q, doseq=True)
            fwd_path = f"{up_path}?{q_str}" if q_str else up_path
        else:
            fwd_path = self.path

        is_new_sess = (method == "POST" and parsed.path.endswith("/api/v1/session"))
        track_key = ckey if is_api else ""
        if track_key:
            begin_client_activity(
                track_key, real_ip, edge_ip, via_cdn, transport, ua,
                profile=prof_from_q, bearer_token=bearer_in,
                is_new_session=is_new_sess, client_host=chost
            )
        try:
            status, r_headers, r_body = self._forward(method, fwd_path, req_headers_for_auth, body)
        except Exception:
            if track_key:
                finish_client_activity(track_key, valid=False)
            raise

        if track_key:
            tok_out = bearer_in
            if is_new_sess:
                for hk, hv in r_headers:
                    if hk.lower() == "x-session-token" and hv:
                        tok_out = hv.strip()[:80]
                        break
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
                boot_entry = {"profile": matched_prof, "host": chost, "via_cdn": via_cdn, "ts": time.time()}
                RECENT_BOOTSTRAP[(real_ip, ua_hash)] = boot_entry
                RECENT_BOOTSTRAP[(real_ip, "*")] = boot_entry

            nonce = ""
            for k, v in r_headers:
                if k.lower() == "content-security-policy":
                    m = re.search(r"'nonce-([^']+)'", v)
                    if m:
                        nonce = m.group(1)
                    break
            shim = build_js_shim(profile_name=matched_prof, nonce=nonce)
            html = r_body.decode("utf-8", "replace")
            req_h = str(self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or chost or "").split(",", 1)[0].split(":", 1)[0].strip().lower()
            up_h = resolve_upstream_host(req_h)
            cfg_cur, _, _, _ = _load_tproxy_metadata()
            bp_cur = str(cfg_cur.get("base_path", "")).strip("/")
            if matched_cp and up_h and req_h:
                old_base = f"https://{up_h}/{bp_cur}/" if bp_cur else f"https://{up_h}/"
                new_base = f"https://{req_h}/{matched_cp}/"
                html = html.replace(old_base, new_base)
            if req_h and up_h and req_h != up_h:
                html = html.replace(f"https://{up_h}/", f"https://{req_h}/").replace(f"wss://{up_h}/", f"wss://{req_h}/").replace(f"wss://{up_h}", f"wss://{req_h}")
                r_headers = [
                    (hk, hv.replace(f"wss://{up_h}", f"wss://{req_h}").replace(f"https://{up_h}", f"https://{req_h}") if hk.lower() == "content-security-policy" else hv)
                    for hk, hv in r_headers
                ]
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


def load_device_history():
    global DEVICE_HISTORY
    ensure_data_dir()
    if not os.path.exists(DEVICE_HISTORY_FILE):
        return
    try:
        with open(DEVICE_HISTORY_FILE, "r", encoding="utf-8") as stream:
            raw = json.load(stream)
        buckets = raw.get("buckets")
        if isinstance(buckets, dict):
            DEVICE_HISTORY = {"version": 1, "buckets": buckets}
    except Exception:
        DEVICE_HISTORY = {"version": 1, "buckets": {}}


def _prune_device_history(now=None):
    now = now or time.time()
    cutoff = int(now - DEVICE_HISTORY_KEEP_SEC)
    for hour_key in [k for k in DEVICE_HISTORY["buckets"] if int(k) < cutoff]:
        DEVICE_HISTORY["buckets"].pop(hour_key, None)


def save_device_history(force=False):
    global DEVICE_HISTORY_DIRTY, DEVICE_HISTORY_LAST_SAVE
    if not DEVICE_HISTORY_DIRTY and not force:
        return
    now = time.time()
    if not force and (now - DEVICE_HISTORY_LAST_SAVE) < 55:
        return
    _prune_device_history(now)
    tmp = DEVICE_HISTORY_FILE + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as stream:
            json.dump(DEVICE_HISTORY, stream, ensure_ascii=False)
        os.replace(tmp, DEVICE_HISTORY_FILE)
        DEVICE_HISTORY_DIRTY = False
        DEVICE_HISTORY_LAST_SAVE = now
    except Exception:
        pass


def snapshot_device_history():
    """Add per-device byte deltas into the current hourly bucket."""
    global DEVICE_HISTORY_DIRTY
    now = time.time()
    hour_key = str(int(now // 3600) * 3600)
    with STATS_LOCK:
        items = [(k, int(v.get("pack_down", v.get("bytes_down", 0))),
                  int(v.get("pack_up", v.get("bytes_up", 0)))) for k, v in CLIENT_STATS.items()]
    changed = False
    for key, total_down, total_up in items:
        base = DEVICE_BASELINE.get(key)
        if base is None:
            DEVICE_BASELINE[key] = (total_down, total_up)
            continue
        delta_down = total_down - base[0]
        delta_up = total_up - base[1]
        DEVICE_BASELINE[key] = (total_down, total_up)
        if delta_down < 0 or delta_up < 0 or (delta_down == 0 and delta_up == 0):
            continue
        bucket = DEVICE_HISTORY["buckets"].setdefault(hour_key, {})
        cell = bucket.setdefault(key, [0, 0])
        cell[0] += delta_down
        cell[1] += delta_up
        changed = True
    if changed:
        DEVICE_HISTORY_DIRTY = True


def period_device_usage(period):
    span = DEVICE_PERIOD_SPANS.get(str(period or "").strip().lower())
    if not span:
        return None
    now = time.time()
    cutoff = int((now - span) // 3600 * 3600)
    result = {}
    for hour_key, bucket in DEVICE_HISTORY["buckets"].items():
        if int(hour_key) < cutoff or not isinstance(bucket, dict):
            continue
        for key, cell in bucket.items():
            if not isinstance(cell, list) or len(cell) < 2:
                continue
            item = result.setdefault(key, [0, 0])
            item[0] += int(cell[0] or 0)
            item[1] += int(cell[1] or 0)
    return result


def build_stats_snapshot(period=""):
    now = time.time()
    cur_day, cur_month = current_day_and_month()
    ttl = int(SETTINGS.get("session_ttl_sec", 45))
    banned_ips_set = set(SETTINGS.get("banned_ips", ()))
    banned_keys_set = set(SETTINGS.get("banned_keys", ()))
    u_host, u_port, pub_host = detect_upstream_from_config()
    _, _, _, profile_quotas = _load_tproxy_metadata()

    period_key = str(period or "").strip().lower()
    period_usage = period_device_usage(period_key)
    period_down = 0
    period_up = 0

    clients_out = []
    online_devices = 0
    online_ips = set()
    online_cdn = 0
    online_direct = 0
    total_cdn_seen = 0
    total_direct_seen = 0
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
        via_cdn = bool(rec.get("via_cdn"))

        if via_cdn:
            total_cdn_seen += 1
        else:
            total_direct_seen += 1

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
            if via_cdn:
                online_cdn += 1
            else:
                online_direct += 1

        if prof and prof != "—":
            ps = profile_traffic.setdefault(prof, {
                "online_devices": 0, "online_cdn": 0, "online_direct": 0, "total_devices": 0,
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
                if via_cdn:
                    ps["online_cdn"] += 1
                else:
                    ps["online_direct"] += 1
                if ip and ip not in ps["ips"]:
                    ps["ips"].append(ip)

        geo = get_geo_info(ip)
        ip_banned = ip in banned_ips_set
        dev_banned = ckey in banned_keys_set
        ua_str = rec.get("ua", "")
        dev_name = rec.get("device") or parse_device_ua(ua_str) or f"ID #{dev_id}"

        p_down = p_up = 0
        if period_usage is not None:
            p_down, p_up = period_usage.get(ckey, (0, 0))
            period_down += p_down
            period_up += p_up

        clients_out.append({
            "key": ckey,
            "device_id": dev_id,
            "label": qinfo["label"],
            "ip": ip,
            "edge_ip": rec.get("edge_ip", ""),
            "host": rec.get("host", "") or pub_host,
            "geo": geo.get("summary", ""),
            "geo_cc": geo.get("cc", ""),
            "geo_country": geo.get("country", ""),
            "geo_region": geo.get("region", ""),
            "geo_city": geo.get("city", ""),
            "geo_isp": geo.get("isp", ""),
            "geo_asn": geo.get("asn", ""),
            "via_cdn": via_cdn,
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
            "period_down": p_down,
            "period_up": p_up,
            "period_bytes": p_down + p_up,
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
            "banned": ip_banned or dev_banned,
            "media_shaped": is_client_media_shaped(ckey)
        })

    clients_out.sort(key=lambda c: (1 if c["online"] else 0, c["day_bytes"], c["total_bytes"], c["last_seen"]), reverse=True)
    shaped_devices = sum(1 for c in clients_out if c.get("media_shaped"))
    quota_exceeded_count = sum(1 for c in clients_out if c.get("quota_exceeded"))
    banned_count = sum(1 for c in clients_out if c.get("banned"))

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
        "online_direct": online_direct,
        "shaped_devices": shaped_devices,
        "quota_exceeded_count": quota_exceeded_count,
        "banned_count": banned_count,
        "total_cdn_seen": total_cdn_seen,
        "total_direct_seen": total_direct_seen,
        "total_devices_seen": len(clients_out),
        "total_bytes_down": total_down,
        "total_bytes_up": total_up,
        "total_bytes": total_down + total_up,
        "today_bytes_down": today_down,
        "today_bytes_up": today_up,
        "today_bytes": today_down + today_up,
        "period": period_key,
        "period_down": period_down,
        "period_up": period_up,
        "period_bytes": period_down + period_up,
        "camouflage_hits": cam_hits,
        "profile_traffic": profile_traffic,
        "profile_quotas": profile_quotas,
        "settings": {
            "max_chunk": SETTINGS["max_chunk"],
            "real_ip_header": SETTINGS["real_ip_header"],
            "session_ttl_sec": SETTINGS["session_ttl_sec"],
            "default_quota_bytes": SETTINGS["default_quota_bytes"],
            "default_quota_period": SETTINGS["default_quota_period"],
            "cdn_only_quota": SETTINGS.get("cdn_only_quota", False),
            "media_shaper_enabled": SETTINGS.get("media_shaper_enabled", False),
            "media_shaper_cdn_only": SETTINGS.get("media_shaper_cdn_only", True),
            "media_threshold_mb": SETTINGS.get("media_threshold_mb", 500),
            "media_speed_limit_kbps": SETTINGS.get("media_speed_limit_kbps", 1024),
            "direct_speed_limit_kbps": SETTINGS.get("direct_speed_limit_kbps", 0),
            "media_fast_lane_kb": SETTINGS.get("media_fast_lane_kb", 128),
            "cdn_domains": SETTINGS["cdn_domains"],
            "external_routes": SETTINGS.get("external_routes", []),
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
        parsed = urlparse(self.path)
        p = parsed.path.rstrip("/") or "/"
        if p in ("/", "/stats"):
            qs = parse_qs(parsed.query)
            period = (qs.get("period") or [""])[0]
            self._send_json(200, build_stats_snapshot(period=period))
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
                if "cdn_only_quota" in data:
                    SETTINGS["cdn_only_quota"] = bool(data["cdn_only_quota"])
                if "media_shaper_enabled" in data:
                    SETTINGS["media_shaper_enabled"] = bool(data["media_shaper_enabled"])
                if "media_shaper_cdn_only" in data:
                    SETTINGS["media_shaper_cdn_only"] = bool(data["media_shaper_cdn_only"])
                if "media_threshold_mb" in data:
                    SETTINGS["media_threshold_mb"] = max(1, min(100000, int(data["media_threshold_mb"] or 500)))
                if "media_speed_limit_kbps" in data:
                    SETTINGS["media_speed_limit_kbps"] = max(32, min(100000, int(data["media_speed_limit_kbps"] or 1024)))
                if "direct_speed_limit_kbps" in data:
                    SETTINGS["direct_speed_limit_kbps"] = max(0, min(100000, int(data["direct_speed_limit_kbps"] or 0)))
                if "media_fast_lane_kb" in data:
                    SETTINGS["media_fast_lane_kb"] = max(16, min(4096, int(data["media_fast_lane_kb"] or 128)))
                if "cdn_domains" in data and isinstance(data["cdn_domains"], list):
                    SETTINGS["cdn_domains"] = sorted(set(str(x).strip().lower() for x in data["cdn_domains"] if str(x).strip()))
                if "external_routes" in data and isinstance(data["external_routes"], list):
                    clean_er = []
                    for item in data["external_routes"]:
                        if isinstance(item, dict):
                            pref = "/" + str(item.get("prefix", "")).strip().strip("/")
                            up = str(item.get("upstream", "")).strip().rstrip("/")
                            if pref != "/" and up.startswith(("http://", "https://")):
                                clean_er.append({"prefix": pref, "upstream": up})
                    SETTINGS["external_routes"] = clean_er
                if "banned_ips" in data and isinstance(data["banned_ips"], list):
                    SETTINGS["banned_ips"] = sorted(set(str(x).strip() for x in data["banned_ips"] if str(x).strip()))
                    for bip in SETTINGS["banned_ips"]:
                        close_tunnels_for_client(real_ip=bip)
                if "banned_keys" in data and isinstance(data["banned_keys"], list):
                    SETTINGS["banned_keys"] = sorted(set(str(x).strip() for x in data["banned_keys"] if str(x).strip()))
                    for bk in SETTINGS["banned_keys"]:
                        close_tunnels_for_client(client_key=bk)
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
                        if not period_only:
                            DEVICE_HISTORY["buckets"].clear()
                            DEVICE_BASELINE.clear()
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
    load_device_history()
    atexit.register(lambda: (save_stats_now(force=True), save_device_history(force=True)))

    saver = threading.Thread(target=stats_autosave_worker, daemon=True)
    saver.start()

    geo_thr = threading.Thread(target=geo_lookup_worker, daemon=True)
    geo_thr.start()

    admin_srv = QuietThreadingHTTPServer((ADMIN_LISTEN_HOST, ADMIN_LISTEN_PORT), AdminApiHandler)
    admin_thr = threading.Thread(target=admin_srv.serve_forever, daemon=True)
    admin_thr.start()

    server = QuietThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), BridgeHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        save_stats_now(force=True)
        server.server_close()
        admin_srv.server_close()
