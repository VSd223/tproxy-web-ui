#!/usr/bin/env python3
"""Loopback admin API with dynamic admin path, persistent profiles, dd-secrets, and site presets."""
import atexit
import base64
import collections
import hashlib
import hmac
import io
import json
import os
import random
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlparse
from urllib.request import Request, urlopen


class QuietThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer that ignores client disconnects instead of spamming tracebacks."""

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionError, TimeoutError, socket.timeout)):
            return
        super().handle_error(request, client_address)

USERNAME = os.environ.get("ADMIN_USER", "admin")
PASSWORD_HASH = os.environ.get("ADMIN_PASSWORD_HASH", "")
ADMIN_PATH = os.environ.get("ADMIN_PATH", "admin").strip("/")
ADMIN_PORT = int(os.environ.get("ADMIN_PORT", "9090"))
PROFILES = os.environ.get("ADMIN_PROFILES", "/etc/tproxy-server/profiles.json")
METRICS = os.environ.get("ADMIN_METRICS", "http://127.0.0.1:8081/metrics")
SITE_HTML = os.environ.get("ADMIN_SITE", "/opt/tproxy-admin/admin.html")
LOG_FILE = os.environ.get("ADMIN_LOG_FILE", "/var/log/tproxy/tproxy.log")
PUBLIC_HOSTNAME = os.environ.get("PUBLIC_HOSTNAME", "")
BASE_PATH = os.environ.get("BASE_PATH", "").strip("/")
TPROXY_CONFIG = "/etc/tproxy-server/config.json"
MTPROXY_ENV = "/etc/mtproxy/mtproxy.env"
PUBLIC_DIR = "/srv/tproxy-site"
XRAY_DIR = "/etc/xray-tproxy"
XRAY_CONFIG_FILE = "/etc/xray-tproxy/config.json"
XRAY_OUTBOUNDS_FILE = "/etc/tproxy-server/xray_outbounds.json"
XRAY_ROUTING_FILE = "/etc/tproxy-server/xray_routing.json"
PROFILE_PATHS_FILE = "/etc/tproxy-server/profile_paths.json"
PROFILE_QUOTAS_FILE = "/etc/tproxy-server/profile_quotas.json"
PROFILE_HOSTS_FILE = "/etc/tproxy-server/profile_hosts.json"
REMOTE_AD_MTPROXY_FILE = "/etc/tproxy-server/remote_ad_mtproxy.json"
AD_REDIRECTS_FILE = "/etc/tproxy-server/ad_redirects.json"
PUBLIC_STATUS_FILE = "/etc/tproxy-server/public_status.json"
DISABLED_PROFILES_FILE = "/etc/tproxy-server/disabled_profiles.json"
XRAY_SOCKS_PORT = 11808
XRAY_HTTP_PORT = 11809
XRAY_TPROXY_PORT = 12346
XRAY_MULTI_SOCKS_BASE = 11810
DIRECT_BACKEND = "127.0.0.1:9067"
XRAY_BACKEND = "127.0.0.1:9068"
XRAY_MTPROXY_BASE_PORT = 9068
REMOTE_AD_TUNNEL_PORT = 9079
REMOTE_AD_BACKEND = f"127.0.0.1:{REMOTE_AD_TUNNEL_PORT}"
CDN_BRIDGE_PORT = int(os.environ.get("BRIDGE_LISTEN_PORT", "8089"))
CDN_BRIDGE_ADMIN_PORT = int(os.environ.get("BRIDGE_ADMIN_PORT", "8090"))
CDN_BRIDGE_ADMIN_URL = os.environ.get("BRIDGE_ADMIN_URL", f"http://127.0.0.1:{CDN_BRIDGE_ADMIN_PORT}")
CDN_BRIDGE_DIR = "/opt/tproxy-cdn-bridge"
CDN_BRIDGE_DATA_DIR = "/var/lib/tproxy-cdn-bridge"
TELEMETRY_FILE = (
    "/var/lib/tproxy-cdn-bridge/telemetry_history.json"
    if os.name != "nt"
    else os.path.join(os.path.dirname(__file__), "telemetry_history.json")
)

TELEM_LOCK = threading.Lock()
TELEM_FAST = collections.deque(maxlen=720)   # 5s step -> 1 hour
TELEM_LONG = collections.deque(maxlen=1440)  # 60s step -> 24 hours
_TELEM_STATE = {
    "cpu_total": 0,
    "cpu_idle": 0,
    "last_ts": 0.0,
    "cdn_rx": None,
    "cdn_tx": None,
    "tp_rx": None,
    "tp_tx": None,
    "nic_rx": None,
    "nic_tx": None,
    "last_long_bucket": 0,
    "last_save_ts": 0.0,
    "ram_total_bytes": 0,
    "ram_used_bytes": 0
}

SEARCH_PRESET_DIRS = [
    "/opt/tproxy-sites",
    "/root/tproxy-work/tg-web/sites",
    "/root/tg-web-main/sites",
    os.path.join(os.path.dirname(__file__), "..", "sites"),
    os.path.join(os.path.dirname(__file__), "sites")
]

MAX_BODY = 15 * 1024 * 1024
PROTOCOLS = ("https", "https-lanes", "websocket", "websocket-lanes")
SESSIONS = {}
SESSION_KEY_FILE = "/var/lib/tproxy-admin/session.key"
SESSION_TTL = 30 * 24 * 3600


def _load_session_key():
    try:
        with open(SESSION_KEY_FILE, "rb") as stream:
            key = stream.read()
        if len(key) >= 32:
            return key
    except OSError:
        pass
    key = secrets.token_bytes(32)
    try:
        os.makedirs(os.path.dirname(SESSION_KEY_FILE), exist_ok=True)
        handle = os.open(SESSION_KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(handle, "wb") as stream:
            stream.write(key)
    except OSError:
        pass
    return key


SESSION_KEY = _load_session_key()


def make_session_token():
    payload = "%d.%s" % (int(time.time()) + SESSION_TTL, secrets.token_urlsafe(12))
    signature = hmac.new(SESSION_KEY, payload.encode("utf-8"), hashlib.sha256).digest()
    return payload + "." + base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")


def session_token_valid(token):
    token = str(token or "").strip()
    if not token:
        return False
    try:
        payload, signature_b64 = token.rsplit(".", 1)
        expires_at, _nonce = payload.split(".", 1)
        expected = hmac.new(SESSION_KEY, payload.encode("utf-8"), hashlib.sha256).digest()
        received = base64.urlsafe_b64decode(signature_b64 + "=" * (-len(signature_b64) % 4))
        if not hmac.compare_digest(expected, received):
            return False
        return int(expires_at) > time.time()
    except Exception:
        return False

PRESET_NAMES = {
    "telegram": "История Telegram",
    "vk": "История ВКонтакте",
    "instagram": "История Instagram",
    "youtube": "История YouTube",
    "odnoklassniki": "История Одноклассников",
    "cats": "О кошках",
    "dogs": "О собаках",
    "foxes": "О белых песцах",
    "music": "О музыке",
    "coding": "О программировании"
}


def find_presets_dir():
    for d in SEARCH_PRESET_DIRS:
        if os.path.isdir(d) and os.path.isdir(os.path.join(d, "telegram")):
            return os.path.abspath(d)
    return "/opt/tproxy-sites"


def run(*args, timeout_sec=10):
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=timeout_sec, check=False)
        return (result.stdout.strip() or result.stderr.strip()), result.returncode
    except (OSError, subprocess.TimeoutExpired) as exc:
        return str(exc), 1


def get_base_path():
    try:
        if os.path.exists(TPROXY_CONFIG):
            with open(TPROXY_CONFIG, encoding="utf-8") as f:
                return str(json.load(f).get("base_path", "")).strip("/")
    except Exception:
        pass
    return BASE_PATH


def set_public_site_mode(mode, value):
    if not os.path.exists(TPROXY_CONFIG):
        raise ValueError("Файл /etc/tproxy-server/config.json не найден")
    with open(TPROXY_CONFIG, encoding="utf-8") as f:
        cfg = json.load(f)
    if mode == "upstream":
        url = str(value or "").strip()
        if not (url.startswith("http://") or url.startswith("https://")):
            raise ValueError("URL должен начинаться с http:// или https://")
        cfg.pop("public_dir", None)
        cfg["public_upstream"] = url
    else:
        cfg.pop("public_upstream", None)
        cfg["public_dir"] = str(value or PUBLIC_DIR)
    with open(TPROXY_CONFIG, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    run("systemctl", "restart", "tproxy-server.service")


def get_public_upstream():
    try:
        if os.path.exists(TPROXY_CONFIG):
            with open(TPROXY_CONFIG, encoding="utf-8") as f:
                return str(json.load(f).get("public_upstream", ""))
    except Exception:
        pass
    return ""


def set_base_path(new_path):
    cleaned = str(new_path or "").strip().strip("/")
    if any(ch in cleaned for ch in (" ", "?", "#", "\\")):
        raise ValueError("Недопустимые символы в пути")
    if not os.path.exists(TPROXY_CONFIG):
        raise ValueError("Файл /etc/tproxy-server/config.json не найден")
    with open(TPROXY_CONFIG, encoding="utf-8") as f:
        cfg = json.load(f)
    cfg["base_path"] = cleaned
    with open(TPROXY_CONFIG, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    run("systemctl", "restart", "tproxy-server.service")
    return cleaned


def is_warp_connected(output):
    low = (output or "").lower()
    if "disconnected" in low:
        return False
    return "connected" in low


def password_ok(password):
    try:
        if not PASSWORD_HASH or "$" not in PASSWORD_HASH:
            return False
        salt, expected = PASSWORD_HASH.split("$", 1)
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt), 210_000
        ).hex()
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def read_metrics():
    try:
        with urlopen(METRICS, timeout=3) as response:
            text = response.read(512 * 1024).decode("utf-8", "replace")
    except Exception as exc:
        return {"available": False, "error": str(exc), "values": {}, "profile_sessions": {}}

    values = {}
    profile_sessions = {}

    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or " " not in line:
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            k, v = parts[0], parts[1]
            try:
                val_num = float(v)
                values[k] = val_num
                if "tproxy_sessions_live" in k and "profile=" in k:
                    match = re.search(r'profile="([^"]+)"', k)
                    if match:
                        profile_sessions[match.group(1)] = int(val_num)
            except ValueError:
                continue

    return {
        "available": True,
        "values": values,
        "profile_sessions": profile_sessions
    }


def read_logs(lines=200, errors_only=False, source="all"):
    try:
        result = []
        src = (source or "all").lower()
        if src == "nginx":
            nginx_err = "/var/log/nginx/error.log"
            if os.path.exists(nginx_err):
                with open(nginx_err, encoding="utf-8", errors="replace") as stream:
                    result = [line.rstrip() for line in stream.readlines()[-lines:]]
        elif src in ("tproxy", "mtproxy", "admin", "cdn", "xray"):
            unit_map = {
                "tproxy": "tproxy-server.service",
                "mtproxy": "mtproxy.service",
                "admin": "tproxy-admin.service",
                "cdn": "tproxy-cdn-bridge.service",
                "xray": "tproxy-xray.service",
            }
            out, _ = run("journalctl", "-u", unit_map[src], "-n", str(lines), "--no-pager")
            result = out.splitlines() if out else []
        else:
            if os.path.exists(LOG_FILE):
                with open(LOG_FILE, encoding="utf-8", errors="replace") as stream:
                    result = [line.rstrip() for line in stream.readlines()[-lines:]]
            if not result:
                out, _ = run("journalctl", "-u", "tproxy-server.service", "-u", "mtproxy.service", "-n", str(lines), "--no-pager")
                result = out.splitlines() if out else []

        if errors_only:
            result = [line for line in result if re.search(
                r"\b(error|err|fatal|panic|failed|failure|denied|timeout|timed out|ошиб)", line, re.IGNORECASE
            )]
        return {"lines": result, "file": LOG_FILE, "source": src, "errors_only": errors_only}
    except OSError as exc:
        return {"lines": [], "file": LOG_FILE, "error": str(exc)}


def load_cdn_domain_list():
    domains = []
    for path in ("/var/lib/tproxy-cdn-bridge/settings.json",):
        try:
            with open(path, encoding="utf-8") as stream:
                data = json.load(stream)
            for item in (data.get("cdn_domains") or []):
                d = str(item).strip().lower()
                if d and d not in domains:
                    domains.append(d)
        except Exception:
            pass
    try:
        ok, res = query_cdn_bridge("/settings")
        if ok and isinstance(res, dict):
            s = res.get("settings") if isinstance(res.get("settings"), dict) else res
            for item in (s.get("cdn_domains") or []):
                d = str(item).strip().lower()
                if d and d not in domains:
                    domains.append(d)
    except Exception:
        pass
    return domains


def profile_host_choices(extra_cdn_domains=None):
    default_host = (PUBLIC_HOSTNAME or "").strip().lower()
    result = []
    seen = set()
    if default_host:
        result.append({"host": default_host, "kind": "direct", "label": "Обычный (напрямую)"})
        seen.add(default_host)
    all_cdn = list(load_cdn_domain_list())
    for d in (extra_cdn_domains or []):
        ds = str(d).strip().lower()
        if ds and ds not in all_cdn:
            all_cdn.append(ds)
    for domain in all_cdn:
        if domain and domain not in seen:
            result.append({"host": domain, "kind": "cdn", "label": "CDN"})
            seen.add(domain)
    return result


def normalize_public_host(value, strict=True):
    public_host = str(value or "").strip().lower()
    if not public_host:
        return ""
    if not re.match(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?\.[a-z0-9.-]+$", public_host):
        raise ValueError(f"Некорректный домен профиля: {public_host}")
    if not strict:
        return public_host
    allowed = {item["host"] for item in profile_host_choices()}
    if allowed and public_host not in allowed:
        raise ValueError(
            f"Домен {public_host} недоступен. Выберите один из: " + ", ".join(sorted(allowed))
        )
    return public_host


def load_profiles_data():
    try:
        if not os.path.exists(PROFILES):
            return []
        with open(PROFILES, encoding="utf-8") as stream:
            data = json.load(stream)
        return data.get("profiles", [])
    except Exception:
        return []


def load_disabled_profiles():
    try:
        if os.path.exists(DISABLED_PROFILES_FILE):
            with open(DISABLED_PROFILES_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and isinstance(data.get("profiles"), list):
                return data["profiles"]
            if isinstance(data, list):
                return data
    except Exception:
        pass
    return []


def save_disabled_profiles(profiles_list):
    os.makedirs(os.path.dirname(DISABLED_PROFILES_FILE), exist_ok=True)
    tmp = DISABLED_PROFILES_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"profiles": list(profiles_list or [])}, f, ensure_ascii=False, indent=2)
    os.replace(tmp, DISABLED_PROFILES_FILE)


def normalize_profile_secret(raw_secret, name=""):
    """Accept 32/34/36 hex OR base64url (21-28 chars) and normalize to lowercase hex for tproxy-server."""
    s = str(raw_secret or "").strip()
    s_low = s.lower()
    if len(s_low) in (32, 34, 36) and re.match(r"^[0-9a-f]+$", s_low):
        return s_low
    if re.match(r"^[A-Za-z0-9_-]{21,28}=*$", s):
        try:
            pad = "=" * ((4 - len(s) % 4) % 4)
            raw = base64.urlsafe_b64decode(s + pad)
            if 16 <= len(raw) <= 20:
                return raw.hex()
        except Exception:
            pass
    raise ValueError(f"Секрет для {name or 'устройства'} должен быть 32/34 hex или base64url")


def secret_to_webproxy_b64u(hex_secret):
    """Convert hex secret to unpadded base64url for t.me/webproxy links (fixes Telegram Desktop rejection of dd-hex)."""
    s = str(hex_secret or "").strip()
    if re.match(r"^[0-9a-fA-F]+$", s) and len(s) % 2 == 0 and len(s) >= 32:
        try:
            return base64.urlsafe_b64encode(bytes.fromhex(s)).decode("ascii").rstrip("=")
        except Exception:
            return s
    return s


def save_profiles_data(profiles_list):
    if not isinstance(profiles_list, list):
        raise ValueError("Профили должны быть списком")
    existing_hosts = load_json_dict(PROFILE_HOSTS_FILE)
    try:
        with open(PROFILES, encoding="utf-8") as stream:
            for item in (json.load(stream).get("profiles") or []):
                n_old = str(item.get("name", ""))
                h_old = str(item.get("public_host", "")).strip().lower()
                if n_old and h_old and n_old not in existing_hosts:
                    existing_hosts[n_old] = h_old
    except Exception:
        pass
    names = set()
    validated = []
    hosts_to_save = {}
    for p in profiles_list:
        name = str(p.get("name", "")).strip()
        secret = normalize_profile_secret(p.get("secret", ""), name)
        backend = str(p.get("backend", "127.0.0.1:9067")).strip()
        if "public_host" in p:
            public_host = normalize_public_host(p.get("public_host", ""))
        else:
            public_host = normalize_public_host(existing_hosts.get(name, ""), strict=False)
        carrier = str(p.get("carrier_mode", "https")).strip()

        if not name:
            raise ValueError("Имя устройства не может быть пустым")
        if name in names:
            raise ValueError(f"Дубликат имени устройства: {name}")
        names.add(name)

        if carrier not in PROTOCOLS:
            raise ValueError(f"Неизвестный протокол: {carrier}")

        limits = p.get("limits") or {}
        max_sessions = int(p.get("max_sessions", limits.get("max_sessions", 0)))
        max_streams = int(p.get("max_streams", limits.get("max_streams", 0)))

        if max_sessions < 0:
            raise ValueError(f"Лимит устройств для {name} не может быть отрицательным")
        if max_sessions > 256:
            raise ValueError(f"Лимит устройств для {name} равен {max_sessions}, но не может превышать 256. Укажите 0 для бесконечного количества устройств.")

        item = {
            "name": name,
            "secret": secret,
            "backend": backend or "127.0.0.1:9067",
            "carrier_mode": carrier
        }
        if public_host:
            hosts_to_save[name] = public_host

        # 0 означает "без лимита" - в таком случае блок limits для max_sessions не создается
        if max_sessions > 0 or max_streams > 0:
            item["limits"] = {}
            if max_sessions > 0:
                item["limits"]["max_sessions"] = max_sessions
            if max_streams > 0:
                item["limits"]["max_streams"] = max_streams

        validated.append(item)

    save_json_dict(PROFILE_HOSTS_FILE, hosts_to_save)
    temp_file = PROFILES + ".tmp"
    with open(temp_file, "w", encoding="utf-8") as stream:
        json.dump({"profiles": validated}, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    os.chmod(temp_file, 0o644)
    os.replace(temp_file, PROFILES)
    
    run("/usr/bin/install", "-o", "tproxy", "-g", "tproxy", "-m", "0400", PROFILES, "/run/tproxy-server/profiles.json")
    run("systemctl", "--no-block", "restart", "tproxy-server.service", "mtproxy.service")
    _, mx_code = run("systemctl", "is-active", "mtproxy-xray.service")
    if mx_code == 0:
        run("systemctl", "--no-block", "restart", "mtproxy-xray.service")
    return validated


def get_promo_tag():
    if not os.path.exists(MTPROXY_ENV):
        return ""
    try:
        with open(MTPROXY_ENV, "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("MTPROXY_TAG="):
                    return line.strip().split("=", 1)[1].strip('"\'')
    except Exception:
        pass
    return ""


def detect_local_and_public_ipv4():
    local_ip = ""
    public_ip = ""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1.5)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
    except Exception:
        pass
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com"):
        out, code = run("curl", "-4", "-fsSL", "--max-time", "3", url, timeout_sec=4)
        cand = (out or "").strip()
        if code == 0 and re.match(r"^\d{1,3}(\.\d{1,3}){3}$", cand):
            public_ip = cand
            break
    return local_ip, public_ip


def ensure_mtproxy_launcher():
    """Upgrades /usr/local/sbin/mtproxy-launcher with auto --nat-info support (vital for Yandex Cloud / NAT VMs)."""
    if os.name == "nt":
        return
    launcher_path = "/usr/local/sbin/mtproxy-launcher"
    if not os.path.isdir("/usr/local/sbin"):
        return
    script = """#!/usr/bin/env python3
import json, os, re, socket, urllib.request

env_file = "/etc/mtproxy/mtproxy.env"
env_vars = {}
if os.path.exists(env_file):
    try:
        with open(env_file, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    env_vars[k.strip()] = v.strip().strip("\\"'")
    except Exception:
        pass

workers = env_vars.get("MTPROXY_WORKERS", "1")
max_conn = env_vars.get("MTPROXY_MAX_CONNECTIONS", "4096")
mt_port = env_vars.get("MTPROXY_PORT", "9067")
stats_port = env_vars.get("MTPROXY_STATS_PORT", "8888")
tag = env_vars.get("MTPROXY_TAG", "").strip().lower()
nat_override = env_vars.get("MTPROXY_NAT_INFO", "").strip()

cmd = [
    "/opt/MTProxy/objs/bin/mtproto-proxy",
    "-u", "mtproxy",
    "-p", str(stats_port),
    "-H", str(mt_port),
    "-C", str(max_conn),
    "-M", str(workers),
]

if not nat_override:
    local_ip = ""
    pub_ip = env_vars.get("MTPROXY_PUBLIC_IP", "").strip()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1.5)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
    except Exception:
        pass
    if local_ip and not pub_ip:
        for u in ("https://api.ipify.org", "https://ifconfig.me/ip"):
            try:
                with urllib.request.urlopen(u, timeout=2.5) as r:
                    cand = r.read(64).decode("ascii", "ignore").strip()
                if re.match(r"^\\d{1,3}(\\.\\d{1,3}){3}$", cand):
                    pub_ip = cand
                    break
            except Exception:
                pass
    if local_ip and pub_ip and local_ip != pub_ip and not local_ip.startswith("127."):
        nat_override = f"{local_ip}:{pub_ip}"

if nat_override and ":" in nat_override:
    cmd.extend(["--nat-info", nat_override])

secrets_found = set()
profiles_file = "/etc/tproxy-server/profiles.json"
if os.path.exists(profiles_file):
    try:
        with open(profiles_file, "r", encoding="utf-8") as f:
            for p in json.load(f).get("profiles", []):
                sec = str(p.get("secret", "")).strip().lower()
                if sec.startswith("dd") and len(sec) == 34:
                    sec = sec[2:]
                if len(sec) == 32 and re.match(r"^[0-9a-f]{32}$", sec):
                    secrets_found.add(sec)
    except Exception:
        pass

for s in secrets_found:
    cmd.extend(["-S", s])

if tag and len(tag) == 32 and re.match(r"^[0-9a-f]{32}$", tag):
    cmd.extend(["-P", tag])

cmd.extend(["--aes-pwd", "/etc/mtproxy/proxy-secret", "/etc/mtproxy/proxy-multi.conf"])
os.execv(cmd[0], cmd)
"""
    try:
        with open(launcher_path, "w", encoding="utf-8") as f:
            f.write(script)
        os.chmod(launcher_path, 0o755)
    except Exception:
        pass


def set_promo_tag(tag):
    tag = tag.strip().lower()
    if tag and not re.match(r"^[0-9a-f]{32}$", tag):
        raise ValueError("Тег прокси должен быть ровно 32 hex-символа от @MTProxybot")

    env_map = {
        "MTPROXY_WORKERS": "1",
        "MTPROXY_MAX_CONNECTIONS": "4096",
        "MTPROXY_PORT": "9067",
        "MTPROXY_STATS_PORT": "8888",
    }
    if os.path.exists(MTPROXY_ENV):
        with open(MTPROXY_ENV, "r", encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if s and not s.startswith("#") and "=" in s:
                    k, v = s.split("=", 1)
                    env_map[k.strip()] = v.strip().strip("\"'")

    local_ip, pub_ip = detect_local_and_public_ipv4()
    if pub_ip:
        env_map["MTPROXY_PUBLIC_IP"] = pub_ip
    if local_ip and pub_ip and local_ip != pub_ip and not local_ip.startswith("127."):
        env_map["MTPROXY_NAT_INFO"] = f"{local_ip}:{pub_ip}"
    env_map["MTPROXY_TAG"] = tag

    os.makedirs(os.path.dirname(MTPROXY_ENV), exist_ok=True)
    with open(MTPROXY_ENV, "w", encoding="utf-8") as f:
        for k, v in env_map.items():
            f.write(f"{k}={v}\n")

    ensure_mtproxy_launcher()
    # Refresh proxy-secret & proxy-multi.conf so middle proxies are fresh
    run("systemctl", "start", "refresh-mtproxy-config.service", timeout_sec=12)
    run("systemctl", "restart", "mtproxy.service")
    _, mx_code = run("systemctl", "is-active", "mtproxy-xray.service")
    if mx_code == 0:
        ensure_xray_services()
        run("systemctl", "--no-block", "restart", "mtproxy-xray.service")
    return tag


def load_remote_ad_tunnel():
    d = load_json_dict(REMOTE_AD_MTPROXY_FILE)
    return {
        "enabled": bool(d.get("enabled", False)),
        "remote_addr": str(d.get("remote_addr", "")).strip(),
        "local_port": REMOTE_AD_TUNNEL_PORT
    }


def load_public_status_settings():
    defaults = {
        "enabled": True,
        "title": "Статус и стабильность прокси",
        "subtitle": "Защищённый высокоскоростной доступ к Telegram",
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "stability_pct": "99.9%",
        "tg_channel": "",
        "tg_channel_name": "Наш Telegram-канал",
        "ad_title": "Рекомендуем",
        "ad_text": "",
        "ad_url": "",
        "ad_btn_text": "Подробнее",
        "proxy_buttons": "",
        "how_it_works": "1. Нажмите кнопку подключения выше — прокси сразу откроется в приложении Telegram.\n2. Обычные сообщения и звонки идут по выделенной быстрой линии без задержек.",
        "show_online_count": True,
        "show_server_load": False
    }
    try:
        if os.path.exists(PUBLIC_STATUS_FILE):
            with open(PUBLIC_STATUS_FILE, "r", encoding="utf-8") as f:
                raw = json.load(f)
            if isinstance(raw, dict):
                defaults.update(raw)
        else:
            save_public_status_settings(defaults)
    except Exception:
        pass
    return defaults


def save_public_status_settings(data):
    os.makedirs(os.path.dirname(PUBLIC_STATUS_FILE), exist_ok=True)
    tmp = PUBLIC_STATUS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, PUBLIC_STATUS_FILE)


def _parse_iso_ts(iso_str):
    s = str(iso_str or "").strip()
    if not s:
        return int(time.time())
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            import calendar
            dt = time.strptime(s, fmt)
            return int(calendar.timegm(dt))
        except Exception:
            continue
    return int(time.time())


def build_public_status_payload():
    cfg = load_public_status_settings()
    cdn_ok, cdn_stats = query_cdn_bridge("/stats")
    metrics_data = read_metrics()
    live_sess = int(metrics_data.get("values", {}).get("tproxy_sessions_live", 0))
    online_cdn = int(cdn_stats.get("online_cdn", 0)) if cdn_ok else 0
    online_direct = int(cdn_stats.get("online_direct", 0)) if cdn_ok else 0
    online_devices = int(cdn_stats.get("online_devices", 0)) if cdn_ok else 0
    online_total = max(online_devices, live_sess)
    peak_online = int(cfg.get("peak_online", 0) or 0)
    if online_total > peak_online:
        peak_online = online_total
        cfg["peak_online"] = peak_online
        try:
            save_public_status_settings(cfg)
        except Exception:
            pass

    with TELEM_LOCK:
        last_pt = TELEM_FAST[-1] if TELEM_FAST else {}
    started_ts = _parse_iso_ts(cfg.get("started_at"))
    uptime_sec = max(0, int(time.time()) - started_ts)

    return {
        "enabled": bool(cfg.get("enabled", True)),
        "title": cfg.get("title", "Статус и стабильность прокси"),
        "subtitle": cfg.get("subtitle", ""),
        "started_at": cfg.get("started_at", ""),
        "started_ts": started_ts,
        "uptime_sec": uptime_sec,
        "stability_pct": cfg.get("stability_pct", "99.9%"),
        "online_total": online_total if cfg.get("show_online_count", True) else None,
        "peak_online": peak_online if cfg.get("show_online_count", True) else None,
        "online_cdn": online_cdn if cfg.get("show_online_count", True) else None,
        "online_direct": online_direct if cfg.get("show_online_count", True) else None,
        "show_online_count": bool(cfg.get("show_online_count", True)),
        "show_server_load": bool(cfg.get("show_server_load", True)),
        "cpu_pct": round(float(last_pt.get("cpu", 0.0)), 1) if cfg.get("show_server_load", True) else None,
        "ram_pct": round(float(last_pt.get("ram", 0.0)), 1) if cfg.get("show_server_load", True) else None,
        "tg_channel": cfg.get("tg_channel", ""),
        "tg_channel_name": cfg.get("tg_channel_name", "Наш Telegram-канал"),
        "ad_title": cfg.get("ad_title", "Рекомендуем"),
        "ad_text": cfg.get("ad_text", ""),
        "ad_url": cfg.get("ad_url", ""),
        "ad_btn_text": cfg.get("ad_btn_text", "Подробнее"),
        "proxy_buttons": cfg.get("proxy_buttons", ""),
        "how_it_works": cfg.get("how_it_works", ""),
        "updated_at": int(time.time())
    }


def render_public_status_html():
    return """<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Статус сервиса</title>
  <style>
    :root { --bg:#080c14; --card:#101726; --border:rgba(255,255,255,0.08); --text:#f1f5f9; --dim:#94a3b8; --accent:#38bdf8; --ok:#22c55e; }
    * { box-sizing:border-box; margin:0; padding:0; }
    body { background:radial-gradient(circle at top,#111d35 0%,var(--bg) 60%); color:var(--text); font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; min-height:100vh; padding:24px 16px 48px; }
    .wrap { max-width:860px; margin:0 auto; }
    .hero { text-align:center; padding:24px 0 28px; }
    .pill { display:inline-flex; align-items:center; gap:8px; padding:6px 14px; border-radius:999px; background:rgba(34,197,94,0.12); border:1px solid rgba(34,197,94,0.3); color:#4ade80; font-size:13px; font-weight:600; margin-bottom:14px; }
    .dot { width:8px; height:8px; border-radius:50%; background:var(--ok); box-shadow:0 0 10px var(--ok); animation:pulse 1.8s infinite; }
    @keyframes pulse { 0%,100%{opacity:1;transform:scale(1)} 50%{opacity:.45;transform:scale(.85)} }
    h1 { font-size:clamp(24px,4vw,34px); font-weight:800; letter-spacing:-0.02em; margin-bottom:8px; }
    .sub { color:var(--dim); font-size:15px; max-width:620px; margin:0 auto; line-height:1.5; }
    .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:14px; margin:20px 0; }
    .card { background:var(--card); border:1px solid var(--border); border-radius:16px; padding:18px; backdrop-filter:blur(10px); }
    .k { font-size:12px; color:var(--dim); text-transform:uppercase; letter-spacing:0.05em; margin-bottom:8px; }
    .v { font-size:26px; font-weight:800; color:#fff; }
    .d { font-size:12px; color:var(--dim); margin-top:6px; }
    .sec { margin-top:18px; }
    .sec h2 { font-size:16px; font-weight:700; margin-bottom:12px; color:#fff; }
    .steps { display:grid; gap:10px; }
    .step { background:rgba(255,255,255,0.03); border:1px solid var(--border); border-radius:12px; padding:12px 14px; font-size:14px; line-height:1.5; color:#cbd5e1; }
    .promo { background:linear-gradient(135deg,rgba(56,189,248,0.12),rgba(139,92,246,0.12)); border:1px solid rgba(56,189,248,0.28); border-radius:16px; padding:20px; margin-top:18px; display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:14px; }
    .btn { display:inline-flex; align-items:center; gap:8px; padding:10px 18px; border-radius:10px; background:var(--accent); color:#04101d; font-weight:700; font-size:14px; text-decoration:none; transition:transform .15s,opacity .15s; }
    .btn:hover { opacity:.92; transform:translateY(-1px); }
    .btn-sec { background:rgba(255,255,255,0.1); color:#fff; border:1px solid var(--border); }
    .foot { text-align:center; margin-top:26px; font-size:12px; color:var(--dim); }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="hero">
      <div class="pill"><span class="dot"></span><span id="stBadge">Работает стабильно</span></div>
      <h1 id="stTitle">Статус и стабильность прокси</h1>
      <p class="sub" id="stSub">Загрузка данных...</p>
    </div>
    <div class="grid" id="stGrid">
      <div class="card"><div class="k">Держим сервер</div><div class="v" id="stUptime">—</div><div class="d" id="stStarted">Старт: —</div></div>
      <div class="card" id="cardOnline"><div class="k">Подключено сейчас</div><div class="v" id="stOnline">—</div><div class="d" id="stPeak">Макс. онлайн: —</div></div>
      <div class="card"><div class="k">Стабильность</div><div class="v" id="stStab">99.9%</div><div class="d">Авто-переключение маршрутов</div></div>
      <div class="card" id="cardLoad" style="display:none;"><div class="k">Нагрузка узла</div><div class="v" id="stLoad">—</div><div class="d">CPU / RAM сервера</div></div>
    </div>
    <div class="card sec" id="proxyBtnsCard" style="display:none;">
      <h2>Быстрое подключение в Telegram</h2>
      <div id="proxyBtnsWrap" style="display:flex;flex-wrap:wrap;gap:10px;"></div>
    </div>
    <div class="card sec" id="howCard">
      <h2>Как это работает</h2>
      <div class="steps" id="stHow"></div>
    </div>
    <div class="promo" id="promoBox" style="display:none;">
      <div style="flex:1;min-width:220px;">
        <div style="font-size:12px;text-transform:uppercase;letter-spacing:.05em;color:var(--accent);font-weight:700;margin-bottom:4px;" id="adTitle">Рекомендуем</div>
        <div style="font-size:15px;color:#fff;line-height:1.45;" id="adText"></div>
      </div>
      <div style="display:flex;gap:10px;flex-wrap:wrap;">
        <a class="btn" id="tgBtn" href="#" style="display:none;">Наш Telegram</a>
        <a class="btn btn-sec" id="adBtn" href="#" style="display:none;">Подробнее</a>
      </div>
    </div>
    <div class="foot">Обновляется автоматически каждые 10 секунд · <span id="stUpdated">—</span></div>
  </div>
<script>
function fmtUptime(sec){
  sec = Math.max(0, Number(sec||0));
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (d > 0) return `${d} дн. ${h} ч.`;
  if (h > 0) return `${h} ч. ${m} мин.`;
  return `${m} мин.`;
}
function toTgDeepLink(raw){
  let u = String(raw || "").trim();
  if (!u) return "";
  if (u.startsWith("tg://")) return u;
  if (u.startsWith("@")) return "tg://resolve?domain=" + encodeURIComponent(u.slice(1));
  try {
    const p = new URL(u);
    if (p.hostname === "t.me" || p.hostname === "telegram.me" || p.hostname === "www.t.me") {
      if (p.pathname === "/webproxy" || p.pathname === "/proxy") {
        return "tg://" + p.pathname.slice(1) + p.search;
      }
      if (p.pathname.startsWith("/+")) {
        return "tg://join?invite=" + encodeURIComponent(p.pathname.slice(2));
      }
      const dom = p.pathname.replace(/^\\/+|\\/+$/g, "").split("/")[0];
      if (dom && dom !== "joinchat") return "tg://resolve?domain=" + encodeURIComponent(dom);
      if (p.pathname.startsWith("/joinchat/")) return "tg://join?invite=" + encodeURIComponent(p.pathname.slice(10));
    }
  } catch(e){}
  return u;
}
function applyBtnLink(el, rawUrl){
  const href = toTgDeepLink(rawUrl);
  if (!href){ el.style.display = "none"; return; }
  el.style.display = "inline-flex";
  el.href = href;
  if (href.startsWith("tg://")){ el.removeAttribute("target"); el.removeAttribute("rel"); }
  else { el.target = "_blank"; el.rel = "noopener"; }
}
async function refresh(){
  try{
    const base = window.location.pathname.replace(/\\/status\\/?$/, "");
    const r = await fetch(base + "/api/public_status", {cache:"no-store"});
    const d = await r.json();
    if (!d.enabled){ document.body.innerHTML = "<div style='text-align:center;padding:60px;color:#94a3b8;'>Страница статуса отключена администратором.</div>"; return; }
    document.title = d.title || "Статус сервиса";
    document.getElementById("stTitle").textContent = d.title || "Статус и стабильность";
    document.getElementById("stSub").textContent = d.subtitle || "";
    document.getElementById("stBadge").textContent = "Работает стабильно · " + (d.stability_pct || "99.9%");
    document.getElementById("stStab").textContent = d.stability_pct || "99.9%";
    document.getElementById("stUptime").textContent = fmtUptime(d.uptime_sec);
    document.getElementById("stStarted").textContent = d.started_at ? ("С " + d.started_at.replace("T"," ").replace("Z"," UTC")) : "";
    const co = document.getElementById("cardOnline");
    if (d.show_online_count){
      co.style.display = "";
      document.getElementById("stOnline").textContent = String(d.online_total ?? 0);
      document.getElementById("stPeak").textContent = `Макс. онлайн: ${d.peak_online ?? d.online_total ?? 0}`;
    } else { co.style.display = "none"; }
    const cl = document.getElementById("cardLoad");
    if (d.show_server_load){
      cl.style.display = "";
      document.getElementById("stLoad").textContent = `${d.cpu_pct ?? 0}% / ${d.ram_pct ?? 0}%`;
    } else { cl.style.display = "none"; }

    const pLines = String(d.proxy_buttons || "").split("\\n").map(s=>s.trim()).filter(Boolean);
    const pCard = document.getElementById("proxyBtnsCard");
    const pWrap = document.getElementById("proxyBtnsWrap");
    pWrap.innerHTML = "";
    let pCount = 0;
    pLines.forEach(line => {
      let label = "Подключить прокси";
      let rawU = line;
      if (line.includes("|")) {
        const parts = line.split("|");
        label = parts[0].trim() || label;
        rawU = parts.slice(1).join("|").trim();
      } else {
        const m = line.match(/^(.*?)\\s+((?:https?:\\/\\/|tg:\\/\\/)\\S+)$/i);
        if (m) {
          label = m[1].trim() || label;
          rawU = m[2].trim();
        }
      }
      const deep = toTgDeepLink(rawU);
      if (!deep) return;
      const a = document.createElement("a");
      a.className = "btn";
      a.textContent = label;
      applyBtnLink(a, deep);
      pWrap.appendChild(a);
      pCount++;
    });
    pCard.style.display = pCount ? "" : "none";

    const lines = String(d.how_it_works || "").split("\\n").map(s=>s.trim()).filter(Boolean);
    document.getElementById("howCard").style.display = lines.length ? "" : "none";
    document.getElementById("stHow").innerHTML = lines.map(l=>`<div class="step"></div>`).join("");
    Array.from(document.querySelectorAll("#stHow .step")).forEach((el,i)=>{ el.textContent = lines[i]; });
    const hasPromo = Boolean(d.tg_channel || d.ad_text);
    document.getElementById("promoBox").style.display = hasPromo ? "flex" : "none";
    document.getElementById("adTitle").textContent = d.ad_title || "Наш канал и новости";
    document.getElementById("adText").textContent = d.ad_text || "Подписывайтесь на наш канал, чтобы получать актуальные ссылки и новости.";
    const tgBtn = document.getElementById("tgBtn");
    if (d.tg_channel){ tgBtn.textContent = d.tg_channel_name || "Наш Telegram"; applyBtnLink(tgBtn, d.tg_channel); } else { tgBtn.style.display = "none"; }
    const adBtn = document.getElementById("adBtn");
    if (d.ad_url){ adBtn.textContent = d.ad_btn_text || "Подробнее"; applyBtnLink(adBtn, d.ad_url); } else { adBtn.style.display = "none"; }
    document.getElementById("stUpdated").textContent = new Date().toLocaleTimeString();
  }catch(e){}
}
refresh();
setInterval(refresh, 10000);
</script>
</body>
</html>"""


def load_ad_redirects():
    if os.path.exists(AD_REDIRECTS_FILE):
        try:
            with open(AD_REDIRECTS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and isinstance(data.get("items"), list):
                return data
        except Exception:
            pass
    return {"active_id": "", "items": []}


def save_ad_redirects(store):
    os.makedirs(os.path.dirname(AD_REDIRECTS_FILE), exist_ok=True)
    with open(AD_REDIRECTS_FILE, "w", encoding="utf-8") as f:
        json.dump(store, f, ensure_ascii=False, indent=2)
    return store


def ssh_exec_with_password(host, ssh_port, ssh_user, ssh_password, remote_cmd, timeout_sec=120):
    """Execute a bash command on a remote VPS via SSH using password auth (paramiko / sshpass / pty)."""
    host = str(host or "").strip()
    ssh_user = str(ssh_user or "root").strip()
    ssh_port = int(ssh_port or 22)
    if not host or not ssh_password:
        raise ValueError("Укажите IP/домен и пароль SSH")

    # 1. Try paramiko if installed
    try:
        import paramiko
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(hostname=host, port=ssh_port, username=ssh_user, password=ssh_password, timeout=12, look_for_keys=False, allow_agent=False)
        stdin, stdout, stderr = client.exec_command(remote_cmd, timeout=timeout_sec)
        out = stdout.read().decode("utf-8", "replace")
        err = stderr.read().decode("utf-8", "replace")
        rc = stdout.channel.recv_exit_status()
        client.close()
        return (out + "\n" + err).strip(), rc
    except ImportError:
        pass
    except Exception as exc:
        return str(exc), 1

    # 2. Try sshpass if installed
    if shutil.which("sshpass"):
        cmd = [
            "sshpass", "-p", ssh_password,
            "ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "ConnectTimeout=10", "-o", "PubkeyAuthentication=no",
            "-p", str(ssh_port), f"{ssh_user}@{host}", remote_cmd
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec, check=False)
        return (res.stdout + "\n" + res.stderr).strip(), res.returncode

    # 3. Pure-Python PTY fallback for OpenSSH client on Linux
    if os.name == "nt":
        raise ValueError("SSH-деплой доступен только на Linux-сервере")
    import pty
    import select as _select
    master_fd, slave_fd = pty.openpty()
    ssh_cmd = [
        "ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
        "-o", "ConnectTimeout=10", "-o", "PubkeyAuthentication=no",
        "-o", "PreferredAuthentications=password,keyboard-interactive",
        "-p", str(ssh_port), f"{ssh_user}@{host}", remote_cmd
    ]
    proc = subprocess.Popen(ssh_cmd, stdin=slave_fd, stdout=slave_fd, stderr=slave_fd, close_fds=True)
    os.close(slave_fd)
    out_chunks = []
    sent_pw = False
    deadline = time.time() + timeout_sec
    try:
        while time.time() < deadline:
            rlist, _, _ = _select.select([master_fd], [], [], 0.5)
            if master_fd in rlist:
                try:
                    data = os.read(master_fd, 4096)
                except OSError:
                    break
                if not data:
                    break
                txt = data.decode("utf-8", "replace")
                out_chunks.append(txt)
                low = txt.lower()
                if not sent_pw and ("password:" in low or "пароль:" in low):
                    os.write(master_fd, (ssh_password + "\n").encode("utf-8"))
                    sent_pw = True
            elif proc.poll() is not None:
                break
        rc = proc.wait(timeout=5) if proc.poll() is None else proc.returncode
    except subprocess.TimeoutExpired:
        proc.kill()
        rc = 124
    finally:
        try:
            os.close(master_fd)
        except OSError:
            pass
    combined = "".join(out_chunks)
    # Strip password prompt echo
    cleaned_lines = [ln for ln in combined.splitlines() if "password:" not in ln.lower() and "permanently added" not in ln.lower()]
    return "\n".join(cleaned_lines).strip(), rc


def activate_remote_ad_redirect(remote_addr, apply_to_profiles=True):
    remote_addr = str(remote_addr or "").strip()
    if ":" not in remote_addr:
        remote_addr = f"{remote_addr}:9067"
    rh, rp_str = remote_addr.rsplit(":", 1)
    rp = int(rp_str)
    if not rh or rp <= 0 or rp > 65535:
        raise ValueError("Укажите корректный адрес IP:PORT (например 185.10.20.30:9067)")

    save_json_dict(REMOTE_AD_MTPROXY_FILE, {"enabled": True, "remote_addr": remote_addr})
    store = load_xray_store()
    active = next((x for x in store.get("items", []) if x["id"] == store.get("active_id")), None)
    if active and find_xray_bin():
        write_xray_config(active["outbound"])
        ensure_xray_services()
        run("systemctl", "enable", "--now", "tproxy-xray.service")
        run("systemctl", "restart", "tproxy-xray.service")
    elif find_xray_bin():
        # Create direct freedom outbound if no Xray outbound is configured yet
        write_xray_config({"protocol": "freedom", "tag": "proxy-out"})
        ensure_xray_services()
        run("systemctl", "enable", "--now", "tproxy-xray.service")
        run("systemctl", "restart", "tproxy-xray.service")

    if apply_to_profiles:
        profiles = load_profiles_data()
        for p in profiles:
            p["backend"] = REMOTE_AD_BACKEND
        save_profiles_data(profiles)
    return remote_addr


def build_remote_mtproxy_install_cmd(tag="", profiles=None):
    profs = profiles if profiles is not None else load_profiles_data()
    raw_secs = []
    for p in profs:
        sec = str(p.get("secret", "")).strip().lower()
        if sec.startswith("dd") and len(sec) == 34:
            sec = sec[2:]
        if len(sec) == 32 and sec not in raw_secs:
            raw_secs.append(sec)
    sec_env = ",".join(raw_secs) if raw_secs else "YOUR_32_HEX_SECRET"
    tag_val = tag or get_promo_tag() or "YOUR_32_HEX_TAG_FROM_MTPROXYBOT"
    return (
        f"docker rm -f mtproxy-ad 2>/dev/null; "
        f"docker run -d --name mtproxy-ad --restart always -p 9067:443 "
        f"-e SECRET={sec_env} -e TAG={tag_val} telegrammessenger/proxy:latest"
    )


def diagnose_promo_setup():
    tag = get_promo_tag()
    local_ip, pub_ip = detect_local_and_public_ipv4()
    is_nat = bool(local_ip and pub_ip and local_ip != pub_ip and not local_ip.startswith("127."))
    ensure_mtproxy_launcher()

    # Test direct TCP reachability to Telegram Middle-Proxy (from /etc/mtproxy/proxy-multi.conf or standard DC2 middle proxy)
    test_targets = [("149.154.175.50", 8888), ("149.154.167.51", 8888), ("91.108.56.100", 8888)]
    multi_conf = "/etc/mtproxy/proxy-multi.conf"
    if os.path.exists(multi_conf):
        try:
            with open(multi_conf, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    m = re.search(r"proxy_for\s+\d+\s+(\d+\.\d+\.\d+\.\d+):(\d+)", line)
                    if m:
                        test_targets.insert(0, (m.group(1), int(m.group(2))))
                        break
        except Exception:
            pass

    direct_middle_ok = False
    tested_endpoint = ""
    for host, port in test_targets[:3]:
        try:
            sk = socket.create_connection((host, port), timeout=2.5)
            sk.close()
            direct_middle_ok = True
            tested_endpoint = f"{host}:{port}"
            break
        except Exception:
            tested_endpoint = f"{host}:{port}"

    _, mt_code = run("systemctl", "is-active", "mtproxy.service")
    profs = load_profiles_data()
    xray_routed = [p.get("name", "") for p in profs if str(p.get("backend", DIRECT_BACKEND)) not in (DIRECT_BACKEND, REMOTE_AD_BACKEND)]
    remote_ad_routed = [p.get("name", "") for p in profs if str(p.get("backend", "")) == REMOTE_AD_BACKEND]
    direct_routed = [p.get("name", "") for p in profs if str(p.get("backend", DIRECT_BACKEND)) == DIRECT_BACKEND]

    checks = []
    checks.append({
        "ok": bool(tag and len(tag) == 32),
        "title": "Прокси-тег @MTProxybot",
        "detail": f"Задан ({tag[:8]}…{tag[-6:]})" if tag else "Тег не задан! Вставьте 32-hex тег из @MTProxybot и нажмите «Сохранить тег»."
    })
    checks.append({
        "ok": True,
        "title": "CDN-адаптер (Yandex CDN / GET-мост)",
        "detail": "CDN НЕ блокирует рекламу — спонсорский канал передаётся на уровне MTProto между MTProxy и серверами Telegram."
    })
    checks.append({
        "ok": True,
        "title": "NAT-привязка сервера (--nat-info)",
        "detail": (
            f"Обнаружен облачный NAT ({local_ip} → {pub_ip}). Автоматически применён --nat-info для работы Middle-Proxy!"
            if is_nat else f"Прямой IP сервера: {pub_ip or local_ip or 'определён'} (NAT не мешает)."
        )
    })
    checks.append({
        "ok": direct_middle_ok,
        "title": "Прямой доступ этого сервера к Telegram Middle-Proxy",
        "detail": (
            f"Доступен напрямую ({tested_endpoint})! Официальный MTProxy (порт 9067) на этом сервере может показывать рекламу БЕЗ Xray."
            if direct_middle_ok else
            f"Прямой доступ к Telegram Middle-Proxy ({tested_endpoint}) с этого VPS заблокирован провайдером — используйте «Туннель рекламы через зарубежный VPS»."
        )
    })
    if xray_routed:
        checks.append({
            "ok": False,
            "title": "Локальное перенаправление Xray (порт 9068) отключает спонсорский канал!",
            "detail": (
                f"Профили [{', '.join(xray_routed)}] сейчас направлены в локальный mtproxy-xray (9068 через SOCKS5). "
                "Протокол Telegram Middle-Proxy требует знания точного внешнего TCP-порта при рукопожатии, поэтому через локальный SOCKS5 реклама технически отключается."
            )
        })
    else:
        checks.append({
            "ok": mt_code == 0 or bool(remote_ad_routed),
            "title": "Маршрут профилей для показа рекламы",
            "detail": (
                f"Профили работают через режим с поддержкой рекламы (Прямой 9067: {len(direct_routed)}, Удалённый MTProxy 9079: {len(remote_ad_routed)})."
            )
        })

    if xray_routed and direct_middle_ok:
        recommendation = "direct_available"
    elif not direct_middle_ok:
        recommendation = "use_remote_tunnel"
    else:
        recommendation = "ready"

    return {
        "ok": True,
        "tag": tag,
        "local_ip": local_ip,
        "public_ip": pub_ip,
        "is_nat": is_nat,
        "direct_middle_ok": direct_middle_ok,
        "mtproxy_active": mt_code == 0,
        "xray_routed_profiles": xray_routed,
        "remote_ad_profiles": remote_ad_routed,
        "direct_profiles": direct_routed,
        "recommendation": recommendation,
        "checks": checks
    }


def apply_site_preset(key):
    presets_dir = find_presets_dir()
    if key == "random":
        available = [k for k in PRESET_NAMES.keys() if os.path.isdir(os.path.join(presets_dir, k))]
        if not available:
            available = list(PRESET_NAMES.keys())
        key = random.choice(available)

    src = os.path.join(presets_dir, key)
    shared = os.path.join(presets_dir, "_shared")

    os.makedirs(PUBLIC_DIR, exist_ok=True)
    for item in os.listdir(PUBLIC_DIR):
        item_path = os.path.join(PUBLIC_DIR, item)
        if os.path.isdir(item_path):
            shutil.rmtree(item_path)
        else:
            os.remove(item_path)

    if os.path.isdir(shared):
        shutil.copytree(shared, PUBLIC_DIR, dirs_exist_ok=True)
    if os.path.isdir(src):
        shutil.copytree(src, PUBLIC_DIR, dirs_exist_ok=True)

    with open(os.path.join(PUBLIC_DIR, ".site_preset"), "w", encoding="utf-8") as f:
        f.write(key)

    run("chmod", "-R", "a+rX", PUBLIC_DIR)
    run("systemctl", "restart", "tproxy-server.service")
    return key


def find_xray_bin():
    for candidate in (shutil.which("xray"), "/usr/local/bin/xray", "/usr/bin/xray"):
        if candidate and os.path.isfile(candidate):
            return candidate
    return None


def load_xray_store():
    if os.path.exists(XRAY_OUTBOUNDS_FILE):
        try:
            with open(XRAY_OUTBOUNDS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and isinstance(data.get("items"), list):
                return data
        except Exception:
            pass
    return {"active_id": "", "items": []}


def save_xray_store(store):
    os.makedirs(os.path.dirname(XRAY_OUTBOUNDS_FILE), exist_ok=True)
    with open(XRAY_OUTBOUNDS_FILE, "w", encoding="utf-8") as f:
        json.dump(store, f, ensure_ascii=False, indent=2)
    return store


def extract_outbound_address(ob):
    try:
        s = ob.get("settings") or {}
        if "address" in s and "port" in s:
            return f"{s['address']}:{s['port']}"
        for key in ("vnext", "servers"):
            arr = s.get(key)
            if isinstance(arr, list) and arr:
                item = arr[0]
                if "address" in item and "port" in item:
                    return f"{item['address']}:{item['port']}"
    except Exception:
        pass
    return "—"


def parse_xray_uri(uri_str):
    u = uri_str.strip()
    low = u.lower()
    if low.startswith("vmess://"):
        b64 = u[8:].strip()
        b64 += "=" * (-len(b64) % 4)
        data = json.loads(base64.b64decode(b64).decode("utf-8"))
        net = data.get("net", "tcp")
        sec = data.get("tls", "") or "none"
        stream = {"network": net, "security": sec}
        if sec == "tls":
            stream["tlsSettings"] = {"serverName": data.get("sni") or data.get("host") or data.get("add", "")}
        if net == "ws":
            stream["wsSettings"] = {"path": data.get("path", "/"), "headers": {"Host": data.get("host", "")}}
        elif net == "grpc":
            stream["grpcSettings"] = {"serviceName": data.get("path", "")}
        ob = {
            "protocol": "vmess",
            "tag": data.get("ps") or f"VMess-{data.get('add', '')}",
            "settings": {"vnext": [{"address": data["add"], "port": int(data["port"]), "users": [{"id": data["id"], "alterId": int(data.get("aid", 0)), "security": data.get("scy", "auto")}]}]},
            "streamSettings": stream
        }
        return ob

    parsed = urlparse(u)
    scheme = parsed.scheme.lower()
    qs = {k: v[0] for k, v in parse_qs(parsed.query, keep_blank_values=True).items()}
    frag = unquote(parsed.fragment or "").strip()
    host = parsed.hostname or ""
    port = parsed.port or 443
    user = unquote(parsed.username or "")

    if scheme in ("hysteria2", "hy2"):
        alpn_raw = qs.get("alpn", "h3,h2,http/1.1")
        alpn = [x.strip() for x in alpn_raw.split(",") if x.strip()]
        stream = {
            "network": "hysteria",
            "security": "tls",
            "hysteriaSettings": {"version": 2, "auth": user, "udpIdleTimeout": 60},
            "tlsSettings": {
                "serverName": qs.get("sni") or host,
                "alpn": alpn or ["h3"],
                "fingerprint": qs.get("fp", "chrome")
            }
        }
        if qs.get("insecure") in ("1", "true"):
            stream["tlsSettings"]["allowInsecure"] = True
        if qs.get("obfs") == "salamander" and qs.get("obfs-password"):
            stream["finalmask"] = {"udp": [{"type": "salamander", "settings": {"password": qs["obfs-password"]}}]}
        return {
            "protocol": "hysteria",
            "tag": frag or f"Hysteria2-{host}",
            "settings": {"address": host, "port": int(port), "version": 2},
            "streamSettings": stream
        }

    if scheme in ("vless", "trojan"):
        net = qs.get("type", "tcp")
        sec = qs.get("security", "tls" if scheme == "trojan" else "none")
        stream = {"network": net, "security": sec}
        if sec == "tls":
            tls_s = {"serverName": qs.get("sni") or host}
            if qs.get("fp"):
                tls_s["fingerprint"] = qs["fp"]
            if qs.get("alpn"):
                tls_s["alpn"] = [x.strip() for x in qs["alpn"].split(",") if x.strip()]
            if qs.get("allowInsecure") in ("1", "true"):
                tls_s["allowInsecure"] = True
            stream["tlsSettings"] = tls_s
        elif sec == "reality":
            stream["realitySettings"] = {
                "serverName": qs.get("sni") or host,
                "fingerprint": qs.get("fp", "chrome"),
                "publicKey": qs.get("pbk", ""),
                "shortId": qs.get("sid", ""),
                "spiderX": qs.get("spx", "/")
            }
        if net == "ws":
            ws_s = {"path": qs.get("path", "/")}
            if qs.get("host"):
                ws_s["headers"] = {"Host": qs["host"]}
            stream["wsSettings"] = ws_s
        elif net == "grpc":
            stream["grpcSettings"] = {"serviceName": qs.get("serviceName", "")}
        elif net == "xhttp":
            stream["xhttpSettings"] = {"path": qs.get("path", "/"), "mode": qs.get("mode", "auto")}

        if scheme == "vless":
            u_obj = {"id": user, "encryption": qs.get("encryption", "none")}
            if qs.get("flow"):
                u_obj["flow"] = qs["flow"]
            return {
                "protocol": "vless",
                "tag": frag or f"VLESS-{host}",
                "settings": {"vnext": [{"address": host, "port": int(port), "users": [u_obj]}]},
                "streamSettings": stream
            }
        else:
            return {
                "protocol": "trojan",
                "tag": frag or f"Trojan-{host}",
                "settings": {"servers": [{"address": host, "port": int(port), "password": user}]},
                "streamSettings": stream
            }

    if scheme in ("socks", "socks5"):
        srv = {"address": host, "port": int(port)}
        if user:
            srv["users"] = [{"user": user, "pass": unquote(parsed.password or "")}]
        return {"protocol": "socks", "tag": frag or f"SOCKS5-{host}", "settings": {"servers": [srv]}}

    raise ValueError("Неподдерживаемая ссылка. Используйте hysteria2://, vless://, trojan://, vmess://, socks:// или JSON.")


def test_xray_outbound(outbound_obj, use_existing_port=False):
    xray_bin = find_xray_bin()
    if not xray_bin:
        raise ValueError("Xray-core не установлен")

    proc = None
    tmp_cfg = None
    socks_port = XRAY_SOCKS_PORT
    try:
        if not use_existing_port:
            s = socket.socket()
            s.bind(("127.0.0.1", 0))
            socks_port = s.getsockname()[1]
            s.close()
            ob = dict(outbound_obj)
            ob["tag"] = "proxy-out"
            cfg = {
                "log": {"loglevel": "error"},
                "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1", "port": socks_port, "protocol": "socks", "settings": {"auth": "noauth", "udp": True}}],
                "outbounds": [ob],
                "routing": {"rules": [{"type": "field", "inboundTag": ["socks-in"], "outboundTag": "proxy-out"}]}
            }
            fd, tmp_cfg = tempfile.mkstemp(prefix="xray_test_", suffix=".json")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(cfg, f)
            proc = subprocess.Popen([xray_bin, "run", "-c", tmp_cfg], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(0.8)

        t0 = time.time()
        tg_out, tg_code = run("curl", "-sI", "--max-time", "7", "--socks5-hostname", f"127.0.0.1:{socks_port}", "https://core.telegram.org", timeout_sec=9)
        latency_ms = int((time.time() - t0) * 1000)
        tg_ok = (tg_code == 0 and ("200" in tg_out or "HTTP/" in tg_out))

        ip_info = {}
        ip_out, ip_code = run("curl", "-s", "--max-time", "5", "--socks5-hostname", f"127.0.0.1:{socks_port}", "https://ipinfo.io/json", timeout_sec=7)
        if ip_code == 0 and ip_out.startswith("{"):
            try:
                ip_info = json.loads(ip_out)
            except Exception:
                pass

        return {
            "ok": tg_ok or bool(ip_info.get("ip")),
            "tg_ok": tg_ok,
            "latency_ms": latency_ms,
            "ip": ip_info.get("ip", ""),
            "country": ip_info.get("country", ""),
            "city": ip_info.get("city", "")
        }
    finally:
        if proc:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except Exception:
                proc.kill()
        if tmp_cfg and os.path.exists(tmp_cfg):
            try:
                os.remove(tmp_cfg)
            except Exception:
                pass


def normalize_xray_outbound(raw_data):
    if isinstance(raw_data, str):
        s = raw_data.strip()
        if "://" in s and not s.startswith("{"):
            raw_data = parse_xray_uri(s)
        else:
            raw_data = json.loads(s)
    if not isinstance(raw_data, dict):
        raise ValueError("Конфиг Xray должен быть JSON-объектом")
    if "outbounds" in raw_data and isinstance(raw_data["outbounds"], list) and raw_data["outbounds"]:
        ob = None
        for item in raw_data["outbounds"]:
            if isinstance(item, dict) and item.get("protocol") not in ("freedom", "blackhole"):
                ob = dict(item)
                break
        if ob is None:
            ob = dict(raw_data["outbounds"][0])
    else:
        ob = dict(raw_data)

    proto = str(ob.get("protocol", "")).strip()
    if not proto:
        raise ValueError("В JSON отсутствует поле 'protocol' (например: hysteria, vless, vmess, trojan, socks)")
    label = str(ob.get("tag", "")).strip() or proto
    ob["tag"] = "proxy-out"
    return ob, proto, label


def load_json_dict(path):
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict):
                return d
        except Exception:
            pass
    return {}


def save_json_dict(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    return data


def get_tproxy_listen_port():
    try:
        if os.path.exists(TPROXY_CONFIG):
            with open(TPROXY_CONFIG, encoding="utf-8") as f:
                listen = str(json.load(f).get("listen", "127.0.0.1:8082"))
            if ":" in listen:
                return int(listen.rsplit(":", 1)[1])
    except Exception:
        pass
    return 8082


def _iter_tproxy_nginx_confs():
    seen = set()
    for d in ("/etc/nginx/sites-enabled", "/etc/nginx/conf.d", "/etc/nginx/sites-available"):
        if not os.path.isdir(d):
            continue
        for fn in os.listdir(d):
            if "tproxy-" not in fn or not fn.endswith(".conf"):
                continue
            real_fp = os.path.realpath(os.path.join(d, fn))
            if os.path.isfile(real_fp) and real_fp not in seen:
                seen.add(real_fp)
                yield real_fp


def is_nginx_cdn_enabled():
    for fp in _iter_tproxy_nginx_confs():
        try:
            txt = open(fp, "r", encoding="utf-8", errors="ignore").read()
            if f"127.0.0.1:{CDN_BRIDGE_PORT}" in txt:
                return True
        except Exception:
            pass
    return False


def switch_nginx_cdn_bridge(enable=True):
    tp_port = get_tproxy_listen_port()
    target_port = CDN_BRIDGE_PORT if enable else tp_port
    changed = 0
    for fp in _iter_tproxy_nginx_confs():
        try:
            txt = open(fp, "r", encoding="utf-8").read()
            if enable:
                new_txt = re.sub(
                    rf"proxy_pass\s+http://127\.0\.0\.1:({tp_port}|8080|8082|8083)\b",
                    f"proxy_pass http://127.0.0.1:{CDN_BRIDGE_PORT}",
                    txt
                )
            else:
                new_txt = re.sub(
                    rf"proxy_pass\s+http://127\.0\.0\.1:{CDN_BRIDGE_PORT}\b",
                    f"proxy_pass http://127.0.0.1:{tp_port}",
                    txt
                )
            if new_txt != txt:
                with open(fp, "w", encoding="utf-8") as f:
                    f.write(new_txt)
                changed += 1
        except Exception:
            pass

    snippet_path = "/etc/nginx/tproxy-custom-paths.conf"
    if os.path.isfile(snippet_path):
        try:
            stxt = open(snippet_path, "r", encoding="utf-8").read()
            snew = re.sub(
                r"proxy_pass\s+http://127\.0\.0\.1:(8080|8082|8083|8089|\d+)\b",
                f"proxy_pass http://127.0.0.1:{target_port}",
                stxt
            )
            if snew != stxt:
                open(snippet_path, "w", encoding="utf-8").write(snew)
        except Exception:
            pass

    _, code = run("nginx", "-t")
    if code == 0:
        run("systemctl", "reload", "nginx")
    return changed


def install_or_update_cdn_bridge(enable_nginx=True):
    os.makedirs(CDN_BRIDGE_DIR, exist_ok=True)
    os.makedirs(CDN_BRIDGE_DATA_DIR, exist_ok=True)
    dst = os.path.join(CDN_BRIDGE_DIR, "cdn_bridge.py")
    local_candidates = [
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "cdn_bridge.py"),
        "/opt/tproxy-admin/cdn_bridge.py",
        dst
    ]
    copied = False
    for cand in local_candidates:
        if os.path.isfile(cand) and os.path.abspath(cand) != os.path.abspath(dst):
            shutil.copyfile(cand, dst)
            copied = True
            break
    if not copied and not os.path.isfile(dst):
        _, dl_code = run(
            "curl", "-fsSL", "--max-time", "20",
            "https://raw.githubusercontent.com/VSd223/tproxy-cdn-bridge/main/cdn_bridge.py",
            "-o", dst, timeout_sec=25
        )
        if dl_code != 0:
            raise ValueError("Не удалось найти или скачать cdn_bridge.py")
    os.chmod(dst, 0o755)

    tp_port = get_tproxy_listen_port()
    svc = f"""[Unit]
Description=TProxy CDN GET-Only Bridge Adapter & Traffic Monitor
After=network-online.target tproxy-server.service
Wants=tproxy-server.service

[Service]
Type=simple
Environment=BRIDGE_LISTEN_HOST=127.0.0.1
Environment=BRIDGE_LISTEN_PORT={CDN_BRIDGE_PORT}
Environment=BRIDGE_ADMIN_HOST=127.0.0.1
Environment=BRIDGE_ADMIN_PORT={CDN_BRIDGE_ADMIN_PORT}
Environment=BRIDGE_DATA_DIR={CDN_BRIDGE_DATA_DIR}
Environment=TPROXY_UPSTREAM_HOST=127.0.0.1
Environment=TPROXY_UPSTREAM_PORT={tp_port}
ExecStart=/usr/bin/python3 {dst}
Restart=always
RestartSec=2
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
"""
    with open("/etc/systemd/system/tproxy-cdn-bridge.service", "w", encoding="utf-8") as f:
        f.write(svc)
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", "tproxy-cdn-bridge.service")
    run("systemctl", "restart", "tproxy-cdn-bridge.service")
    if enable_nginx:
        switch_nginx_cdn_bridge(True)


def query_cdn_bridge(endpoint="/stats", method="GET", payload=None):
    url = f"{CDN_BRIDGE_ADMIN_URL.rstrip('/')}/{endpoint.lstrip('/')}"
    body = None
    headers = {}
    if payload is not None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json; charset=utf-8"
    req = Request(url, data=body, headers=headers, method=method)
    try:
        with urlopen(req, timeout=5.0) as resp:
            raw = resp.read(32 * 1024 * 1024).decode("utf-8", "replace")
            return True, json.loads(raw)
    except Exception as exc:
        return False, {"ok": False, "error": str(exc)}


DEVICE_PERIODS = ("1h", "6h", "24h", "7d", "30d")


def get_cdn_full_status(period="24h"):
    period = str(period or "24h").strip().lower()
    if period not in DEVICE_PERIODS:
        period = "24h"
    installed = os.path.isfile(os.path.join(CDN_BRIDGE_DIR, "cdn_bridge.py")) or os.path.isfile("/etc/systemd/system/tproxy-cdn-bridge.service")
    svc_out, svc_code = run("systemctl", "is-active", "tproxy-cdn-bridge.service") if os.name != "nt" else ("inactive", 1)
    nginx_on = is_nginx_cdn_enabled() if os.name != "nt" else False
    api_ok, stats = query_cdn_bridge("/stats?period=" + quote(period, safe=""))
    if api_ok:
        installed = True
        svc_code = 0
        svc_out = "active"
    base = {
        "installed": installed,
        "service_active": svc_code == 0,
        "service_state": svc_out or "inactive",
        "nginx_enabled": nginx_on,
        "api_available": api_ok,
        "bridge_port": CDN_BRIDGE_PORT,
        "admin_port": CDN_BRIDGE_ADMIN_PORT,
        "online_devices": 0,
        "online_ips": 0,
        "online_cdn": 0,
        "online_direct": 0,
        "total_cdn_seen": 0,
        "total_direct_seen": 0,
        "total_devices_seen": 0,
        "total_bytes_down": 0,
        "total_bytes_up": 0,
        "total_bytes": 0,
        "today_bytes_down": 0,
        "today_bytes_up": 0,
        "today_bytes": 0,
        "next_daily_reset_sec": 0,
        "camouflage_hits": 0,
        "profile_traffic": {},
        "profile_quotas": load_json_dict(PROFILE_QUOTAS_FILE),
        "settings": {
            "max_chunk": 3800,
            "real_ip_header": "auto",
            "session_ttl_sec": 45,
            "default_quota_bytes": 0,
            "default_quota_period": "daily",
            "cdn_domains": [],
            "banned_ips": [],
            "banned_keys": []
        },
        "clients": []
    }
    if api_ok and isinstance(stats, dict):
        base.update(stats)
    return base


def sync_nginx_profile_paths(paths_map):
    # Add/update Nginx location rewrites for per-profile custom paths if Nginx config exists
    conf_dir = "/etc/nginx/sites-enabled"
    if not os.path.isdir(conf_dir):
        return
    global_bp = get_base_path()
    target_prefix = f"/{global_bp}" if global_bp else ""
    active_port = CDN_BRIDGE_PORT if is_nginx_cdn_enabled() else get_tproxy_listen_port()
    snippet_path = "/etc/nginx/tproxy-custom-paths.conf"
    lines = ["# Auto-generated per-profile paths"]
    for prof_name, raw_p in paths_map.items():
        cp = str(raw_p or "").strip().strip("/")
        if not cp or cp == global_bp or any(c in cp for c in (" ", ";", "{", "}", "\\", "$")):
            continue
        lines.append(f"location ^~ /{cp}/ {{ rewrite ^/{cp}/(.*)$ {target_prefix}/$1 break; proxy_pass http://127.0.0.1:{active_port}; proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection \"upgrade\"; proxy_set_header Host $host; proxy_set_header X-Real-IP $remote_addr; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; }}")
    try:
        with open(snippet_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        for fp in _iter_tproxy_nginx_confs():
            txt = open(fp, "r", encoding="utf-8").read()
            if "tproxy-custom-paths.conf" not in txt and "server_name" in txt:
                txt = txt.replace("location ", "include /etc/nginx/tproxy-custom-paths.conf;\n    location ", 1)
                open(fp, "w", encoding="utf-8").write(txt)
        _, code = run("nginx", "-t")
        if code == 0:
            run("systemctl", "reload", "nginx")
    except Exception:
        pass


def write_xray_config(outbound_obj):
    os.makedirs(XRAY_DIR, exist_ok=True)
    store = load_xray_store()
    items = store.get("items", [])

    inbounds = [
        {"tag": "socks-in", "listen": "127.0.0.1", "port": XRAY_SOCKS_PORT, "protocol": "socks", "settings": {"auth": "noauth", "udp": True}},
        {"tag": "http-in", "listen": "127.0.0.1", "port": XRAY_HTTP_PORT, "protocol": "http"},
        {"tag": "tproxy-in", "listen": "127.0.0.1", "port": XRAY_TPROXY_PORT, "protocol": "dokodemo-door", "settings": {"network": "tcp,udp", "followRedirect": True}, "sniffing": {"enabled": False}, "streamSettings": {"sockopt": {"tproxy": "redirect"}}}
    ]

    inbound_tags_main = ["socks-in", "http-in", "tproxy-in"]
    remote_ad = load_remote_ad_tunnel()
    if remote_ad.get("enabled") and ":" in remote_ad.get("remote_addr", ""):
        rh, rp = remote_ad["remote_addr"].rsplit(":", 1)
        try:
            inbounds.append({
                "tag": "remote-mtproxy-in",
                "listen": "127.0.0.1",
                "port": REMOTE_AD_TUNNEL_PORT,
                "protocol": "dokodemo-door",
                "settings": {"address": rh.strip("[] "), "port": int(rp), "network": "tcp"}
            })
            inbound_tags_main.append("remote-mtproxy-in")
        except ValueError:
            pass

    ob = dict(outbound_obj)
    ob["tag"] = "proxy-out"
    outbounds = [ob, {"protocol": "freedom", "tag": "direct"}]
    rules = [{"type": "field", "inboundTag": inbound_tags_main, "outboundTag": "proxy-out"}]

    for idx, it in enumerate(items):
        it_id = it.get("id", "")
        if not it_id:
            continue
        s_tag = f"socks-{it_id}"
        o_tag = f"out-{it_id}"
        inbounds.append({"tag": s_tag, "listen": "127.0.0.1", "port": XRAY_MULTI_SOCKS_BASE + idx, "protocol": "socks", "settings": {"auth": "noauth", "udp": True}})
        o_copy = dict(it.get("outbound", {}))
        o_copy["tag"] = o_tag
        outbounds.append(o_copy)
        rules.append({"type": "field", "inboundTag": [s_tag], "outboundTag": o_tag})

    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": rules}
    }
    with open(XRAY_CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.chmod(XRAY_CONFIG_FILE, 0o644)


def ensure_xray_services():
    xray_bin = find_xray_bin() or "/usr/local/bin/xray"
    xray_svc = f"""[Unit]
Description=Xray Outbound Proxy for TProxy
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={xray_bin} run -c {XRAY_CONFIG_FILE}
Restart=on-failure
RestartSec=3
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
"""
    with open("/etc/systemd/system/tproxy-xray.service", "w", encoding="utf-8") as f:
        f.write(xray_svc)

    # Dedicated mtproxy-xray launcher (port 9068) using alexbers/mtprotoproxy over Xray SOCKS5
    if not os.path.isfile("/opt/mtprotoproxy/mtprotoproxy.py"):
        os.makedirs("/opt/mtprotoproxy", exist_ok=True)
        _, dl_code = run("curl", "-fsSL", "--max-time", "15", "https://raw.githubusercontent.com/alexbers/mtprotoproxy/master/mtprotoproxy.py", "-o", "/opt/mtprotoproxy/mtprotoproxy.py", timeout_sec=20)
        if dl_code != 0:
            run("curl", "-fsSL", "--max-time", "20", "--proxy", f"socks5h://127.0.0.1:{XRAY_SOCKS_PORT}", "https://raw.githubusercontent.com/alexbers/mtprotoproxy/master/mtprotoproxy.py", "-o", "/opt/mtprotoproxy/mtprotoproxy.py", timeout_sec=25)
    _, cry_code = run("python3", "-c", "import cryptography, socks")
    if cry_code != 0:
        run("apt-get", "install", "-y", "-qq", "python3-cryptography", "python3-socks", timeout_sec=60)

    launcher = f"""#!/usr/bin/env python3
import json, os, re, signal, subprocess, sys

ad_tag = ""
if os.path.exists("/etc/mtproxy/mtproxy.env"):
    try:
        for line in open("/etc/mtproxy/mtproxy.env", encoding="utf-8"):
            if line.startswith("MTPROXY_TAG="):
                cand = line.strip().split("=", 1)[1].strip("\\"'").lower()
                if len(cand) == 32 and re.match(r"^[0-9a-f]{{32}}$", cand):
                    ad_tag = cand
    except Exception:
        pass

users = {{}}
backend_ports = set()
if os.path.exists("/etc/tproxy-server/profiles.json"):
    with open("/etc/tproxy-server/profiles.json", "r", encoding="utf-8") as f:
        for idx, p in enumerate(json.load(f).get("profiles", [])):
            sec = str(p.get("secret", "")).strip().lower()
            if sec.startswith("dd") and len(sec) == 34:
                sec = sec[2:]
            if len(sec) == 32:
                uname = str(p.get("name", f"u{{idx}}")) or f"u{{idx}}"
                users[uname] = sec
            b = str(p.get("backend", ""))
            if b.startswith("127.0.0.1:"):
                try:
                    bp = int(b.split(":", 1)[1])
                    if {XRAY_MTPROXY_BASE_PORT} <= bp < {REMOTE_AD_TUNNEL_PORT}:
                        backend_ports.add(bp)
                except ValueError:
                    pass

if not users:
    users["default"] = "00000000000000000000000000000000"
if not backend_ports:
    backend_ports.add({XRAY_MTPROXY_BASE_PORT})

store_items = []
if os.path.exists("{XRAY_OUTBOUNDS_FILE}"):
    try:
        store_items = json.load(open("{XRAY_OUTBOUNDS_FILE}", encoding="utf-8")).get("items", [])
    except Exception:
        pass
routing_map = {{}}
if os.path.exists("{XRAY_ROUTING_FILE}"):
    try:
        routing_map = json.load(open("{XRAY_ROUTING_FILE}", encoding="utf-8"))
    except Exception:
        pass

# Map backend port -> socks port
port_to_socks = {{{XRAY_MTPROXY_BASE_PORT}: {XRAY_SOCKS_PORT}}}
if os.path.exists("/etc/tproxy-server/profiles.json"):
    for p in json.load(open("/etc/tproxy-server/profiles.json", encoding="utf-8")).get("profiles", []):
        b = str(p.get("backend", ""))
        if b.startswith("127.0.0.1:"):
            try:
                bp = int(b.split(":", 1)[1])
                ob_id = routing_map.get(p.get("name", ""), "")
                for idx, it in enumerate(store_items):
                    if it.get("id") == ob_id:
                        port_to_socks[bp] = {XRAY_MULTI_SOCKS_BASE} + idx
                        break
            except ValueError:
                pass

os.makedirs("/etc/xray-tproxy", exist_ok=True)
procs = []
for bp in sorted(backend_ports):
    sp = port_to_socks.get(bp, {XRAY_SOCKS_PORT})
    cfg_path = f"/etc/xray-tproxy/mtprotoproxy_{{bp}}.py"
    with open(cfg_path, "w", encoding="utf-8") as f:
        f.write(f"PORT = {{bp}}\\n")
        f.write("LISTEN_ADDR_IPV4 = '127.0.0.1'\\n")
        f.write("LISTEN_ADDR_IPV6 = ''\\n")
        f.write("PREFER_IPV6 = False\\n")
        f.write("FAST_MODE = True\\n")
        f.write("MASK = False\\n")
        f.write("SOCKS5_HOST = '127.0.0.1'\\n")
        f.write(f"SOCKS5_PORT = {{sp}}\\n")
        if ad_tag:
            f.write(f"AD_TAG = '{{ad_tag}}'\\n")
        f.write("MODES = {{'classic': True, 'secure': True, 'tls': False}}\\n")
        f.write("USERS = " + json.dumps(users) + "\\n")
    procs.append(subprocess.Popen(["/usr/bin/python3", "/opt/mtprotoproxy/mtprotoproxy.py", cfg_path]))

def handle_sig(_s, _f):
    for pr in procs:
        pr.terminate()
    sys.exit(0)

signal.signal(signal.SIGTERM, handle_sig)
signal.signal(signal.SIGINT, handle_sig)
for pr in procs:
    pr.wait()
"""
    with open("/usr/local/sbin/mtproxy-xray-launcher", "w", encoding="utf-8") as f:
        f.write(launcher)
    os.chmod("/usr/local/sbin/mtproxy-xray-launcher", 0o755)

    route_script = """#!/bin/bash
# Clean up any legacy iptables rules from earlier versions
iptables -t mangle -D OUTPUT -j TPROXY_XRAY 2>/dev/null || true
iptables -t mangle -F TPROXY_XRAY 2>/dev/null || true
iptables -t mangle -X TPROXY_XRAY 2>/dev/null || true
iptables -t mangle -D PREROUTING -j TPROXY_XRAY_IN 2>/dev/null || true
iptables -t mangle -F TPROXY_XRAY_IN 2>/dev/null || true
iptables -t mangle -X TPROXY_XRAY_IN 2>/dev/null || true
iptables -t nat -D OUTPUT -j TPROXY_XRAY_NAT 2>/dev/null || true
iptables -t nat -F TPROXY_XRAY_NAT 2>/dev/null || true
iptables -t nat -X TPROXY_XRAY_NAT 2>/dev/null || true
exit 0
"""
    with open("/usr/local/sbin/tproxy-xray-route", "w", encoding="utf-8") as f:
        f.write(route_script)
    os.chmod("/usr/local/sbin/tproxy-xray-route", 0o755)

    mt_xray_svc = """[Unit]
Description=MTProxy Backend Routed via Xray
After=network-online.target tproxy-xray.service
Wants=tproxy-xray.service

[Service]
Type=simple
ExecStartPre=/usr/local/sbin/tproxy-xray-route
ExecStart=/usr/local/sbin/mtproxy-xray-launcher
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
"""
    with open("/etc/systemd/system/mtproxy-xray.service", "w", encoding="utf-8") as f:
        f.write(mt_xray_svc)
    run("systemctl", "daemon-reload")


class Handler(BaseHTTPRequestHandler):
    server_version = "tproxy-admin/4.1"

    def log_message(self, *_args):
        return

    def send_json(self, status, value, extra_headers=None):
        payload = json.dumps(value, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        if extra_headers:
            for name, val in extra_headers.items():
                self.send_header(name, val)
        self.end_headers()
        self.wfile.write(payload)

    def get_raw_body(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > MAX_BODY:
            raise ValueError("Недопустимый размер запроса")
        return self.rfile.read(length)

    def body_json(self):
        return json.loads(self.get_raw_body().decode("utf-8"))

    def session(self):
        token = str(self.headers.get("X-Admin-Token", "") or "").strip()
        if token and session_token_valid(token):
            return token
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        item = cookie.get("tproxy_admin")
        if item and session_token_valid(item.value):
            return item.value
        legacy = item.value if item else ""
        created = SESSIONS.get(legacy)
        if created and time.time() - created <= 7 * 24 * 3600:
            return legacy
        SESSIONS.pop(legacy, None)
        return None

    def authorized(self):
        return self.session() is not None

    def get_hostname(self):
        return PUBLIC_HOSTNAME or self.headers.get("Host", "").split(":")[0]

    def do_GET(self):
        url = urlparse(self.path)
        path = url.path.rstrip("/")
        if not path:
            path = "/"

        if path in ("/", "/index.html"):
            try:
                with open(SITE_HTML, "rb") as stream:
                    payload = stream.read()
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(payload)
                return
            except OSError:
                self.send_error(HTTPStatus.NOT_FOUND, "admin.html not found")
                return

        if path == "/status":
            payload = render_public_status_html().encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(payload)
            return

        if path == "/api/public_status":
            self.send_json(200, build_public_status_payload())
            return

        if not self.authorized():
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Необходима авторизация", "auth": False})
            return

        if path == "/api/status_settings":
            self.send_json(200, {"ok": True, "settings": load_public_status_settings()})
            return

        if path == "/api/health":
            relay, r_code = run("systemctl", "is-active", "tproxy-server.service")
            admin, a_code = run("systemctl", "is-active", "tproxy-admin.service")
            mtproxy, m_code = run("systemctl", "is-active", "mtproxy.service")
            warp, _ = run("warp-cli", "status")
            cdn_ok, cdn_stats = query_cdn_bridge("/stats")
            with TELEM_LOCK:
                last_pt = TELEM_FAST[-1] if TELEM_FAST else {}
            ram_tot_gb = round(_TELEM_STATE["ram_total_bytes"] / (1024 ** 3), 2) if _TELEM_STATE["ram_total_bytes"] else 0
            ram_used_gb = round(_TELEM_STATE["ram_used_bytes"] / (1024 ** 3), 2) if _TELEM_STATE["ram_used_bytes"] else 0
            self.send_json(200, {
                "ok": (r_code == 0 and a_code == 0 and m_code == 0),
                "relay": relay or "unknown",
                "admin": admin or "unknown",
                "mtproxy": mtproxy or "unknown",
                "warp": is_warp_connected(warp),
                "cpu_pct": float(last_pt.get("cpu", 0.0)),
                "ram_pct": float(last_pt.get("ram", 0.0)),
                "ram_used_gb": ram_used_gb,
                "ram_total_gb": ram_tot_gb,
                "cores": os.cpu_count() or 1,
                "load_1m": float(last_pt.get("l1", 0.0)),
                "cdn_active": cdn_ok,
                "cdn_nginx": is_nginx_cdn_enabled() if os.name != "nt" else False,
                "cdn_online_devices": int(cdn_stats.get("online_devices", 0)) if cdn_ok else 0,
                "cdn_online_ips": int(cdn_stats.get("online_ips", 0)) if cdn_ok else 0,
                "cdn_online_cdn": int(cdn_stats.get("online_cdn", 0)) if cdn_ok else 0,
                "cdn_online_direct": int(cdn_stats.get("online_direct", 0)) if cdn_ok else 0,
                "cdn_bytes_down": int(cdn_stats.get("total_bytes_down", 0)) if cdn_ok else 0,
                "cdn_bytes_up": int(cdn_stats.get("total_bytes_up", 0)) if cdn_ok else 0,
                "cdn_today_bytes": int(cdn_stats.get("today_bytes", 0)) if cdn_ok else 0,
                "hostname": self.get_hostname(),
                "base_path": get_base_path(),
                "admin_path": ADMIN_PATH,
                "time": int(time.time())
            })
        elif path == "/api/cdn":
            query = parse_qs(url.query)
            period = (query.get("period") or ["24h"])[0]
            self.send_json(200, get_cdn_full_status(period))
        elif path == "/api/telemetry":
            query = parse_qs(url.query)
            rng = query.get("range", ["15m"])[0]
            self.send_json(200, get_telemetry_payload(rng))
        elif path == "/api/metrics":
            self.send_json(200, read_metrics())
        elif path == "/api/logs":
            query = parse_qs(url.query)
            errors_only = query.get("errors", ["0"])[0] == "1"
            source = query.get("source", ["all"])[0]
            try:
                lines_count = max(50, min(1000, int(query.get("lines", ["200"])[0])))
            except ValueError:
                lines_count = 200
            self.send_json(200, read_logs(lines=lines_count, errors_only=errors_only, source=source))
        elif path == "/api/protocols":
            self.send_json(200, {"protocols": list(PROTOCOLS)})
        elif path == "/api/promo":
            tag = get_promo_tag()
            profs = load_profiles_data()
            remote_ad = load_remote_ad_tunnel()
            redirects = load_ad_redirects()
            self.send_json(200, {
                "tag": tag,
                "remote_tunnel": remote_ad,
                "redirects": redirects,
                "install_cmd": build_remote_mtproxy_install_cmd(tag=tag, profiles=profs)
            })
        elif path == "/api/basepath":
            self.send_json(200, {"base_path": get_base_path(), "hostname": self.get_hostname()})
        elif path == "/api/site":
            upstream = get_public_upstream()
            cur_preset = "upstream" if upstream else "custom"
            if not upstream:
                marker = os.path.join(PUBLIC_DIR, ".site_preset")
                if os.path.exists(marker):
                    try:
                        cur_preset = open(marker, "r", encoding="utf-8").read().strip()
                    except Exception:
                        pass
            self.send_json(200, {
                "current": cur_preset,
                "current_name": f"Внешний сайт ({upstream})" if upstream else PRESET_NAMES.get(cur_preset, "Пользовательский (Custom)"),
                "upstream": upstream,
                "presets": [{"key": k, "name": v} for k, v in PRESET_NAMES.items()]
            })
        elif path == "/api/profiles":
            active_profiles = load_profiles_data()
            disabled_profiles = load_disabled_profiles()
            profiles = [dict(p, _enabled=True) for p in active_profiles] + [dict(p, _enabled=False) for p in disabled_profiles]
            host = self.get_hostname()
            bp = get_base_path()
            paths_map = load_json_dict(PROFILE_PATHS_FILE)
            quotas_map = load_json_dict(PROFILE_QUOTAS_FILE)
            hosts_map = load_json_dict(PROFILE_HOSTS_FILE)
            metrics_data = read_metrics()
            prof_sessions = metrics_data.get("profile_sessions", {})
            total_live = int(metrics_data.get("values", {}).get("tproxy_sessions_live", 0))
            cdn_ok, cdn_stats = query_cdn_bridge("/stats")
            prof_traffic = cdn_stats.get("profile_traffic", {}) if cdn_ok else {}
            cdn_domains = []
            if cdn_ok and isinstance(cdn_stats, dict):
                cdn_domains = cdn_stats.get("settings", {}).get("cdn_domains", []) or []
            cdn_host = str(cdn_domains[0]).strip() if cdn_domains else ""
            host_choices = profile_host_choices(extra_cdn_domains=cdn_domains)

            enriched = []
            for p in profiles:
                sec = p.get("secret", "")
                name = p.get("name", "")
                limits = p.get("limits") or {}
                custom_path = str(paths_map.get(name, "")).strip("/")
                pq = quotas_map.get(name) if isinstance(quotas_map.get(name), dict) else {}
                eff_bp = custom_path or bp
                p_public_host = str(hosts_map.get(name, "") or p.get("public_host", "")).strip().lower()
                profile_host = p_public_host or host
                srv = f"{profile_host}/{eff_bp}" if eff_bp else profile_host
                srv_enc = quote(srv, safe="")
                srv_cdn_enc = ""
                if cdn_host:
                    srv_cdn = f"{cdn_host}/{eff_bp}" if eff_bp else cdn_host
                    srv_cdn_enc = quote(srv_cdn, safe="")
                backend_val = p.get("backend", "127.0.0.1:9067")

                active_count = prof_sessions.get(name, 0)
                if not prof_sessions and len(profiles) == 1 and total_live > 0:
                    active_count = total_live

                pt = prof_traffic.get(name, {})
                b_down = int(pt.get("bytes_down", 0))
                b_up = int(pt.get("bytes_up", 0))
                d_down = int(pt.get("day_down", 0))
                d_up = int(pt.get("day_up", 0))
                cdn_devs = int(pt.get("online_devices", 0))
                cdn_direct_devs = int(pt.get("online_direct", 0))
                cdn_tot_devs = int(pt.get("total_devices", 0))
                cdn_ips = pt.get("ips", [])

                if backend_val == DIRECT_BACKEND:
                    route_type = "direct"
                elif backend_val == REMOTE_AD_BACKEND:
                    route_type = "remote_ad"
                else:
                    route_type = "xray"

                sec_b64u = secret_to_webproxy_b64u(sec)
                enriched.append({
                    "name": name,
                    "enabled": bool(p.get("_enabled", True)),
                    "secret": sec,
                    "secret_b64u": sec_b64u,
                    "carrier_mode": p.get("carrier_mode", "https"),
                    "public_host": p_public_host,
                    "effective_host": profile_host,
                    "backend": backend_val,
                    "route_type": route_type,
                    "custom_path": custom_path,
                    "max_sessions": limits.get("max_sessions", 0),
                    "max_streams": limits.get("max_streams", 0),
                    "quota_bytes": int(pq.get("quota_bytes", 0) or 0),
                    "quota_period": str(pq.get("period", "inherit") or "inherit"),
                    "quota_override_global": bool(pq.get("override_global", False)),
                    "active_sessions": active_count,
                    "cdn_online_devices": cdn_devs,
                    "cdn_online_direct": cdn_direct_devs,
                    "cdn_total_devices": cdn_tot_devs,
                    "cdn_ips": cdn_ips,
                    "bytes_down": b_down,
                    "bytes_up": b_up,
                    "total_bytes": b_down + b_up,
                    "day_down": d_down,
                    "day_up": d_up,
                    "day_bytes": d_down + d_up,
                    "link_https": f"https://t.me/webproxy?server={srv_enc}&secret={sec_b64u}",
                    "link_tg": f"tg://webproxy?server={srv_enc}&secret={sec_b64u}",
                    "link_https_hex": f"https://t.me/webproxy?server={srv_enc}&secret={sec}",
                    "link_https_cdn": f"https://t.me/webproxy?server={srv_cdn_enc}&secret={sec_b64u}" if srv_cdn_enc else "",
                    "link_tg_cdn": f"tg://webproxy?server={srv_cdn_enc}&secret={sec_b64u}" if srv_cdn_enc else ""
                })
            self.send_json(200, {
                "profiles": enriched,
                "hostname": host,
                "default_host": host,
                "hosts": host_choices,
                "base_path": bp,
                "total_sessions_live": total_live,
                "cdn_active": cdn_ok
            })
        elif path == "/api/warp":
            installed = shutil.which("warp-cli") is not None
            output, _ = run("warp-cli", "status") if installed else ("warp-cli не установлен", 1)
            settings_out, _ = run("warp-cli", "settings") if installed else ("", 1)
            connected = is_warp_connected(output)
            trace_out = ""
            if connected:
                trace_out, _ = run("curl", "-s", "--max-time", "3", "https://www.cloudflare.com/cdn-cgi/trace")
            details = output
            if settings_out:
                details += "\n\n--- Настройки ---\n" + settings_out
            if trace_out:
                details += "\n\n--- Cloudflare Trace ---\n" + trace_out
            self.send_json(200, {
                "installed": installed,
                "connected": connected,
                "details": details
            })
        elif path == "/api/xray":
            xray_bin = find_xray_bin()
            installed = xray_bin is not None
            ver = ""
            if installed:
                v_out, _ = run(xray_bin, "version")
                ver = v_out.splitlines()[0] if v_out else ""
            _, x_code = run("systemctl", "is-active", "tproxy-xray.service")
            _, mx_code = run("systemctl", "is-active", "mtproxy-xray.service")
            store = load_xray_store()
            for it in store.get("items", []):
                it["address"] = extract_outbound_address(it.get("outbound", {}))
            routing_map = load_json_dict(XRAY_ROUTING_FILE)
            remote_ad = load_remote_ad_tunnel()
            profs = load_profiles_data()
            prof_routes = []
            for p in profs:
                b_val = str(p.get("backend", DIRECT_BACKEND))
                is_remote_ad = (b_val == REMOTE_AD_BACKEND)
                via_x = (b_val != DIRECT_BACKEND)
                if is_remote_ad:
                    ob_id = "remote_ad"
                elif via_x:
                    ob_id = routing_map.get(p.get("name", ""), store.get("active_id", ""))
                else:
                    ob_id = ""
                prof_routes.append({
                    "name": p.get("name", ""),
                    "carrier_mode": p.get("carrier_mode", "https"),
                    "backend": b_val,
                    "via_xray": via_x,
                    "outbound_id": ob_id
                })
            self.send_json(200, {
                "installed": installed,
                "version": ver,
                "xray_active": x_code == 0,
                "mtproxy_xray_active": mx_code == 0,
                "socks_port": XRAY_SOCKS_PORT,
                "http_port": XRAY_HTTP_PORT,
                "xray_backend": XRAY_BACKEND,
                "direct_backend": DIRECT_BACKEND,
                "remote_ad": remote_ad,
                "store": store,
                "profiles": prof_routes
            })
        else:
            self.send_error(HTTPStatus.NOT_FOUND)

    def do_POST(self):
        url = urlparse(self.path)
        path = url.path.rstrip("/")
        if not path:
            path = "/"

        if path == "/api/login":
            try:
                data = self.body_json()
                user = str(data.get("username", ""))
                pwd = str(data.get("password", ""))
                if not hmac.compare_digest(user, USERNAME) or not password_ok(pwd):
                    self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Неверный логин или пароль"})
                    return
                token = make_session_token()
                secure = "https" in str(self.headers.get("X-Forwarded-Proto", "")).lower()
                cookie = (
                    "tproxy_admin=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=%d"
                    % (token, SESSION_TTL)
                )
                if secure:
                    cookie += "; Secure"
                self.send_json(200, {"ok": True, "token": token, "admin_path": ADMIN_PATH}, {
                    "Set-Cookie": cookie
                })
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
            return

        if not self.authorized():
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Сессия истекла, войдите заново", "auth": False})
            return

        if path == "/api/logout":
            token = self.session()
            if token:
                SESSIONS.pop(token, None)
            self.send_json(200, {"ok": True}, {
                "Set-Cookie": "tproxy_admin=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
            })
        elif path == "/api/promo":
            try:
                data = self.body_json()
                tag = str(data.get("tag", "")).strip()
                saved_tag = set_promo_tag(tag)
                self.send_json(200, {
                    "ok": True,
                    "tag": saved_tag,
                    "install_cmd": build_remote_mtproxy_install_cmd(tag=saved_tag)
                })
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/promo/diagnose":
            try:
                self.send_json(200, diagnose_promo_setup())
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/promo/fix_direct":
            try:
                ensure_mtproxy_launcher()
                profiles = load_profiles_data()
                for p in profiles:
                    p["backend"] = DIRECT_BACKEND
                routing_map = {}
                save_json_dict(XRAY_ROUTING_FILE, routing_map)
                saved = save_profiles_data(profiles)
                self.send_json(200, {"ok": True, "profiles": saved})
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/promo/remote_tunnel":
            try:
                data = self.body_json()
                enabled = bool(data.get("enabled", False))
                remote_addr = str(data.get("remote_addr", "")).strip()
                apply_all = bool(data.get("apply_to_profiles", True))
                if enabled:
                    if ":" not in remote_addr:
                        remote_addr = f"{remote_addr}:9067"
                    rh, rp_str = remote_addr.rsplit(":", 1)
                    rp = int(rp_str)
                    if not rh or rp <= 0 or rp > 65535:
                        raise ValueError("Укажите корректный адрес IP:PORT зарубежного MTProxy (например 185.10.20.30:9067)")
                    if not find_xray_bin():
                        raise ValueError("Сначала установите и настройте исходящий Xray во вкладке «Xray Роутинг»")
                cfg_obj = {"enabled": enabled, "remote_addr": remote_addr}
                save_json_dict(REMOTE_AD_MTPROXY_FILE, cfg_obj)

                store = load_xray_store()
                active = next((x for x in store.get("items", []) if x["id"] == store.get("active_id")), None)
                if active:
                    write_xray_config(active["outbound"])
                    ensure_xray_services()
                    run("systemctl", "enable", "--now", "tproxy-xray.service")
                    run("systemctl", "restart", "tproxy-xray.service")
                elif enabled:
                    raise ValueError("Во вкладке «Xray Роутинг» не выбран активный исходящий сервер (VLESS/Hysteria2)")

                profiles = load_profiles_data()
                if enabled and apply_all:
                    for p in profiles:
                        p["backend"] = REMOTE_AD_BACKEND
                    save_profiles_data(profiles)
                elif not enabled:
                    changed = False
                    for p in profiles:
                        if p.get("backend") == REMOTE_AD_BACKEND:
                            p["backend"] = DIRECT_BACKEND
                            changed = True
                    if changed:
                        save_profiles_data(profiles)
                self.send_json(200, {"ok": True, "remote_tunnel": load_remote_ad_tunnel()})
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/promo/ping":
            try:
                data = self.body_json()
                target = str(data.get("target", "")).strip()
                rt = load_remote_ad_tunnel()
                if not target:
                    target = f"127.0.0.1:{REMOTE_AD_TUNNEL_PORT}" if rt.get("enabled") else (rt.get("remote_addr") or f"127.0.0.1:{MTPROXY_PORT}")
                if ":" not in target:
                    raise ValueError("Укажите цель в формате IP:PORT")
                th, tp_s = target.rsplit(":", 1)
                th = th.strip("[] ")
                tp = int(tp_s)
                profs = load_profiles_data()
                sec_hex = ""
                for p in profs:
                    s = str(p.get("secret", "")).strip().lower()
                    if s.startswith("dd") and len(s) == 34:
                        s = s[2:]
                    if len(s) == 32:
                        sec_hex = s
                        break
                samples = []
                errors = []
                mode = "tcp"
                try:
                    import hashlib, struct
                    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
                    has_crypto = bool(sec_hex)
                except Exception:
                    has_crypto = False

                for _ in range(3):
                    t0 = time.monotonic()
                    try:
                        s = socket.create_connection((th, tp), timeout=4.0)
                        if has_crypto:
                            mode = "mtproto_req_pq"
                            sec_b = bytes.fromhex(sec_hex)
                            while True:
                                rand = bytearray(os.urandom(64))
                                if rand[0] == 0xef:
                                    continue
                                val = struct.unpack("<I", rand[:4])[0]
                                if val in (0x44414548, 0x54534f50, 0x20544547, 0x4954504f, 0xeeeeeeee):
                                    continue
                                if rand[4:8] == b"\x00\x00\x00\x00":
                                    continue
                                break
                            rand[56:60] = b"\xdd\xdd\xdd\xdd"
                            enc_key = hashlib.sha256(bytes(rand[8:40]) + sec_b).digest()
                            enc = Cipher(algorithms.AES(enc_key), modes.CTR(bytes(rand[40:56]))).encryptor()
                            hdr = bytearray(enc.update(bytes(rand)))
                            rand[56:64] = hdr[56:64]
                            req_pq = b"\x00" * 8 + struct.pack("<qI", 1234567890123456, 20) + struct.pack("<I", 0xbe7e8ef1) + os.urandom(16)
                            pkt = struct.pack("<I", len(req_pq)) + req_pq
                            s.settimeout(4.0)
                            s.sendall(bytes(rand) + enc.update(pkt))
                            resp = s.recv(64)
                            if not resp:
                                raise RuntimeError("empty reply")
                        samples.append(round((time.monotonic() - t0) * 1000.0, 1))
                        s.close()
                    except Exception as ex:
                        errors.append(str(ex))
                self.send_json(200, {
                    "ok": len(samples) > 0,
                    "target": target,
                    "remote_addr": rt.get("remote_addr", ""),
                    "mode": mode,
                    "samples_ms": samples,
                    "min_ms": min(samples) if samples else None,
                    "avg_ms": round(sum(samples) / len(samples), 1) if samples else None,
                    "max_ms": max(samples) if samples else None,
                    "ok_count": len(samples),
                    "total": 3,
                    "errors": errors,
                })
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/promo/ssh_deploy":
            try:
                data = self.body_json()
                name = str(data.get("name", "")).strip()
                host = str(data.get("host", "")).strip()
                ssh_port = int(data.get("ssh_port", 22) or 22)
                ssh_user = str(data.get("ssh_user", "root")).strip() or "root"
                ssh_password = str(data.get("ssh_password", ""))
                mtproxy_port = int(data.get("mtproxy_port", 9067) or 9067)
                tag = str(data.get("tag", "") or get_promo_tag()).strip().lower()
                apply_all = bool(data.get("apply_to_profiles", True))

                if not host:
                    raise ValueError("Укажите IP или домен удалённого сервера")
                if not ssh_password:
                    raise ValueError("Укажите SSH пароль")
                if tag and not re.match(r"^[0-9a-f]{32}$", tag):
                    raise ValueError("Тег @MTProxybot должен состоять из 32 hex-символов")

                if tag and tag != get_promo_tag():
                    set_promo_tag(tag)

                profs = load_profiles_data()
                raw_secs = []
                for p in profs:
                    sec = str(p.get("secret", "")).strip().lower()
                    if sec.startswith("dd") and len(sec) == 34:
                        sec = sec[2:]
                    if len(sec) == 32 and sec not in raw_secs:
                        raw_secs.append(sec)
                sec_env = ",".join(raw_secs) if raw_secs else secrets.token_hex(16)
                tag_arg = f"-e TAG={tag}" if tag else ""

                remote_script = (
                    "set -e; "
                    "if ! command -v docker >/dev/null 2>&1; then "
                    "  (curl -fsSL https://get.docker.com | sh) >/dev/null 2>&1 || "
                    "  (apt-get update -qq && apt-get install -y -qq docker.io >/dev/null 2>&1); "
                    "  systemctl enable --now docker >/dev/null 2>&1 || true; "
                    "fi; "
                    f"docker rm -f mtproxy-ad >/dev/null 2>&1 || true; "
                    f"docker run -d --name mtproxy-ad --restart always -p {mtproxy_port}:443 "
                    f"-e SECRET='{sec_env}' {tag_arg} telegrammessenger/proxy:latest; "
                    "sleep 2; "
                    "docker ps --filter name=mtproxy-ad --format '{{.Status}}'"
                )

                out, code = ssh_exec_with_password(host, ssh_port, ssh_user, ssh_password, remote_script, timeout_sec=140)
                if code != 0:
                    raise ValueError(f"Ошибка SSH/установки ({code}): {out[-400:]}")

                remote_addr = f"{host}:{mtproxy_port}"
                activate_remote_ad_redirect(remote_addr, apply_to_profiles=apply_all)

                store = load_ad_redirects()
                item_id = secrets.token_hex(6)
                entry = {
                    "id": item_id,
                    "name": name or f"Promo-{host}",
                    "host": host,
                    "mtproxy_port": mtproxy_port,
                    "ssh_user": ssh_user,
                    "ssh_port": ssh_port,
                    "tag": tag,
                    "remote_addr": remote_addr,
                    "status": out.splitlines()[-1] if out else "Up",
                    "updated_at": int(time.time())
                }
                existing = next((x for x in store["items"] if x.get("remote_addr") == remote_addr), None)
                if existing:
                    entry["id"] = existing["id"]
                    existing.update(entry)
                else:
                    store["items"].append(entry)
                store["active_id"] = entry["id"]
                save_ad_redirects(store)

                self.send_json(200, {
                    "ok": True,
                    "item": entry,
                    "redirects": store,
                    "remote_tunnel": load_remote_ad_tunnel(),
                    "logs": out
                })
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/promo/redirect_save":
            try:
                data = self.body_json()
                name = str(data.get("name", "")).strip()
                remote_addr = str(data.get("remote_addr", "")).strip()
                tag = str(data.get("tag", "") or get_promo_tag()).strip().lower()
                activate = bool(data.get("activate", True))
                apply_all = bool(data.get("apply_to_profiles", True))
                if ":" not in remote_addr:
                    remote_addr = f"{remote_addr}:9067"
                rh, rp_str = remote_addr.rsplit(":", 1)
                rp = int(rp_str)
                if not rh or rp <= 0 or rp > 65535:
                    raise ValueError("Укажите корректный адрес IP:PORT")
                store = load_ad_redirects()
                item_id = str(data.get("id", "")).strip() or secrets.token_hex(6)
                entry = {
                    "id": item_id,
                    "name": name or f"Promo-{rh}",
                    "host": rh,
                    "mtproxy_port": rp,
                    "tag": tag,
                    "remote_addr": remote_addr,
                    "status": "Manual",
                    "updated_at": int(time.time())
                }
                existing = next((x for x in store["items"] if x["id"] == item_id), None)
                if existing:
                    existing.update(entry)
                else:
                    store["items"].append(entry)
                if activate:
                    store["active_id"] = item_id
                    activate_remote_ad_redirect(remote_addr, apply_to_profiles=apply_all)
                save_ad_redirects(store)
                self.send_json(200, {"ok": True, "redirects": store, "remote_tunnel": load_remote_ad_tunnel()})
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/promo/redirect_activate":
            try:
                data = self.body_json()
                item_id = str(data.get("id", "")).strip()
                apply_all = bool(data.get("apply_to_profiles", True))
                store = load_ad_redirects()
                item = next((x for x in store["items"] if x["id"] == item_id), None)
                if not item:
                    raise ValueError("Конфиг перенаправления не найден")
                store["active_id"] = item_id
                save_ad_redirects(store)
                activate_remote_ad_redirect(item["remote_addr"], apply_to_profiles=apply_all)
                self.send_json(200, {"ok": True, "redirects": store, "remote_tunnel": load_remote_ad_tunnel()})
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/promo/redirect_delete":
            try:
                item_id = str(self.body_json().get("id", "")).strip()
                store = load_ad_redirects()
                store["items"] = [x for x in store["items"] if x["id"] != item_id]
                if store.get("active_id") == item_id:
                    store["active_id"] = ""
                save_ad_redirects(store)
                self.send_json(200, {"ok": True, "redirects": store})
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/status_settings":
            try:
                data = self.body_json()
                cur = load_public_status_settings()
                for k in ("enabled", "show_online_count", "show_server_load"):
                    if k in data:
                        cur[k] = bool(data[k])
                for k in ("title", "subtitle", "started_at", "stability_pct", "tg_channel", "tg_channel_name", "ad_title", "ad_text", "ad_url", "ad_btn_text", "proxy_buttons", "how_it_works"):
                    if k in data:
                        cur[k] = str(data[k] or "").strip()
                save_public_status_settings(cur)
                self.send_json(200, {"ok": True, "settings": cur})
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/cdn/settings":
            try:
                data = self.body_json()
                ok, res = query_cdn_bridge("/settings", method="POST", payload=data)
                if not ok:
                    raise ValueError("Служба tproxy-cdn-bridge не запущена: " + str(res.get("error", "")))
                self.send_json(200, res)
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/cdn/client":
            try:
                data = self.body_json()
                ok, res = query_cdn_bridge("/client", method="POST", payload=data)
                if not ok:
                    raise ValueError("Служба tproxy-cdn-bridge не запущена: " + str(res.get("error", "")))
                self.send_json(200, res)
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/cdn/ban":
            try:
                data = self.body_json()
                ok, res = query_cdn_bridge("/ban", method="POST", payload=data)
                if not ok:
                    raise ValueError("Служба tproxy-cdn-bridge не запущена")
                self.send_json(200, res)
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/cdn/reset":
            try:
                data = self.body_json()
                ok, res = query_cdn_bridge("/reset", method="POST", payload=data)
                if not ok:
                    raise ValueError("Служба tproxy-cdn-bridge не запущена")
                self.send_json(200, res)
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/cdn/action":
            try:
                action = str(self.body_json().get("action", "")).strip()
                if action == "install":
                    install_or_update_cdn_bridge(enable_nginx=True)
                    time.sleep(0.5)
                    self.send_json(200, {"ok": True, "status": get_cdn_full_status()})
                elif action == "enable_nginx":
                    if not os.path.isfile("/etc/systemd/system/tproxy-cdn-bridge.service"):
                        install_or_update_cdn_bridge(enable_nginx=True)
                    else:
                        run("systemctl", "enable", "--now", "tproxy-cdn-bridge.service")
                        switch_nginx_cdn_bridge(True)
                    self.send_json(200, {"ok": True, "status": get_cdn_full_status()})
                elif action == "disable_nginx":
                    switch_nginx_cdn_bridge(False)
                    self.send_json(200, {"ok": True, "status": get_cdn_full_status()})
                elif action in ("start", "stop", "restart"):
                    if action == "stop":
                        switch_nginx_cdn_bridge(False)
                    out, code = run("systemctl", action, "tproxy-cdn-bridge.service")
                    time.sleep(0.4)
                    self.send_json(200 if code == 0 else 500, {"ok": code == 0, "details": out, "status": get_cdn_full_status()})
                else:
                    raise ValueError("Допустимы: install, enable_nginx, disable_nginx, start, stop, restart")
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/basepath":
            try:
                data = self.body_json()
                saved_bp = set_base_path(data.get("base_path", ""))
                self.send_json(200, {"ok": True, "base_path": saved_bp})
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/site/preset":
            try:
                data = self.body_json()
                key = str(data.get("key", "random")).strip()
                applied = apply_site_preset(key)
                set_public_site_mode("dir", PUBLIC_DIR)
                self.send_json(200, {"ok": True, "applied": applied, "name": PRESET_NAMES.get(applied, applied)})
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/site/upstream":
            try:
                data = self.body_json()
                url = str(data.get("url", "")).strip()
                set_public_site_mode("upstream", url)
                self.send_json(200, {"ok": True, "upstream": url})
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/site/upload":
            try:
                raw_zip = self.get_raw_body()
                with zipfile.ZipFile(io.BytesIO(raw_zip)) as zf:
                    for member in zf.namelist():
                        if member.startswith("/") or ".." in member:
                            raise ValueError("Недопустимый путь внутри ZIP")
                    
                    for item in os.listdir(PUBLIC_DIR):
                        item_path = os.path.join(PUBLIC_DIR, item)
                        if os.path.isdir(item_path):
                            shutil.rmtree(item_path)
                        else:
                            os.remove(item_path)

                    zf.extractall(PUBLIC_DIR)
                
                with open(os.path.join(PUBLIC_DIR, ".site_preset"), "w", encoding="utf-8") as f:
                    f.write("custom")
                run("chmod", "-R", "a+rX", PUBLIC_DIR)
                set_public_site_mode("dir", PUBLIC_DIR)
                self.send_json(200, {"ok": True, "message": "Сайт успешно установлен"})
            except Exception as exc:
                self.send_json(400, {"error": f"Ошибка архива: {str(exc)}"})
        elif path == "/api/warp":
            try:
                action = str(self.body_json().get("action", "")).strip()
                if action == "install":
                    cmd = (
                        "curl -fsSL https://pkg.cloudflareclient.com/pubkey.gpg | "
                        "gpg --yes --dearmor --output /usr/share/keyrings/cloudflare-warp-archive-keyring.gpg && "
                        "echo \"deb [signed-by=/usr/share/keyrings/cloudflare-warp-archive-keyring.gpg] "
                        "https://pkg.cloudflareclient.com/ $(lsb_release -cs) main\" | "
                        "tee /etc/apt/sources.list.d/cloudflare-client.list && "
                        "apt-get update -qq && apt-get install -y cloudflare-warp && "
                        "(warp-cli --accept-tos registration new || warp-cli --accept-tos register || true)"
                    )
                    output, code = run("bash", "-c", cmd, timeout_sec=120)
                    self.send_json(200 if code == 0 else 500, {"ok": code == 0, "details": output})
                    return
                if action == "register":
                    output, code = run("warp-cli", "--accept-tos", "registration", "new", timeout_sec=20)
                    if code != 0:
                        output, code = run("warp-cli", "--accept-tos", "register", timeout_sec=20)
                    self.send_json(200 if code == 0 else 500, {"ok": code == 0, "details": output})
                    return
                if action == "mode_proxy":
                    output, code = run("warp-cli", "--accept-tos", "mode", "proxy", timeout_sec=15)
                    self.send_json(200 if code == 0 else 500, {"ok": code == 0, "details": output})
                    return
                if action == "mode_warp":
                    output, code = run("warp-cli", "--accept-tos", "mode", "warp", timeout_sec=15)
                    self.send_json(200 if code == 0 else 500, {"ok": code == 0, "details": output})
                    return
                if action not in ("connect", "disconnect"):
                    self.send_json(400, {"error": "Допустимы: install, register, mode_proxy, mode_warp, connect, disconnect"})
                    return
                output, code = run("warp-cli", "--accept-tos", action, timeout_sec=20)
                if code != 0 and action == "connect":
                    run("warp-cli", "--accept-tos", "registration", "new", timeout_sec=20)
                    output, code = run("warp-cli", "--accept-tos", "connect", timeout_sec=20)
                self.send_json(200 if code == 0 else 500, {"ok": code == 0, "details": output})
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/profiles/add":
            try:
                data = self.body_json()
                name = str(data.get("name", "")).strip()
                carrier = str(data.get("carrier_mode", "https")).strip()
                secret = str(data.get("secret", "")).strip().lower()
                backend = str(data.get("backend", "127.0.0.1:9067")).strip()
                public_host = normalize_public_host(data.get("public_host", ""))
                max_sessions = int(data.get("max_sessions", 0))

                if max_sessions < 0 or max_sessions > 256:
                    raise ValueError("Лимит устройств должен быть от 0 (без ограничений) до 256")

                if not secret:
                    secret = "dd" + secrets.token_hex(16)

                current = load_profiles_data()
                item = {
                    "name": name,
                    "secret": secret,
                    "carrier_mode": carrier,
                    "backend": backend or "127.0.0.1:9067"
                }
                item["public_host"] = public_host
                if max_sessions > 0:
                    item["limits"] = {"max_sessions": max_sessions}

                current.append(item)
                saved = save_profiles_data(current)
                custom_path = str(data.get("custom_path", "")).strip().strip("/")
                if custom_path:
                    pmap = load_json_dict(PROFILE_PATHS_FILE)
                    pmap[name] = custom_path
                    save_json_dict(PROFILE_PATHS_FILE, pmap)
                    sync_nginx_profile_paths(pmap)
                if "quota_period" in data or "quota_bytes" in data:
                    qmap = load_json_dict(PROFILE_QUOTAS_FILE)
                    qper = str(data.get("quota_period", "inherit") or "inherit").strip().lower()
                    qbytes = max(0, int(data.get("quota_bytes", 0) or 0))
                    if qper == "inherit":
                        qmap.pop(name, None)
                    elif qper == "unlimited":
                        qmap[name] = {"quota_bytes": 0, "period": "unlimited", "override_global": True}
                    else:
                        if qbytes > 0:
                            qmap[name] = {"quota_bytes": qbytes, "period": qper if qper in ("daily", "monthly", "total") else "daily", "override_global": False}
                        else:
                            qmap.pop(name, None)
                    save_json_dict(PROFILE_QUOTAS_FILE, qmap)
                self.send_json(200, {"ok": True, "profiles": saved})
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/profiles/edit":
            try:
                data = self.body_json()
                orig_name = str(data.get("orig_name", "")).strip()
                name = str(data.get("name", "")).strip()
                carrier = str(data.get("carrier_mode", "https")).strip()
                secret = str(data.get("secret", "")).strip().lower()
                backend = str(data.get("backend", "127.0.0.1:9067")).strip()
                host_supplied = "public_host" in data
                public_host = normalize_public_host(data.get("public_host", ""))
                max_sessions = int(data.get("max_sessions", 0))

                if max_sessions < 0 or max_sessions > 256:
                    raise ValueError("Лимит устройств должен быть от 0 (без ограничений) до 256")

                current = load_profiles_data()
                found = False
                updated = []
                for p in current:
                    if p.get("name") == orig_name:
                        found = True
                        item = {
                            "name": name,
                            "secret": secret,
                            "carrier_mode": carrier,
                            "backend": backend or "127.0.0.1:9067"
                        }
                        if host_supplied:
                            item["public_host"] = public_host
                        elif p.get("public_host"):
                            item["public_host"] = str(p.get("public_host", "")).strip().lower()
                        if max_sessions > 0:
                            item["limits"] = {"max_sessions": max_sessions}
                        updated.append(item)
                    else:
                        updated.append(p)

                if not found:
                    raise ValueError(f"Профиль {orig_name} не найден")

                saved = save_profiles_data(updated)
                if "custom_path" in data:
                    pmap = load_json_dict(PROFILE_PATHS_FILE)
                    if orig_name != name and orig_name in pmap:
                        pmap.pop(orig_name, None)
                    cp = str(data.get("custom_path", "")).strip().strip("/")
                    if cp:
                        pmap[name] = cp
                    else:
                        pmap.pop(name, None)
                    save_json_dict(PROFILE_PATHS_FILE, pmap)
                    sync_nginx_profile_paths(pmap)
                qmap = load_json_dict(PROFILE_QUOTAS_FILE)
                if orig_name != name and orig_name in qmap:
                    qmap[name] = qmap.pop(orig_name)
                    save_json_dict(PROFILE_QUOTAS_FILE, qmap)
                if "quota_period" in data or "quota_bytes" in data:
                    qper = str(data.get("quota_period", "inherit") or "inherit").strip().lower()
                    qbytes = max(0, int(data.get("quota_bytes", 0) or 0))
                    if qper == "inherit":
                        qmap.pop(name, None)
                    elif qper == "unlimited":
                        qmap[name] = {"quota_bytes": 0, "period": "unlimited", "override_global": True}
                    else:
                        if qbytes > 0:
                            qmap[name] = {"quota_bytes": qbytes, "period": qper if qper in ("daily", "monthly", "total") else "daily", "override_global": False}
                        else:
                            qmap.pop(name, None)
                    save_json_dict(PROFILE_QUOTAS_FILE, qmap)
                self.send_json(200, {"ok": True, "profiles": saved})
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/profiles/test":
            try:
                data = self.body_json()
                target_name = str(data.get("name", "")).strip()
                profiles = load_profiles_data()
                prof = next((p for p in profiles if str(p.get("name", "")).strip() == target_name), None)
                if not prof:
                    raise ValueError(f"Профиль «{target_name}» не найден")

                checks = []
                # 1. tproxy-server service & port 8080
                relay_st, relay_rc = run("systemctl", "is-active", "tproxy-server.service")
                t0 = time.monotonic()
                relay_tcp_ok = False
                relay_err = ""
                try:
                    with socket.create_connection(("127.0.0.1", 8080), timeout=2.0):
                        relay_tcp_ok = True
                except Exception as exc:
                    relay_err = str(exc)
                relay_ms = round((time.monotonic() - t0) * 1000, 1)
                checks.append({
                    "name": "tproxy-server (порт 8080)",
                    "ok": (relay_rc == 0 and relay_tcp_ok),
                    "detail": f"Активен · {relay_ms} мс" if (relay_rc == 0 and relay_tcp_ok) else f"{relay_st or 'неактивен'} {relay_err}".strip()
                })

                # 2. Backend target (MTProxy / Xray / Remote Ad)
                backend = str(prof.get("backend", DIRECT_BACKEND)).strip()
                b_host, _, b_port_s = backend.rpartition(":")
                b_host = b_host.strip("[]") or "127.0.0.1"
                b_port = int(b_port_s) if b_port_s.isdigit() else 9067
                t1 = time.monotonic()
                b_ok = False
                b_err = ""
                try:
                    with socket.create_connection((b_host, b_port), timeout=2.5):
                        b_ok = True
                except Exception as exc:
                    b_err = str(exc)
                b_ms = round((time.monotonic() - t1) * 1000, 1)
                checks.append({
                    "name": f"Backend ({backend})",
                    "ok": b_ok,
                    "detail": f"Порт доступен · {b_ms} мс" if b_ok else f"Недоступен: {b_err}"
                })

                # 3. CDN bridge health
                cdn_ok, cdn_stats = query_cdn_bridge("/stats")
                checks.append({
                    "name": "CDN-мост (tproxy-cdn-bridge)",
                    "ok": bool(cdn_ok),
                    "detail": f"Онлайн: {cdn_stats.get('online_devices', 0)} устр." if cdn_ok else "Не запущен (опционально для прямого подключения)"
                })

                # 4. Secret & link check
                sec = str(prof.get("secret", "")).strip()
                sec_b64u = secret_to_webproxy_b64u(sec)
                sec_ok = bool(sec and len(sec_b64u) >= 21)
                checks.append({
                    "name": "Секрет и ссылка t.me/webproxy",
                    "ok": sec_ok,
                    "detail": f"Base64URL ({len(sec_b64u)} симв.)" if sec_ok else "Неверный формат секрета"
                })

                all_ok = checks[0]["ok"] and checks[1]["ok"] and checks[3]["ok"]
                self.send_json(200, {
                    "ok": all_ok,
                    "name": target_name,
                    "latency_ms": round(relay_ms + b_ms, 1),
                    "checks": checks
                })
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/profiles/toggle":
            try:
                data = self.body_json()
                name = str(data.get("name", "")).strip()
                if not name:
                    raise ValueError("Имя конфига не указано")
                active = load_profiles_data()
                disabled = load_disabled_profiles()
                in_active = next((p for p in active if p.get("name") == name), None)
                in_disabled = next((p for p in disabled if p.get("name") == name), None)
                if not in_active and not in_disabled:
                    raise ValueError(f"Конфиг «{name}» не найден")

                want_enabled = bool(data["enabled"]) if "enabled" in data else (in_disabled is not None)
                if want_enabled:
                    if in_disabled:
                        disabled = [p for p in disabled if p.get("name") != name]
                        if not in_active:
                            active.append(in_disabled)
                        save_disabled_profiles(disabled)
                        save_profiles_data(active)
                        sync_mtproxy_secrets()
                        reload_tproxy()
                    self.send_json(200, {"ok": True, "name": name, "enabled": True})
                else:
                    if in_active:
                        active = [p for p in active if p.get("name") != name]
                        if not in_disabled:
                            disabled.append(in_active)
                        save_profiles_data(active)
                        save_disabled_profiles(disabled)
                        sync_mtproxy_secrets()
                        reload_tproxy()
                    self.send_json(200, {"ok": True, "name": name, "enabled": False})
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/profiles/delete":
            try:
                data = self.body_json()
                name = str(data.get("name", "")).strip()
                current = load_profiles_data()
                filtered = [p for p in current if p.get("name") != name]
                disabled = load_disabled_profiles()
                dis_filtered = [p for p in disabled if p.get("name") != name]
                if len(dis_filtered) != len(disabled):
                    save_disabled_profiles(dis_filtered)
                if len(filtered) == len(current):
                    raise ValueError(f"Профиль {name} не найден")
                if not filtered:
                    raise ValueError("Нельзя удалить единственный профиль")
                saved = save_profiles_data(filtered)
                qmap = load_json_dict(PROFILE_QUOTAS_FILE)
                if name in qmap:
                    qmap.pop(name, None)
                    save_json_dict(PROFILE_QUOTAS_FILE, qmap)
                self.send_json(200, {"ok": True, "profiles": saved})
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/profiles":
            try:
                data = self.body_json()
                profiles = data.get("profiles", [])
                saved = save_profiles_data(profiles)
                self.send_json(200, {"ok": True, "profiles": saved})
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/xray/save":
            try:
                data = self.body_json()
                raw_json = data.get("json", "")
                name = str(data.get("name", "")).strip()
                activate = bool(data.get("activate", True))
                ob, proto, label = normalize_xray_outbound(raw_json)
                if not name:
                    name = label
                store = load_xray_store()
                item_id = str(data.get("id", "")).strip() or secrets.token_hex(6)
                existing = next((x for x in store["items"] if x["id"] == item_id), None)
                entry = {"id": item_id, "name": name, "protocol": proto, "outbound": ob}
                if existing:
                    existing.update(entry)
                else:
                    store["items"].append(entry)
                if activate or not store.get("active_id"):
                    store["active_id"] = item_id
                    write_xray_config(ob)
                    if find_xray_bin():
                        ensure_xray_services()
                        run("systemctl", "enable", "--now", "tproxy-xray.service")
                        run("systemctl", "restart", "tproxy-xray.service")
                save_xray_store(store)
                self.send_json(200, {"ok": True, "item": entry, "store": store})
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/xray/select":
            try:
                item_id = str(self.body_json().get("id", "")).strip()
                store = load_xray_store()
                item = next((x for x in store["items"] if x["id"] == item_id), None)
                if not item:
                    raise ValueError("Конфиг Xray не найден")
                store["active_id"] = item_id
                save_xray_store(store)
                write_xray_config(item["outbound"])
                if find_xray_bin():
                    ensure_xray_services()
                    run("systemctl", "enable", "--now", "tproxy-xray.service")
                    run("systemctl", "restart", "tproxy-xray.service")
                self.send_json(200, {"ok": True, "active_id": item_id})
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/xray/delete":
            try:
                item_id = str(self.body_json().get("id", "")).strip()
                store = load_xray_store()
                store["items"] = [x for x in store["items"] if x["id"] != item_id]
                if store.get("active_id") == item_id:
                    store["active_id"] = store["items"][0]["id"] if store["items"] else ""
                    if store["items"]:
                        write_xray_config(store["items"][0]["outbound"])
                save_xray_store(store)
                self.send_json(200, {"ok": True, "store": store})
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/xray/action":
            try:
                action = str(self.body_json().get("action", "")).strip()
                if action == "install":
                    arch_out, _ = run("uname", "-m")
                    pkg_arch = "arm64-v8a" if ("aarch64" in arch_out or "arm64" in arch_out) else "64"
                    cmd = (
                        f"set -e; TMP=$(mktemp -d); "
                        f"curl -fsSL https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-{pkg_arch}.zip -o \"$TMP/xray.zip\"; "
                        f"python3 -c \"import zipfile; zipfile.ZipFile('$TMP/xray.zip').extractall('$TMP/ex')\"; "
                        f"install -m 0755 \"$TMP/ex/xray\" /usr/local/bin/xray; "
                        f"mkdir -p /usr/local/share/xray; "
                        f"cp -f \"$TMP/ex/\"*.dat /usr/local/share/xray/ 2>/dev/null || true; "
                        f"rm -rf \"$TMP\""
                    )
                    out, code = run("bash", "-c", cmd, timeout_sec=120)
                    if code == 0:
                        store = load_xray_store()
                        active = next((x for x in store["items"] if x["id"] == store.get("active_id")), None)
                        if active:
                            write_xray_config(active["outbound"])
                        elif not os.path.exists(XRAY_CONFIG_FILE):
                            write_xray_config({"protocol": "freedom", "tag": "proxy-out"})
                        ensure_xray_services()
                    self.send_json(200 if code == 0 else 500, {"ok": code == 0, "details": out or "Xray-core установлен"})
                    return
                if action in ("start", "stop", "restart"):
                    if action != "stop":
                        store = load_xray_store()
                        active = next((x for x in store["items"] if x["id"] == store.get("active_id")), None)
                        if active:
                            write_xray_config(active["outbound"])
                        elif not os.path.exists(XRAY_CONFIG_FILE):
                            write_xray_config({"protocol": "freedom", "tag": "proxy-out"})
                        ensure_xray_services()
                    out, code = run("systemctl", action, "tproxy-xray.service")
                    if code != 0:
                        j_out, _ = run("journalctl", "-u", "tproxy-xray.service", "-n", "12", "--no-pager")
                        out = (out + "\n" + j_out).strip()
                    if code == 0 and action in ("start", "restart"):
                        run("systemctl", "enable", "tproxy-xray.service")
                        run("systemctl", action, "mtproxy-xray.service")
                        run("systemctl", "enable", "mtproxy-xray.service")
                    elif action == "stop":
                        run("systemctl", "stop", "mtproxy-xray.service")
                    self.send_json(200 if code == 0 else 500, {"ok": code == 0, "details": out or f"Xray: {action}"})
                    return
                if action == "test":
                    out, code = run("curl", "-s", "--max-time", "8", "--socks5-hostname", f"127.0.0.1:{XRAY_SOCKS_PORT}", "https://ipinfo.io/json", timeout_sec=10)
                    self.send_json(200 if code == 0 else 500, {"ok": code == 0, "details": out or "Нет ответа через Xray SOCKS5"})
                    return
                self.send_json(400, {"error": "Допустимы: install, start, stop, restart, test"})
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/xray/route":
            try:
                data = self.body_json()
                profiles = load_profiles_data()
                store = load_xray_store()
                routing_map = load_json_dict(XRAY_ROUTING_FILE)
                if "routes" in data and isinstance(data["routes"], dict):
                    # Per-profile outbound assignment: {"default": "<outbound_id>", "1221": "direct"}
                    ob_to_port = {}
                    next_port = XRAY_MTPROXY_BASE_PORT
                    for p in profiles:
                        pname = p.get("name", "")
                        choice = str(data["routes"].get(pname, "")).strip()
                        if not choice or choice == "direct":
                            p["backend"] = DIRECT_BACKEND
                            routing_map.pop(pname, None)
                        elif choice == "remote_ad":
                            p["backend"] = REMOTE_AD_BACKEND
                            routing_map.pop(pname, None)
                        else:
                            if choice == "active":
                                choice = store.get("active_id", "")
                            if choice not in ob_to_port:
                                ob_to_port[choice] = next_port
                                next_port += 1
                            p["backend"] = f"127.0.0.1:{ob_to_port[choice]}"
                            routing_map[pname] = choice
                    save_json_dict(XRAY_ROUTING_FILE, routing_map)
                elif "profiles" in data and isinstance(data["profiles"], list):
                    selected = set(str(x) for x in data["profiles"])
                    for p in profiles:
                        p["backend"] = XRAY_BACKEND if p.get("name") in selected else DIRECT_BACKEND
                else:
                    prof_name = str(data.get("profile", "")).strip()
                    via_xray = bool(data.get("via_xray", False))
                    found = False
                    for p in profiles:
                        if p.get("name") == prof_name:
                            p["backend"] = XRAY_BACKEND if via_xray else DIRECT_BACKEND
                            found = True
                    if not found:
                        raise ValueError(f"Профиль {prof_name} не найден")
                saved = save_profiles_data(profiles)
                uses_xray = any(str(p.get("backend", DIRECT_BACKEND)) != DIRECT_BACKEND for p in saved)
                if uses_xray and find_xray_bin():
                    active = next((x for x in store.get("items", []) if x["id"] == store.get("active_id")), None)
                    if active:
                        write_xray_config(active["outbound"])
                    ensure_xray_services()
                    run("systemctl", "enable", "--now", "tproxy-xray.service")
                    run("systemctl", "restart", "tproxy-xray.service")
                    run("systemctl", "enable", "--now", "mtproxy-xray.service")
                    run("systemctl", "--no-block", "restart", "mtproxy-xray.service")
                self.send_json(200, {"ok": True, "profiles": saved})
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/xray/parse":
            try:
                raw_txt = str(self.body_json().get("input", "")).strip()
                ob, proto, label = normalize_xray_outbound(raw_txt)
                self.send_json(200, {"ok": True, "protocol": proto, "name": label, "outbound": ob, "address": extract_outbound_address(ob)})
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/xray/test_outbound":
            try:
                item_id = str(self.body_json().get("id", "")).strip()
                store = load_xray_store()
                item = next((x for x in store.get("items", []) if x["id"] == item_id), None)
                if not item:
                    raise ValueError("Outbound не найден")
                _, x_code = run("systemctl", "is-active", "tproxy-xray.service")
                use_existing = (x_code == 0 and item_id == store.get("active_id"))
                res = test_xray_outbound(item["outbound"], use_existing_port=use_existing)
                res["id"] = item_id
                self.send_json(200, res)
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        else:
            self.send_error(HTTPStatus.NOT_FOUND)


def _read_linux_cpu_percent():
    if not os.path.exists("/proc/stat"):
        return 0.0
    try:
        with open("/proc/stat", "r", encoding="ascii", errors="ignore") as f:
            first = f.readline().split()
        if not first or first[0] != "cpu":
            return 0.0
        nums = [int(x) for x in first[1:9]]
        idle = nums[3] + (nums[4] if len(nums) > 4 else 0)
        total = sum(nums)
        prev_tot = _TELEM_STATE["cpu_total"]
        prev_idle = _TELEM_STATE["cpu_idle"]
        _TELEM_STATE["cpu_total"] = total
        _TELEM_STATE["cpu_idle"] = idle
        if prev_tot > 0 and total > prev_tot:
            dtot = total - prev_tot
            didle = idle - prev_idle
            return round(max(0.0, min(100.0, (1.0 - (didle / dtot)) * 100.0)), 1)
    except Exception:
        pass
    return 0.0


def _read_linux_ram():
    if not os.path.exists("/proc/meminfo"):
        return 0.0
    try:
        mem_total = 0
        mem_avail = 0
        with open("/proc/meminfo", "r", encoding="ascii", errors="ignore") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    mem_total = int(line.split()[1]) * 1024
                elif line.startswith("MemAvailable:"):
                    mem_avail = int(line.split()[1]) * 1024
                if mem_total and mem_avail:
                    break
        if mem_total > 0:
            used = max(0, mem_total - mem_avail)
            _TELEM_STATE["ram_total_bytes"] = mem_total
            _TELEM_STATE["ram_used_bytes"] = used
            return round((used * 100.0) / mem_total, 1)
    except Exception:
        pass
    return 0.0


def _read_linux_nic_bytes():
    if not os.path.exists("/proc/net/dev"):
        return 0, 0
    rx_sum = 0
    tx_sum = 0
    try:
        with open("/proc/net/dev", "r", encoding="ascii", errors="ignore") as f:
            for line in f.readlines()[2:]:
                if ":" not in line:
                    continue
                iface, rest = line.split(":", 1)
                iface = iface.strip()
                if iface == "lo" or iface.startswith(("docker", "veth", "br-", "tun", "wg", "CloudflareWARP")):
                    continue
                cols = rest.split()
                if len(cols) >= 9:
                    rx_sum += int(cols[0])
                    tx_sum += int(cols[8])
    except Exception:
        pass
    return rx_sum, tx_sum


def load_telemetry_history():
    if not os.path.exists(TELEMETRY_FILE):
        return
    try:
        with open(TELEMETRY_FILE, "r", encoding="utf-8") as f:
            raw = json.load(f)
        if not isinstance(raw, dict):
            return
        with TELEM_LOCK:
            for pt in raw.get("fast", [])[-720:]:
                if isinstance(pt, dict) and "ts" in pt:
                    TELEM_FAST.append(pt)
            for pt in raw.get("long", [])[-1440:]:
                if isinstance(pt, dict) and "ts" in pt:
                    TELEM_LONG.append(pt)
    except Exception:
        pass


def save_telemetry_history():
    try:
        os.makedirs(os.path.dirname(TELEMETRY_FILE), exist_ok=True)
        with TELEM_LOCK:
            payload = {"fast": list(TELEM_FAST), "long": list(TELEM_LONG)}
        tmp = TELEMETRY_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f)
        os.replace(tmp, TELEMETRY_FILE)
    except Exception:
        pass


def sample_telemetry_once():
    now = time.time()
    dt = now - _TELEM_STATE["last_ts"] if _TELEM_STATE["last_ts"] > 0 else 0.0
    _TELEM_STATE["last_ts"] = now

    try:
        l1, l5, l15 = os.getloadavg()
    except (AttributeError, OSError):
        l1, l5, l15 = 0.0, 0.0, 0.0

    cpu_pct = _read_linux_cpu_percent()
    ram_pct = _read_linux_ram()
    nic_rx_tot, nic_tx_tot = _read_linux_nic_bytes()

    nic_rx_bps = 0
    nic_tx_bps = 0
    if dt > 0.5 and _TELEM_STATE["nic_rx"] is not None:
        if nic_rx_tot >= _TELEM_STATE["nic_rx"]:
            nic_rx_bps = int((nic_rx_tot - _TELEM_STATE["nic_rx"]) / dt)
        if nic_tx_tot >= _TELEM_STATE["nic_tx"]:
            nic_tx_bps = int((nic_tx_tot - _TELEM_STATE["nic_tx"]) / dt)
    _TELEM_STATE["nic_rx"] = nic_rx_tot
    _TELEM_STATE["nic_tx"] = nic_tx_tot

    cdn_ok, cdn_stats = query_cdn_bridge("/stats")
    online_devs = int(cdn_stats.get("online_devices", 0)) if cdn_ok else 0
    online_cdn = int(cdn_stats.get("online_cdn", 0)) if cdn_ok else 0
    cdn_rx_bps = 0
    cdn_tx_bps = 0
    if cdn_ok:
        crx = int(cdn_stats.get("total_bytes_down", 0))
        ctx = int(cdn_stats.get("total_bytes_up", 0))
        if dt > 0.5 and _TELEM_STATE["cdn_rx"] is not None:
            if crx >= _TELEM_STATE["cdn_rx"]:
                cdn_rx_bps = int((crx - _TELEM_STATE["cdn_rx"]) / dt)
            if ctx >= _TELEM_STATE["cdn_tx"]:
                cdn_tx_bps = int((ctx - _TELEM_STATE["cdn_tx"]) / dt)
        _TELEM_STATE["cdn_rx"] = crx
        _TELEM_STATE["cdn_tx"] = ctx

    m = read_metrics()
    mvals = m.get("values", {}) if m.get("available") else {}
    live_sess = int(mvals.get("tproxy_sessions_live", 0))
    live_streams = int(mvals.get("tproxy_streams_live", 0))
    tp_rx_bps = 0
    tp_tx_bps = 0
    if m.get("available"):
        # Sum any tproxy_bytes_down_total / tproxy_bytes_up_total labels
        tp_down_tot = sum(v for k, v in mvals.items() if "bytes_down" in k)
        tp_up_tot = sum(v for k, v in mvals.items() if "bytes_up" in k)
        if dt > 0.5 and _TELEM_STATE["tp_rx"] is not None:
            if tp_down_tot >= _TELEM_STATE["tp_rx"]:
                tp_rx_bps = int((tp_down_tot - _TELEM_STATE["tp_rx"]) / dt)
            if tp_up_tot >= _TELEM_STATE["tp_tx"]:
                tp_tx_bps = int((tp_up_tot - _TELEM_STATE["tp_tx"]) / dt)
        _TELEM_STATE["tp_rx"] = tp_down_tot
        _TELEM_STATE["tp_tx"] = tp_up_tot

    eff_rx = cdn_rx_bps if cdn_ok else (tp_rx_bps or nic_rx_bps)
    eff_tx = cdn_tx_bps if cdn_ok else (tp_tx_bps or nic_tx_bps)

    pt = {
        "ts": int(now),
        "l1": round(float(l1), 2),
        "l5": round(float(l5), 2),
        "l15": round(float(l15), 2),
        "cpu": cpu_pct,
        "ram": ram_pct,
        "rx": eff_rx,
        "tx": eff_tx,
        "nrx": nic_rx_bps,
        "ntx": nic_tx_bps,
        "dev": online_devs if cdn_ok else live_sess,
        "cdn": online_cdn,
        "ses": live_sess,
        "str": live_streams
    }

    bucket_min = int(now) // 60
    with TELEM_LOCK:
        TELEM_FAST.append(pt)
        if bucket_min != _TELEM_STATE["last_long_bucket"]:
            _TELEM_STATE["last_long_bucket"] = bucket_min
            # Aggregate last ~12 fast samples into 1-minute point (preserving peak spikes!)
            recent = list(TELEM_FAST)[-12:]
            if recent:
                agg = {
                    "ts": int(now),
                    "l1": max(x["l1"] for x in recent),
                    "l5": round(sum(x["l5"] for x in recent) / len(recent), 2),
                    "l15": round(sum(x["l15"] for x in recent) / len(recent), 2),
                    "cpu": max(x["cpu"] for x in recent),
                    "ram": round(sum(x["ram"] for x in recent) / len(recent), 1),
                    "rx": max(x["rx"] for x in recent),
                    "tx": max(x["tx"] for x in recent),
                    "nrx": max(x["nrx"] for x in recent),
                    "ntx": max(x["ntx"] for x in recent),
                    "dev": max(x["dev"] for x in recent),
                    "cdn": max(x["cdn"] for x in recent),
                    "ses": max(x["ses"] for x in recent),
                    "str": max(x["str"] for x in recent)
                }
                TELEM_LONG.append(agg)

    if now - _TELEM_STATE["last_save_ts"] >= 60:
        _TELEM_STATE["last_save_ts"] = now
        save_telemetry_history()


def telemetry_sampler_worker():
    while True:
        try:
            sample_telemetry_once()
        except Exception:
            pass
        time.sleep(5)


def get_telemetry_payload(rng="15m"):
    now = int(time.time())
    rng = (rng or "15m").lower()
    windows = {
        "5m": (300, "fast", 5),
        "15m": (900, "fast", 5),
        "1h": (3600, "fast", 5),
        "6h": (21600, "long", 60),
        "24h": (86400, "long", 60),
    }
    win_sec, src_name, step_sec = windows.get(rng, (900, "fast", 5))
    cutoff = now - win_sec
    with TELEM_LOCK:
        if src_name == "fast":
            pts = [p for p in TELEM_FAST if p["ts"] >= cutoff]
        else:
            pts = [p for p in TELEM_LONG if p["ts"] >= cutoff]
            # Append latest fast points after last minute bucket for live tail
            last_ts = pts[-1]["ts"] if pts else cutoff
            pts.extend([p for p in TELEM_FAST if p["ts"] > last_ts and p["ts"] >= cutoff])

    return {
        "ok": True,
        "range": rng,
        "step_sec": step_sec,
        "cores": os.cpu_count() or 1,
        "ram_total_gb": round(_TELEM_STATE["ram_total_bytes"] / (1024 ** 3), 2) if _TELEM_STATE["ram_total_bytes"] else 0,
        "ram_used_gb": round(_TELEM_STATE["ram_used_bytes"] / (1024 ** 3), 2) if _TELEM_STATE["ram_used_bytes"] else 0,
        "points": pts
    }


if __name__ == "__main__":
    load_telemetry_history()
    sample_telemetry_once()
    atexit.register(save_telemetry_history)
    telem_thr = threading.Thread(target=telemetry_sampler_worker, daemon=True)
    telem_thr.start()

    server = QuietThreadingHTTPServer(("127.0.0.1", ADMIN_PORT), Handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        save_telemetry_history()
        server.server_close()
