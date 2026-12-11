#!/usr/bin/env python3
"""Loopback admin API with dynamic admin path, persistent profiles, dd-secrets, and site presets."""
import base64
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
import tempfile
import time
import zipfile
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlparse
from urllib.request import urlopen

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
XRAY_SOCKS_PORT = 11808
XRAY_HTTP_PORT = 11809
XRAY_TPROXY_PORT = 12346
XRAY_MULTI_SOCKS_BASE = 11810
DIRECT_BACKEND = "127.0.0.1:9067"
XRAY_BACKEND = "127.0.0.1:9068"
XRAY_MTPROXY_BASE_PORT = 9068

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
        elif src in ("tproxy", "mtproxy", "admin"):
            unit_map = {
                "tproxy": "tproxy-server.service",
                "mtproxy": "mtproxy.service",
                "admin": "tproxy-admin.service",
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


def load_profiles_data():
    try:
        if not os.path.exists(PROFILES):
            return []
        with open(PROFILES, encoding="utf-8") as stream:
            data = json.load(stream)
        return data.get("profiles", [])
    except Exception:
        return []


def save_profiles_data(profiles_list):
    if not isinstance(profiles_list, list):
        raise ValueError("Профили должны быть списком")
    names = set()
    validated = []
    for p in profiles_list:
        name = str(p.get("name", "")).strip()
        secret = str(p.get("secret", "")).strip().lower()
        backend = str(p.get("backend", "127.0.0.1:9067")).strip()
        carrier = str(p.get("carrier_mode", "https")).strip()

        if not name:
            raise ValueError("Имя устройства не может быть пустым")
        if name in names:
            raise ValueError(f"Дубликат имени устройства: {name}")
        names.add(name)

        if carrier not in PROTOCOLS:
            raise ValueError(f"Неизвестный протокол: {carrier}")
            
        if len(secret) not in (32, 34) or not re.match(r"^[0-9a-f]+$", secret):
            raise ValueError(f"Секрет для {name} должен быть 32 hex или 34 hex (с dd)")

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

        # 0 означает "без лимита" - в таком случае блок limits для max_sessions не создается
        if max_sessions > 0 or max_streams > 0:
            item["limits"] = {}
            if max_sessions > 0:
                item["limits"]["max_sessions"] = max_sessions
            if max_streams > 0:
                item["limits"]["max_streams"] = max_streams

        validated.append(item)

    temp_file = PROFILES + ".tmp"
    with open(temp_file, "w", encoding="utf-8") as stream:
        json.dump({"profiles": validated}, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    os.chmod(temp_file, 0o644)
    os.replace(temp_file, PROFILES)
    
    run("/usr/bin/install", "-o", "tproxy", "-g", "tproxy", "-m", "0400", PROFILES, "/run/tproxy-server/profiles.json")
    run("systemctl", "restart", "tproxy-server.service", "mtproxy.service")
    _, mx_code = run("systemctl", "is-active", "mtproxy-xray.service")
    if mx_code == 0:
        run("systemctl", "restart", "mtproxy-xray.service")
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


def set_promo_tag(tag):
    tag = tag.strip().lower()
    if tag and not re.match(r"^[0-9a-f]{32}$", tag):
        raise ValueError("Тег прокси должен быть ровно 32 hex-символа от @MTProxybot")
    
    workers = "1"
    max_conn = "4096"
    if os.path.exists(MTPROXY_ENV):
        with open(MTPROXY_ENV, "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("MTPROXY_WORKERS="):
                    workers = line.strip().split("=", 1)[1]
                elif line.startswith("MTPROXY_MAX_CONNECTIONS="):
                    max_conn = line.strip().split("=", 1)[1]

    with open(MTPROXY_ENV, "w", encoding="utf-8") as f:
        f.write(f"MTPROXY_WORKERS={workers}\n")
        f.write(f"MTPROXY_MAX_CONNECTIONS={max_conn}\n")
        f.write(f"MTPROXY_TAG={tag}\n")
    
    run("systemctl", "restart", "mtproxy.service")
    return tag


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


def sync_nginx_profile_paths(paths_map):
    # Add/update Nginx location rewrites for per-profile custom paths if Nginx config exists
    conf_dir = "/etc/nginx/sites-enabled"
    if not os.path.isdir(conf_dir):
        return
    global_bp = get_base_path()
    target_prefix = f"/{global_bp}" if global_bp else ""
    snippet_path = "/etc/nginx/tproxy-custom-paths.conf"
    lines = ["# Auto-generated per-profile paths"]
    for prof_name, raw_p in paths_map.items():
        cp = str(raw_p or "").strip().strip("/")
        if not cp or cp == global_bp or any(c in cp for c in (" ", ";", "{", "}", "\\", "$")):
            continue
        lines.append(f"location ^~ /{cp}/ {{ rewrite ^/{cp}/(.*)$ {target_prefix}/$1 break; proxy_pass http://127.0.0.1:8082; proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection \"upgrade\"; proxy_set_header Host $host; }}")
    try:
        with open(snippet_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        for fn in os.listdir(conf_dir):
            fp = os.path.join(conf_dir, fn)
            if os.path.isfile(fp) and "tproxy-" in fn:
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

    ob = dict(outbound_obj)
    ob["tag"] = "proxy-out"
    outbounds = [ob, {"protocol": "freedom", "tag": "direct"}]
    rules = [{"type": "field", "inboundTag": ["socks-in", "http-in", "tproxy-in"], "outboundTag": "proxy-out"}]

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
import json, os, signal, subprocess, sys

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
                    if bp >= {XRAY_MTPROXY_BASE_PORT}:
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
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        item = cookie.get("tproxy_admin")
        if not item:
            return None
        token = item.value
        created = SESSIONS.get(token)
        if not created or time.time() - created > 7 * 24 * 3600:
            SESSIONS.pop(token, None)
            return None
        return token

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

        if not self.authorized():
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Необходима авторизация", "auth": False})
            return

        if path == "/api/health":
            relay, r_code = run("systemctl", "is-active", "tproxy-server.service")
            admin, a_code = run("systemctl", "is-active", "tproxy-admin.service")
            mtproxy, m_code = run("systemctl", "is-active", "mtproxy.service")
            warp, _ = run("warp-cli", "status")
            self.send_json(200, {
                "ok": (r_code == 0 and a_code == 0 and m_code == 0),
                "relay": relay or "unknown",
                "admin": admin or "unknown",
                "mtproxy": mtproxy or "unknown",
                "warp": is_warp_connected(warp),
                "hostname": self.get_hostname(),
                "base_path": get_base_path(),
                "admin_path": ADMIN_PATH,
                "time": int(time.time())
            })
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
            self.send_json(200, {"tag": get_promo_tag()})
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
            profiles = load_profiles_data()
            host = self.get_hostname()
            bp = get_base_path()
            paths_map = load_json_dict(PROFILE_PATHS_FILE)
            metrics_data = read_metrics()
            prof_sessions = metrics_data.get("profile_sessions", {})
            total_live = int(metrics_data.get("values", {}).get("tproxy_sessions_live", 0))

            enriched = []
            for p in profiles:
                sec = p.get("secret", "")
                name = p.get("name", "")
                limits = p.get("limits") or {}
                custom_path = str(paths_map.get(name, "")).strip("/")
                eff_bp = custom_path or bp
                srv = f"{host}/{eff_bp}" if eff_bp else host
                srv_enc = quote(srv, safe="")
                
                active_count = prof_sessions.get(name, 0)
                if not prof_sessions and len(profiles) == 1 and total_live > 0:
                    active_count = total_live

                enriched.append({
                    "name": name,
                    "secret": sec,
                    "carrier_mode": p.get("carrier_mode", "https"),
                    "backend": p.get("backend", "127.0.0.1:9067"),
                    "custom_path": custom_path,
                    "max_sessions": limits.get("max_sessions", 0),
                    "max_streams": limits.get("max_streams", 0),
                    "active_sessions": active_count,
                    "link_https": f"https://t.me/webproxy?server={srv_enc}&secret={sec}",
                    "link_tg": f"tg://webproxy?server={srv_enc}&secret={sec}"
                })
            self.send_json(200, {"profiles": enriched, "hostname": host, "base_path": bp, "total_sessions_live": total_live})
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
            profs = load_profiles_data()
            prof_routes = [
                {
                    "name": p.get("name", ""),
                    "carrier_mode": p.get("carrier_mode", "https"),
                    "backend": p.get("backend", DIRECT_BACKEND),
                    "via_xray": str(p.get("backend", DIRECT_BACKEND)) != DIRECT_BACKEND,
                    "outbound_id": routing_map.get(p.get("name", ""), store.get("active_id", "")) if str(p.get("backend", DIRECT_BACKEND)) != DIRECT_BACKEND else ""
                }
                for p in profs
            ]
            self.send_json(200, {
                "installed": installed,
                "version": ver,
                "xray_active": x_code == 0,
                "mtproxy_xray_active": mx_code == 0,
                "socks_port": XRAY_SOCKS_PORT,
                "http_port": XRAY_HTTP_PORT,
                "xray_backend": XRAY_BACKEND,
                "direct_backend": DIRECT_BACKEND,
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
                token = secrets.token_urlsafe(32)
                SESSIONS[token] = time.time()
                self.send_json(200, {"ok": True, "token": token, "admin_path": ADMIN_PATH}, {
                    "Set-Cookie": f"tproxy_admin={token}; Path=/; HttpOnly; SameSite=Lax"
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
            self.send_json(200, {"ok": True}, {"Set-Cookie": "tproxy_admin=; Path=/; Max-Age=0"})
        elif path == "/api/promo":
            try:
                data = self.body_json()
                tag = str(data.get("tag", "")).strip()
                saved_tag = set_promo_tag(tag)
                self.send_json(200, {"ok": True, "tag": saved_tag})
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
                self.send_json(200, {"ok": True, "profiles": saved})
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
        elif path == "/api/profiles/delete":
            try:
                data = self.body_json()
                name = str(data.get("name", "")).strip()
                current = load_profiles_data()
                filtered = [p for p in current if p.get("name") != name]
                if len(filtered) == len(current):
                    raise ValueError(f"Профиль {name} не найден")
                if not filtered:
                    raise ValueError("Нельзя удалить единственный профиль")
                saved = save_profiles_data(filtered)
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
                    run("systemctl", "restart", "mtproxy-xray.service")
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


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", ADMIN_PORT), Handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
