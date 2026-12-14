#!/usr/bin/env bash
set -euo pipefail

# ─── Colors ───────────────────────────────────────────────────────────────
R='\033[0;31m' G='\033[0;32m' Y='\033[0;33m' B='\033[0;34m'
C='\033[0;36m' M='\033[0;35m' W='\033[1;37m' D='\033[0m'
ok()   { echo -e "${G}[✓]${D} $*"; }
fail() { echo -e "${R}[✗]${D} $*"; exit 1; }
info() { echo -e "${C}[i]${D} $*"; }
warn() { echo -e "${Y}[!]${D} $*"; }
ask()  { echo -e "${W}$1${D}"; }

# ─── Root check ──────────────────────────────────────────────────────────
[[ "${EUID}" -ne 0 ]] && fail "Запустите от root: sudo bash install.sh"

# ─── Helpers: проверка свободных портов ─────────────────────────────────
is_port_free() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    ! ss -lntH "sport = :${port}" 2>/dev/null | grep -q .
  else
    python3 -c "import socket,sys; s=socket.socket(); rc=s.connect_ex(('127.0.0.1',${port})); s.close(); sys.exit(0 if rc!=0 else 1)"
  fi
}

find_free_port() {
  local port="$1"
  while ! is_port_free "$port"; do
    port=$((port + 1))
  done
  echo "$port"
}

# ─── Определение источника файлов (локально или GitHub) ──────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMP_DIR=""
cleanup() { [[ -n "$TEMP_DIR" && -d "$TEMP_DIR" ]] && rm -rf "$TEMP_DIR"; }
trap cleanup EXIT

if [[ -f "${SCRIPT_DIR}/admin/admin.py" && -d "${SCRIPT_DIR}/sites" ]]; then
  DEPLOY_DIR="$SCRIPT_DIR"
  ok "Используются локальные файлы проекта: ${DEPLOY_DIR}"
else
  ASSETS_REPO="https://github.com/VSd223/tproxy-web-ui.git"
  info "Скачиваю компоненты Web-панели и сайты..."
  TEMP_DIR="$(mktemp -d /tmp/tproxy-deploy.XXXXXX)"
  git clone --depth 1 "$ASSETS_REPO" "$TEMP_DIR" --quiet || fail "Не удалось скачать репозиторий с GitHub!"
  DEPLOY_DIR="$TEMP_DIR"
  ok "Файлы панели успешно загружены"
fi

GATEWAY="nginx"
if systemctl is-active --quiet caddy 2>/dev/null; then
  GATEWAY="caddy"
elif systemctl is-active --quiet nginx 2>/dev/null || command -v nginx >/dev/null 2>&1; then
  GATEWAY="nginx"
elif command -v caddy >/dev/null 2>&1; then
  GATEWAY="caddy"
fi

echo -e "
${B}╔══════════════════════════════════════════════════════════╗
║${W}     TProxy Web UI — Скрытный WEB-прокси для Telegram   ${B}║
║${W}   (Поддержка занятых 80/443, свой сайт, мульти-домен)  ${B}║
╚══════════════════════════════════════════════════════════╝${D}
"

if ! is_port_free 80 || ! is_port_free 443; then
  info "Порты 80/443 уже заняты (${GATEWAY}) — будет добавлен отдельный виртуальный хост без остановки текущих сайтов."
fi

# ─── Site / Upstream selection ───────────────────────────────────────────
ask "Выберите источник сайта-маскировки:"
echo -e "  ${C}0${D}) Использовать уже запущенный сайт (например http://127.0.0.1:8000)"
echo -e "  ${C}1${D}) История ВКонтакте"
echo -e "  ${C}2${D}) История Telegram"
echo -e "  ${C}3${D}) История Instagram"
echo -e "  ${C}4${D}) История YouTube"
echo -e "  ${C}5${D}) История Одноклассников"
echo -e "  ${C}6${D}) О кошках"
echo -e "  ${C}7${D}) О собаках"
echo -e "  ${C}8${D}) О белых песцах"
echo -e "  ${C}9${D}) О музыке"
echo -e "  ${C}10${D}) О программировании"
echo -e "  ${C}11${D}) Своя папка со статикой на диске"
echo ""
read -rp "Номер [0-11, по умолчанию 2]: " SITE_NUM
SITE_NUM="${SITE_NUM:-2}"

SITE_MODE="preset"
PUBLIC_UPSTREAM=""
PUBLIC_DIR="/srv/tproxy-site"
SITE_KEY="telegram"

if [[ "$SITE_NUM" == "0" ]]; then
  SITE_MODE="upstream"
  read -rp "Локальный URL уже работающего сайта [http://127.0.0.1:8000]: " PUBLIC_UPSTREAM
  PUBLIC_UPSTREAM="${PUBLIC_UPSTREAM:-http://127.0.0.1:8000}"
elif [[ "$SITE_NUM" == "11" ]]; then
  SITE_MODE="custom_dir"
  read -rp "Путь к папке с index.html [/srv/tproxy-site]: " CUSTOM_DIR
  PUBLIC_DIR="${CUSTOM_DIR:-/srv/tproxy-site}"
  mkdir -p "$PUBLIC_DIR"
else
  declare -A SITES=(
    [1]="vk" [2]="telegram" [3]="instagram" [4]="youtube" [5]="odnoklassniki"
    [6]="cats" [7]="dogs" [8]="foxes" [9]="music" [10]="coding"
  )
  SITE_KEY="${SITES[$SITE_NUM]:-telegram}"
fi

# ─── Domain, base_path & email ───────────────────────────────────────────
read -rp "Домен или поддомен (например web.example.com): " DOMAIN
[[ -z "$DOMAIN" ]] && fail "Домен не может быть пустым"

read -rp "Email для SSL (Enter = admin@${DOMAIN}): " EMAIL
EMAIL="${EMAIL:-admin@${DOMAIN}}"

ask "Секретный путь (base_path) для WEB-прокси (Enter = без пути, просто домен):"
read -rp "Путь [без пути]: " USER_BASE_PATH
BASE_PATH="${USER_BASE_PATH:-}"
BASE_PATH="${BASE_PATH#/}"
BASE_PATH="${BASE_PATH%/}"

# ─── Автоподбор свободных внутренних портов ──────────────────────────────
TPROXY_PORT_DEF=$(find_free_port 8080)
TPROXY_ADMIN_PORT_DEF=$(find_free_port $((TPROXY_PORT_DEF + 1)))
MTPROXY_PORT_DEF=$(find_free_port 9067)
MTPROXY_STATS_PORT_DEF=$(find_free_port 8888)
WEB_ADMIN_PORT_DEF=$(find_free_port 9090)

info "Подобраны свободные локальные порты: tproxy=${TPROXY_PORT_DEF}, admin_metrics=${TPROXY_ADMIN_PORT_DEF}, mtproxy=${MTPROXY_PORT_DEF}, web_ui=${WEB_ADMIN_PORT_DEF}"
read -rp "Порт tproxy-server [${TPROXY_PORT_DEF}]: " TPROXY_PORT
TPROXY_PORT="${TPROXY_PORT:-$TPROXY_PORT_DEF}"
read -rp "Порт метрик/readyz [${TPROXY_ADMIN_PORT_DEF}]: " TPROXY_ADMIN_PORT
TPROXY_ADMIN_PORT="${TPROXY_ADMIN_PORT:-$TPROXY_ADMIN_PORT_DEF}"
read -rp "Порт MTProxy [${MTPROXY_PORT_DEF}]: " MTPROXY_PORT
MTPROXY_PORT="${MTPROXY_PORT:-$MTPROXY_PORT_DEF}"
MTPROXY_STATS_PORT="${MTPROXY_STATS_PORT_DEF}"
WEB_ADMIN_PORT="${WEB_ADMIN_PORT_DEF}"

# ─── Management Mode ───────────────────────────────────────────────────
CARRIER="https"
PROMO_TAG=""

ask "Установить Web-панель управления в браузере? [Y/n]:"
read -rp "Выбор [Y]: " USER_WEB_CHOICE
USER_WEB_CHOICE="${USER_WEB_CHOICE:-y}"
if [[ "${USER_WEB_CHOICE,,}" == "y" ]]; then
  WEB_PANEL="yes"
  DEFAULT_ADMIN_PATH="panel_$(openssl rand -hex 5)"
  ask "Секретный путь для веб-панели (для защиты от сканеров):"
  read -rp "Путь [${DEFAULT_ADMIN_PATH}]: " USER_ADMIN_PATH
  ADMIN_PATH="${USER_ADMIN_PATH:-$DEFAULT_ADMIN_PATH}"
  ADMIN_PATH="${ADMIN_PATH#/}"
  ADMIN_PATH="${ADMIN_PATH%/}"
else
  WEB_PANEL="no"
  ADMIN_PATH="disabled"
fi

# ─── Install dependencies ───────────────────────────────────────────────
info "Устанавливаю системные зависимости..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
PACKAGES=(
  curl git build-essential libssl-dev zlib1g-dev
  ca-certificates nftables python3 python3-pip openssl
)
if [[ "$GATEWAY" == "nginx" ]]; then
  PACKAGES+=(nginx certbot python3-certbot-nginx)
fi
apt-get install -y -qq --no-install-recommends "${PACKAGES[@]}" >/dev/null 2>&1
ok "Зависимости установлены"

# ─── Тюнинг nf_conntrack чтобы не падали соединения под нагрузкой ────────
if [[ -f /proc/sys/net/netfilter/nf_conntrack_max ]]; then
  CUR_CT=$(cat /proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null || echo 0)
  if [[ "$CUR_CT" -lt 65536 ]]; then
    echo "net.netfilter.nf_conntrack_max = 262144" > /etc/sysctl.d/99-conntrack.conf
    sysctl -q -p /etc/sysctl.d/99-conntrack.conf 2>/dev/null || true
    ok "Лимит nf_conntrack_max увеличен до 262144"
  fi
fi

# ─── Прокси для скачивания (WARP Proxy / внешний SOCKS5/HTTP) ────────────
DOWNLOAD_PROXY=""

setup_download_proxy() {
  local reason="${1:-Не удалось напрямую подключиться к ресурсу (Telegram / GitHub).}"
  echo ""
  warn "$reason"
  echo -e "${W}Выберите способ проксирования ТОЛЬКО для скачивания файлов (весь трафик сервера не затрагивается):${D}"
  echo "  1) Установить/запустить Cloudflare WARP в режиме Proxy (socks5h://127.0.0.1:40000)"
  echo "  2) Указать свой прокси (SOCKS5 или HTTP, например socks5h://127.0.0.1:10808)"
  echo "  3) Продолжить напрямую без прокси"
  read -rp "Выбор [1-3]: " PX_CHOICE

  case "${PX_CHOICE:-3}" in
    1)
      if ! command -v warp-cli &>/dev/null; then
        info "Устанавливаю Cloudflare WARP (режим Proxy)..."
        curl -fsSL https://pkg.cloudflareclient.com/pubkey.gpg | gpg --yes --dearmor --output /usr/share/keyrings/cloudflare-warp-archive-keyring.gpg
        echo "deb [signed-by=/usr/share/keyrings/cloudflare-warp-archive-keyring.gpg] https://pkg.cloudflareclient.com/ $(lsb_release -cs) main" | tee /etc/apt/sources.list.d/cloudflare-client.list >/dev/null
        apt-get update -qq && apt-get install -y -qq cloudflare-warp >/dev/null 2>&1
      fi
      warp-cli --accept-tos registration new >/dev/null 2>&1 || warp-cli --accept-tos register >/dev/null 2>&1 || true
      warp-cli --accept-tos mode proxy >/dev/null 2>&1 || true
      warp-cli --accept-tos connect >/dev/null 2>&1 || true
      sleep 3
      DOWNLOAD_PROXY="socks5h://127.0.0.1:40000"
      ok "WARP Proxy активен: ${DOWNLOAD_PROXY} (используется только для скачивания)"
      ;;
    2)
      read -rp "Введите URL прокси (например socks5h://127.0.0.1:10808 или http://127.0.0.1:8080): " CUSTOM_PX
      if [[ -n "$CUSTOM_PX" ]]; then
        DOWNLOAD_PROXY="$CUSTOM_PX"
        ok "Будет использован прокси для скачивания: ${DOWNLOAD_PROXY}"
      fi
      ;;
    *)
      DOWNLOAD_PROXY=""
      ;;
  esac
}

curl_dl() {
  if [[ -n "$DOWNLOAD_PROXY" ]]; then
    curl --proxy "$DOWNLOAD_PROXY" "$@"
  else
    curl "$@"
  fi
}

with_dl_proxy() {
  if [[ -n "$DOWNLOAD_PROXY" ]]; then
    ALL_PROXY="$DOWNLOAD_PROXY" all_proxy="$DOWNLOAD_PROXY" HTTPS_PROXY="$DOWNLOAD_PROXY" https_proxy="$DOWNLOAD_PROXY" HTTP_PROXY="$DOWNLOAD_PROXY" http_proxy="$DOWNLOAD_PROXY" "$@"
  else
    "$@"
  fi
}

# Проверяем доступность core.telegram.org и GitHub заранее
if ! curl -fsSL --max-time 5 https://core.telegram.org/getProxySecret -o /dev/null 2>/dev/null || ! curl -fsSL --max-time 5 https://github.com -o /dev/null 2>/dev/null; then
  setup_download_proxy "Прямой доступ к core.telegram.org или github.com ограничен."
fi

# ─── Go check ───────────────────────────────────────────────────────────
if ! command -v go &>/dev/null; then
  info "Устанавливаю Go 1.23..."
  GO_VER="1.23.1"
  rm -rf /usr/local/go
  curl_dl -sL "https://go.dev/dl/go${GO_VER}.linux-amd64.tar.gz" | tar -C /usr/local -xzf -
  echo 'export PATH=$PATH:/usr/local/go/bin' > /etc/profile.d/go.sh
  export PATH=$PATH:/usr/local/go/bin
  ok "Go установлен"
fi

# ─── Clone & Build ──────────────────────────────────────────────────────
WORKDIR="/root/tproxy-work"
mkdir -p "$WORKDIR"
if [[ -d "$WORKDIR/tproxy-server/.git" ]]; then
  with_dl_proxy git -C "$WORKDIR/tproxy-server" pull --quiet 2>/dev/null || true
else
  if ! with_dl_proxy git clone --depth 1 https://github.com/telegramdesktop/tproxy-server.git "$WORKDIR/tproxy-server" --quiet; then
    setup_download_proxy "Не удалось клонировать tproxy-server с GitHub."
    with_dl_proxy git clone --depth 1 https://github.com/telegramdesktop/tproxy-server.git "$WORKDIR/tproxy-server" --quiet || fail "Ошибка скачивания tproxy-server"
  fi
fi

info "Собираю tproxy-server..."
cd "$WORKDIR/tproxy-server"
go build -trimpath -o tproxy-server ./cmd/tproxy-server || fail "Ошибка сборки tproxy-server"
install -m 0755 tproxy-server /usr/local/bin/tproxy-server
ok "tproxy-server собран"

info "Собираю официальный MTProxy..."
if ! with_dl_proxy bash deploy/install-mtproxy.sh 2>&1 | tail -1; then
  setup_download_proxy "Не удалось скачать или собрать MTProxy."
  with_dl_proxy bash deploy/install-mtproxy.sh 2>&1 | tail -1 || fail "Ошибка сборки MTProxy"
fi
ok "MTProxy собран"

# ─── User & System Setup ────────────────────────────────────────────────
id tproxy &>/dev/null || useradd --system --home /nonexistent --shell /usr/sbin/nologin tproxy
id mtproxy &>/dev/null || useradd --system --home /nonexistent --shell /usr/sbin/nologin mtproxy
mkdir -p /etc/tproxy-server /etc/mtproxy /var/log/tproxy /opt/tproxy-admin /opt/tproxy-sites "$PUBLIC_DIR"

# ─── Download Telegram DC Configs ──────────────────────────────────────
if [[ ! -s /etc/mtproxy/proxy-secret ]]; then
  if ! curl_dl -fsSL --max-time 10 https://core.telegram.org/getProxySecret -o /etc/mtproxy/proxy-secret; then
    setup_download_proxy "Не удалось скачать proxy-secret с core.telegram.org."
    curl_dl -fsSL --max-time 15 https://core.telegram.org/getProxySecret -o /etc/mtproxy/proxy-secret || fail "Не удалось скачать proxy-secret"
  fi
fi
if [[ ! -s /etc/mtproxy/proxy-multi.conf ]]; then
  if ! curl_dl -fsSL --max-time 10 https://core.telegram.org/getProxyConfig -o /etc/mtproxy/proxy-multi.conf; then
    setup_download_proxy "Не удалось скачать proxy-multi.conf с core.telegram.org."
    curl_dl -fsSL --max-time 15 https://core.telegram.org/getProxyConfig -o /etc/mtproxy/proxy-multi.conf || fail "Не удалось скачать proxy-multi.conf"
  fi
fi

# ─── Save/Preserve Database & Secrets ──────────────────────────────────
SECRET="dd$(openssl rand -hex 16)"
ADMIN_USER="admin"
ADMIN_PASSWORD=$(openssl rand -hex 16)
ADMIN_SALT=$(openssl rand -hex 16)
ADMIN_PASSWORD_HASH=$(ADMIN_PASSWORD="$ADMIN_PASSWORD" ADMIN_SALT="$ADMIN_SALT" python3 -c 'import hashlib,os; print(os.environ["ADMIN_SALT"]+"$"+hashlib.pbkdf2_hmac("sha256",os.environ["ADMIN_PASSWORD"].encode(),bytes.fromhex(os.environ["ADMIN_SALT"]),210000).hex())')

if [[ ! -s /etc/tproxy-server/token.key ]]; then
  TOKEN_UMASK="$(umask)"
  umask 077
  dd if=/dev/urandom of=/etc/tproxy-server/token.key bs=32 count=1 status=none
  umask "$TOKEN_UMASK"
fi
chmod 0600 /etc/tproxy-server/token.key

if [[ ! -s /etc/tproxy-server/profiles.json ]]; then
  cat > /etc/tproxy-server/profiles.json <<PROF
{
  "profiles": [
    {
      "name": "Основное устройство",
      "secret": "${SECRET}",
      "backend": "127.0.0.1:${MTPROXY_PORT}",
      "carrier_mode": "${CARRIER}"
    }
  ]
}
PROF
else
  SECRET=$(python3 -c 'import json; print(json.load(open("/etc/tproxy-server/profiles.json"))["profiles"][0]["secret"])' 2>/dev/null || echo "$SECRET")
fi
chmod 0644 /etc/tproxy-server/profiles.json

# Формируем config.json (поддержка public_upstream или public_dir)
python3 - <<PYCONF
import json
cfg = {
    "public_hostname": "${DOMAIN}",
    "base_path": "${BASE_PATH}",
    "listen": "127.0.0.1:${TPROXY_PORT}",
    "admin_listen": "127.0.0.1:${TPROXY_ADMIN_PORT}",
    "static_routes": "exact",
    "token_key_file": "/run/tproxy-server/token.key",
    "profiles_file": "/run/tproxy-server/profiles.json",
    "enable_pprof": False,
    "limits": {
        "max_header_bytes": 16384,
        "max_body_bytes": 2097152,
        "max_frame_payload": 1048576,
        "carrier_batch_bytes": 2097152,
        "max_streams_per_session": 128,
        "max_closed_stream_ids": 4096,
        "max_pending_per_session": 33554432,
        "max_pending_global": 536870912,
        "max_pending_items_per_session": 16384,
        "max_pending_items_global": 262144,
        "max_sessions_per_ip": 0,
        "max_sessions_global": 256,
        "max_streams_global": 4096,
        "max_backend_dials_in_flight": 256,
        "new_sessions_per_minute": 1200,
        "new_sessions_burst": 256,
        "new_streams_per_minute": 12000,
        "new_streams_burst": 1024,
        "max_bootstraps_per_ip": 0,
        "max_bootstraps_global": 512,
        "new_bootstraps_per_minute": 1200,
        "new_bootstraps_burst": 256,
        "max_profiles": 64
    },
    "timeouts": {
        "backend_dial": "5s",
        "long_poll": "25s",
        "reconnect_grace": "2m",
        "bootstrap_lifetime": "2m",
        "read_header": "10s",
        "idle": "75s",
        "shutdown": "15s"
    }
}
if "${SITE_MODE}" == "upstream":
    cfg["public_upstream"] = "${PUBLIC_UPSTREAM}"
else:
    cfg["public_dir"] = "${PUBLIC_DIR}"
with open("/etc/tproxy-server/config.json", "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2)
PYCONF
chmod 0644 /etc/tproxy-server/config.json

if [[ ! -s /etc/mtproxy/mtproxy.env ]]; then
  cat > /etc/mtproxy/mtproxy.env <<MTEOF
MTPROXY_WORKERS=1
MTPROXY_MAX_CONNECTIONS=4096
MTPROXY_PORT=${MTPROXY_PORT}
MTPROXY_STATS_PORT=${MTPROXY_STATS_PORT}
MTPROXY_TAG=${PROMO_TAG}
MTEOF
fi
chmod 0644 /etc/mtproxy/mtproxy.env

# ─── Python MTProxy Launcher ──────────────────────────────────────────
cat > /usr/local/sbin/mtproxy-launcher <<'EOF'
#!/usr/bin/env python3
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
                    env_vars[k.strip()] = v.strip().strip("\"'")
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
                if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", cand):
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
EOF
chmod 0755 /usr/local/sbin/mtproxy-launcher

# ─── Copy Camouflage Presets (только если не выбран внешний upstream) ───
cp -r "${DEPLOY_DIR}/sites/"* /opt/tproxy-sites/ 2>/dev/null || true
if [[ "$SITE_MODE" == "preset" && ! -f "${PUBLIC_DIR}/index.html" ]]; then
  cp -r "${DEPLOY_DIR}/sites/_shared/." "${PUBLIC_DIR}/" 2>/dev/null || true
  cp -r "${DEPLOY_DIR}/sites/${SITE_KEY}/." "${PUBLIC_DIR}/" 2>/dev/null || true
  echo "${SITE_KEY}" > "${PUBLIC_DIR}/.site_preset"
fi
chmod -R a+rX "$PUBLIC_DIR" /opt/tproxy-sites

# ─── Install Admin Panel API & Web UI ───────────────────────────────────
install -m 0755 "${DEPLOY_DIR}/admin/admin.py" /opt/tproxy-admin/admin.py
[[ -f "${DEPLOY_DIR}/admin/cdn_bridge.py" ]] && install -m 0755 "${DEPLOY_DIR}/admin/cdn_bridge.py" /opt/tproxy-admin/cdn_bridge.py
install -m 0755 "${DEPLOY_DIR}/admin/adminctl.py" /usr/local/sbin/tproxy-admin
install -m 0644 "${DEPLOY_DIR}/admin/admin.html" /opt/tproxy-admin/admin.html
sed -i 's/\r$//' /usr/local/sbin/tproxy-admin /opt/tproxy-admin/admin.py /opt/tproxy-admin/cdn_bridge.py /opt/tproxy-admin/admin.html /usr/local/sbin/mtproxy-launcher 2>/dev/null || true

if [[ ! -s /etc/tproxy-admin.env ]]; then
  cat > /etc/tproxy-admin.env <<AEOF
ADMIN_USER=${ADMIN_USER}
ADMIN_PASSWORD_HASH=${ADMIN_PASSWORD_HASH}
ADMIN_PATH=${ADMIN_PATH}
ADMIN_PORT=${WEB_ADMIN_PORT}
ADMIN_PROFILES=/etc/tproxy-server/profiles.json
ADMIN_METRICS=http://127.0.0.1:${TPROXY_ADMIN_PORT}/metrics
ADMIN_SITE=/opt/tproxy-admin/admin.html
ADMIN_LOG_FILE=/var/log/tproxy/tproxy.log
PUBLIC_HOSTNAME=${DOMAIN}
BASE_PATH=${BASE_PATH}
WEB_PANEL=${WEB_PANEL}
AEOF
  chmod 0600 /etc/tproxy-admin.env
fi

# ─── Systemd Services Setup ─────────────────────────────────────────────
cat > /etc/systemd/system/mtproxy.service <<'MSVC'
[Unit]
Description=Official Telegram MTProto Proxy Backend
After=network.target

[Service]
Type=simple
User=root
StandardOutput=append:/var/log/tproxy/tproxy.log
StandardError=append:/var/log/tproxy/tproxy.log
ExecStart=/usr/local/sbin/mtproxy-launcher
Restart=always
RestartSec=3s
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
MSVC

cat > /etc/systemd/system/tproxy-server.service <<TSVC
[Unit]
Description=Telegram WEB Proxy Relay
After=network-online.target mtproxy.service
Wants=network-online.target mtproxy.service

[Service]
Type=simple
User=tproxy
Group=tproxy
StandardOutput=append:/var/log/tproxy/tproxy.log
StandardError=append:/var/log/tproxy/tproxy.log
RuntimeDirectory=tproxy-server
RuntimeDirectoryMode=0750
PermissionsStartOnly=true
ExecStartPre=/usr/bin/install -o tproxy -g tproxy -m 0400 /etc/tproxy-server/token.key /run/tproxy-server/token.key
ExecStartPre=/usr/bin/install -o tproxy -g tproxy -m 0400 /etc/tproxy-server/profiles.json /run/tproxy-server/profiles.json
ExecStart=/usr/local/bin/tproxy-server -config /etc/tproxy-server/config.json
Restart=always
RestartSec=3s
TimeoutStopSec=20s
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
TSVC

cat > /etc/systemd/system/tproxy-admin.service <<ASVC
[Unit]
Description=tproxy web administration API
After=network-online.target tproxy-server.service
Wants=network-online.target

[Service]
Type=simple
User=root
Group=root
StandardOutput=append:/var/log/tproxy/tproxy.log
StandardError=append:/var/log/tproxy/tproxy.log
EnvironmentFile=/etc/tproxy-admin.env
ExecStart=/usr/bin/python3 /opt/tproxy-admin/admin.py
Restart=always
RestartSec=3s

[Install]
WantedBy=multi-user.target
ASVC

install -m 0644 "$WORKDIR/tproxy-server/deploy/refresh-mtproxy-config.service" /etc/systemd/system/ 2>/dev/null || true
install -m 0644 "$WORKDIR/tproxy-server/deploy/refresh-mtproxy-config.timer" /etc/systemd/system/ 2>/dev/null || true
install -m 0755 "$WORKDIR/tproxy-server/deploy/refresh-mtproxy-config.sh" /usr/local/sbin/refresh-mtproxy-config 2>/dev/null || true
sed -i 's/\r$//' /usr/local/sbin/refresh-mtproxy-config 2>/dev/null || true

# ─── Web Gateway (Nginx / Caddy) с проверкой существующих сертификатов ──
CERT_DIR="/etc/letsencrypt/live/${DOMAIN}"
HAS_VALID_CERT="no"
if [[ -f "${CERT_DIR}/fullchain.pem" && -f "${CERT_DIR}/privkey.pem" ]]; then
  if openssl x509 -in "${CERT_DIR}/fullchain.pem" -noout -checkend 86400 >/dev/null 2>&1; then
    HAS_VALID_CERT="yes"
    ok "Найден действующий SSL-сертификат для ${DOMAIN} — будет использован повторно!"
  fi
fi

if [[ "$GATEWAY" == "caddy" ]]; then
  CADDYFILE="/etc/caddy/Caddyfile"
  touch "$CADDYFILE"
  if ! grep -q "^${DOMAIN}[[:space:]]*{" "$CADDYFILE"; then
    {
      echo ""
      echo "${DOMAIN} {"
      echo "    tls ${EMAIL}"
      if [[ "$WEB_PANEL" == "yes" ]]; then
        echo "    handle /${ADMIN_PATH} { redir /${ADMIN_PATH}/ 308 }"
        echo "    handle_path /${ADMIN_PATH}/* { reverse_proxy 127.0.0.1:${WEB_ADMIN_PORT} }"
      fi
      echo "    handle { reverse_proxy 127.0.0.1:${TPROXY_PORT} }"
      echo "}"
    } >> "$CADDYFILE"
  fi
  systemctl reload caddy 2>/dev/null || systemctl restart caddy
else
  if [[ -d /etc/nginx/sites-available && -d /etc/nginx/sites-enabled ]]; then
    NGINX_CONF="/etc/nginx/sites-available/tproxy-${DOMAIN}.conf"
    NGINX_LINK="/etc/nginx/sites-enabled/tproxy-${DOMAIN}.conf"
  else
    NGINX_CONF="/etc/nginx/conf.d/tproxy-${DOMAIN}.conf"
    NGINX_LINK=""
  fi

  ADMIN_LOC=""
  if [[ "$WEB_PANEL" == "yes" ]]; then
    ADMIN_LOC="
    location /${ADMIN_PATH}/ {
        proxy_pass http://127.0.0.1:${WEB_ADMIN_PORT}/;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection \"upgrade\";
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }"
  fi

  if [[ "$HAS_VALID_CERT" == "yes" ]]; then
    cat > "$NGINX_CONF" <<NGINXEOF
server {
    listen 80;
    listen [::]:80;
    server_name ${DOMAIN};
    return 301 https://\$host\$request_uri;
}

server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name ${DOMAIN};

    ssl_certificate ${CERT_DIR}/fullchain.pem;
    ssl_certificate_key ${CERT_DIR}/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:${TPROXY_PORT};
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }
${ADMIN_LOC}
}
NGINXEOF
    [[ -n "$NGINX_LINK" ]] && ln -sf "$NGINX_CONF" "$NGINX_LINK"
    nginx -t && systemctl reload nginx 2>/dev/null || systemctl restart nginx
  else
    cat > "$NGINX_CONF" <<NGINXEOF
server {
    listen 80;
    listen [::]:80;
    server_name ${DOMAIN};

    location / {
        proxy_pass http://127.0.0.1:${TPROXY_PORT};
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }
${ADMIN_LOC}
}
NGINXEOF
    [[ -n "$NGINX_LINK" ]] && ln -sf "$NGINX_CONF" "$NGINX_LINK"
    nginx -t && systemctl reload nginx 2>/dev/null || systemctl restart nginx
    info "Выпускаю SSL-сертификат Let's Encrypt через Certbot..."
    certbot --nginx -d "${DOMAIN}" --non-interactive --agree-tos -m "${EMAIL}" --redirect 2>/dev/null || warn "Certbot не смог выпустить сертификат автоматически — проверьте DNS и выполните: certbot --nginx -d ${DOMAIN}"
  fi
fi

# ─── Enable & Start All Services on Boot ────────────────────────────────
info "Включаю автозапуск служб..."
systemctl daemon-reload
systemctl enable mtproxy.service tproxy-server.service refresh-mtproxy-config.timer

if [[ "$WEB_PANEL" == "yes" ]]; then
  systemctl enable tproxy-admin.service
  systemctl restart tproxy-admin.service
else
  systemctl stop tproxy-admin.service 2>/dev/null || true
  systemctl disable tproxy-admin.service 2>/dev/null || true
fi

systemctl enable "$GATEWAY"
systemctl restart mtproxy.service tproxy-server.service
ok "Службы успешно запущены и добавлены в автозагрузку!"

BP_URL=""
[[ -n "$BASE_PATH" ]] && BP_URL="/${BASE_PATH}"

# ─── Summary ────────────────────────────────────────────────────────────
echo -e "
${G}══════════════════════════════════════════════════════════${D}
${G}  Установка успешно завершена!                           ${D}
${G}══════════════════════════════════════════════════════════${D}

${W}Сайт-маскировка:${D}      https://${DOMAIN}
${W}Локальные порты:${D}      tproxy=${TPROXY_PORT}, metrics=${TPROXY_ADMIN_PORT}, mtproxy=${MTPROXY_PORT}
"

if [[ "$WEB_PANEL" == "yes" ]]; then
echo -e "${W}Секретная веб-панель:${D} https://${DOMAIN}/${ADMIN_PATH}/
${W}Логин:${D}                 ${ADMIN_USER}
${W}Пароль:${D}                ${ADMIN_PASSWORD}
"
else
echo -e "${Y}Веб-панель:${D}           Отключена (только консоль)
"
fi

echo -e "${W}Данные для Telegram (WEB-прокси):${D}
  Сервер: ${DOMAIN}${BP_URL}
  Secret: ${SECRET}
  Ссылка: tg://webproxy?server=${DOMAIN}${BP_URL}&secret=${SECRET}

${C}Управление в терминале:${D} sudo tproxy-admin
"
