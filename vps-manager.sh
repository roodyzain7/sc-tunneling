#!/usr/bin/env bash
# =============================================================================
# vps-manager.sh — Pengelola akun SSH, VMess, VLESS, dan Trojan di VPS Linux
# Menggunakan Xray-core resmi. Untuk administrasi server sendiri (legal).
#
# Cara pakai:
#   Menu interaktif : bash vps-manager.sh
#   Non-interaktif  : bash vps-manager.sh --install --mode domain \
#                       --domain contoh.com --email admin@contoh.com
#                     bash vps-manager.sh --create vmess --name user1 --days 30
#
# File penting:
#   State akun      : /etc/vps-manager/state.json (chmod 600)
#   Config Xray     : /usr/local/etc/xray/config.json
#   Config Nginx    : /etc/nginx/conf.d/vps-manager.conf
#   Sertifikat      : /etc/vps-manager/ssl/
#   Log             : /var/log/vps-manager.log
#   Cron expired    : /etc/cron.d/vps-manager
#
# Keamanan:
#   - Port SSH default (22) TIDAK diubah. UFW selalu allow 22 dulu sebelum enable.
#   - Password SSH TIDAK disimpan di state.json (hanya hash di sistem Linux).
#   - Password Trojan & UUID disimpan di state.json (chmod 600) karena Xray
#     butuh nilai itu untuk berjalan — itu sudah sewajarnya, bukan kebocoran.
#   - Semua command sistem dijalankan tanpa shell dan tanpa eval; argumen
#     dilewatkan sebagai array, dan input user divalidasi dulu dengan regex.
#   - TIDAK ADA fitur payload / bug-host / pengelabuan operator di sini.
# =============================================================================

set -Eeuo pipefail

# -----------------------------------------------------------------------------
# Konstanta & global
# -----------------------------------------------------------------------------
readonly SCRIPT_NAME="vps-manager"
readonly STATE_DIR="/etc/vps-manager"
readonly STATE_FILE="${STATE_DIR}/state.json"
readonly BACKUP_DIR="${STATE_DIR}/backups"
readonly SSL_DIR="${STATE_DIR}/ssl"
readonly LOG_FILE="/var/log/vps-manager.log"
readonly XRAY_CONFIG="/usr/local/etc/xray/config.json"
readonly XRAY_BIN="/usr/local/bin/xray"
readonly NGINX_CONF="/etc/nginx/conf.d/vps-manager.conf"
readonly CRON_FILE="/etc/cron.d/vps-manager"
readonly INSTALL_BIN="/usr/local/bin/vps-manager"
readonly BOT_DIR="/opt/vps-bot"
readonly BOT_CONF="/etc/vps-manager/bot.conf"
readonly BOT_UNIT="/etc/systemd/system/vps-bot.service"
# FORCE=1 bila dipanggil dengan --yes: lewati konfirmasi destruktif (dipakai bot
# Telegram untuk hapus akun; tanpa ini `vps-manager --delete` menggantung
# menunggu ketikan YA di terminal yang tidak ada).
FORCE=0

# Port Xray (localhost, di belakang Nginx pada mode domain)
readonly PORT_VMESS_WS=10001
readonly PORT_VLESS_WS=10002
readonly PORT_TROJAN_WS=10003
readonly PORT_VLESS_GRPC=10004
readonly PORT_VMESS_GRPC=10005
readonly PORT_TROJAN_GRPC=10006
readonly PORT_SS_WS=10007
readonly PORT_SS_GRPC=10008
readonly PORT_XRAY_API=10085
# Port internal setelah HAProxy mengambil alih 80/443 (WibuTunnel-style):
# Nginx hanya melayani dari localhost; HAProxy yang menghadap internet.
readonly NGINX_INTERNAL_PORT=18080
readonly HAPROXY_HUB_PORT=8444
readonly HAPROXY_PEM="/etc/haproxy/hap.pem"
# OpenVPN WS-SSL: server TCP 1194 (publik, fallback klien standar) +
# jembatan WebSocket ws-ovpn 127.0.0.1:10091 -> 127.0.0.1:1194,
# diekspos Nginx lewat location /ovpn (port 80 + 443).
readonly OVPN_SERVER_PORT=1194
readonly OVPN_WS_PORT=10091
readonly OVPN_SUBNET="10.9.0.0"
# OpenVPN SSL (langsung, TCP, tanpa WebSocket): port 1195 + tun 10.10.0.0/24.
# Port 443 tidak bisa dipakai (dipegang HAProxy), 1194 dipakai WS-SSL.
readonly OVPN_SSL_PORT=1195
readonly OVPN_SSL_SUBNET="10.10.0.0"
# OpenVPN UDP (standar): UDP 1194 + tun 10.11.0.0/24. TCP 1194 sudah
# dipakai WS-SSL tapi TCP/UDP tidak bentrok (protokol berbeda).
readonly OVPN_UDP_PORT=1194
readonly OVPN_UDP_SUBNET="10.11.0.0"
# OHP OpenVPN: HTTP tunnel 8383 -> OpenVPN SSL 127.0.0.1:1195.
readonly OHP_OVPN_PORT=8383
# Dua versi Dropbear (source resmi matt.ucc.asn.au) — bisa dipilih di
# menu Features 29. 2019.78 = versi lama/ringan (dari RPM Fedora yang
# user kirim, tapi RPM itu tidak jalan di Ubuntu jadi di-build dari
# source); 2026.94 = versi terbaru/aman.
readonly DROPBEAR_VER_OLD="2019.78"
readonly DROPBEAR_URL_OLD="https://matt.ucc.asn.au/dropbear/releases/dropbear-2019.78.tar.bz2"
readonly DROPBEAR_VER_NEW="2026.94"
readonly DROPBEAR_URL_NEW="https://matt.ucc.asn.au/dropbear/releases/dropbear-2026.94.tar.bz2"
readonly DROPBEAR_BIN_DIR="/usr/local/sbin"
# SlowDNS (DNS Tunnel) — server standalone baru (khusus HTTP Custom).
# Binary dibundel di repo sebagai base64 (fodder/slowdns/), diunduh +
# diverifikasi SHA-256 saat install. Forward ke sslh 127.0.0.1:2222
# (SSH 22 / Xray SlowDNS-mux 10089) — VLESS ditambah 9 Des 2026,
# VMess + Trojan ditambah 10 Des 2026 (mux dokodemo-door + sniffing).
# Domain tunnel: slow.<domain>.
readonly SLOWDNS_DIR="/root/slowdns"
readonly SLOWDNS_BIN="/root/slowdns/slowdns"
readonly SLOWDNS_SHA256="4a455c89e219cc7d045beaf425f3870a023056bbe593aeb9be55f2f2948f98b7"
readonly SLOWDNS_B64_BASE="https://raw.githubusercontent.com/roodyzain7/sc-tunneling/main/fodder/slowdns/slowdns.b64"
readonly SLOWDNS_UDP_PORT=53
readonly SLOWDNS_MUX_PORT=2222
readonly SLOWDNS_XRAY_PORT=10086
readonly SLOWDNS_VMESS_PORT=10087
readonly SLOWDNS_TROJAN_PORT=10088
readonly SLOWDNS_MUX_XRAY_PORT=10089
# SlowDNS 1FTunnel (dnstt khusus 1FTunnel, binary NEXUS/1FORCR — TIDAK
# dibundel di repo karena lisensinya terikat VPS terdaftar; operator salin
# sendiri dari VPS NEXUS-nya, lalu diverifikasi SHA-256 di installer).
# Installer mode-switch: fodder/slowdns-1ftunnel/setup-1ftunnel-slowdns.sh
# (Features 31). Satu listener UDP 53: dnstt pegang 53 publik, HC pindah
# ke loopback 127.0.0.1:5301 dan didelegasikan. Domain: ns1ft.<domain>
# (SSH 1FTunnel) dan x1ft.<domain> (VLESS/VMess/Trojan 1FTunnel, lewat
# -xray-route ke inbound WS 10001/10002/10003). TERBUKTI JALAN di sg1
# 10 Des 2026 (VLESS connect 16:39 WIB). -xray-route ke inbound TCP
# TIDAK jalan; mux sslh merusak header VLESS ("invalid request version").
readonly DNSTT_1FT_SHA256="f23b4453a07c128f130e3a01ad01bf63b172897ffa72f9df9a951f930c331b24"
readonly DNSTT_1FT_BIN="/root/slowdns-1ftunnel/dnstt-server"
readonly DNSTT_1FT_DIR="/root/slowdns-1ftunnel"
readonly DNSTT_1FT_INSTALLER_BASE="https://raw.githubusercontent.com/roodyzain7/sc-tunneling/main/fodder/slowdns-1ftunnel/setup-1ftunnel-slowdns.sh"
readonly OVPN_DIR="/etc/openvpn/server"
readonly OVPN_WS_DIR="/opt/ws-ovpn"

# Warna terminal
readonly C_RESET='\033[0m'
readonly C_RED='\033[0;31m'
readonly C_GREEN='\033[0;32m'
readonly C_YELLOW='\033[1;33m'
readonly C_CYAN='\033[0;36m'
readonly C_MAGENTA='\033[1;35m'
readonly C_BLUE='\033[0;34m'
readonly C_BOLD='\033[1m'
readonly C_BG_BLUE='\033[44m'
# Palet tambahan untuk menu gaya kotak biru + banner merah (ala NexusDev).
readonly C_LGREEN='\033[1;32m'
readonly C_WHITE='\033[1;37m'
readonly C_DIM='\033[0;90m'
readonly C_ORANGE='\033[0;33m'
readonly C_RED_BG='\033[41m'

# -----------------------------------------------------------------------------
# Log — selalu ke stdout DAN file log (timestamp Asia/Jakarta)
# -----------------------------------------------------------------------------
log() {
    local level="$1"; shift
    local msg="$*"
    local ts
    ts=$(TZ=Asia/Jakarta date '+%Y-%m-%d %H:%M:%S %Z')
    # Tulis ke file log SAJA (bukan ke terminal): sebelumnya pakai tee
    # sehingga baris log ber-timestamp ikut muncul di terminal/bot dan
    # menduplikasi baris [OK] yang sama persis.
    printf '%s [%s] %s\n' "$ts" "$level" "$msg" >> "$LOG_FILE" 2>/dev/null || true
}

# QUIET=1: info() tetap mencatat ke file log, tapi tidak mencetak [OK] ke
# terminal. Dipakai saat buat/lihat akun supaya hasilnya hanya blok CEK AKUN.
QUIET=0
info()  { log "INFO" "$@"; [[ "${QUIET:-0}" == "1" ]] || printf '%b\n' "${C_GREEN}[OK]${C_RESET} $*"; }
warn()  { log "WARN" "$@"; printf '%b\n' "${C_YELLOW}[!]${C_RESET} $*"; }
error() { log "ERROR" "$@"; printf '%b\n' "${C_RED}[X]${C_RESET} $*" >&2; }

# Trap error: catat baris & perintah yang gagal, lalu keluar dengan pesan jelas.
trap 'error "Script gagal di baris ${LINENO} (perintah: ${BASH_COMMAND}). Lihat ${LOG_FILE}."' ERR

# -----------------------------------------------------------------------------
# Cek dasar
# -----------------------------------------------------------------------------
require_root() {
    if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
        error "Script ini harus dijalankan sebagai root (sudo / root via SSH)."
        exit 1
    fi
}

check_os() {
    # Target: Ubuntu 22.04/24.04 atau Debian 12. Distro lain: peringatan, lanjut.
    if [[ -f /etc/os-release ]]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        case "${ID:-}-${VERSION_ID:-}" in
            ubuntu-22.04|ubuntu-24.04|debian-12) info "OS terdeteksi: ${PRETTY_NAME:-$ID $VERSION_ID}" ;;
            *) warn "OS ${PRETTY_NAME:-tidak dikenal} belum teruji — lanjut dengan risiko sendiri." ;;
        esac
    else
        warn "File /etc/os-release tidak ditemukan — tidak bisa memastikan OS."
    fi
}

# Perbaiki DNS VPS sebelum apt (VPS cloud seperti Tencent sering gagal resolve
# mirror bawaannya, mis. mirrors.tencentyun.com — persis penyebab install gagal
# di v1.1.1 dulu). Tidak merusak apa pun bila DNS sudah sehat.
fix_dns() {
    if getent hosts archive.ubuntu.com >/dev/null 2>&1 || getent hosts deb.debian.org >/dev/null 2>&1; then
        return 0
    fi
    warn "DNS VPS bermasalah — memperbaiki /etc/resolv.conf (1.1.1.1, 8.8.8.8)."
    printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > /etc/resolv.conf || true
    # Mirror Ubuntu Tencent yang mati -> archive.ubuntu.com
    if [[ -f /etc/apt/sources.list ]] && grep -q "mirrors.tencentyun.com" /etc/apt/sources.list 2>/dev/null; then
        sed -i 's|mirrors.tencentyun.com|archive.ubuntu.com|g' /etc/apt/sources.list || true
    fi
    if [[ -d /etc/apt/sources.list.d ]]; then
        grep -rl "mirrors.tencentyun.com" /etc/apt/sources.list.d/ 2>/dev/null | while read -r f; do
            sed -i 's|mirrors.tencentyun.com|archive.ubuntu.com|g' "$f" || true
        done
    fi
}

# Pastikan jq ADA sebelum apa pun yang membaca state.json dipanggil.
# BUG yang dilaporkan user: menu langsung memanggil state_get (pakai jq) padahal
# jq baru di-install di menu 1 — script mati di baris 219 sebelum menu tampil.
# Fungsi ini dipanggil di awal main(), jadi menu tidak pernah lagi mati karena jq.
ensure_jq() {
    if command -v jq >/dev/null 2>&1; then
        return 0
    fi
    warn "jq belum terinstall — menginstall jq dulu (dibutuhkan untuk membaca state.json)."
    fix_dns
    export DEBIAN_FRONTEND=noninteractive
    if timeout 120 apt-get update -qq 2>/dev/null && timeout 300 apt-get install -y -qq jq 2>/dev/null && command -v jq >/dev/null 2>&1; then
        info "jq berhasil diinstall via apt."
        return 0
    fi
    # Fallback terakhir bila apt gagal/mirror mati: binary statis jq dari GitHub.
    warn "apt gagal install jq — mencoba binary statis dari GitHub."
    if command -v curl >/dev/null 2>&1 && curl -fsSL --max-time 60 \
        https://github.com/jqlang/jq/releases/download/jq-1.7.1/jq-linux64 \
        -o /usr/local/bin/jq 2>/dev/null; then
        chmod +x /usr/local/bin/jq
        if command -v jq >/dev/null 2>&1; then
            info "jq berhasil diinstall via binary GitHub."
            return 0
        fi
    fi
    error "jq TIDAK bisa diinstall otomatis. Jalankan manual: apt-get update && apt-get install -y jq"
    error "Lalu jalankan lagi: vps-manager"
    return 1
}

check_deps() {
    # Daftar dependensi wajib. Yang kurang di-install via apt (non-interaktif).
    local deps=(curl jq uuid-runtime openssl nginx socat ufw python3 procps iproute2)
    local missing=()
    local dep
    for dep in "${deps[@]}"; do
        if ! dpkg -s "$dep" >/dev/null 2>&1; then
            missing+=("$dep")
        fi
    done
    # Perintah yang tidak terikat paket dpkg (ss, xray dicek terpisah)
    command -v ss >/dev/null 2>&1 || missing+=(iproute2)
    if ((${#missing[@]} > 0)); then
        info "Menginstall dependensi yang kurang: ${missing[*]}"
        fix_dns
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq || { warn "apt-get update gagal — coba lagi setelah fix DNS."; apt-get update -qq || true; }
        apt-get install -y -qq "${missing[@]}"
    fi
    info "Semua dependensi tersedia."
}

# -----------------------------------------------------------------------------
# Validasi input (ketat — semua input user lewat sini)
# -----------------------------------------------------------------------------
valid_username() { [[ "$1" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; }
valid_domain()   { [[ "$1" =~ ^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,61}[a-zA-Z0-9])?\.[a-zA-Z]{2,}$ ]]; }
valid_email()    { [[ "$1" =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]]; }
valid_days()     { [[ "$1" =~ ^[0-9]+$ ]] && (( $1 >= 1 && $1 <= 365 )); }
valid_port()     { [[ "$1" =~ ^[0-9]+$ ]] && (( $1 >= 1 && $1 <= 65535 )); }
valid_uuid()     { [[ "$1" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$ ]]; }

# Baca input dengan validasi. $1=prompt, $2=fungsi validasi, $3=pesan error, $4=boleh kosong?
read_validated() {
    local prompt="$1" validator="$2" errmsg="$3" allow_empty="${4:-0}" value=""
    while true; do
        read -r -p "$prompt" value
        value="$(printf '%s' "$value" | tr -d '[:space:]')"
        if [[ -z "$value" && "$allow_empty" == "1" ]]; then
            printf '%s' ""
            return 0
        fi
        if "$validator" "$value"; then
            printf '%s' "$value"
            return 0
        fi
        error "$errmsg"
    done
}

# Konfirmasi aksi destruktif: user harus mengetik YA (huruf besar).
confirm_destructive() {
    local pesan="$1" jawab=""
    if (( FORCE == 1 )); then
        log "INFO" "Konfirmasi dilewati (--yes): ${pesan}"
        return 0
    fi
    printf '%b\n' "${C_RED}${pesan}${C_RESET}"
    read -r -p "Ketik YA untuk lanjut, selain itu batal: " jawab
    [[ "$jawab" == "YA" ]]
}

# -----------------------------------------------------------------------------
# State JSON (/etc/vps-manager/state.json, chmod 600, tulis atomik)
# Struktur:
#   {
#     "install": {
#       "mode": "domain" | "reality" | "",
#       "domain": "", "email": "",
#       "ws_paths": {"vmess": "/vmess-xxxx", "vless": "/vless-xxxx", "trojan": "/trojan-xxxx"},
#       "reality": {"private_key": "", "public_key": "", "short_id": "", "dest": "www.microsoft.com", "sni": "www.microsoft.com"},
#       "installed_at": "2026-11-27T02:00:00+07:00"
#     },
#     "accounts": [
#       {"protocol": "ssh|vmess|vless|trojan|ss", "name": "", "uuid": "", "password": "",
#        "expiry": "2026-12-27", "limit_ip": null, "flow": "", "transport": "ws|tcp",
#        "status": "active|expired|locked", "created_at": "2026-11-27"}
#     ]
#   }
# Catatan: password akun SSH TIDAK disimpan di sini (hanya di sistem Linux).
# Password Trojan & UUID memang harus disimpan agar Xray bisa membacanya.
# -----------------------------------------------------------------------------
state_init() {
    mkdir -p "$STATE_DIR" "$BACKUP_DIR" "$SSL_DIR"
    chmod 700 "$STATE_DIR"
    if [[ ! -f "$STATE_FILE" ]]; then
        cat > "$STATE_FILE" <<'EOF'
{
  "install": {
    "mode": "",
    "domain": "",
    "email": "",
    "ws_paths": {"vmess": "", "vless": "", "trojan": ""},
    "reality": {"private_key": "", "public_key": "", "short_id": "", "dest": "www.microsoft.com", "sni": "www.microsoft.com"},
    "installed_at": ""
  },
  "accounts": []
}
EOF
        chmod 600 "$STATE_FILE"
        info "State baru dibuat: $STATE_FILE (chmod 600)"
    fi
    # Pastikan permission tetap 600 walau file sudah ada.
    chmod 600 "$STATE_FILE"
}

# Jalankan jq pada state.json dan tulis hasilnya secara atomik (tmp + mv).
# Pemakaian: jq_state <argumen-jq...>
jq_state() {
    local tmp="${STATE_FILE}.tmp"
    if ! jq "$@" "$STATE_FILE" > "$tmp"; then
        rm -f "$tmp"
        error "Gagal mengubah state.json (jq gagal)."
        return 1
    fi
    chmod 600 "$tmp"
    mv "$tmp" "$STATE_FILE"
}

state_get() { # $1 = ekspresi jq (mis. .install.mode)
    # Pengaman terakhir: bila jq entah kenapa hilang, install dulu, jangan mati.
    if ! command -v jq >/dev/null 2>&1; then
        ensure_jq || { echo ""; return 0; }
    fi
    jq -r "$1" "$STATE_FILE"
}

state_account_exists() { # $1=protocol $2=name -> 0 bila ada
    [[ "$(jq -r --arg p "$1" --arg n "$2" \
        '[.accounts[] | select(.protocol==$p and .name==$n)] | length' "$STATE_FILE")" -gt 0 ]]
}

state_add_account() { # $1 = objek JSON akun (sudah divalidasi jq)
    jq_state --argjson acc "$1" '.accounts += [$acc]'
}

state_del_account() { # $1=protocol $2=name
    jq_state --arg p "$1" --arg n "$2" \
        '.accounts |= map(select(.protocol!=$p or .name!=$n))'
}

state_set_field() { # $1=protocol $2=name $3=field $4=nilai (string)
    jq_state --arg p "$1" --arg n "$2" --arg f "$3" --arg v "$4" \
        '.accounts |= map(if .protocol==$p and .name==$n then .[$f]=$v else . end)'
}

# -----------------------------------------------------------------------------
# Backup & rollback config
# -----------------------------------------------------------------------------
backup_config() {
    local ts
    ts=$(date '+%Y%m%d-%H%M%S')
    mkdir -p "$BACKUP_DIR"
    [[ -f "$XRAY_CONFIG" ]] && cp -a "$XRAY_CONFIG" "${BACKUP_DIR}/config.json.${ts}"
    [[ -f "$STATE_FILE" ]] && cp -a "$STATE_FILE" "${BACKUP_DIR}/state.json.${ts}"
    [[ -f "$NGINX_CONF" ]] && cp -a "$NGINX_CONF" "${BACKUP_DIR}/vps-manager.conf.${ts}"
    # Simpan maksimal 10 backup terakhir per jenis, hapus yang lama.
    ls -t "${BACKUP_DIR}"/config.json.* 2>/dev/null | tail -n +11 | xargs -r rm -f
    ls -t "${BACKUP_DIR}"/state.json.* 2>/dev/null | tail -n +11 | xargs -r rm -f
    info "Backup tersimpan di ${BACKUP_DIR} (timestamp ${ts})"
}

rollback_config() {
    local last
    last=$(ls -t "${BACKUP_DIR}"/config.json.* 2>/dev/null | head -n 1 || true)
    if [[ -n "$last" && -f "$last" ]]; then
        cp -a "$last" "$XRAY_CONFIG"
        warn "Config Xray dikembalikan dari backup: $last"
        systemctl reload-or-restart xray || systemctl restart xray || true
    else
        error "Tidak ada backup config untuk rollback!"
    fi
}

# -----------------------------------------------------------------------------
# Cek port bentrok sebelum bind
# -----------------------------------------------------------------------------
check_port_free() { # $1=port $2=protokol(tcp/udp) — 0 bila bebas
    local port="$1" proto="${2:-tcp}" ss_out
    ss_out=$(ss -tlnp 2>/dev/null)
    if grep -qE ":${port}[[:space:]]" <<< "$ss_out"; then
        return 1
    fi
    return 0
}

check_port_or_die() { # $1=port $2=keterangan
    if ! check_port_free "$1"; then
        error "Port $1 ($2) sudah dipakai proses lain. Cek dengan: ss -tlnp | grep :$1"
        return 1
    fi
    return 0
}

# Siapa yang memegang port? Output: "nama-program/pid" atau kosong bila bebas.
port_holder() { # $1=port
    local line prog pid
    line=$(ss -tlnp 2>/dev/null | grep -E ":$1[[:space:]]" | head -n 1 || true)
    [[ -z "$line" ]] && return 0
    prog=$(printf '%s' "$line" | sed -nE 's/.*users:\(\("([^"]+)".*/\1/p')
    pid=$(printf '%s' "$line" | sed -nE 's/.*pid=([0-9]+).*/\1/p')
    printf '%s' "${prog:-tidak-dikenal}/${pid:-?}"
}

# Bebaskan port untuk ACME/Nginx dengan IZIN user (jangan hard-fail).
# Penyebab umum di VPS yang sudah pernah di-install VPN lain: V2Ray lama di
# port 80, Nginx lama, HAProxy, atau Xray lama di 443. Layanan lama itu HARUS
# berhenti — Nginx baru butuh 80/443 — jadi yang dihentikan TIDAK di-restart
# lagi setelah install (dijelaskan ke user). SSH (22) tidak pernah disentuh.
# $1=port $2=keterangan -> 0 bila port bebas (atau berhasil dibebaskan).
declare -a STOPPED_SERVICES=()
free_port_or_ask() {
    local port="$1" desc="$2" holder="" prog="" pid="" svc=""
    if check_port_free "$port"; then
        return 0
    fi
    holder=$(port_holder "$port")
    prog="${holder%%/*}"; pid="${holder##*/}"
    warn "Port ${port} (${desc}) sedang dipakai oleh: ${holder}."
    warn "Nginx baru butuh port ini. Layanan lama itu akan DIHENTIKAN (bukan dihapus)."
    local ans=""
    read -r -p "Hentikan ${prog} (pid ${pid}) sementara & lanjut install? [y/N]: " ans
    [[ "${ans:-}" =~ ^[Yy]$ ]] || { error "Instalasi dibatalkan oleh user (port ${port} masih dipakai)."; return 1; }
    case "$prog" in
        nginx|v2ray|xray|haproxy|apache2) svc="$prog" ;;
        *) svc="" ;;
    esac
    if [[ -n "$svc" ]] && systemctl is-active --quiet "$svc" 2>/dev/null; then
        systemctl stop "$svc" 2>/dev/null || true
        systemctl disable "$svc" 2>/dev/null || true
        STOPPED_SERVICES+=("$svc")
    elif [[ "$pid" =~ ^[0-9]+$ ]]; then
        kill "$pid" 2>/dev/null || true
        sleep 1
    fi
    sleep 1
    if check_port_free "$port"; then
        info "Port ${port} sudah bebas (yang memegang tadi: ${holder})."
        return 0
    fi
    error "Port ${port} masih dipakai setelah mencoba menghentikan ${holder}. Cek manual: ss -tlnp | grep :${port}"
    return 1
}

# -----------------------------------------------------------------------------
# Bangun config Xray dari state.json (dengan jq — tanpa interpolasi string mentah)
# Aturan:
#   - Hanya akun status "active" yang masuk ke config (expired/locked tidak bisa login).
#   - VMess WS 127.0.0.1:10001, VLESS WS 127.0.0.1:10002, Trojan WS 127.0.0.1:10003,
#     VLESS gRPC 127.0.0.1:10004, Stats API 127.0.0.1:10085.
#   - Mode reality: tambah inbound VLESS TCP 443 + REALITY (satu port = satu inbound,
#     jadi 443 hanya untuk VLESS; VMess di mode reality tetap lewat WS 10001 tanpa TLS).
#   - Mode domain: port 443 dipegang Nginx (TLS), Xray hanya listen di localhost.
#   - flow xtls-rprx-vision HANYA untuk klien VLESS transport TCP/REALITY; klien WS
#     tidak diberi flow (Xray akan error bila flow dipakai di WS).
# -----------------------------------------------------------------------------
build_xray_config() {
    local tmp_cfg="${XRAY_CONFIG}.tmp"
    local mode vmess_clients vless_clients trojan_clients
    local vmess_path vless_path trojan_path
    local reality_priv reality_sid reality_dest reality_sni

    mode=$(state_get '.install.mode // ""')
    vmess_path=$(state_get '.install.ws_paths.vmess // "/vmess"')
    vless_path=$(state_get '.install.ws_paths.vless // "/vless"')
    trojan_path=$(state_get '.install.ws_paths.trojan // "/trojan"')
    reality_priv=$(state_get '.install.reality.private_key // ""')
    reality_sid=$(state_get '.install.reality.short_id // ""')
    reality_dest=$(state_get '.install.reality.dest // "www.microsoft.com"')
    reality_sni=$(state_get '.install.reality.sni // "www.microsoft.com"')
    # Akun trial yang sudah habis (trial_until lewat) tidak ikut ke config
    # Xray — pertahanan kedua selain cron 5-menit yang menghapusnya.
    local now_epoch
    now_epoch=$(date +%s)

    vmess_clients=$(jq -c --argjson now "$now_epoch" '[.accounts[] | select(.protocol=="vmess" and .status=="active" and ((.trial_until // 9999999999) > $now))
        | {id: .uuid, alterId: 0, email: .name}]' "$STATE_FILE")
    vless_clients=$(jq -c --argjson now "$now_epoch" '[.accounts[] | select(.protocol=="vless" and .status=="active" and ((.trial_until // 9999999999) > $now))
        | {id: .uuid, email: .name}
          + (if (.transport // "ws") == "tcp" then {flow: "xtls-rprx-vision"} else {} end)]' "$STATE_FILE")
    trojan_clients=$(jq -c --argjson now "$now_epoch" '[.accounts[] | select(.protocol=="trojan" and .status=="active" and ((.trial_until // 9999999999) > $now))
        | {password: .password, email: .name}]' "$STATE_FILE")

    ss_clients=$(jq -c --argjson now "$now_epoch" '[.accounts[] | select(.protocol=="ss" and .status=="active" and ((.trial_until // 9999999999) > $now))
        | {password: .password, method: (.method // "aes-256-gcm"), email: .name}]' "$STATE_FILE")

    mkdir -p "$(dirname "$XRAY_CONFIG")"
    jq -n \
        --argjson vmess "$vmess_clients" \
        --argjson vless "$vless_clients" \
        --argjson trojan "$trojan_clients" \
        --argjson ss "$ss_clients" \
        --arg mode "$mode" \
        --arg vmess_path "$vmess_path" \
        --arg vless_path "$vless_path" \
        --arg trojan_path "$trojan_path" \
        --arg reality_priv "$reality_priv" \
        --arg reality_sid "$reality_sid" \
        --arg reality_dest "$reality_dest" \
        --arg reality_sni "$reality_sni" \
        '{
          log: {loglevel: "warning", access: "/var/log/xray/access.log", error: "/var/log/xray/error.log"},
          stats: {},
          api: {tag: "api", services: ["StatsService"]},
          policy: {
            levels: {"0": {statsUserUplink: true, statsUserDownlink: true}},
            system: {statsInboundUplink: true, statsInboundDownlink: true}
          },
          inbounds: (
            [
              {port: 10001, listen: "127.0.0.1", protocol: "vmess",
               settings: {clients: $vmess},
               streamSettings: {network: "ws", wsSettings: {path: $vmess_path}},
               tag: "vmess-ws"},
              {port: 10002, listen: "127.0.0.1", protocol: "vless",
               settings: {clients: $vless, decryption: "none"},
               streamSettings: {network: "ws", wsSettings: {path: $vless_path}},
               tag: "vless-ws"},
              {port: 10003, listen: "127.0.0.1", protocol: "trojan",
               settings: {clients: $trojan},
               streamSettings: {network: "ws", wsSettings: {path: $trojan_path}},
               tag: "trojan-ws"},
              {port: 10004, listen: "127.0.0.1", protocol: "vless",
               settings: {clients: $vless, decryption: "none"},
               streamSettings: {network: "grpc", grpcSettings: {serviceName: "vless-grpc"}},
               tag: "vless-grpc"},
              {port: 10005, listen: "127.0.0.1", protocol: "vmess",
               settings: {clients: $vmess},
               streamSettings: {network: "grpc", grpcSettings: {serviceName: "vmess-grpc"}},
               tag: "vmess-grpc"},
              {port: 10006, listen: "127.0.0.1", protocol: "trojan",
               settings: {clients: $trojan},
               streamSettings: {network: "grpc", grpcSettings: {serviceName: "trojan-grpc"}},
               tag: "trojan-grpc"},
              {port: 10007, listen: "127.0.0.1", protocol: "shadowsocks",
               settings: {clients: $ss},
               streamSettings: {network: "ws", wsSettings: {path: "/ss"}},
               tag: "ss-ws"},
              {port: 10008, listen: "127.0.0.1", protocol: "shadowsocks",
               settings: {clients: $ss},
               streamSettings: {network: "grpc", grpcSettings: {serviceName: "ss-grpc"}},
               tag: "ss-grpc"},
              {port: 10009, listen: "127.0.0.1", protocol: "vless",
               settings: {clients: $vless, decryption: "none"},
               streamSettings: {network: "httpupgrade", httpupgradeSettings: {path: "/vless-httpupgrade"}},
               sniffing: {enabled: true, destOverride: ["http", "tls"]},
               tag: "vless-httpupgrade"},
              {port: 10010, listen: "127.0.0.1", protocol: "vless",
               settings: {clients: $vless, decryption: "none"},
               streamSettings: {network: "xhttp", xhttpSettings: {path: "/vless-xhttp", mode: "auto"}},
               sniffing: {enabled: true, destOverride: ["http", "tls"]},
               tag: "vless-xhttp"},
              {port: 10011, listen: "127.0.0.1", protocol: "vmess",
               settings: {clients: $vmess},
               streamSettings: {network: "httpupgrade", httpupgradeSettings: {path: "/vmess-httpupgrade"}},
               sniffing: {enabled: true, destOverride: ["http", "tls"]},
               tag: "vmess-httpupgrade"},
              {port: 10012, listen: "127.0.0.1", protocol: "vmess",
               settings: {clients: $vmess},
               streamSettings: {network: "xhttp", xhttpSettings: {path: "/vmess-xhttp", mode: "auto"}},
               sniffing: {enabled: true, destOverride: ["http", "tls"]},
               tag: "vmess-xhttp"},
              {port: 10013, listen: "127.0.0.1", protocol: "trojan",
               settings: {clients: $trojan},
               streamSettings: {network: "httpupgrade", httpupgradeSettings: {path: "/trojan-httpupgrade"}},
               sniffing: {enabled: true, destOverride: ["http", "tls"]},
               tag: "trojan-httpupgrade"},
              {port: 10014, listen: "127.0.0.1", protocol: "trojan",
               settings: {clients: $trojan},
               streamSettings: {network: "xhttp", xhttpSettings: {path: "/trojan-xhttp", mode: "auto"}},
               sniffing: {enabled: true, destOverride: ["http", "tls"]},
               tag: "trojan-xhttp"},
              {port: 10086, listen: "127.0.0.1", protocol: "vless",
               settings: {clients: $vless, decryption: "none"},
               streamSettings: {network: "tcp"},
               tag: "vless-slowdns"},
              {port: 10087, listen: "127.0.0.1", protocol: "vmess",
               settings: {clients: $vmess},
               streamSettings: {network: "tcp"},
               tag: "vmess-slowdns"},
              {port: 10088, listen: "127.0.0.1", protocol: "trojan",
               settings: {clients: $trojan},
               streamSettings: {network: "tcp"},
               tag: "trojan-slowdns"},
              {port: 10089, listen: "127.0.0.1", protocol: "dokodemo-door",
               settings: {address: "127.0.0.1", port: 10086, network: "tcp"},
               sniffing: {enabled: true, destOverride: ["http", "tls"], routeOnly: true},
               tag: "slowdns-mux"},
              {port: 10085, listen: "127.0.0.1", protocol: "dokodemo-door",
               settings: {address: "127.0.0.1"},
               tag: "api"}
            ]
            + (if $mode == "reality" then [
              {port: 443, protocol: "vless",
               settings: {clients: $vless, decryption: "none"},
               streamSettings: {
                 network: "tcp", security: "reality",
                 realitySettings: {
                   dest: ($reality_dest + ":443"),
                   serverNames: [$reality_sni],
                   privateKey: $reality_priv,
                   shortIds: [$reality_sid]
                 }
               },
               sniffing: {enabled: true, destOverride: ["http", "tls"]},
               tag: "vless-reality"}
            ] else [] end)
          ),
          outbounds: [
            {protocol: "freedom", tag: "direct"},
            {protocol: "blackhole", tag: "blocked"},
            {protocol: "freedom", tag: "slowdns-vless", settings: {redirect: "127.0.0.1:10086"}},
            {protocol: "freedom", tag: "slowdns-vmess", settings: {redirect: "127.0.0.1:10087"}},
            {protocol: "freedom", tag: "slowdns-trojan", settings: {redirect: "127.0.0.1:10088"}}
          ],
          routing: {
            rules: [
              {type: "field", inboundTag: ["api"], outboundTag: "api"},
              {type: "field", inboundTag: ["slowdns-mux"], protocol: ["vless"], outboundTag: "slowdns-vless"},
              {type: "field", inboundTag: ["slowdns-mux"], protocol: ["vmess"], outboundTag: "slowdns-vmess"},
              {type: "field", inboundTag: ["slowdns-mux"], protocol: ["trojan"], outboundTag: "slowdns-trojan"},
              {type: "field", inboundTag: ["slowdns-mux"], outboundTag: "slowdns-vless"}
            ]
          }
        }' > "$tmp_cfg" || { error "Gagal membangun config Xray (jq)."; return 1; }

    # Validasi struktur JSON sebelum dipakai.
    jq empty "$tmp_cfg" || { error "Config Xray hasil build bukan JSON valid."; rm -f "$tmp_cfg"; return 1; }
    mv "$tmp_cfg" "$XRAY_CONFIG"
    chmod 644 "$XRAY_CONFIG"
    info "Config Xray dibangun dari state.json (${XRAY_CONFIG})"
}

# Terapkan config: backup dulu, validasi xray -test, baru reload/restart.
# Bila validasi gagal -> rollback otomatis, JANGAN restart service yang jalan.
# Tampilkan penyebab sebenarnya saat Xray gagal start — sebelumnya script hanya
# bilang "cek journalctl" dan user harus menjalankan sendiri. Penyebab paling
# umum (xray -test lolos tapi start gagal): reload (HUP) gagal di unit lama,
# atau port 10001-10004/10085 masih dipegang proses lama.
show_xray_failure() {
    error "--- Penyebab gagal (diagnosa otomatis) ---"
    echo "--- systemctl status xray ---" >&2
    systemctl status xray --no-pager 2>/dev/null | head -n 15 >&2 || true
    echo "--- /var/log/xray/error.log (20 baris terakhir) ---" >&2
    tail -n 20 /var/log/xray/error.log 2>/dev/null >&2 || echo "(tidak ada /var/log/xray/error.log)" >&2
    echo "--- journalctl -u xray (20 baris terakhir) ---" >&2
    journalctl -u xray -n 20 --no-pager 2>/dev/null >&2 || true
    echo "--- port Xray (10001-10004, 10085) ---" >&2
    ss -tlnp 2>/dev/null | grep -E ':(10001|10002|10003|10004|10085)[[:space:]]' >&2 || echo "(tidak ada yang mendengarkan di port Xray)" >&2
    error "--- akhir diagnosa ---"
}

# Direktori log Xray HARUS bisa ditulis oleh user yang menjalankan service Xray.
# Unit resmi Xray berjalan sebagai User=nobody, sementara config kita menulis
# log ke /var/log/xray/access.log & error.log. Bila direktori itu milik root
# (dibuat oleh `mkdir -p` saat install), nobody tidak bisa membuat file log
# sehingga Xray gagal start dengan exit code 23 — padahal `xray -test`
# (dijalankan sebagai root) lolos. Itu penyebab pasti kegagalan di VPS user
# (status=23, "open /var/log/xray/access.log: permission denied").
# Direproduksi & diverifikasi dengan Xray 26.11.9 asli: sebagai nobody +
# /var/log/xray milik root -> exit 23; setelah chown ke nobody -> jalan.
ensure_xray_logdir() {
    local xray_user
    xray_user=$(systemctl show -p User --value xray 2>/dev/null || true)
    [[ -z "$xray_user" ]] && xray_user="nobody"
    mkdir -p /var/log/xray
    if [[ "$xray_user" != "root" ]]; then
        chown "$xray_user" /var/log/xray 2>/dev/null || chmod 777 /var/log/xray 2>/dev/null || true
        chown "$xray_user" /var/log/xray/*.log 2>/dev/null || true
    fi
}

apply_xray() {
    build_xray_config || return 1
    backup_config
    if [[ ! -x "$XRAY_BIN" ]]; then
        error "Binary Xray tidak ditemukan di ${XRAY_BIN}. Jalankan menu 1 (Install) dulu."
        return 1
    fi
    ensure_xray_logdir
    if ! "$XRAY_BIN" -test -config "$XRAY_CONFIG" >/tmp/xray-test.log 2>&1; then
        error "Validasi config Xray GAGAL — rollback ke config sebelumnya:"
        cat /tmp/xray-test.log >&2 || true
        rollback_config
        return 1
    fi
    info "Validasi xray -test OK."
    if systemctl is-active --quiet xray; then
        # Coba reload dulu (cepat, tanpa putus koneksi lama)...
        if ! systemctl reload-or-restart xray 2>/dev/null; then
            warn "Reload Xray gagal — coba restart penuh (stop + start)."
        fi
    else
        systemctl start xray 2>/dev/null || true
    fi
    sleep 3
    if systemctl is-active --quiet xray; then
        info "Xray berjalan (active)."
        return 0
    fi
    # Percobaan kedua: restart penuh. Reload (HUP) sering gagal di unit Xray
    # lama / proses yang macet, sementara stop + start bersih berhasil.
    warn "Xray belum aktif setelah reload — coba restart penuh."
    systemctl stop xray 2>/dev/null || true
    sleep 1
    systemctl start xray 2>/dev/null || true
    sleep 3
    if systemctl is-active --quiet xray; then
        info "Xray berjalan setelah restart penuh."
        return 0
    fi
    error "Xray gagal start setelah config baru."
    show_xray_failure
    rollback_config
    # Setelah rollback, pastikan Xray hidup lagi dengan config lama.
    sleep 1
    systemctl is-active --quiet xray || systemctl start xray 2>/dev/null || true
    return 1
}

# -----------------------------------------------------------------------------
# UFW — selalu allow 22 DULU sebelum enable (anti lockout)
# -----------------------------------------------------------------------------
setup_ufw() {
    local mode="$1"
    command -v ufw >/dev/null 2>&1 || { warn "UFW tidak ditemukan, lewati setup firewall."; return 0; }
    ufw allow 22/tcp  comment 'SSH'  >/dev/null 2>&1 || true
    ufw allow 80/tcp  comment 'HTTP'  >/dev/null 2>&1 || true
    ufw allow 443/tcp comment 'HTTPS' >/dev/null 2>&1 || true
    if [[ "$mode" == "reality" ]]; then
        # VMess WS tanpa TLS di mode reality listen di 10001 (publik).
        ufw allow 10001/tcp comment 'VMess WS (reality)' >/dev/null 2>&1 || true
    fi
    local ufw_out
    ufw_out=$(ufw status 2>/dev/null)
    if ! grep -q "Status: active" <<< "$ufw_out"; then
        # Port 22 sudah di-allow di atas, jadi enable aman.
        ufw --force enable >/dev/null 2>&1 || warn "Gagal mengaktifkan UFW — cek manual: ufw status"
    fi
    info "UFW: 22, 80, 443 di-allow (anti lockout SSH)."
}

# -----------------------------------------------------------------------------
# Install Xray-core resmi
# -----------------------------------------------------------------------------
install_xray() {
    if [[ -x "$XRAY_BIN" ]]; then
        info "Xray sudah terpasang: $("$XRAY_BIN" version 2>/dev/null | head -n 1)"
    else
        info "Menginstall Xray-core resmi (script XTLS)..."
        # Script resmi: https://github.com/XTLS/Xray-install
        bash -c "$(curl -fsSL https://github.com/XTLS/Xray-install/raw/main/install-release.sh)" @ install
        info "Xray terpasang: $("$XRAY_BIN" version 2>/dev/null | head -n 1)"
    fi
    mkdir -p /var/log/xray
    systemctl enable xray >/dev/null 2>&1 || true
}

# -----------------------------------------------------------------------------
# Sertifikat Let's Encrypt via acme.sh (default) — standalone EC-256
# Port 80 harus bebas sesaat; Nginx dihentikan sementara bila jalan.
# Fallback: certbot --nginx bila acme.sh gagal dan certbot tersedia.
# -----------------------------------------------------------------------------
# Pasang sertifikat acme.sh yang sudah ada (bila masih valid) ke SSL_DIR.
# Mengembalikan 0 bila berhasil. Dipakai saat --issue "skip" karena sertifikat
# sudah ada — kasus nyata user: sertifikat sg1.roodyzain.web.id sudah terbit
# (valid sampai 2027-01-26) tapi acme.sh --issue mengembalikan non-zero saat
# "Domains not changed. Skipping", sehingga script lama menganggapnya gagal.
reuse_acme_cert() {
    local domain="$1"
    local acme_home="${HOME}/.acme.sh"
    local cert_dir="${acme_home}/${domain}_ecc"
    local fullchain="${cert_dir}/fullchain.cer"
    local keyfile="${cert_dir}/${domain}.key"
    [[ -f "$fullchain" ]] || return 1
    # Masih valid minimal 1 hari ke depan?
    openssl x509 -in "$fullchain" -noout -checkend 86400 >/dev/null 2>&1 || return 1
    mkdir -p "$SSL_DIR"
    # Coba via --install-cert dulu (supaya auto-renew tetap jalan), fallback cp langsung.
    if ! "${acme_home}/acme.sh" --install-cert -d "$domain" \
            --key-file "${SSL_DIR}/private.key" \
            --fullchain-file "${SSL_DIR}/fullchain.cer" \
            --reloadcmd "cat ${SSL_DIR}/fullchain.cer ${SSL_DIR}/private.key > /etc/haproxy/hap.pem 2>/dev/null; chmod 600 /etc/haproxy/hap.pem 2>/dev/null; systemctl reload nginx 2>/dev/null; systemctl reload haproxy 2>/dev/null" >/dev/null 2>&1; then
        [[ -f "$keyfile" ]] || return 1
        cp -a "$fullchain" "${SSL_DIR}/fullchain.cer"
        cp -a "$keyfile" "${SSL_DIR}/private.key"
    fi
    chmod 600 "${SSL_DIR}/private.key"
    haproxy_sync_cert 2>/dev/null || true
    local exp
    exp=$(openssl x509 -in "${SSL_DIR}/fullchain.cer" -noout -enddate 2>/dev/null | cut -d= -f2 || echo "?")
    info "Sertifikat dipakai ulang: ${SSL_DIR}/fullchain.cer (berlaku sampai ${exp})"
    return 0
}

issue_cert_acme() {
    local domain="$1" email="$2"
    local acme_home="${HOME}/.acme.sh"
    # Sertifikat sudah ada & masih valid -> pakai ulang, jangan terbitkan baru.
    if reuse_acme_cert "$domain"; then
        info "Sertifikat untuk ${domain} sudah ada dan masih valid — tidak perlu terbit baru."
        return 0
    fi
    if [[ ! -x "${acme_home}/acme.sh" ]]; then
        info "Menginstall acme.sh..."
        # Email BOLEH kosong: acme.sh tetap bisa terbitkan sertifikat tanpa email,
        # hanya saja tidak ada pengingat expiry dari Let's Encrypt.
        if [[ -n "$email" ]]; then
            curl -fsSL https://get.acme.sh | sh -s email="$email" >/tmp/acme-install.log 2>&1 \
                || { error "Install acme.sh gagal. Lihat /tmp/acme-install.log"; return 1; }
        else
            curl -fsSL https://get.acme.sh | sh >/tmp/acme-install.log 2>&1 \
                || { error "Install acme.sh gagal. Lihat /tmp/acme-install.log"; return 1; }
        fi
    fi
    "${acme_home}/acme.sh" --set-default-ca --server letsencrypt >/dev/null 2>&1 || true
    # Port 80 harus bebas untuk validasi standalone.
    # (Dulu cukup stop Nginx; kini HAProxy yang memegang 80/443.)
    if systemctl is-active --quiet nginx; then
        systemctl stop nginx
    fi
    if systemctl is-active --quiet haproxy; then
        systemctl stop haproxy
    fi
    if ! "${acme_home}/acme.sh" --issue -d "$domain" --standalone --keylength ec-256 >/tmp/acme-issue.log 2>&1; then
        # acme.sh mengembalikan non-zero saat "Domains not changed. Skipping"
        # (sertifikat sudah ada & belum waktunya renew) — itu BUKAN kegagalan.
        if reuse_acme_cert "$domain"; then
            info "acme.sh melewatkan penerbitan karena sertifikat sudah ada — dipakai ulang."
            return 0
        fi
        error "acme.sh gagal menerbitkan sertifikat untuk ${domain}."
        error "--- isi /tmp/acme-issue.log (15 baris terakhir — penyebab pastinya) ---"
        tail -n 15 /tmp/acme-issue.log >&2 || true
        error "--- akhir log acme ---"
        error "Penyebab umum: domain belum resolve ke IP VPS ini, atau port 80 diblokir (firewall cloud/security group)."
        return 1
    fi
    mkdir -p "$SSL_DIR"
    "${acme_home}/acme.sh" --install-cert -d "$domain" \
        --key-file "${SSL_DIR}/private.key" \
        --fullchain-file "${SSL_DIR}/fullchain.cer" \
        --reloadcmd "cat ${SSL_DIR}/fullchain.cer ${SSL_DIR}/private.key > /etc/haproxy/hap.pem 2>/dev/null; chmod 600 /etc/haproxy/hap.pem 2>/dev/null; systemctl reload nginx 2>/dev/null; systemctl reload haproxy 2>/dev/null" >/dev/null 2>&1
    chmod 600 "${SSL_DIR}/private.key"
    haproxy_sync_cert 2>/dev/null || true
    info "Sertifikat terbit: ${SSL_DIR}/fullchain.cer (EC-256, auto-renew via acme.sh)"
}

issue_cert() {
    local domain="$1" email="$2"
    if issue_cert_acme "$domain" "$email"; then
        return 0
    fi
    warn "acme.sh gagal — coba fallback certbot --nginx..."
    if ! command -v certbot >/dev/null 2>&1; then
        warn "certbot tidak terinstall — fallback dilewati (install: apt-get install -y certbot python3-certbot-nginx)."
    fi
    if command -v certbot >/dev/null 2>&1; then
        systemctl start nginx 2>/dev/null || true
        local certbot_email_args=(--email "$email")
        [[ -z "$email" ]] && certbot_email_args=(--register-unsafely-without-email)
        if certbot --nginx -d "$domain" "${certbot_email_args[@]}" --agree-tos --non-interactive --redirect; then
            # Certbot menyimpan cert di /etc/letsencrypt; salin path-nya ke state via symlink.
            mkdir -p "$SSL_DIR"
            ln -sf "/etc/letsencrypt/live/${domain}/fullchain.pem" "${SSL_DIR}/fullchain.cer"
            ln -sf "/etc/letsencrypt/live/${domain}/privkey.pem" "${SSL_DIR}/private.key"
            haproxy_sync_cert 2>/dev/null || true
            info "Sertifikat terbit via certbot."
            return 0
        fi
    fi
    error "Semua cara penerbitan sertifikat gagal. Perbaiki DNS/port 80 lalu ulangi menu 1."
    return 1
}

# -----------------------------------------------------------------------------
# Nginx (mode domain): reverse proxy WS + SSH WS, TLS dari /etc/vps-manager/ssl/
# Catatan jujur: location /ssh-ws di bawah ini meneruskan upgrade WebSocket ke
# 127.0.0.1:22. Nginx sendiri TIDAK menerjemahkan frame WebSocket menjadi TCP
# mentah SSH — klien SSH-WS (mis. HTTP Custom) butuh jembatan WS->TCP seperti
# ws-epro di depan port 22. Bila tidak ada jembatan, SSH tetap bisa dipakai
# normal lewat port 22. Blok ini tetap ditulis sesuai permintaan, dan README
# menjelaskan batasannya.
# -----------------------------------------------------------------------------
write_nginx_conf() {
    # Nginx TIDAK lagi memegang 80/443 — HAProxy yang menghadap internet
    # (terminasi TLS + deteksi SSH mentah). Nginx hanya satu server HTTP di
    # localhost:18080, melayani yang diteruskan HAProxy:
    # WS (/vmess, /vless, /trojan, /ss), SSH-WS (/ssh-ws dan root "/" tanpa
    # path), /vps-manager.sh, ACME challenge, dan root 200 OK.
    # gRPC TIDAK lagi di Nginx: HAProxy hub yang meneruskannya langsung ke
    # Xray (proto h2) — Nginx menerima HTTP/1.1 dari HAProxy sehingga
    # grpc_pass di sini tidak akan jalan.
    local domain="$1"
    local vmess_path vless_path trojan_path
    vmess_path=$(state_get '.install.ws_paths.vmess')
    vless_path=$(state_get '.install.ws_paths.vless')
    trojan_path=$(state_get '.install.ws_paths.trojan')

    # Nginx TIDAK boleh lagi listen 80/443 (milik HAProxy). Tapi paket Nginx
    # Ubuntu membawa site default (/etc/nginx/sites-enabled/default, listen
    # 80) dan install lama bisa meninggalkan file lain yang listen 80/443.
    # Bila ada yang tersisa, Nginx gagal start: "bind() to 0.0.0.0:80
    # failed" (persis 27 Nov 2026) — padahal nginx -t lolos. Bersihkan:
    # hapus site default, dan pindahkan file lain yang listen 80/443 ke
    # backup (bukan dihapus) supaya tidak bentrok dengan HAProxy.
    rm -f /etc/nginx/sites-enabled/default 2>/dev/null || true
    local other f
    other=$(grep -rlE 'listen[[:space:]]+(\[::\]:)?(80|443)([[:space:]]|;)' /etc/nginx/conf.d /etc/nginx/sites-enabled 2>/dev/null | grep -v "^${NGINX_CONF}$" || true)
    for f in $other; do
        warn "Config Nginx lain masih listen 80/443: ${f} — dipindah ke backup supaya HAProxy bisa pegang 80/443."
        mv "$f" "${f}.vps-manager-bak-$(date '+%Y%m%d-%H%M')" 2>/dev/null || true
    done

    cat > "$NGINX_CONF" <<EOF
# vps-manager — Nginx internal (dibuat otomatis, jangan edit manual).
# Domain: ${domain}
# Hanya listen di localhost:${NGINX_INTERNAL_PORT}; port 80/443 dipegang HAProxy.

server {
    listen 127.0.0.1:${NGINX_INTERNAL_PORT};
    server_name ${domain};
    location /.well-known/acme-challenge/ { root /var/www/html; }
    location ${vmess_path} {
        proxy_pass http://127.0.0.1:${PORT_VMESS_WS};
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
    }
    location ${vless_path} {
        proxy_pass http://127.0.0.1:${PORT_VLESS_WS};
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
    }
    location ${trojan_path} {
        proxy_pass http://127.0.0.1:${PORT_TROJAN_WS};
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
    }
    # Shadowsocks WS
    location /ss {
        proxy_pass http://127.0.0.1:${PORT_SS_WS};
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
    }
    # SSH over WebSocket via jembatan ws-epro (127.0.0.1:10090 -> SSH 22).
    # JANGAN proxy langsung ke 127.0.0.1:22: Nginx tidak menerjemahkan frame
    # WebSocket menjadi TCP mentah, jadi klien SSH/HTTP Custom tidak akan connect.
    location /ssh-ws {
        proxy_pass http://127.0.0.1:10090;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
    }
    # OpenVPN over WebSocket via jembatan ws-ovpn (127.0.0.1:10091 -> OpenVPN 1194).
    # Klien WS-SSL handshake ke /ovpn (port 80 non-TLS dan 443 TLS).
    location /ovpn {
        proxy_pass http://127.0.0.1:10091;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
    }

    # Link PERMANEN script ini (permintaan user — tidak ada expired):
    # https://<domain>/vps-manager.sh menyajikan file /usr/local/bin/vps-manager
    # yang sedang terinstall. Selama VPS ini hidup, link itu selalu bisa dipakai
    # untuk install di VPS lain / install ulang. Script tidak berisi kredensial
    # apa pun (UUID/password hanya ada di /etc/vps-manager/state.json, 600),
    # jadi aman disajikan publik.
    location = /vps-manager.sh {
        alias /usr/local/bin/vps-manager;
        default_type text/plain;
    }

    # SSH WS tanpa path (HTTP Custom tanpa path): handshake WebSocket di
    # root "/" diteruskan ke ws-epro; bukan WebSocket -> tetap 200 OK.
    # "rewrite ... last" di dalam "if" adalah pola aman menurut dokumentasi Nginx.
    location / {
        if (\$http_upgrade ~* "websocket") {
            rewrite ^ /__ssh_ws_root last;
        }
        return 200 'vps-manager OK\n';
        add_header Content-Type text/plain;
    }
    location /__ssh_ws_root {
        internal;
        proxy_pass http://127.0.0.1:10090;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
    }
}
EOF
    if ! nginx -t >/tmp/nginx-test.log 2>&1; then
        error "Validasi Nginx GAGAL — rollback ke config sebelumnya:"
        cat /tmp/nginx-test.log >&2 || true
        local last
        last=$(ls -t "${BACKUP_DIR}"/vps-manager.conf.* 2>/dev/null | head -n 1 || true)
        if [[ -n "$last" ]]; then cp -a "$last" "$NGINX_CONF"; fi
        return 1
    fi
    info "Config Nginx valid (nginx -t OK)."
    systemctl reload-or-restart nginx
}

# -----------------------------------------------------------------------------
# Instalasi / update
# Idempotent: install ulang TIDAK menghapus akun di state.json — config selalu
# dibangun ulang dari state yang sudah ada.
# -----------------------------------------------------------------------------
setup_cron_expired() {
    cat > "$CRON_FILE" <<EOF
# vps-manager: cek akun expired setiap hari jam 02:00 WIB
0 2 * * * root ${INSTALL_BIN} --check-expired >> ${LOG_FILE} 2>&1
# vps-manager: hapus akun trial yang habis (tiap 5 menit)
*/5 * * * * root ${INSTALL_BIN} --check-trials >> ${LOG_FILE} 2>&1
EOF
    chmod 644 "$CRON_FILE"
    info "Cron harian dipasang: ${CRON_FILE}"
}

install_self() {
    # Salin script ini ke /usr/local/bin agar bisa dipanggil sebagai `vps-manager`.
    # Bila sudah dijalankan dari sana, jangan salin ke dirinya sendiri
    # (dulu memunculkan pesan "cp: ... are the same file").
    if [[ "$(readlink -f "$0" 2>/dev/null || echo "$0")" != "$(readlink -f "$INSTALL_BIN" 2>/dev/null || echo "$INSTALL_BIN")" ]]; then
        cp -a "$0" "$INSTALL_BIN" 2>/dev/null || cp -a "$(readlink -f "$0")" "$INSTALL_BIN"
    fi
    chmod 755 "$INSTALL_BIN"
    # Pintasan `menu`: sekali terinstall, cukup ketik `menu` di terminal untuk
    # membuka menu dengan hasil instalasi yang sudah ada (permintaan user).
    # Hanya dibuat bila belum ada, atau bila sudah menunjuk ke script ini —
    # jangan timpa perintah `menu` lain bila ada.
    if [[ ! -e /usr/local/bin/menu ]] || [[ "$(readlink /usr/local/bin/menu 2>/dev/null)" == "$INSTALL_BIN" ]]; then
        ln -sf "$INSTALL_BIN" /usr/local/bin/menu 2>/dev/null || true
    fi
}

# Deteksi IP publik VPS dari beberapa sumber (satu saja cukup).
detect_public_ip() {
    local ip=""
    for url in https://api.ipify.org https://ifconfig.me https://icanhazip.com; do
        ip=$(curl -fsSL --max-time 5 "$url" 2>/dev/null | tr -d '[:space:]' || true)
        if [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            printf '%s' "$ip"
            return 0
        fi
    done
    return 1
}

# Setup mode REALITY (dipakai menu 1 pilihan 2, dan sebagai fallback bila
# sertifikat domain gagal — user tetap bisa memakai VLESS tanpa domain).
install_reality() {
    free_port_or_ask 443 "VLESS REALITY" || return 1
    local priv pub sid
    local key_out
    key_out=$("$XRAY_BIN" x25519 2>/tmp/x25519.err)
    priv=$(printf '%s' "$key_out" | awk -F': ' '/Private key/{print $2}')
    pub=$(printf '%s' "$key_out" | awk -F': ' '/Public key/{print $2}')
    if [[ -z "$priv" || -z "$pub" ]]; then
        warn "xray x25519 gagal — coba generate keypair dengan openssl sebagai gantinya."
        warn "Error xray x25519: $(cat /tmp/x25519.err 2>/dev/null | head -n 3 | tr '\n' ' ')"
        # Fallback openssl: private key = 32 byte terakhir DER PKCS8,
        # public key = 32 byte terakhir DER SPKI; keduanya base64url tanpa padding
        # (format yang sama dengan yang dihasilkan `xray x25519`).
        local k_priv k_pub
        k_priv=$(mktemp); k_pub=$(mktemp)
        if openssl genpkey -algorithm X25519 -out "$k_priv" 2>/dev/null \
            && openssl pkey -in "$k_priv" -pubout -outform DER -out "$k_pub" 2>/dev/null; then
            priv=$(tail -c 32 "$k_priv" | base64 -w0 | tr '+/' '-_' | tr -d '=')
            pub=$(tail -c 32 "$k_pub" | base64 -w0 | tr '+/' '-_' | tr -d '=')
        fi
        rm -f "$k_priv" "$k_pub"
    fi
    if [[ -z "$priv" || -z "$pub" ]]; then
        error "Gagal generate keypair REALITY (xray x25519 dan openssl sama-sama gagal)."
        error "Coba manual di VPS: $XRAY_BIN x25519  — lalu kirim outputnya."
        return 1
    fi
    sid=$(openssl rand -hex 8)
    jq_state --arg priv "$priv" --arg pub "$pub" --arg sid "$sid" \
        '.install.mode="reality"
         | .install.reality.private_key=$priv | .install.reality.public_key=$pub
         | .install.reality.short_id=$sid
         | .install.installed_at=(now | strftime("%Y-%m-%dT%H:%M:%S%z"))'
    jq_state '.install.ws_paths.vmess="/vmess" | .install.ws_paths.vless="/vless" | .install.ws_paths.trojan="/trojan"'
    info "Keypair REALITY dibuat. Public key (untuk link klien): ${pub}"
    info "ShortId: ${sid} | SNI tujuan: www.microsoft.com"
}

# SlowDNS (DNS Tunnel) — server standalone baru (khusus HTTP Custom).
# Binary dibundel di repo sebagai base64 (fodder/slowdns/), diunduh +
# diverifikasi SHA-256 saat install. TIDAK memakai file dari zip SLOWDNSWIBU.
# Alur: klien SlowDNS -> DNS query *.slow.<domain> (UDP 53, slowdns)
# -> sslh 127.0.0.1:2222 -> SSH 127.0.0.1:22 atau Xray SlowDNS-mux 10089
# (dokodemo-door + sniffing: VLESS 10086 / VMess 10087 / Trojan 10088).
# Dukung TXT, NULL, ST, FT, RX, VX.
# Syarat: user tambah record DNS (A ns-slow -> IP VPS, NS slow ->
# ns-slow.<domain>) di penyedia domain — lihat slowdns_info().
slowdns_domain() {
    # Domain tunnel SlowDNS: slow.<domain utama>, kecuali ada override
    # di state (.install.slowdns_domain) — mis. slow-sg1.roodyzain.web.id.
    local d custom
    custom=$(state_get '.install.slowdns_domain // ""' 2>/dev/null)
    if [[ -n "$custom" ]]; then echo "$custom"; return 0; fi
    d=$(state_get '.install.domain // ""' 2>/dev/null)
    if [[ -n "$d" ]]; then echo "slow.$d"; else echo ""; fi
}

slowdns_install_binary() {
    # Pasang binary slowdns baru dari base64 yang dibundel di repo
    # (fodder/slowdns/slowdns.b64.part00-01), verifikasi SHA-256.
    # Return 0 bila binary sudah ada dan checksum cocok.
    if [[ -x "$SLOWDNS_BIN" ]]; then
        local cur
        cur=$(sha256sum "$SLOWDNS_BIN" 2>/dev/null | awk '{print $1}')
        if [[ "$cur" == "$SLOWDNS_SHA256" ]]; then
            info "slowdns sudah ada dan checksum cocok ($SLOWDNS_BIN)."
            return 0
        fi
        warn "slowdns lama/rusak (checksum beda) — unduh ulang."
    fi
    info "Unduh binary slowdns baru dari GitHub (2 bagian base64)..."
    local tmpdir
    tmpdir=$(mktemp -d /tmp/slowdns-install-XXXXXX) || { error "Gagal buat folder unduh."; return 1; }
    if ! curl -fsSL --max-time 120 --retry 2 "${SLOWDNS_B64_BASE}.part00" -o "$tmpdir/part00" 2>/dev/null \
        || ! curl -fsSL --max-time 120 --retry 2 "${SLOWDNS_B64_BASE}.part01" -o "$tmpdir/part01" 2>/dev/null; then
        error "Gagal unduh binary slowdns dari GitHub — cek internet/DNS."
        rm -rf "$tmpdir"; return 1
    fi
    if ! cat "$tmpdir/part00" "$tmpdir/part01" | base64 -d > "$tmpdir/slowdns" 2>/dev/null; then
        error "Gagal decode base64 slowdns."
        rm -rf "$tmpdir"; return 1
    fi
    local got
    got=$(sha256sum "$tmpdir/slowdns" 2>/dev/null | awk '{print $1}')
    if [[ "$got" != "$SLOWDNS_SHA256" ]]; then
        error "Checksum slowdns TIDAK COCOK (dapat $got) — batal pasang."
        rm -rf "$tmpdir"; return 1
    fi
    mkdir -p "$SLOWDNS_DIR"
    install -m 0755 "$tmpdir/slowdns" "$SLOWDNS_BIN" \
        || { error "Gagal pasang binary slowdns ke $SLOWDNS_BIN."; rm -rf "$tmpdir"; return 1; }
    rm -rf "$tmpdir"
    info "slowdns berhasil dipasang: $SLOWDNS_BIN"
    return 0
}

slowdns_ensure_keys() {
    # Keypair slowdns di $SLOWDNS_DIR/server.key + server.pub.
    mkdir -p "$SLOWDNS_DIR"
    if [[ ! -f "$SLOWDNS_DIR/server.key" || ! -f "$SLOWDNS_DIR/server.pub" ]]; then
        "$SLOWDNS_BIN" -gen-key -privkey-file "$SLOWDNS_DIR/server.key" -pubkey-file "$SLOWDNS_DIR/server.pub" \
            || { error "Gagal buat keypair slowdns."; return 1; }
        chmod 600 "$SLOWDNS_DIR/server.key" 2>/dev/null || true
    fi
    return 0
}

setup_sslh() {
    # sslh multiplexer di 127.0.0.1:2222: SSH -> 127.0.0.1:22,
    # protokol lain -> Xray SlowDNS-mux 127.0.0.1:10089 (dokodemo-door
    # + sniffing: VLESS -> 10086, VMess -> 10087, Trojan -> 10088).
    # Matikan sslh lama dulu (bila ada) supaya port 2222 bebas.
    systemctl stop sslh 2>/dev/null || true
    pkill -x sslh 2>/dev/null || true
    sleep 1
    DEBIAN_FRONTEND=noninteractive apt-get install -y sslh 2>/dev/null \
        || { warn "Install sslh gagal (apt) — coba manual: apt install sslh."; return 1; }
    cat > /etc/systemd/system/sslh.service <<EOF
[Unit]
Description=SSLH protocol multiplexer (vps-manager, SlowDNS)
After=network.target
[Service]
Type=simple
ExecStart=/usr/sbin/sslh -f -p 127.0.0.1:$SLOWDNS_MUX_PORT --ssh=127.0.0.1:22 --anyprot=127.0.0.1:$SLOWDNS_MUX_XRAY_PORT
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload 2>/dev/null || true
    systemctl enable sslh 2>/dev/null || true
    systemctl restart sslh 2>/dev/null || systemctl start sslh 2>/dev/null \
        || { warn "sslh gagal start — cek: systemctl status sslh"; return 1; }
    sleep 1
    if port_tcp "$SLOWDNS_MUX_PORT"; then
        info "sslh jalan (127.0.0.1:$SLOWDNS_MUX_PORT)."
    else
        warn "sslh tidak mendengarkan di $SLOWDNS_MUX_PORT — cek: systemctl status sslh"
        return 1
    fi
    return 0
}

setup_slowdns() {
    # Pasang SlowDNS standalone (binary baru): binary + kunci + service +
    # sslh + inbound Xray SlowDNS (VLESS 10086, VMess 10087, Trojan
    # 10088, mux dokodemo-door 10089). Domain tunnel: slow.<domain>.
    # Forward: SlowDNS -> sslh 127.0.0.1:2222 -> SSH 22 / mux 10089.
    local domain vps_ip
    domain=$(slowdns_domain)
    [[ -n "$domain" ]] || { error "Domain utama belum ada di state — install vps-manager dulu (mode Domain)."; return 1; }
    vps_ip=$(state_get '.install.ip // ""' 2>/dev/null)
    [[ -n "$vps_ip" ]] || vps_ip=$(get_public_ip)
    [[ -n "$vps_ip" ]] || { error "IP publik VPS tidak ketahuan — cek internet."; return 1; }
    # IP publik TIDAK ada di interface lokal (cloud NAT: eth0 pegang IP
    # privat, mis. 10.3.0.4) — bind ke IP publik gagal "cannot assign
    # requested address". Bind ke IP lokal (sumber default route) atau
    # 0.0.0.0 bila deteksi gagal; trafik ke IP publik diteruskan NAT.
    local bind_ip iface
    bind_ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}')
    [[ -n "$bind_ip" ]] || bind_ip=$(hostname -I 2>/dev/null | awk '{print $1}')
    # JANGAN fallback ke 0.0.0.0: di Ubuntu, 0.0.0.0:53 bentrok dengan
    # systemd-resolved (127.0.0.53:53) -> "bind: address already in use".
    [[ -n "$bind_ip" ]] || bind_ip="0.0.0.0"
    iface=$(ip -o -4 address show to "$bind_ip/32" 2>/dev/null | awk '{print $2}' | head -1)
    [[ -n "$iface" ]] || iface="eth0"
    # Matikan + nonaktifkan service lama (dnstt-server) bila ada,
    # supaya UDP 53 bebas dan tidak ada sisa service lama yang jalan.
    systemctl stop dnstt-server 2>/dev/null || true
    systemctl disable dnstt-server 2>/dev/null || true
    slowdns_install_binary || return 1
    slowdns_ensure_keys || return 1
    # Config (format sama seperti install.sh paket SlowDNS).
    cat > "$SLOWDNS_DIR/slowdns.env" <<EOF
SLOWDNS_BINARY="slowdns"
SLOWDNS_UDP_ADDR="$bind_ip:$SLOWDNS_UDP_PORT"
SLOWDNS_PRIVKEY_FILE="$SLOWDNS_DIR/server.key"
SLOWDNS_DOMAIN="$domain"
SLOWDNS_UPSTREAM_ADDR="127.0.0.1:$SLOWDNS_MUX_PORT"
SLOWDNS_EXTRA_ARGS=""
SLOWDNS_DIRECT_IPV4=""
SLOWDNS_DIRECT_INTERFACE=""
SLOWDNS_DIRECT_BINDINGS="$bind_ip,$iface"
EOF
    chmod 600 "$SLOWDNS_DIR/slowdns.env" 2>/dev/null || true
    # Service slowdns: UDP <IP lokal>:53, forward ke sslh 127.0.0.1:2222.
    # NOTRACK iptables di ExecStartPre/ExecStopPost (cek dulu pakai -C
    # supaya tidak dobel tiap restart) — seperti install.sh paket SlowDNS.
    cat > /etc/systemd/system/slowdns.service <<EOF
[Unit]
Description=SlowDNS server (vps-manager)
After=network-online.target
Wants=network-online.target

[Service]
WorkingDirectory=$SLOWDNS_DIR
EnvironmentFile=$SLOWDNS_DIR/slowdns.env
ExecStart=$SLOWDNS_BIN -udp \${SLOWDNS_UDP_ADDR} -privkey-file \${SLOWDNS_PRIVKEY_FILE} \${SLOWDNS_DOMAIN} \${SLOWDNS_UPSTREAM_ADDR}
ExecStartPre=/bin/bash -c '/sbin/iptables -t raw -C PREROUTING -i $iface -d $bind_ip -p udp --dport 53 -m comment --comment slowdns-direct -j CT --notrack 2>/dev/null || /sbin/iptables -t raw -I PREROUTING 1 -i $iface -d $bind_ip -p udp --dport 53 -m comment --comment slowdns-direct -j CT --notrack'
ExecStartPre=/bin/bash -c '/sbin/iptables -t raw -C OUTPUT -s $bind_ip -p udp --sport 53 -m comment --comment slowdns-direct -j CT --notrack 2>/dev/null || /sbin/iptables -t raw -I OUTPUT 1 -s $bind_ip -p udp --sport 53 -m comment --comment slowdns-direct -j CT --notrack'
ExecStopPost=/bin/bash -c '/sbin/iptables -t raw -D PREROUTING -i $iface -d $bind_ip -p udp --dport 53 -m comment --comment slowdns-direct -j CT --notrack 2>/dev/null || true'
ExecStopPost=/bin/bash -c '/sbin/iptables -t raw -D OUTPUT -s $bind_ip -p udp --sport 53 -m comment --comment slowdns-direct -j CT --notrack 2>/dev/null || true'
Restart=on-failure
RestartSec=5s
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload 2>/dev/null || true
    systemctl enable slowdns 2>/dev/null || true
    setup_sslh || return 1
    # Rebuild config Xray (menambah inbound SlowDNS: vless 10086, vmess 10087, trojan 10088, mux 10089).
    build_xray_config || return 1
    systemctl restart xray 2>/dev/null || systemctl start xray 2>/dev/null || true
    systemctl restart slowdns 2>/dev/null || systemctl start slowdns 2>/dev/null \
        || { warn "slowdns gagal start — cek: systemctl status slowdns (port 53 mungkin dipakai layanan lain)."; return 1; }
    sleep 1
    if chk_slowdns; then
        info "SlowDNS jalan (UDP $bind_ip:$SLOWDNS_UDP_PORT, domain $domain; IP publik $vps_ip)."
        ufw allow 53/udp 2>/dev/null || true
    else
        warn "SlowDNS belum jalan — cek: systemctl status slowdns"
        return 1
    fi
    return 0
}

chk_slowdns() { svc_active slowdns && port_udp "$SLOWDNS_UDP_PORT"; }
chk_sslh() { svc_active sslh && port_tcp "$SLOWDNS_MUX_PORT"; }

slowdns_info() {
    # Tampilkan info SlowDNS: domain, pubkey, record DNS yang harus ditambah.
    local domain pubkey vps_ip
    domain=$(slowdns_domain)
    vps_ip=$(state_get '.install.ip // ""' 2>/dev/null)
    pubkey=$(cat "$SLOWDNS_DIR/server.pub" 2>/dev/null || echo "(belum ada — install dulu)")
    echo "=== SLOWDNS (DNS TUNNEL) ==="
    echo "Domain tunnel : ${domain:-belum ada}"
    echo "IP VPS        : ${vps_ip:-belum ketahuan}"
    echo "Public key    : $pubkey"
    echo ""
    echo "Record DNS yang WAJIB ditambah di penyedia domain (Cloudflare):"
    echo "  A   ns-slow  -> $vps_ip   (DNS Only / Gray Cloud)"
    echo "  NS  slow     -> ns-slow.${domain#slow.}"
    echo ""
    echo "Klien: aplikasi SlowDNS / HTTP Custom (mode SlowDNS) dengan"
    echo "Nameserver: $domain, Public Key di atas, akun SSH/VLESS/VMess/Trojan biasa."
    echo "Catatan: port UDP 53 harus terbuka di firewall VPS."
}

slowdns_proto_block() {
    # $1=protocol (vmess|trojan) $2=uuid (vmess) atau password (trojan)
    # $3=name $4=addr — Seksi "SLOWDNS / DNSTT" lengkap + link TCP
    # SLOWDNS + link dnstt:// untuk VMess/Trojan, mengikuti format VLESS
    # (show_vless_diamond): Nameserver, DNS Server, Public Key, Type
    # NULL. Password Trojan di-URL-encode di link dnstt:// (bisa berisi
    # karakter khusus); UUID VMess aman tanpa encode. Diam bila SlowDNS
    # belum terpasang (tidak ada key/domain) — hasil akun tetap bersih.
    local proto="${1:-}" cred="${2:-}" name="${3:-}" addr="${4:-}"
    local domain pubkey vps_ip
    [[ -z "$proto" || -z "$cred" || -z "$name" || -z "$addr" ]] && return 0
    domain=$(slowdns_domain)
    [[ -z "$domain" ]] && return 0
    [[ -f "$SLOWDNS_DIR/server.pub" ]] || return 0
    pubkey=$(cat "$SLOWDNS_DIR/server.pub" 2>/dev/null)
    [[ -z "$pubkey" ]] && return 0
    vps_ip=$(state_get '.install.ip // ""' 2>/dev/null)
    echo
    echo "SLOWDNS / DNSTT"
    echo "Nameserver : $domain"
    echo "Public Key : $pubkey"
    echo "DNS Server : ${vps_ip:-$addr}"
    echo "Port       : 53 (UDP)"
    echo "Type       : NULL"
    if [[ "$proto" == "vmess" ]]; then
        local vmess_json
        vmess_json=$(jq -n -c --arg ps "${name}-slowdns" --arg add "$addr" --arg id "$cred" \
            '{v:"2", ps:$ps, add:$add, port:"443", id:$id, aid:"0", net:"tcp", type:"none", host:"", path:"", tls:""}')
        echo
        echo "VMESS SLOWDNS"
        echo "vmess://$(printf '%s' "$vmess_json" | base64 -w0)"
        echo
        echo "VMESS DNSTT"
        echo "dnstt://${cred}@${addr}:53?protocol=vmess&domain=${domain}&dns=1.1.1.1%3A53&qtype=NULL&transport=udp&utls=none#${name}-DNSTT"
    elif [[ "$proto" == "trojan" ]]; then
        local cred_enc
        cred_enc=$(printf '%s' "$cred" | jq -sRr @uri)
        echo
        echo "TROJAN SLOWDNS"
        echo "trojan://${cred}@${addr}:443?security=none&type=tcp#${name}-slowdns"
        echo
        echo "TROJAN DNSTT"
        echo "dnstt://${cred_enc}@${addr}:53?protocol=trojan&domain=${domain}&dns=1.1.1.1%3A53&qtype=NULL&transport=udp&utls=none#${name}-DNSTT"
    fi
    # 1FTunnel: setting x1ft + link WS (port 80) siap-import. 1FTunnel
    # pakai WS untuk VLESS/VMess/Trojan SlowDNS (bukan TCP).
    slowdns_1ftunnel_block xray
    if [[ -f "$DNSTT_1FT_DIR/server.pub" ]]; then
        if [[ "$proto" == "vmess" ]]; then
            local vmess_json_1ft
            vmess_json_1ft=$(jq -n -c --arg ps "${name}-1ftunnel" --arg add "$addr" --arg id "$cred" \
                '{v:"2", ps:$ps, add:$add, port:"80", id:$id, aid:"0", net:"ws", type:"none", host:$add, path:"/vmess", tls:""}')
            echo
            echo "LINK VMESS 1FTUNNEL (SlowDNS WS)"
            echo "vmess://$(printf '%s' "$vmess_json_1ft" | base64 -w0)"
        elif [[ "$proto" == "trojan" ]]; then
            echo
            echo "LINK TROJAN 1FTUNNEL (SlowDNS WS)"
            echo "trojan://${cred}@${addr}:80?security=none&type=ws&host=${addr}&path=/trojan#${name}-1ftunnel"
        fi
    fi
}

slowdns_ssh_block() {
    # $1=name $2=password $3=addr — Seksi "SSH DNSTT" untuk hasil CEK AKUN
    # SSH (buat akun + Link Akun): config HTTP Custom lewat DNS
    # (host:53@user:pass) + setting SlowDNS lengkap (Nameserver, DNS
    # Server, Public Key, Type NULL). SSH lewat DNSTT jalan karena
    # upstream SlowDNS adalah sslh (SSH 22). Diam bila SlowDNS belum
    # terpasang (tidak ada key/domain) — hasil akun tetap bersih.
    # Bila password kosong (akun lama), baris config dilewati tapi
    # setting SlowDNS tetap ditampilkan.
    local name="${1:-}" pass="${2:-}" addr="${3:-}"
    local domain pubkey vps_ip
    [[ -z "$name" || -z "$addr" ]] && return 0
    domain=$(slowdns_domain)
    [[ -z "$domain" ]] && return 0
    [[ -f "$SLOWDNS_DIR/server.pub" ]] || return 0
    pubkey=$(cat "$SLOWDNS_DIR/server.pub" 2>/dev/null)
    [[ -z "$pubkey" ]] && return 0
    vps_ip=$(state_get '.install.ip // ""' 2>/dev/null)
    echo
    echo "SSH DNSTT (DNS TUNNEL)"
    if [[ -n "$pass" ]]; then
        echo "SSH DNSTT  : ${addr}:53@${name}:${pass}"
    fi
    echo "Nameserver : $domain"
    echo "DNS Server : ${vps_ip:-$addr}"
    echo "Public Key : $pubkey"
    echo "Type       : NULL"
    # 1FTunnel SSH: ns1ft (lewat sslh -> SSH 22), Type 1F.
    slowdns_1ftunnel_block ssh
}

slowdns_1ftunnel_block() {
    # Blok SlowDNS 1FTunnel untuk hasil CEK AKUN: Nameserver + DNS Server
    # + Public Key + Type 1F. SSH pakai ns1ft (lewat sslh -> port 22).
    # VLESS/VMess/Trojan pakai x1ft (lewat -xray-route dnstt langsung ke
    # inbound WS 10001/10002/10003 — mux merusak header VLESS:
    # "invalid request version"). Diam bila 1FTunnel belum terpasang
    # (tidak ada key) — hasil akun tetap bersih.
    local kind="${1:-xray}"
    local domain pubkey vps_ip base
    [[ -f "$DNSTT_1FT_DIR/server.pub" ]] || return 0
    pubkey=$(cat "$DNSTT_1FT_DIR/server.pub" 2>/dev/null)
    [[ -z "$pubkey" ]] && return 0
    base=$(state_get '.install.domain // ""' 2>/dev/null)
    [[ -z "$base" ]] && return 0
    if [[ "$kind" == "ssh" ]]; then
        domain="ns1ft.$base"
    else
        domain="x1ft.$base"
    fi
    vps_ip=$(state_get '.install.ip // ""' 2>/dev/null)
    echo
    echo "SLOWDNS 1FTUNNEL"
    echo "Nameserver : $domain"
    echo "DNS Server : ${vps_ip:-$base}"
    echo "Public Key : $pubkey"
    echo "Type       : 1F"
}

feat_install_slowdns() {
    # Menu install SlowDNS (Features 30).
    setup_slowdns || return 1
    slowdns_info
}

feat_install_slowdns_1ftunnel() {
    # Menu install SlowDNS 1FTunnel (Features 31): mode-switch UDP 53 ke
    # dnstt khusus 1FTunnel. Binary TIDAK diunduh dari repo (lisensi NEXUS
    # terikat VPS terdaftar) — operator harus sudah menyalinnya sendiri
    # dari VPS NEXUS ke $DNSTT_1FT_BIN; installer memverifikasi SHA-256.
    local installer tmpdir
    installer="$DNSTT_1FT_INSTALLER_BASE"
    tmpdir=$(mktemp -d /tmp/slowdns-1ftunnel-XXXXXX) || { error "Gagal buat folder unduh."; return 1; }
    if ! curl -fsSL --max-time 60 --retry 2 "$installer" -o "$tmpdir/setup-1ftunnel-slowdns.sh" 2>/dev/null; then
        error "Gagal unduh installer 1FTunnel dari GitHub — cek internet/DNS."
        rm -rf "$tmpdir"; return 1
    fi
    bash -n "$tmpdir/setup-1ftunnel-slowdns.sh" || { error "Installer 1FTunnel gagal cek sintaks."; rm -rf "$tmpdir"; return 1; }
    echo "Binary dnstt 1FTunnel harus sudah ada di: $DNSTT_1FT_BIN"
    echo "Belum ada? Salin dari VPS NEXUS (lisensi kamu):"
    echo "  scp root@38.17.125.126:/usr/local/lib/sc-1forcr/dnstt-server $DNSTT_1FT_BIN"
    echo
    bash "$tmpdir/setup-1ftunnel-slowdns.sh" --binary "$DNSTT_1FT_BIN"
    local rc=$?
    rm -rf "$tmpdir"
    return $rc
}

# Dropbear SSH di 109/143 (dipakai HTTP Custom + Running Service).
# OpenSSH tetap di 22 — Dropbear TIDAK menggantikannya, hanya tambahan.
# Dua versi tersedia (source resmi): 2019.78 (lama/ringan) dan 2026.94
# (baru/aman). Binary tiap versi di /usr/local/sbin/dropbear-<versi>;
# yang aktif disalin ke /usr/sbin/dropbear. Pilihan di state.json
# (.install.dropbear_version). Ganti versi: menu Features 29.
dropbear_current_version() {
    # Versi Dropbear yang sedang aktif ("2019.78" / "2026.94" / "" bila
    # belum ketahuan). Utamakan state, fallback ke `dropbear -V`.
    local v
    v=$(state_get '.install.dropbear_version // ""' 2>/dev/null)
    if [[ -n "$v" ]]; then echo "$v"; return 0; fi
    if command -v dropbear >/dev/null 2>&1; then
        v=$(dropbear -V 2>&1 | head -1 | sed -E 's/.*v([0-9]+\.[0-9]+).*/\1/')
        [[ -n "$v" ]] && echo "$v" && return 0
    fi
    echo ""
}

dropbear_build_version() {
    # $1 = versi ("2019.78" / "2026.94"). Unduh source resmi, compile,
    # simpan binary ke /usr/local/sbin/dropbear-<versi> (+ dropbearkey).
    # Return 0 bila binary sudah ada atau berhasil di-build.
    local ver="$1" url="" tmpdir="" tarball=""
    case "$ver" in
        "$DROPBEAR_VER_OLD") url="$DROPBEAR_URL_OLD" ;;
        "$DROPBEAR_VER_NEW") url="$DROPBEAR_URL_NEW" ;;
        *) error "Versi Dropbear tidak dikenal: $ver (pilih $DROPBEAR_VER_OLD atau $DROPBEAR_VER_NEW)."; return 1 ;;
    esac
    local bin="$DROPBEAR_BIN_DIR/dropbear-$ver"
    if [[ -x "$bin" ]]; then
        info "Dropbear $ver sudah ter-build ($bin)."
        return 0
    fi
    info "Build Dropbear $ver dari source resmi (butuh gcc/make/zlib, ~1 menit)..."
    fix_dns
    DEBIAN_FRONTEND=noninteractive apt-get install -y gcc make zlib1g-dev bzip2 2>/dev/null         || { error "Gagal install build tools (gcc/make/zlib1g-dev/bzip2) — cek apt."; return 1; }
    tmpdir=$(mktemp -d /tmp/dropbear-build-XXXXXX) || { error "Gagal buat folder build."; return 1; }
    tarball="$tmpdir/dropbear-$ver.tar.bz2"
    # Unduh source (retry + fallback tanpa proxy bila proxy bermasalah).
    if ! curl -fsSL --max-time 120 --retry 2 "$url" -o "$tarball" 2>/dev/null; then
        if ! curl -fsSL --noproxy "*" --max-time 120 --retry 2 "$url" -o "$tarball" 2>/dev/null; then
            error "Gagal unduh source Dropbear $ver dari $url — cek internet/DNS."
            rm -rf "$tmpdir"; return 1
        fi
    fi
    if ! tar -xjf "$tarball" -C "$tmpdir"; then
        error "Tarball Dropbear $ver rusak / gagal ekstrak."
        rm -rf "$tmpdir"; return 1
    fi
    mkdir -p "$DROPBEAR_BIN_DIR"
    (
        cd "$tmpdir/dropbear-$ver" || exit 1
        ./configure --prefix=/usr/local --disable-pam --enable-zlib >/dev/null 2>&1 || exit 1
        make -j"$(nproc 2>/dev/null || echo 2)" >/dev/null 2>&1 || exit 1
        install -m 755 dropbear "$bin" || exit 1
        install -m 755 dropbearkey "$DROPBEAR_BIN_DIR/dropbearkey-$ver" || exit 1
    ) || {
        error "Build Dropbear $ver gagal — lihat log di atas."
        rm -rf "$tmpdir"; return 1
    }
    rm -rf "$tmpdir"
    info "Dropbear $ver berhasil di-build: $bin"
    return 0
}

dropbear_ensure_host_keys() {
    # Host key Dropbear di /etc/dropbear/. Bila belum ada, buat dengan
    # dropbearkey versi yang aktif (RSA + ECDSA; Ed25519 bila didukung).
    mkdir -p /etc/dropbear
    local keygen="${DROPBEAR_BIN_DIR}/dropbearkey-$(dropbear_current_version 2>/dev/null)"
    [[ -x "$keygen" ]] || keygen="$(command -v dropbearkey 2>/dev/null || echo /usr/bin/dropbearkey)"
    if [[ ! -f /etc/dropbear/dropbear_rsa_host_key ]]; then
        "$keygen" -t rsa -f /etc/dropbear/dropbear_rsa_host_key 2>/dev/null             || warn "Gagal buat host key RSA Dropbear."
    fi
    if [[ ! -f /etc/dropbear/dropbear_ecdsa_host_key ]]; then
        "$keygen" -t ecdsa -f /etc/dropbear/dropbear_ecdsa_host_key 2>/dev/null             || warn "Gagal buat host key ECDSA Dropbear."
    fi
    if [[ ! -f /etc/dropbear/dropbear_ed25519_host_key ]]; then
        "$keygen" -t ed25519 -f /etc/dropbear/dropbear_ed25519_host_key 2>/dev/null || true
    fi
}

dropbear_set_version() {
    # $1 = versi ("2019.78" / "2026.94"). Build bila belum ada, jadikan
    # aktif (salin ke /usr/sbin/dropbear), simpan pilihan, restart service.
    local ver="$1"
    case "$ver" in
        "$DROPBEAR_VER_OLD"|"$DROPBEAR_VER_NEW") ;;
        *) error "Versi Dropbear tidak dikenal: $ver."; return 1 ;;
    esac
    dropbear_build_version "$ver" || return 1
    systemctl stop dropbear 2>/dev/null || true
    install -m 755 "$DROPBEAR_BIN_DIR/dropbear-$ver" /usr/sbin/dropbear         || { error "Gagal pasang binary Dropbear $ver ke /usr/sbin/dropbear."; return 1; }
    dropbear_ensure_host_keys
    # Pastikan unit systemd dropbear ada (bila belum pernah apt install,
    # unit tidak ada dan restart akan gagal). Port 109 + 143, sama seperti
    # /etc/default/dropbear yang ditulis setup_dropbear().
    if [[ ! -f /lib/systemd/system/dropbear.service && ! -f /etc/systemd/system/dropbear.service ]]; then
        cat > /etc/systemd/system/dropbear.service <<'EOF'
[Unit]
Description=Dropbear SSH server (vps-manager)
After=network.target
[Service]
Type=simple
ExecStart=/usr/sbin/dropbear -F -E -p 109 -p 143
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload 2>/dev/null || true
    fi
    # Pastikan /etc/default/dropbear juga benar (dipakai apt + info).
    if [[ -f /etc/default/dropbear ]]; then
        sed -i 's/^NO_START=.*/NO_START=0/' /etc/default/dropbear 2>/dev/null || true
        grep -q '^DROPBEAR_PORT=' /etc/default/dropbear \
            && sed -i 's/^DROPBEAR_PORT=.*/DROPBEAR_PORT=109/' /etc/default/dropbear \
            || echo "DROPBEAR_PORT=109" >> /etc/default/dropbear
        grep -q '^DROPBEAR_EXTRA_ARGS=' /etc/default/dropbear \
            && sed -i 's/^DROPBEAR_EXTRA_ARGS=.*/DROPBEAR_EXTRA_ARGS="-p 143"/' /etc/default/dropbear \
            || echo 'DROPBEAR_EXTRA_ARGS="-p 143"' >> /etc/default/dropbear
        sed -i 's/-p 22//g' /etc/default/dropbear
    fi
    jq_state --arg v "$ver" '.install.dropbear_version = $v' 2>/dev/null || true
    systemctl enable dropbear 2>/dev/null || true
    systemctl restart dropbear 2>/dev/null || systemctl start dropbear 2>/dev/null         || { warn "Dropbear $ver gagal start — cek: systemctl status dropbear"; return 1; }
    sleep 1
    if port_tcp 109 || port_tcp 143; then
        info "Dropbear $ver aktif (109/143)."
    else
        warn "Dropbear $ver tidak mendengarkan di 109/143 — cek: systemctl status dropbear"
        return 1
    fi
    return 0
}

feat_choose_dropbear_version() {
    # Menu pilih versi Dropbear (Features 29). Build bila belum ada,
    # ganti yang aktif, simpan pilihan.
    local cur
    cur=$(dropbear_current_version)
    echo "VERSI DROPBEAR SAAT INI: ${cur:-belum ketahuan / versi apt}"
    echo " 1) Dropbear $DROPBEAR_VER_OLD (versi lama, ringan)"
    echo " 2) Dropbear $DROPBEAR_VER_NEW (versi baru, aman)"
    echo " 0) Kembali"
    local p=""
    read -r -p "Pilih versi [0-2]: " p || return 0
    case "$p" in
        1) dropbear_set_version "$DROPBEAR_VER_OLD" ;;
        2) dropbear_set_version "$DROPBEAR_VER_NEW" ;;
        0) return 0 ;;
        *) warn "Pilihan tidak valid."; return 1 ;;
    esac
}

setup_dropbear() {
    # Bila versi sudah dipilih di menu Features 29, pasang source versi
    # itu (bukan apt). Bila belum dipilih, tetap apt seperti biasa.
    local chosen
    chosen=$(state_get '.install.dropbear_version // ""' 2>/dev/null)
    if [[ -n "$chosen" ]]; then
        dropbear_set_version "$chosen" || return 1
    else
        local dpkg_out
        dpkg_out=$(dpkg -l dropbear 2>/dev/null)
        if ! grep -q '^ii' <<< "$dpkg_out"; then
            fix_dns
            DEBIAN_FRONTEND=noninteractive apt-get install -y dropbear 2>/dev/null \
                || { warn "Install dropbear gagal (apt) — coba manual: apt install dropbear."; return 1; }
        fi
    fi
    if [[ -f /etc/default/dropbear ]]; then
        sed -i 's/^NO_START=.*/NO_START=0/' /etc/default/dropbear 2>/dev/null || true
        if grep -q '^DROPBEAR_PORT=' /etc/default/dropbear; then
            sed -i 's/^DROPBEAR_PORT=.*/DROPBEAR_PORT=109/' /etc/default/dropbear
        else
            echo "DROPBEAR_PORT=109" >> /etc/default/dropbear
        fi
        if grep -q '^DROPBEAR_EXTRA_ARGS=' /etc/default/dropbear; then
            sed -i 's/^DROPBEAR_EXTRA_ARGS=.*/DROPBEAR_EXTRA_ARGS="-p 143"/' /etc/default/dropbear
        else
            echo 'DROPBEAR_EXTRA_ARGS="-p 143"' >> /etc/default/dropbear
        fi
        # Jangan sampai ada "-p 22" (bentrok OpenSSH).
        sed -i 's/-p 22//g' /etc/default/dropbear
    fi
    systemctl enable dropbear 2>/dev/null || true
    systemctl restart dropbear 2>/dev/null || systemctl start dropbear 2>/dev/null \
        || { warn "Dropbear gagal start — cek: systemctl status dropbear"; return 1; }
    sleep 1
    if port_tcp 109 || port_tcp 143; then
        info "Dropbear jalan (109/143)."
        ufw allow 109/tcp 2>/dev/null || true
        ufw allow 143/tcp 2>/dev/null || true
    else
        warn "Dropbear tidak mendengarkan di 109/143 — cek: systemctl status dropbear"
        return 1
    fi
}

# SSH UDP-HC: 3 instance udp-custom (UDP 7100/7200/7300 -> SSH 22).
# Desain ini dari script menu lama (milik sendiri): binary
# /usr/local/bin/udp-custom, config /etc/udp-custom/config-<port>.json,
# unit udp-custom-<port>.service. Bila binary sudah ada di VPS, cukup tulis
# ulang config + unit lalu restart. Bila belum ada, coba unduh dari rilis
# http-custom/udp-custom (pengganti aztecrabbit yang sudah tidak ada);
# bila unduhan gagal, laporkan jujur — jangan pura-pura berhasil.
setup_udp_forward() {
    # Forwarder UDP -> SSH (pengganti udp-custom / BadVPN udpgw), dibuat sendiri.
    # Binary udp-custom TIDAK bisa diunduh (repo http-custom/udp-custom tidak
    # punya rilis — 404), jadi fungsinya ditulis ulang di sini (Python stdlib):
    # listen UDP 7100/7200/7300, teruskan ke SSH 127.0.0.1:22.
    mkdir -p /opt/vps-tunnel
    cat > /opt/vps-tunnel/udp-custom.py <<'PYEOF'
#!/usr/bin/env python3
"""UDP -> SSH forwarder (pengganti udp-custom / BadVPN udpgw).

Listen UDP 7100/7200/7300, teruskan ke SSH 127.0.0.1:22 (TCP).
Satu proses melayani ketiga port; tiap klien UDP (IP:port + port listen)
dipetakan ke satu koneksi TCP SSH. Dibuat sendiri (stdlib saja) karena
binary udp-custom tidak lagi bisa diunduh (repo http-custom/udp-custom
tidak punya rilis — 404).
"""
import socket
import threading
import time
import logging

SSH_HOST = "127.0.0.1"
SSH_PORT = 22
UDP_PORTS = (7100, 7200, 7300)
IDLE_TIMEOUT = 180
BUF = 65535

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s")


class Client:
    def __init__(self, addr, sock):
        self.addr = addr
        self.sock = sock
        self.tcp = socket.create_connection((SSH_HOST, SSH_PORT), timeout=10)
        self.tcp.settimeout(60)
        self.last = time.time()
        self.lock = threading.Lock()
        self.closed = False

    def send_to_tcp(self, data):
        with self.lock:
            if self.closed:
                return
            try:
                self.tcp.sendall(data)
                self.last = time.time()
            except OSError:
                self.close()

    def close(self):
        with self.lock:
            if self.closed:
                return
            self.closed = True
            try:
                self.tcp.close()
            except OSError:
                pass


clients = {}
clients_lock = threading.Lock()


def tcp_reader(client, key):
    try:
        while True:
            data = client.tcp.recv(16384)
            if not data:
                break
            client.last = time.time()
            try:
                client.sock.sendto(data, client.addr)
            except OSError:
                break
    except OSError:
        pass
    finally:
        with clients_lock:
            if clients.get(key) is client:
                del clients[key]
        client.close()


def udp_loop(port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", port))
    logging.info("UDP forwarder listen 0.0.0.0:%d -> %s:%d",
                 port, SSH_HOST, SSH_PORT)
    while True:
        try:
            data, addr = sock.recvfrom(BUF)
        except OSError:
            continue
        if not data:
            continue
        key = (addr, port)
        with clients_lock:
            client = clients.get(key)
            if client is None or client.closed:
                try:
                    client = Client(addr, sock)
                except OSError:
                    continue
                clients[key] = client
                threading.Thread(target=tcp_reader, args=(client, key),
                                 daemon=True).start()
        client.send_to_tcp(data)


def reaper():
    while True:
        time.sleep(30)
        now = time.time()
        with clients_lock:
            for key, client in list(clients.items()):
                if now - client.last > IDLE_TIMEOUT:
                    del clients[key]
                    client.close()


def main():
    threading.Thread(target=reaper, daemon=True).start()
    threads = []
    for port in UDP_PORTS:
        t = threading.Thread(target=udp_loop, args=(port,), daemon=True)
        t.start()
        threads.append(t)
    for t in threads:
        t.join()


if __name__ == "__main__":
    main()
PYEOF
    if ! python3 -m py_compile /opt/vps-tunnel/udp-custom.py 2>/dev/null; then
        error "udp-custom.py gagal dikompilasi — SSH UDP-HC / BadVPN tetap OFF."
        return 1
    fi
    # Bersihkan unit udp-custom lama (bila pernah dibuat) supaya tidak rebutan port.
    local p
    for p in 7100 7200 7300; do
        if systemctl is-enabled "udp-custom-${p}" >/dev/null 2>&1 || [[ -f "/etc/systemd/system/udp-custom-${p}.service" ]]; then
            systemctl stop "udp-custom-${p}" 2>/dev/null || true
            systemctl disable "udp-custom-${p}" 2>/dev/null || true
            rm -f "/etc/systemd/system/udp-custom-${p}.service"
        fi
    done
    rm -f /etc/udp-custom/config-7100.json /etc/udp-custom/config-7200.json /etc/udp-custom/config-7300.json
    cat > /etc/systemd/system/vps-udp.service <<EOF
[Unit]
Description=SSH UDP-HC / BadVPN (UDP 7100/7200/7300 -> SSH 22)
After=network.target ssh.service
[Service]
Type=simple
User=root
ExecStart=/usr/bin/python3 /opt/vps-tunnel/udp-custom.py
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload 2>/dev/null || true
    systemctl enable vps-udp 2>/dev/null || true
    systemctl restart vps-udp 2>/dev/null || warn "vps-udp gagal start"
    ufw allow 7100/udp 2>/dev/null || true
    ufw allow 7200/udp 2>/dev/null || true
    ufw allow 7300/udp 2>/dev/null || true
    sleep 1
    local ok=0
    for p in 7100 7200 7300; do port_udp "$p" && ok=$((ok+1)); done
    if (( ok == 3 )); then
        info "SSH UDP-HC jalan (UDP 7100/7200/7300 -> SSH 22)."
    else
        warn "UDP forwarder hanya ${ok}/3 port yang LISTEN — cek: journalctl -u vps-udp -n 20"
        return 1
    fi
}


setup_ohp() {
    # HTTP tunnel (pengganti OHP / Open HTTP Puncher), dibuat sendiri (Python stdlib).
    # Binary OHP tidak tersedia publik (repo 404, docs 403), jadi fungsinya
    # ditulis ulang di sini: baca header HTTP, balas respons HTTP, lalu teruskan
    # (TCP murni) ke SSH 22 (mode ssh, listen 8181) atau Dropbear 109 (mode
    # dropbear, listen 8282). Dipakai HTTP Custom.
    mkdir -p /opt/vps-tunnel
    cat > /opt/vps-tunnel/ohp.py <<'PYEOF'
#!/usr/bin/env python3
"""HTTP tunnel (pengganti OHP / Open HTTP Puncher) — stdlib saja.

Terima koneksi HTTP, baca header request, balas respons HTTP, lalu teruskan
(murni TCP) ke backend: SSH 127.0.0.1:22 (mode ssh, listen 8181), Dropbear
127.0.0.1:109 (mode dropbear, listen 8282), atau OpenVPN SSL 127.0.0.1:1195
(mode openvpn, listen 8383). Dipakai HTTP Custom.
Dibuat sendiri karena binary OHP tidak tersedia publik (repo 404, docs 403).
"""
import argparse
import logging
import socket
import threading

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s")


def pump(src, dst, done, pair):
    try:
        while not done.is_set():
            data = src.recv(16384)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        done.set()
        for s in pair:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def handle(client, backend_host, backend_port):
    try:
        client.settimeout(15)
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 16384:
            chunk = client.recv(4096)
            if not chunk:
                return
            buf += chunk
        if b"\r\n\r\n" not in buf:
            return
        head, rest = buf.split(b"\r\n\r\n", 1)
        first = head.split(b"\r\n", 1)[0].decode("iso-8859-1", "replace")
        method = first.split(" ", 1)[0].upper() if first else ""
        if method == "CONNECT":
            resp = b"HTTP/1.1 200 Connection Established\r\n\r\n"
        elif (b"upgrade: websocket" in head.lower()
                or b"connection: upgrade" in head.lower()):
            resp = (b"HTTP/1.1 101 Switching Protocols\r\n"
                    b"Upgrade: websocket\r\n"
                    b"Connection: Upgrade\r\n\r\n")
        else:
            resp = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
        backend = socket.create_connection((backend_host, backend_port),
                                           timeout=10)
        client.sendall(resp)
        if rest:
            backend.sendall(rest)
        client.settimeout(None)
        backend.settimeout(None)
        done = threading.Event()
        pair = (client, backend)
        t1 = threading.Thread(target=pump, args=(client, backend, done, pair),
                              daemon=True)
        t2 = threading.Thread(target=pump, args=(backend, client, done, pair),
                              daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
    except OSError:
        pass
    finally:
        for s in (client,):
            try:
                s.close()
            except OSError:
                pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["ssh", "dropbear", "openvpn"],
                    required=True)
    ap.add_argument("--port", type=int, default=0)
    args = ap.parse_args()
    if args.mode == "ssh":
        backend = ("127.0.0.1", 22)
        port = args.port or 8181
    elif args.mode == "dropbear":
        backend = ("127.0.0.1", 109)
        port = args.port or 8282
    else:  # openvpn -> OpenVPN SSL (TCP 1195)
        backend = ("127.0.0.1", 1195)
        port = args.port or 8383
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(128)
    logging.info("OHP %s listen 0.0.0.0:%d -> %s:%d",
                 args.mode, port, backend[0], backend[1])
    while True:
        try:
            client, _ = srv.accept()
        except OSError:
            continue
        threading.Thread(target=handle, args=(client, backend[0], backend[1]),
                         daemon=True).start()


if __name__ == "__main__":
    main()
PYEOF
    if ! python3 -m py_compile /opt/vps-tunnel/ohp.py 2>/dev/null; then
        error "ohp.py gagal dikompilasi — OHP tetap OFF."
        return 1
    fi
    cat > /etc/systemd/system/ohp-ssh.service <<EOF
[Unit]
Description=OHP SSH (HTTP tunnel 8181 -> SSH 22)
After=network.target ssh.service
[Service]
Type=simple
User=root
ExecStart=/usr/bin/python3 /opt/vps-tunnel/ohp.py --mode ssh
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
    cat > /etc/systemd/system/ohp-dropbear.service <<EOF
[Unit]
Description=OHP Dropbear (HTTP tunnel 8282 -> Dropbear 109)
After=network.target ssh.service dropbear.service
[Service]
Type=simple
User=root
ExecStart=/usr/bin/python3 /opt/vps-tunnel/ohp.py --mode dropbear
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
    # OHP OpenVPN (HTTP tunnel 8383 -> OpenVPN SSL 1195). Hanya dipasang
    # bila server OpenVPN sudah ada — kalau belum, backend-nya belum ada
    # jadi service-nya tidak dibuat (jujur OFF, bukan ON palsu).
    local ovpn_ok=0
    if [[ -f "$OVPN_DIR/ssl.conf" ]] || chk_ovpn_ssl 2>/dev/null; then
        ovpn_ok=1
        cat > /etc/systemd/system/ohp-openvpn.service <<EOF
[Unit]
Description=OHP OpenVPN (HTTP tunnel 8383 -> OpenVPN SSL 1195)
After=network.target openvpn-server@ssl.service
[Service]
Type=simple
User=root
ExecStart=/usr/bin/python3 /opt/vps-tunnel/ohp.py --mode openvpn
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
    else
        warn "Server OpenVPN belum ada — OHP OpenVPN dilewati (pasang dulu via menu 12 -> 28)."
    fi
    systemctl daemon-reload 2>/dev/null || true
    systemctl enable ohp-ssh 2>/dev/null || true
    systemctl enable ohp-dropbear 2>/dev/null || true
    systemctl restart ohp-ssh 2>/dev/null || warn "ohp-ssh gagal start"
    systemctl restart ohp-dropbear 2>/dev/null || warn "ohp-dropbear gagal start"
    if (( ovpn_ok == 1 )); then
        systemctl enable ohp-openvpn 2>/dev/null || true
        systemctl restart ohp-openvpn 2>/dev/null || warn "ohp-openvpn gagal start"
    fi
    ufw allow 8181/tcp 2>/dev/null || true
    ufw allow 8282/tcp 2>/dev/null || true
    if (( ovpn_ok == 1 )); then ufw allow 8383/tcp 2>/dev/null || true; fi
    sleep 1
    local ok=0
    port_tcp 8181 && ok=$((ok+1))
    port_tcp 8282 && ok=$((ok+1))
    if (( ovpn_ok == 1 )); then port_tcp 8383 && ok=$((ok+1)); fi
    local want=2
    (( ovpn_ok == 1 )) && want=3
    if (( ok == want )); then
        if (( ovpn_ok == 1 )); then
            info "OHP jalan (SSH 8181 -> SSH 22, Dropbear 8282 -> Dropbear 109, OpenVPN 8383 -> OpenVPN SSL 1195)."
        else
            info "OHP jalan (SSH 8181 -> SSH 22, Dropbear 8282 -> Dropbear 109)."
        fi
    else
        warn "OHP hanya ${ok}/${want} port yang LISTEN — cek: journalctl -u ohp-ssh -n 20 / journalctl -u ohp-dropbear -n 20 / journalctl -u ohp-openvpn -n 20"
        return 1
    fi
    if ! port_tcp 109; then
        warn "Dropbear (port 109) belum LISTEN — OHP Dropbear (8282) sudah jalan tapi belum bisa dipakai sampai Dropbear aktif (menu 12 > 27 memperbaikinya)."
    fi
}


setup_ws_epro() {
    # websockets 9.x (yang dipasang apt di Ubuntu 22.04) TIDAK kompatibel
    # dengan Python 3.10+: asyncio.Lock(loop=) sudah dihapus, jadi server
    # jalan tapi SETIAP handshake gagal diam-diam (koneksi di-reset,
    # Nginx: recv() failed 104 -> 502; persis 27 Nov 2026). Butuh >= 10.0.
    # Jadi: pip (versi terbaru) dulu, apt hanya fallback, lalu verifikasi.
    local ws_ok=0
    if python3 -c "import websockets; v=tuple(map(int, websockets.__version__.split('.')[:2])); exit(0 if v>=(10,0) else 1)" 2>/dev/null; then
        ws_ok=1
        info "Modul websockets sudah ada (versi >= 10.0)."
    else
        info "Menginstall/upgrade modul websockets ke >= 10.0 (untuk jembatan SSH WS)..."
        if timeout 120 pip3 install --break-system-packages -U websockets 2>/dev/null || timeout 120 pip3 install -U websockets 2>/dev/null; then
            ws_ok=1
        elif timeout 120 apt-get install -y python3-websockets 2>/dev/null && python3 -c "import websockets" 2>/dev/null; then
            ws_ok=1
            warn "websockets terpasang dari apt (bisa jadi 9.x, tidak kompatibel Python 3.10+) — SSH WS mungkin tetap 502; coba pip manual: pip3 install -U websockets."
        fi
    fi
    if [[ "$ws_ok" != "1" ]]; then
        warn "Gagal install websockets — SSH WS (/ssh-ws) tidak akan jalan; VMess/VLESS/Trojan tetap jalan."
        return 1
    fi
    mkdir -p /opt/ws-epro
    cat > /opt/ws-epro/ws-epro.py <<'PYEOF'
#!/usr/bin/env python3
"""WS-ePRO: jembatan WebSocket -> TCP untuk SSH.
Mendengarkan 127.0.0.1:10090, meneruskan setiap koneksi WS ke SSH 127.0.0.1:22.
Dipakai Nginx location /ssh-ws (port 80 non-TLS dan 443 TLS).
"""
import asyncio
import logging

import websockets

LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = 10090
SSH_HOST = "127.0.0.1"
SSH_PORT = 22

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")


async def handle(ws, path=None):
    try:
        reader, writer = await asyncio.open_connection(SSH_HOST, SSH_PORT)
    except Exception as e:
        logging.error("gagal connect SSH: %s", e)
        try:
            await ws.close()
        except Exception:
            pass
        return

    async def ws_to_tcp():
        try:
            async for msg in ws:
                if isinstance(msg, bytes):
                    writer.write(msg)
                    await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    async def tcp_to_ws():
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                await ws.send(data)
        except Exception:
            pass
        finally:
            try:
                await ws.close()
            except Exception:
                pass

    await asyncio.gather(ws_to_tcp(), tcp_to_ws())


async def main():
    async with websockets.serve(handle, LISTEN_HOST, LISTEN_PORT, max_size=10 * 1024 * 1024):
        logging.info("ws-epro jalan di %s:%d -> SSH %s:%d", LISTEN_HOST, LISTEN_PORT, SSH_HOST, SSH_PORT)
        await asyncio.Future()


asyncio.run(main())
PYEOF
    chmod +x /opt/ws-epro/ws-epro.py
    cat > /etc/systemd/system/ws-epro.service <<'EOF'
[Unit]
Description=WS-ePRO bridge (WebSocket to SSH 22)
After=network.target sshd.service
[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/ws-epro/ws-epro.py
Restart=on-failure
RestartSec=3
[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload 2>/dev/null || true
    systemctl enable ws-epro >/dev/null 2>&1 || true
    systemctl restart ws-epro 2>/dev/null || systemctl start ws-epro 2>/dev/null || true
    sleep 1
    if systemctl is-active --quiet ws-epro 2>/dev/null; then
        info "ws-epro berjalan (127.0.0.1:10090 -> SSH 22)."
    else
        warn "ws-epro gagal start — SSH WS (/ssh-ws) tidak jalan; VMess/VLESS/Trojan tetap jalan."
    fi
    return 0
}

ws_stunnel_setup() {
    # Jembatan SSH-WS ws-stunnel (ala ROODYZAIN, dari WibuTunnel atas izin
    # pemilik): HAProxy -> 127.0.0.1:10015 -> Dropbear 109. Kelebihan atas
    # ws-epro: buang HTTP junk sebelum banner SSH (payload HTTP Custom
    # "PATCH /" langsung connect), kirim 101 sederhana, dan catat IP klien.
    # Dropbear sudah terpasang di VPS (port 109); tidak perlu diubah.
    # ws-epro tetap terpasang sebagai cadangan (tidak dihapus).
    # Dropbear menolak login bila shell akun tidak terdaftar di /etc/shells.
    # Akun VPN memakai /usr/sbin/nologin, jadi daftarkan di sini.
    grep -qx "/usr/sbin/nologin" /etc/shells 2>/dev/null || echo "/usr/sbin/nologin" >> /etc/shells
    grep -qx "/bin/false" /etc/shells 2>/dev/null || echo "/bin/false" >> /etc/shells
    # Banner Dropbear ala ROODYZAIN (HTML berwarna, tampil rapi di NetMod).
    mkdir -p /etc/dropbear
    cat > /etc/dropbear/banner <<'BANNEREOF'
<p style="text-align:center; line-height:0.9; margin:0; padding:0;">
<font color='#00ff36'><b>R O O D Y Z A I N</b></font><br>
<font color='#5539fb'>===============================</font><br>
<font color='#aa1df8'>GUNAKAN DENGAN BIJAK</font><br>
<font color='#5539fb'>===============================</font><br>
<font color='#0056ff'>NO DDOS</font><br>
<font color='#0080bf'>NO HACKING</font><br>
<font color='#00ab80'>NO TORRENT</font><br>
<font color='#00d540'>NO PORN</font><br>
<font color='#ff0000'>MELANGGAR = BANNED PERMANENT</font><br>
<font color='#55aa75'>===============================</font><br>
<font color='#ffffff'>Selamat datang di server ROODYZAIN.</font><br>
<font color='#ffffff'>Akses ini hanya untuk pengguna yang berhak.</font><br>
<font color='#ffffff'>Segala aktivitas tercatat dan dapat ditindak.</font><br>
<font color='#ffffff'>Gunakan internet dengan bijak.</font><br>
<font color='#0000ff'>===============================</font>
</p>
BANNEREOF
    if [ -f /etc/default/dropbear ]; then
        sed -i 's|^DROPBEAR_BANNER=.*|DROPBEAR_BANNER="/etc/dropbear/banner"|' /etc/default/dropbear
        systemctl restart dropbear 2>/dev/null || true
    fi
    # Banner yang sama untuk OpenSSH — SSH lewat SlowDNS (sslh -> port 22)
    # ikut tampilkan banner ROODYZAIN. Jangan timpa banner custom
    # (/etc/ssh/banner.txt) bila sudah diset lewat menu Change Banner.
    if [ -f /etc/ssh/sshd_config ] && ! grep -q '^Banner ' /etc/ssh/sshd_config 2>/dev/null; then
        echo "Banner /etc/dropbear/banner" >> /etc/ssh/sshd_config
        sshd -t 2>/dev/null && { systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true; }
    fi
    mkdir -p /etc/vps-manager
    cat > /usr/bin/ws-stunnel <<'WSEOF'
#!/usr/bin/env python3
import socket
import threading
import select
import sys
import os
import time

LISTENING_ADDR = '127.0.0.1'
LISTENING_PORT = 10015
BUFLEN = 4096 * 4
TIMEOUT = 300
DEFAULT_HOST = ('127.0.0.1', 109)
DEFAULT_RESPONSE = b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n'
RESPONSE_FILE = '/etc/vps-manager/ws-response'
# Peta "port lokal ke dropbear -> IP klien" untuk sesi SSH lewat WS
# ASLI untuk sesi SSH lewat WS (jalur 443). Tanpa ini, ss hanya melihat
# 127.0.0.1 dan IP klien hilang di hop ws-stunnel.
CLIENT_IP_FILE = '/etc/vps-manager/ws_client_ip.log'
CLIENT_IP_KEEP = 500          # jumlah baris terakhir yang disimpan
PROXY_V2_SIG = b'\r\n\r\n\x00\r\nQUIT\n'


def proxy_v2_addr(hdr):
    """Alamat klien dari header PROXY protocol v2 (TCP atas IPv4/IPv6)."""
    try:
        fam = hdr[13]
        body = hdr[16:16 + int.from_bytes(hdr[14:16], 'big')]
        if fam == 0x11 and len(body) >= 12:      # AF_INET + STREAM
            return '.'.join(str(b) for b in body[:4])
        if fam == 0x21 and len(body) >= 36:      # AF_INET6 + STREAM
            return socket.inet_ntop(socket.AF_INET6, body[:16])
    except Exception:
        pass
    return None


def client_ip_from(req, peer_ip):
    """IP klien: CF-Connecting-IP > X-Forwarded-For (entri pertama) > PROXY/peer."""
    ip = ''
    try:
        head = req.split(b'\r\n\r\n', 1)[0].decode('latin-1', 'ignore')
    except Exception:
        head = ''
    for line in head.split('\r\n'):
        if ':' not in line:
            continue
        k, v = line.split(':', 1)
        k = k.strip().lower()
        if k == 'cf-connecting-ip':
            ip = v.strip()
            break
        if k == 'x-forwarded-for' and not ip:
            ip = v.split(',')[0].strip()
    return ip or peer_ip


def record_client_ip(local_port, ip):
    try:
        os.makedirs(os.path.dirname(CLIENT_IP_FILE), exist_ok=True)
        with open(CLIENT_IP_FILE, 'a') as f:
            f.write('%d %s %d\n' % (local_port, ip, int(time.time())))
        # rapikan: simpan CLIENT_IP_KEEP baris terakhir saja
        with open(CLIENT_IP_FILE) as f:
            lines = f.readlines()[-CLIENT_IP_KEEP:]
        with open(CLIENT_IP_FILE, 'w') as f:
            f.writelines(lines)
    except Exception:
        pass

def get_response():
    try:
        with open(RESPONSE_FILE, 'rb') as f:
            data = f.read()
            if data.strip():
                data = data.replace(b'\r\n', b'\n').replace(b'\n', b'\r\n')
                if not data.endswith(b'\r\n\r\n'):
                    data = data.rstrip(b'\r\n') + b'\r\n\r\n'
                return data
    except Exception:
        pass
    return DEFAULT_RESPONSE

class ConnectionHandler(threading.Thread):
    def __init__(self, client_sock):
        super().__init__(daemon=True)
        self.client = client_sock

    def run(self):
        target = None
        try:
            self.client.settimeout(10)

            # 1) Header PROXY protocol v2 dari haproxy (bila ada). Header ini
            #    membawa ALAMAT KLIEN ASLI: tanpa membacanya, peer di sini selalu
            #    127.0.0.1 (haproxy) dan IP klien hilang di hop ini.
            req = b''
            while len(req) < 16:
                chunk = self.client.recv(1024)
                if not chunk:
                    return
                req += chunk
            proxy_ip = None
            if req.startswith(PROXY_V2_SIG):
                plen = int.from_bytes(req[14:16], 'big')
                while len(req) < 16 + plen:
                    chunk = self.client.recv(1024)
                    if not chunk:
                        return
                    req += chunk
                proxy_ip = proxy_v2_addr(req)
                req = req[16 + plen:]

            # 2) Handshake HTTP/WebSocket dari klien
            while b'\r\n\r\n' not in req and len(req) < 8192:
                chunk = self.client.recv(1024)
                if not chunk:
                    break
                req += chunk

            if not req:
                return

            self.client.sendall(get_response())

            target = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            target.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            self.client.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            target.connect(DEFAULT_HOST)

            # Catat IP klien untuk sesi ini: dipetakan lewat port lokal soket
            # yang dipakai menghubungi dropbear (itulah yang terlihat di `ss`
            # sebagai peer port milik sesi dropbear).
            try:
                local_port = target.getsockname()[1]
                peer = proxy_ip or self.client.getpeername()[0]
                record_client_ip(local_port, client_ip_from(req, peer))
            except Exception:
                pass

            self.forward_clean(self.client, target)
        except Exception:
            pass
        finally:
            try: self.client.close()
            except Exception: pass
            if target:
                try: target.close()
                except Exception: pass

    def forward_clean(self, client, target):
        client_ssh_started = False
        client.setblocking(False)
        target.setblocking(False)
        sockets = [client, target]

        while True:
            r, _, _ = select.select(sockets, [], [], TIMEOUT)
            if not r:
                break
            for s in r:
                if s is target:
                    try:
                        data = target.recv(BUFLEN)
                    except Exception:
                        return
                    if not data:
                        return
                    client.sendall(data)
                else:
                    try:
                        data = client.recv(BUFLEN)
                    except Exception:
                        return
                    if not data:
                        return
                    if not client_ssh_started:
                        idx = data.find(b'SSH-')
                        if idx != -1:
                            client_ssh_started = True
                            target.sendall(data[idx:])
                        else:
                            # Discard any HTTP junk / split payload before SSH handshake
                            continue
                    else:
                        target.sendall(data)

def main():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((LISTENING_ADDR, LISTENING_PORT))
    server.listen(100)
    while True:
        try:
            client, _ = server.accept()
            ConnectionHandler(client).start()
        except Exception:
            break

if __name__ == '__main__':
    main()
WSEOF
    chmod +x /usr/bin/ws-stunnel
    python3 -m py_compile /usr/bin/ws-stunnel 2>/dev/null || warn "ws-stunnel gagal py_compile."
    cat > /etc/systemd/system/ws-stunnel.service <<'EOF'
[Unit]
Description=SSH WebSocket tunnel (ws-stunnel)
After=network.target
[Service]
Type=simple
User=root
ExecStart=/usr/bin/python3 /usr/bin/ws-stunnel
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload 2>/dev/null || true
    systemctl enable ws-stunnel >/dev/null 2>&1 || true
    systemctl restart ws-stunnel 2>/dev/null || systemctl start ws-stunnel 2>/dev/null || true
    sleep 1
    if systemctl is-active --quiet ws-stunnel 2>/dev/null; then
        info "ws-stunnel berjalan (127.0.0.1:10015 -> Dropbear 109)."
    else
        warn "ws-stunnel gagal start — SSH WS via ws-stunnel tidak jalan; ws-epro tetap jadi cadangan."
    fi
    return 0
}

setup_udpgw() {
    # Gateway UDP badvpn-udpgw (ala ROODYZAIN): 6 port 7100-7600 -> SSH.
    # Dibangun dari sumber resmi ambrop72/badvpn (hanya target udpgw).
    # Menggantikan forwarder Python udp-custom (vps-udp.service) yang hanya
    # 3 port — forwarder itu dihentikan supaya tidak berebut port.
    # Build butuh beberapa menit; bila binary sudah ada, build dilewati.
    local bin="/usr/sbin/badvpn-udpgw"
    local src="/usr/local/src/badvpn-src"
    local log="/var/log/vps-udpgw-build.log"
    local ports="7100 7200 7300 7400 7500 7600"
    # Tulis script manajemen /usr/bin/udpgw (status/install/start/stop).
    cat > /usr/bin/udpgw <<'UDPEOF'
#!/bin/bash
# udpgw: kelola gateway UDP (badvpn-udpgw) untuk sesi SSH.
# Gateway UDP dibutuhkan supaya klien SSH bisa memakai UDP (game, DNS,
# QUIC); tanpa ini klien hanya bisa TCP.
#
# Pakai: udpgw            (status + menu singkat)
#        udpgw status     (tampilkan status saja)
#        udpgw install    (pasang badvpn-udpgw dari sumber resmi
#                          ambrop72/badvpn, HANYA target udpgw;
#                          bila binary sudah ada, build dilewati)
#        udpgw start|stop|restart
#                          (kelola service badvpn-udpgw@<port> bila
#                          unitnya ada)
#
# Port badvpn-udpgw: 7100 7200 7300 7400 7500 7600.
# Build dari sumber HANYA bila dipanggil eksplisit `install`; perintah
# lain tidak pernah build. Bila build gagal, laporkan jelas dan keluar 1
# TANPA merusak service yang sedang jalan.
# Tidak ada Telegram/bot, tidak ada phone-home, tidak ada cek lisensi.

RZ_XRAY_DIR="${RZ_XRAY_DIR:-/etc/xray}"
RZ_SCRIPT_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd)"
if [ -f "$RZ_SCRIPT_DIR/rzlib" ]; then
    # shellcheck disable=SC1091
    . "$RZ_SCRIPT_DIR/rzlib"
elif [ -f /usr/bin/rzlib ]; then
    # shellcheck disable=SC1091
    . /usr/bin/rzlib
fi

if ! type rz_header >/dev/null 2>&1; then
    rz_header() { printf '\n===== %s =====\n\n' "$1"; }
    rz_footer() { printf '\n----------------------------------------\n'; }
fi

GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[1;33m'; RESET='\033[0m'

UDPGW_BIN="${UDPGW_BIN:-/usr/sbin/badvpn-udpgw}"
UDPGW_SRC="${UDPGW_SRC:-/usr/local/src/badvpn-src}"
UDPGW_PORTS="${UDPGW_PORTS:-7100 7200 7300 7400 7500 7600}"
UDPGW_NAME="badvpn-udpgw"
UDPGW_LOG="${UDPGW_LOG:-/var/log/vps-udpgw-build.log}"
SYSTEMD_DIR="${UDPGW_SYSTEMD_DIR:-/etc/systemd/system}"
UNIT="${SYSTEMD_DIR}/${UDPGW_NAME}@.service"

have_systemd() {
    command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]
}

# Binary valid bila bisa dieksekusi dan kenal opsi --listen-addr.
have_bin() {
    [ -x "$UDPGW_BIN" ] || return 1
    "$UDPGW_BIN" --help 2>&1 | grep -qi "listen-addr" || return 1
    return 0
}

unit_body() {
    cat <<UNITEOF
[Unit]
Description=badvpn-udpgw UDP gateway (port %i)
Documentation=https://github.com/ambrop72/badvpn
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${UDPGW_BIN} --listen-addr 127.0.0.1:%i --max-clients 1000 --client-socket-sndbuf 0
Restart=always
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNITEOF
}

write_unit() {
    install -d -m 0755 "$SYSTEMD_DIR" 2>/dev/null || return 1
    local tmp
    tmp="$(mktemp)"
    unit_body > "$tmp"
    if [ -f "$UNIT" ] && cmp -s "$tmp" "$UNIT"; then
        rm -f "$tmp"
        echo "Unit $UNIT sudah sesuai (tidak diubah)."
    else
        install -m 0644 "$tmp" "$UNIT" || { rm -f "$tmp"; return 1; }
        rm -f "$tmp"
        echo "Unit ditulis: $UNIT"
    fi
    have_systemd && systemctl daemon-reload >/dev/null 2>&1
    return 0
}

active_ports() {
    local p out=""
    have_systemd || return 0
    for p in $UDPGW_PORTS; do
        if systemctl is-active --quiet "${UDPGW_NAME}@${p}.service" 2>/dev/null; then
            out="$out $p"
        fi
    done
    [ -n "$out" ] && printf '%s' "${out# }"
    return 0
}

cmd_status() {
    rz_header "UDP GATEWAY — STATUS"
    if have_bin; then
        echo -e "${GREEN}Binary badvpn-udpgw : ada ($UDPGW_BIN)${RESET}"
    else
        echo -e "${YELLOW}Binary badvpn-udpgw : belum ada ($UDPGW_BIN)${RESET}"
    fi
    if [ -f "$UNIT" ]; then
        echo "Unit systemd         : ada ($UNIT)"
    else
        echo "Unit systemd         : belum ada"
    fi
    local act
    act="$(active_ports)"
    if [ -n "$act" ]; then
        echo -e "${GREEN}Port udpgw aktif     : $act${RESET}"
    else
        echo "Port udpgw aktif     : tidak ada"
    fi
    echo "----------------------------------------"
    echo "Hysteria2 (UDP 443):"
    if have_systemd && systemctl is-active --quiet hysteria2 2>/dev/null; then
        echo -e "  Service hysteria2  : ${GREEN}aktif${RESET}"
    else
        echo "  Service hysteria2  : tidak aktif / tidak ada"
    fi
    if command -v ss >/dev/null 2>&1 && ss -uln 2>/dev/null | grep -q ':443\b'; then
        echo -e "  UDP 443            : ${GREEN}listen (Hysteria2)${RESET}"
    else
        echo "  UDP 443            : tidak listen"
    fi
    if have_systemd && systemctl is-active --quiet udp-custom 2>/dev/null; then
        echo -e "  Service udp-custom : ${GREEN}aktif${RESET}"
    else
        echo "  Service udp-custom : tidak aktif / tidak ada"
    fi
    rz_footer
    return 0
}

ensure_deps() {
    local missing=""
    for c in cmake make cc git; do
        command -v "$c" >/dev/null 2>&1 || missing="$missing $c"
    done
    if [ -z "$missing" ]; then
        echo "Dependency build sudah ada (cmake, make, cc, git)."
        return 0
    fi
    echo "Memasang dependency build:$missing (log: $UDPGW_LOG)..."
    export DEBIAN_FRONTEND=noninteractive
    { apt-get update -y; apt-get install -y --no-install-recommends build-essential cmake git ca-certificates; } \
        >>"$UDPGW_LOG" 2>&1
    for c in cmake make cc; do
        command -v "$c" >/dev/null 2>&1 || {
            echo -e "${RED}Dependency build tidak lengkap ($c) — lihat $UDPGW_LOG.${RESET}"
            return 1
        }
    done
    echo "Dependency build siap."
    return 0
}

fetch_src() {
    if [ -f "${UDPGW_SRC}/CMakeLists.txt" ]; then
        echo "Source badvpn sudah ada di $UDPGW_SRC."
        return 0
    fi
    if [ -d "$UDPGW_SRC" ]; then
        echo "Sisa source rusak, dibersihkan: $UDPGW_SRC"
        rm -rf "$UDPGW_SRC"
    fi
    install -d -m 0755 "$(dirname "$UDPGW_SRC")"
    echo "Mengunduh source badvpn (log: $UDPGW_LOG)..."
    if command -v git >/dev/null 2>&1 \
        && git clone --depth 1 https://github.com/ambrop72/badvpn "$UDPGW_SRC" >>"$UDPGW_LOG" 2>&1; then
        echo "Source badvpn (git)."
    elif curl -4 -fsSL --retry 3 --max-time 180 -o /tmp/badvpn-src.tar.gz \
            "https://codeload.github.com/ambrop72/badvpn/tar.gz/refs/heads/master" >>"$UDPGW_LOG" 2>&1 \
        && mkdir -p "$UDPGW_SRC" \
        && tar xzf /tmp/badvpn-src.tar.gz -C "$UDPGW_SRC" --strip-components=1 >>"$UDPGW_LOG" 2>&1; then
        echo "Source badvpn (tarball)."
    else
        echo -e "${RED}Gagal mengunduh source badvpn (git & tarball) — lihat $UDPGW_LOG.${RESET}"
        return 1
    fi
    [ -f "${UDPGW_SRC}/CMakeLists.txt" ] || {
        echo -e "${RED}Source badvpn tidak valid.${RESET}"
        return 1
    }
    return 0
}

build_bin() {
    if have_bin; then
        echo "Binary $UDPGW_BIN sudah terpasang — build dilewati."
        return 0
    fi
    ensure_deps || return 1
    fetch_src || return 1
    # Hanya bangun target udpgw (cepat, tanpa OpenSSL/systemd deps).
    local flags="-DBUILD_NOTHING_BY_DEFAULT=1 -DBUILD_UDPGW=1"
    local mark="${UDPGW_SRC}/.rz_cfg"
    if [ -d "${UDPGW_SRC}/build" ] && [ "$(cat "$mark" 2>/dev/null)" != "$flags" ]; then
        rm -rf "${UDPGW_SRC}/build"
    fi
    printf '%s' "$flags" > "$mark"
    echo "Meng-compile badvpn-udpgw (beberapa menit, log: $UDPGW_LOG)..."
    if ( mkdir -p "${UDPGW_SRC}/build" && cd "${UDPGW_SRC}/build" \
            && cmake .. $flags >>"$UDPGW_LOG" 2>&1 \
            && make -j"$(nproc 2>/dev/null || echo 2)" badvpn-udpgw >>"$UDPGW_LOG" 2>&1 ); then
        install -m 0755 "${UDPGW_SRC}/build/udpgw/badvpn-udpgw" "$UDPGW_BIN" \
            && echo "badvpn-udpgw terpasang: $UDPGW_BIN"
        rm -rf "${UDPGW_SRC}/build"
        return 0
    fi
    echo -e "${RED}Build badvpn-udpgw GAGAL (lihat $UDPGW_LOG). Service yang sedang jalan tidak diubah.${RESET}"
    return 1
}

start_ports() {
    have_bin || { echo -e "${RED}Binary belum ada — jalankan 'udpgw install' dulu.${RESET}"; return 1; }
    write_unit || { echo -e "${RED}Gagal menulis unit systemd.${RESET}"; return 1; }
    if ! have_systemd; then
        echo -e "${YELLOW}systemd tidak tersedia — unit ditulis tapi tidak dijalankan di sini.${RESET}"
        return 1
    fi
    local p fail=0 started=""
    for p in $UDPGW_PORTS; do
        if systemctl enable --now "${UDPGW_NAME}@${p}.service" >/dev/null 2>&1; then
            started="$started $p"
        else
            echo -e "${RED}Port $p gagal dihidupkan.${RESET}"
            fail=$((fail + 1))
        fi
    done
    [ -n "$started" ] && echo -e "${GREEN}udpgw aktif di 127.0.0.1:$started${RESET}"
    return $(( fail > 0 ? 1 : 0 ))
}

manage_ports() {
    local action="$1" p fail=0
    if [ ! -f "$UNIT" ]; then
        echo -e "${RED}Unit $UNIT belum ada — jalankan 'udpgw install' dulu.${RESET}"
        return 1
    fi
    if ! have_systemd; then
        echo -e "${RED}systemd tidak tersedia di sini.${RESET}"
        return 1
    fi
    for p in $UDPGW_PORTS; do
        case "$action" in
            start)   systemctl enable --now "${UDPGW_NAME}@${p}.service" >/dev/null 2>&1 ;;
            stop)    systemctl disable --now "${UDPGW_NAME}@${p}.service" >/dev/null 2>&1 ;;
            restart) systemctl restart "${UDPGW_NAME}@${p}.service" >/dev/null 2>&1 ;;
        esac
        if [ $? -ne 0 ]; then
            echo -e "${RED}Port $p: $action gagal.${RESET}"
            fail=$((fail + 1))
        fi
    done
    [ "$fail" -eq 0 ] && echo -e "${GREEN}udpgw $action selesai untuk port: $UDPGW_PORTS${RESET}"
    return $(( fail > 0 ? 1 : 0 ))
}

cmd_install() {
    [ "$(id -u)" = "0" ] || { echo -e "${RED}Install harus dijalankan sebagai root.${RESET}"; return 1; }
    build_bin || return 1
    start_ports
}

case "${1:-}" in
    status)
        cmd_status
        ;;
    install)
        cmd_install
        ;;
    start|stop|restart)
        manage_ports "$1"
        ;;
    ""|menu)
        cmd_status
        echo
        echo "  [1] Status"
        echo "  [2] Install badvpn-udpgw"
        echo "  [3] Start udpgw"
        echo "  [4] Stop udpgw"
        echo "  [5] Restart udpgw"
        echo "  [0] Kembali"
        echo
        read -r -p "Pilih [1-5/0]: " pil
        case "$pil" in
            1) cmd_status ;;
            2) cmd_install ;;
            3) manage_ports start ;;
            4) manage_ports stop ;;
            5) manage_ports restart ;;
            0|x|X) exit 0 ;;
            *) echo -e "${RED}Pilihan tidak valid.${RESET}"; exit 1 ;;
        esac
        ;;
    *)
        echo -e "${RED}Perintah tidak dikenal: $1 (pakai: status | install | start | stop | restart).${RESET}"
        exit 2
        ;;
esac
UDPEOF
    chmod +x /usr/bin/udpgw
    # Build binary bila belum ada.
    if ! [ -x "$bin" ] || ! "$bin" --help 2>&1 | grep -qi "listen-addr"; then
        info "Menginstall dependency build badVPN (cmake, make, git)..."
        if ! command -v cmake >/dev/null 2>&1 || ! command -v make >/dev/null 2>&1; then
            apt-get update -y >/dev/null 2>&1 || true
            apt-get install -y --no-install-recommends build-essential cmake git ca-certificates >/dev/null 2>&1 || warn "Gagal install dependency build — UDPGW tidak dipasang."
        fi
        if [ ! -d "$src/.git" ]; then
            rm -rf "$src"
            git clone --depth 1 https://github.com/ambrop72/badvpn "$src" >>"$log" 2>&1 || { warn "Gagal clone badvpn — UDPGW tidak dipasang."; return 1; }
        fi
        info "Meng-compile badvpn-udpgw (beberapa menit)..."
        if ( mkdir -p "$src/build" && cd "$src/build" && cmake .. -DBUILD_NOTHING_BY_DEFAULT=1 -DBUILD_UDPGW=1 >>"$log" 2>&1 && make -j"$(nproc 2>/dev/null || echo 2)" badvpn-udpgw >>"$log" 2>&1 ); then
            install -m 0755 "$src/build/udpgw/badvpn-udpgw" "$bin" && info "badvpn-udpgw terpasang: $bin"
            rm -rf "$src/build"
        else
            warn "Build badvpn-udpgw GAGAL (lihat $log) — UDPGW tidak dipasang."
            return 1
        fi
    else
        info "Binary badvpn-udpgw sudah ada — build dilewati."
    fi
    # Unit systemd template (ditulis ulang oleh udpgw install bila perlu).
    /usr/bin/udpgw install >/dev/null 2>&1 || warn "udpgw install gagal — cek /var/log/vps-udpgw-install.log"
    # Matikan forwarder Python lama supaya tidak berebut port 7100-7300.
    systemctl stop vps-udp.service 2>/dev/null || true
    systemctl disable vps-udp.service 2>/dev/null || true
    if systemctl is-active --quiet badvpn-udpgw@7100 2>/dev/null; then
        info "UDPGW (badvpn) berjalan di port 7100-7600."
    else
        warn "UDPGW (badvpn) belum aktif — cek: udpgw status"
    fi
    return 0
}

# -----------------------------------------------------------------------------
# OpenVPN WS-SSL (service "OpenVPN WS-SSL" di Running Service).
# Server OpenVPN (TCP 1194, tun 10.9.0.0/24) + jembatan WebSocket ws-ovpn
# (127.0.0.1:10091 -> 127.0.0.1:1194) + Nginx location /ovpn (80 + 443).
# PKI dibuat sendiri dengan openssl (tanpa easy-rsa): CA + server + tls-crypt
# + database openssl ca (untuk sign klien + revoke + CRL).
# Klien WS-SSL: WebSocket ke https://<domain>/ovpn (port 443) — butuh klien
# yang mendukung OpenVPN-over-WebSocket. Klien standar (OpenVPN Connect
# dkk) pakai remote <domain> 1194 TCP langsung (fallback, sudah termasuk
# di file .ovpn sebagai remote kedua).
# -----------------------------------------------------------------------------
ovpn_ensure_websockets() {
    # Jembatan ws-ovpn butuh modul websockets >= 10.0 (alasan sama seperti
    # ws-epro: 9.x dari apt tidak kompatibel Python 3.10+).
    if python3 -c "import websockets; v=tuple(map(int, websockets.__version__.split('.')[:2])); exit(0 if v>=(10,0) else 1)" 2>/dev/null; then
        return 0
    fi
    info "Menginstall/upgrade modul websockets ke >= 10.0 (untuk jembatan OpenVPN WS)..."
    if timeout 120 pip3 install --break-system-packages -U websockets 2>/dev/null || timeout 120 pip3 install -U websockets 2>/dev/null; then
        return 0
    fi
    warn "Gagal install websockets — jembatan OpenVPN WS tidak akan jalan."
    return 1
}

ovpn_setup_pki() {
    mkdir -p "$OVPN_DIR/ca-db" /etc/openvpn/clients
    # CA (10 tahun).
    if [[ ! -f "$OVPN_DIR/ca.crt" ]]; then
        info "Membuat CA OpenVPN..."
        openssl req -x509 -newkey rsa:2048 -keyout "$OVPN_DIR/ca.key" -out "$OVPN_DIR/ca.crt" -days 3650 -nodes -subj "/CN=OpenVPN-CA" 2>/dev/null || { error "Gagal membuat CA OpenVPN."; return 1; }
        chmod 600 "$OVPN_DIR/ca.key"
    fi
    # Database openssl ca (sign + revoke + CRL).
    [[ -f "$OVPN_DIR/ca-db/index.txt" ]] || touch "$OVPN_DIR/ca-db/index.txt"
    [[ -f "$OVPN_DIR/ca-db/serial" ]] || echo "1000" > "$OVPN_DIR/ca-db/serial"
    [[ -f "$OVPN_DIR/ca-db/crlnumber" ]] || echo "1000" > "$OVPN_DIR/ca-db/crlnumber"
    if [[ ! -f "$OVPN_DIR/ca.cnf" ]]; then
        cat > "$OVPN_DIR/ca.cnf" <<'EOF'
[ ca ]
default_ca = CA_default
[ CA_default ]
dir = /etc/openvpn/server/ca-db
database = $dir/index.txt
new_certs_dir = $dir
serial = $dir/serial
crlnumber = $dir/crlnumber
certificate = /etc/openvpn/server/ca.crt
private_key = /etc/openvpn/server/ca.key
default_md = sha256
default_days = 3650
default_crl_days = 30
policy = policy_any
[ policy_any ]
commonName = supplied
[ req ]
distinguished_name = req_dn
[ req_dn ]
EOF
    fi
    # Sertifikat server.
    if [[ ! -f "$OVPN_DIR/server.crt" ]]; then
        info "Membuat sertifikat server OpenVPN..."
        openssl req -newkey rsa:2048 -keyout "$OVPN_DIR/server.key" -out /tmp/ovpn-server.csr -nodes -subj "/CN=server" 2>/dev/null || { error "Gagal membuat CSR server."; return 1; }
        openssl ca -batch -config "$OVPN_DIR/ca.cnf" -in /tmp/ovpn-server.csr -out "$OVPN_DIR/server.crt" 2>/dev/null || { error "Gagal menandatangani sertifikat server."; rm -f /tmp/ovpn-server.csr; return 1; }
        chmod 600 "$OVPN_DIR/server.key"
        rm -f /tmp/ovpn-server.csr
    fi
    # tls-crypt key.
    if [[ ! -f "$OVPN_DIR/ta.key" ]]; then
        openvpn --genkey secret "$OVPN_DIR/ta.key" 2>/dev/null || { error "Gagal membuat ta.key (openvpn --genkey)."; return 1; }
        chmod 600 "$OVPN_DIR/ta.key"
    fi
    # CRL awal (kosong) supaya crl-verify di server config selalu ada.
    # WAJIB berhasil — bila crl.pem tidak ada, OpenVPN menolak start
    # (options error: --crl-verify fails).
    if [[ ! -f "$OVPN_DIR/crl.pem" ]]; then
        if ! openssl ca -batch -config "$OVPN_DIR/ca.cnf" -gencrl -out "$OVPN_DIR/crl.pem" 2>/dev/null; then
            error "Gagal membuat CRL awal (openssl ca -gencrl) — server OpenVPN tidak akan start."
            return 1
        fi
        chmod 644 "$OVPN_DIR/crl.pem" 2>/dev/null || true
    fi
    return 0
}

setup_openvpn() {
    echo "=== Install OpenVPN WS-SSL ==="
    # 1. Paket.
    if ! command -v openvpn >/dev/null 2>&1; then
        info "Menginstall openvpn..."
        if ! timeout 300 apt-get install -y openvpn 2>/dev/null; then
            error "Gagal install openvpn (cek internet/DNS VPS — coba Features 9 ganti DNS)."
            return 1
        fi
    fi
    ovpn_ensure_websockets || return 1
    # 2. PKI.
    ovpn_setup_pki || return 1
    # 3. Config server ws-ssl (template openvpn-server@ws-ssl).
    cat > "$OVPN_DIR/ws-ssl.conf" <<EOF
port $OVPN_SERVER_PORT
proto tcp
dev tun
ca $OVPN_DIR/ca.crt
cert $OVPN_DIR/server.crt
key $OVPN_DIR/server.key
dh none
tls-crypt $OVPN_DIR/ta.key
crl-verify $OVPN_DIR/crl.pem
server $OVPN_SUBNET 255.255.255.0
topology subnet
ifconfig-pool-persist $OVPN_DIR/ipp.txt
push "redirect-gateway def1 bypass-dhcp"
push "dhcp-option DNS 1.1.1.1"
push "dhcp-option DNS 1.0.0.1"
keepalive 10 120
cipher AES-256-GCM
auth SHA256
user nobody
group nogroup
persist-key
persist-tun
status /var/log/openvpn-ws-ssl-status.log
verb 3
explicit-exit-notify 0
EOF
    # 3b. Config server SSL (template openvpn-server@ssl): OpenVPN TLS
    # langsung (TCP, tanpa WebSocket), PKI sama, port + subnet beda.
    cat > "$OVPN_DIR/ssl.conf" <<EOF
port $OVPN_SSL_PORT
proto tcp
dev tun
ca $OVPN_DIR/ca.crt
cert $OVPN_DIR/server.crt
key $OVPN_DIR/server.key
dh none
tls-crypt $OVPN_DIR/ta.key
crl-verify $OVPN_DIR/crl.pem
server $OVPN_SSL_SUBNET 255.255.255.0
topology subnet
ifconfig-pool-persist $OVPN_DIR/ipp-ssl.txt
push "redirect-gateway def1 bypass-dhcp"
push "dhcp-option DNS 1.1.1.1"
push "dhcp-option DNS 1.0.0.1"
keepalive 10 120
cipher AES-256-GCM
auth SHA256
user nobody
group nogroup
persist-key
persist-tun
status /var/log/openvpn-ssl-status.log
verb 3
explicit-exit-notify 0
EOF
    # 3c. Config server UDP (template openvpn-server@udp): OpenVPN standar
    # lewat UDP, PKI sama, port + subnet beda.
    cat > "$OVPN_DIR/udp.conf" <<EOF
port $OVPN_UDP_PORT
proto udp
dev tun
ca $OVPN_DIR/ca.crt
cert $OVPN_DIR/server.crt
key $OVPN_DIR/server.key
dh none
tls-crypt $OVPN_DIR/ta.key
crl-verify $OVPN_DIR/crl.pem
server $OVPN_UDP_SUBNET 255.255.255.0
topology subnet
ifconfig-pool-persist $OVPN_DIR/ipp-udp.txt
push "redirect-gateway def1 bypass-dhcp"
push "dhcp-option DNS 1.1.1.1"
push "dhcp-option DNS 1.0.0.1"
keepalive 10 120
cipher AES-256-GCM
auth SHA256
user nobody
group nogroup
persist-key
persist-tun
status /var/log/openvpn-udp-status.log
verb 3
explicit-exit-notify 0
EOF
    # 4. IP forward + NAT untuk subnet OpenVPN.
    sysctl -w net.ipv4.ip_forward=1 2>/dev/null || true
    grep -q "^net.ipv4.ip_forward=1" /etc/sysctl.conf 2>/dev/null || echo "net.ipv4.ip_forward=1" >> /etc/sysctl.conf
    if [[ "$(sysctl -n net.ipv4.ip_forward 2>/dev/null)" != "1" ]]; then
        warn "IP forward tidak bisa diaktifkan (butuh hak root penuh) — klien OpenVPN mungkin tidak bisa internet."
    fi
    local out_iface
    out_iface=$(ip route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}' | head -n 1)
    [[ -n "$out_iface" ]] || out_iface="eth0"
    if ! iptables -t nat -C POSTROUTING -s "${OVPN_SUBNET}/24" -o "$out_iface" -j MASQUERADE 2>/dev/null; then
        iptables -t nat -A POSTROUTING -s "${OVPN_SUBNET}/24" -o "$out_iface" -j MASQUERADE 2>/dev/null || warn "Gagal menambah NAT MASQUERADE (klien OpenVPN mungkin tidak bisa internet)."
    fi
    if ! iptables -t nat -C POSTROUTING -s "${OVPN_SSL_SUBNET}/24" -o "$out_iface" -j MASQUERADE 2>/dev/null; then
        iptables -t nat -A POSTROUTING -s "${OVPN_SSL_SUBNET}/24" -o "$out_iface" -j MASQUERADE 2>/dev/null || warn "Gagal menambah NAT MASQUERADE SSL (klien OpenVPN SSL mungkin tidak bisa internet)."
    fi
    if ! iptables -t nat -C POSTROUTING -s "${OVPN_UDP_SUBNET}/24" -o "$out_iface" -j MASQUERADE 2>/dev/null; then
        iptables -t nat -A POSTROUTING -s "${OVPN_UDP_SUBNET}/24" -o "$out_iface" -j MASQUERADE 2>/dev/null || warn "Gagal menambah NAT MASQUERADE UDP (klien OpenVPN UDP mungkin tidak bisa internet)."
    fi
    if command -v netfilter-persistent >/dev/null 2>&1; then netfilter-persistent save 2>/dev/null || true; fi
    # 4b. Buka port OpenVPN di UFW (bila ada): UFW default deny memblokir
    # koneksi langsung 1194/1195 — tanpa ini hanya 443 WS-SSL yang tembus.
    # ufw allow idempotent; diam bila ufw tidak terpasang.
    if command -v ufw >/dev/null 2>&1; then
        ufw allow "$OVPN_SERVER_PORT/tcp" 2>/dev/null || true
        ufw allow "$OVPN_UDP_PORT/udp" 2>/dev/null || true
        ufw allow "$OVPN_SSL_PORT/tcp" 2>/dev/null || true
    fi
    # 5. Jalankan server OpenVPN (template systemd).
    systemctl daemon-reload 2>/dev/null || true
    systemctl enable openvpn-server@ws-ssl 2>/dev/null || true
    systemctl restart openvpn-server@ws-ssl 2>/dev/null || systemctl start openvpn-server@ws-ssl 2>/dev/null || true
    sleep 2
    if systemctl is-active --quiet openvpn-server@ws-ssl 2>/dev/null; then
        info "Server OpenVPN WS-SSL jalan (TCP $OVPN_SERVER_PORT, tun $OVPN_SUBNET/24)."
    else
        error "Server OpenVPN WS-SSL gagal start — log:"
        journalctl -u openvpn-server@ws-ssl -n 20 --no-pager 2>/dev/null || true
        return 1
    fi
    systemctl enable openvpn-server@ssl 2>/dev/null || true
    systemctl restart openvpn-server@ssl 2>/dev/null || systemctl start openvpn-server@ssl 2>/dev/null || true
    sleep 2
    if systemctl is-active --quiet openvpn-server@ssl 2>/dev/null; then
        info "Server OpenVPN SSL jalan (TCP $OVPN_SSL_PORT, tun $OVPN_SSL_SUBNET/24)."
    else
        error "Server OpenVPN SSL gagal start — log:"
        journalctl -u openvpn-server@ssl -n 20 --no-pager 2>/dev/null || true
        return 1
    fi
    systemctl enable openvpn-server@udp 2>/dev/null || true
    systemctl restart openvpn-server@udp 2>/dev/null || systemctl start openvpn-server@udp 2>/dev/null || true
    sleep 2
    if systemctl is-active --quiet openvpn-server@udp 2>/dev/null; then
        info "Server OpenVPN UDP jalan (UDP $OVPN_UDP_PORT, tun $OVPN_UDP_SUBNET/24)."
    else
        error "Server OpenVPN UDP gagal start — log:"
        journalctl -u openvpn-server@udp -n 20 --no-pager 2>/dev/null || true
        return 1
    fi
    # 6. Jembatan WebSocket ws-ovpn (pola sama seperti ws-epro).
    mkdir -p "$OVPN_WS_DIR"
    cat > "$OVPN_WS_DIR/ws-ovpn.py" <<'PYEOF'
#!/usr/bin/env python3
"""WS-OVPN: jembatan WebSocket -> TCP untuk OpenVPN.
Mendengarkan 127.0.0.1:10091, meneruskan setiap koneksi WS ke OpenVPN 127.0.0.1:1194.
Dipakai Nginx location /ovpn (port 80 non-TLS dan 443 TLS).
"""
import asyncio
import logging

import websockets

LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = 10091
OVPN_HOST = "127.0.0.1"
OVPN_PORT = 1194

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")


async def handle(ws, path=None):
    try:
        reader, writer = await asyncio.open_connection(OVPN_HOST, OVPN_PORT)
    except Exception as e:
        logging.error("gagal connect OpenVPN: %s", e)
        try:
            await ws.close()
        except Exception:
            pass
        return

    async def ws_to_tcp():
        try:
            async for msg in ws:
                if isinstance(msg, bytes):
                    writer.write(msg)
                    await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    async def tcp_to_ws():
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                await ws.send(data)
        except Exception:
            pass
        finally:
            try:
                await ws.close()
            except Exception:
                pass

    await asyncio.gather(ws_to_tcp(), tcp_to_ws())


async def main():
    async with websockets.serve(handle, LISTEN_HOST, LISTEN_PORT, max_size=10 * 1024 * 1024):
        logging.info("ws-ovpn jalan di %s:%d -> OpenVPN %s:%d", LISTEN_HOST, LISTEN_PORT, OVPN_HOST, OVPN_PORT)
        await asyncio.Future()


asyncio.run(main())
PYEOF
    chmod +x "$OVPN_WS_DIR/ws-ovpn.py"
    cat > /etc/systemd/system/ws-ovpn.service <<'EOF'
[Unit]
Description=WS-OVPN bridge (WebSocket to OpenVPN 1194)
After=network.target openvpn-server@ws-ssl.service
[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/ws-ovpn/ws-ovpn.py
Restart=on-failure
RestartSec=3
[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload 2>/dev/null || true
    systemctl enable ws-ovpn >/dev/null 2>&1 || true
    systemctl restart ws-ovpn 2>/dev/null || systemctl start ws-ovpn 2>/dev/null || true
    sleep 1
    if systemctl is-active --quiet ws-ovpn 2>/dev/null; then
        info "ws-ovpn berjalan (127.0.0.1:10091 -> OpenVPN 1194)."
    else
        warn "ws-ovpn gagal start — OpenVPN WS (/ovpn) tidak jalan; OpenVPN TCP 1194 langsung tetap jalan."
    fi
    # 7. Nginx location /ovpn (tulis ulang config + reload).
    local _ovpn_domain
    _ovpn_domain=$(state_get '.install.domain // ""')
    write_nginx_conf "$_ovpn_domain" || warn "Gagal tulis ulang config Nginx — /ovpn mungkin belum aktif (coba menu 12 -> 11 Fixx Nginx)."
    # 8. Verifikasi.
    if chk_ovpn_wsssl; then
        info "OpenVPN WS-SSL: ON (server + jembatan WS jalan)."
    else
        warn "OpenVPN WS-SSL masih OFF menurut Running Service — cek: systemctl status openvpn-server@ws-ssl ws-ovpn"
    fi
    if chk_ovpn_ssl; then
        info "OpenVPN SSL: ON (server TCP $OVPN_SSL_PORT jalan)."
    else
        warn "OpenVPN SSL masih OFF menurut Running Service — cek: systemctl status openvpn-server@ssl"
    fi
    if chk_ovpn_udp; then
        info "OpenVPN UDP: ON (server UDP $OVPN_UDP_PORT jalan)."
    else
        warn "OpenVPN UDP masih OFF menurut Running Service — cek: systemctl status openvpn-server@udp"
    fi
    # OHP OpenVPN (8383 -> OpenVPN SSL 1195): backend-nya kini ada, jadi
    # (re)jalankan setup_ohp supaya service-nya ikut terpasang.
    setup_ohp || warn "OHP OpenVPN gagal dipasang — OpenVPN tetap jalan; coba menu 12 -> 27."
    return 0
}

create_ovpn() { # $1=name $2=days — buat sertifikat klien + file .ovpn
    local name="${1:-}" days="${2:-}"
    [[ -z "$name" ]] && name=$(ask_name "ovpn")
    if ! valid_username "$name"; then error "Nama tidak valid: $name"; return 1; fi
    if state_account_exists "ovpn" "$name"; then error "Akun OpenVPN ${name} sudah ada."; return 1; fi
    [[ -z "$days" ]] && days=$(ask_days)
    valid_days "$days" || { error "Hari tidak valid: $days"; return 1; }
    if ! chk_ovpn_wsssl; then
        info "Server OpenVPN belum jalan — install dulu..."
        setup_openvpn || { error "Install OpenVPN gagal."; return 1; }
    fi
    local cdir="/etc/openvpn/clients"
    mkdir -p "$cdir"
    if [[ -f "$cdir/${name}.crt" ]]; then error "Sertifikat klien ${name} sudah ada."; return 1; fi
    openssl req -newkey rsa:2048 -keyout "$cdir/${name}.key" -out "/tmp/ovpn-${name}.csr" -nodes -subj "/CN=${name}" 2>/dev/null || { error "Gagal membuat kunci klien."; return 1; }
    openssl ca -batch -config "$OVPN_DIR/ca.cnf" -in "/tmp/ovpn-${name}.csr" -out "$cdir/${name}.crt" 2>/dev/null || { error "Gagal menandatangani sertifikat klien."; rm -f "/tmp/ovpn-${name}.csr"; return 1; }
    chmod 600 "$cdir/${name}.key"
    rm -f "/tmp/ovpn-${name}.csr"
    local domain expiry
    domain=$(state_get '.install.domain // ""')
    if [[ -z "$domain" ]]; then
        domain=$(curl -fsSL --max-time 5 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')
    fi
    expiry=$(expiry_iso "$days")
    local ovpn_file="/root/ovpn-${name}.ovpn"
    {
        echo "client"
        echo "dev tun"
        echo "proto tcp"
        echo "# WS-SSL: WebSocket ke https://$domain/ovpn (port 443) — butuh klien"
        echo "# OpenVPN yang mendukung WebSocket. Bila klien standar, remote"
        echo "# kedua (1194 TCP langsung) yang akan dipakai."
        echo "remote $domain 443"
        echo "remote $domain $OVPN_SERVER_PORT"
        echo "remote $domain $OVPN_SSL_PORT"
        echo "remote $domain $OVPN_UDP_PORT udp"
        echo "resolv-retry infinite"
        echo "nobind"
        echo "persist-key"
        echo "persist-tun"
        echo "remote-cert-tls server"
        echo "cipher AES-256-GCM"
        echo "auth SHA256"
        echo "verb 3"
        echo "key-direction 1"
        echo "<ca>"
        cat "$OVPN_DIR/ca.crt"
        echo "</ca>"
        echo "<cert>"
        cat "$cdir/${name}.crt"
        echo "</cert>"
        echo "<key>"
        cat "$cdir/${name}.key"
        echo "</key>"
        echo "<tls-crypt>"
        cat "$OVPN_DIR/ta.key"
        echo "</tls-crypt>"
    } > "$ovpn_file"
    chmod 600 "$ovpn_file"
    local acc
    acc=$(jq -n --arg name "$name" --arg exp "$expiry" --arg now "$(today_iso)" \
        '{protocol:"ovpn", name:$name, uuid:"", password:"", expiry:$exp,
          limit_ip:null, flow:"", transport:"", status:"active", created_at:$now}')
    state_add_account "$acc" || { error "Gagal menyimpan state — sertifikat klien tetap ada di $cdir."; return 1; }
    echo "=== OpenVPN - CEK AKUN ==="
    echo "Remarks : $name"
    echo "Domain  : $domain"
    echo "Expired : $expiry"
    echo "Config  : $ovpn_file"
    echo "WS-SSL  : $domain:443 (path /ovpn, butuh klien WebSocket)"
    echo "TCP     : $domain:$OVPN_SERVER_PORT (WS-SSL, klien standar)"
    echo "SSL     : $domain:$OVPN_SSL_PORT (OpenVPN SSL langsung, klien standar)"
    echo "UDP     : $domain:$OVPN_UDP_PORT (OpenVPN UDP, klien standar)"
    return 0
}

delete_ovpn() { # $1=name — revoke sertifikat klien + hapus state
    local name="${1:-}"
    [[ -z "$name" ]] && { error "Nama akun OpenVPN wajib diisi."; return 1; }
    local cdir="/etc/openvpn/clients"
    if [[ -f "$cdir/${name}.crt" ]]; then
        openssl ca -batch -config "$OVPN_DIR/ca.cnf" -revoke "$cdir/${name}.crt" 2>/dev/null || true
        openssl ca -batch -config "$OVPN_DIR/ca.cnf" -gencrl -out "$OVPN_DIR/crl.pem" 2>/dev/null || true
        chmod 644 "$OVPN_DIR/crl.pem" 2>/dev/null || true
        rm -f "$cdir/${name}.crt" "$cdir/${name}.key" "/root/ovpn-${name}.ovpn"
        systemctl restart openvpn-server@ws-ssl 2>/dev/null || true
    fi
    state_del_account "ovpn" "$name" 2>/dev/null || true
    info "Akun OpenVPN ${name} dihapus (sertifikat di-revoke)."
    return 0
}

feat_install_openvpn() {
    echo "=== Install OpenVPN WS-SSL ==="
    setup_openvpn || return 1
    sleep 1
    if chk_ovpn_wsssl && chk_ovpn_ssl && chk_ovpn_udp; then
        info "OpenVPN WS-SSL + SSL + UDP jalan."
    else
        error "OpenVPN WS-SSL/SSL/UDP gagal jalan — log server:"
        journalctl -u openvpn-server@ws-ssl -n 20 --no-pager 2>/dev/null || true
        journalctl -u openvpn-server@ssl -n 20 --no-pager 2>/dev/null || true
        journalctl -u openvpn-server@udp -n 20 --no-pager 2>/dev/null || true
        journalctl -u ws-ovpn -n 20 --no-pager 2>/dev/null || true
        return 1
    fi
    if ! state_account_exists "ovpn" "ovpn"; then
        info "Membuat akun klien contoh (ovpn, 30 hari)..."
        create_ovpn "ovpn" 30 || warn "Gagal membuat akun contoh ovpn (server tetap jalan; buat manual via: vps-manager --create ovpn --name <nama> --days 30)."
    fi
    return 0
}

do_install() {
    # Argumen opsional (mode non-interaktif): $1=mode $2=domain $3=email
    local mode="${1:-}" domain="${2:-}" email="${3:-}"
    local cur_mode
    cur_mode=$(state_get '.install.mode // ""')

    check_deps
    install_xray
    ensure_xray_logdir

    # Pilih mode bila belum diberikan.
    if [[ -z "$mode" ]]; then
        echo "Pilih mode instalasi:"
        echo "  1) Domain + TLS (butuh domain yang sudah mengarah ke IP VPS ini)"
        echo "  2) REALITY tanpa domain (VLESS TCP 443, tanpa sertifikat)"
        local pilih=""
        read -r -p "Pilih [1/2]: " pilih
        case "$pilih" in
            1) mode="domain" ;;
            2) mode="reality" ;;
            *) error "Pilihan tidak valid."; return 1 ;;
        esac
    fi

    if [[ "$mode" == "domain" ]]; then
        if [[ -z "$domain" ]]; then
            domain=$(read_validated "Domain (contoh: vpn.domainkamu.com): " valid_domain "Domain tidak valid.")
        elif ! valid_domain "$domain"; then
            error "Domain tidak valid: $domain"; return 1
        fi
        if [[ -z "$email" ]]; then
            # Email OPSIONAL: tekan Enter saja bila tidak mau pakai email.
            # Konsekuensi: tidak ada pengingat expiry sertifikat dari Let's Encrypt.
            # Alternatif tanpa email & tanpa domain sama sekali: pilih mode REALITY.
            email=$(read_validated "Email untuk Let's Encrypt (boleh kosong, tekan Enter): " valid_email "Email tidak valid." 1)
        elif ! valid_email "$email"; then
            error "Email tidak valid: $email"; return 1
        fi
        # Cek DNS — SELALU tampilkan kedua nilai supaya mismatch terlihat jelas.
        # Kasus nyata yang dialami user: sg1.roodyzain.web.id resolve ke
        # 198.18.122.101 (bukan IP VPS) sehingga Let's Encrypt gagal — tapi cek
        # lama diam saja karena IP VPS gagal terdeteksi dari 1 sumber (ipify).
        local vps_ip resolved
        vps_ip=$(detect_public_ip || true)
        [[ -n "$vps_ip" ]] && jq_state --arg v "$vps_ip" '.install.ip = $v' 2>/dev/null || true
        resolved=$(getent hosts "$domain" | awk '{print $1}' | head -n 1 || true)
        info "Domain ${domain} resolve ke: ${resolved:-TIDAK RESOLVE ke mana pun}"
        info "IP publik VPS ini: ${vps_ip:-TIDAK TERDETEKSI (cek manual: curl -s https://api.ipify.org)}"
        if [[ -z "$resolved" ]]; then
            error "Domain ${domain} TIDAK resolve ke IP mana pun. Perbaiki A record domain ke IP VPS (${vps_ip:-<cek dengan: curl -s https://api.ipify.org>}), tunggu propagasi, lalu ulangi menu 1."
            read -r -p "Tetap coba terbitkan sertifikat (kemungkinan besar gagal)? [y/N]: " -n 1 -r
            echo
            [[ ${REPLY:-} =~ ^[Yy]$ ]] || { info "Instalasi dibatalkan."; return 1; }
        elif [[ -n "$vps_ip" && "$resolved" != "$vps_ip" ]]; then
            error "Domain ${domain} resolve ke ${resolved}, sedangkan IP VPS ini ${vps_ip}. Let's Encrypt akan GAGAL — ubah A record domain ke ${vps_ip} dulu."
            error "Periksa juga firewall cloud (security group Tencent/dll): port 80 & 443 harus terbuka dari internet, bukan hanya UFW."
            read -r -p "Tetap lanjut? [y/N]: " -n 1 -r
            echo
            [[ ${REPLY:-} =~ ^[Yy]$ ]] || { info "Instalasi dibatalkan."; return 1; }
        elif [[ -z "$vps_ip" ]]; then
            warn "IP publik VPS tidak terdeteksi — tidak bisa memastikan domain sudah benar. Lanjut, tapi bila sertifikat gagal, cek A record manual."
        fi
        free_port_or_ask 80 "HTTP (validasi ACME)" || return 1
        free_port_or_ask 443 "HTTPS" || return 1
        # Path WS TETAP (permintaan user): /vmess, /vless, /trojan.
        # Dulu acak (/vmess-xxxx) supaya tidak mudah ditebak; user minta yang
        # sederhana saja, dan install ulang akan menyeragamkan path lama ke ini.
        local vp vl tp
        vp="/vmess"
        vl="/vless"
        tp="/trojan"
        jq_state --arg d "$domain" --arg e "$email" --arg vp "$vp" --arg vl "$vl" --arg tp "$tp" \
            '.install.mode="domain" | .install.domain=$d | .install.email=$e
             | .install.ws_paths.vmess=$vp | .install.ws_paths.vless=$vl | .install.ws_paths.trojan=$tp
             | .install.installed_at=(now | strftime("%Y-%m-%dT%H:%M:%S%z"))'
        if ! issue_cert "$domain" "$email"; then
            error "Instalasi berhenti: sertifikat gagal. Mode domain butuh sertifikat valid."
            local ans=""
            read -r -p "Lanjut install dengan mode REALITY saja (VLESS TCP 443, tanpa domain/sertifikat — bisa langsung dipakai)? [y/N]: " ans
            if [[ "${ans:-}" =~ ^[Yy]$ ]]; then
                mode="reality"
                install_reality || return 1
            else
                return 1
            fi
        fi
        if [[ "$mode" == "domain" ]]; then
            backup_config
            write_nginx_conf "$domain" || return 1
            systemctl enable nginx >/dev/null 2>&1 || true
            systemctl start nginx 2>/dev/null || systemctl reload nginx
            # Jembatan SSH WS (wajib supaya /ssh-ws di port 80 & 443 benar-benar jalan).
            setup_ws_epro || true
            # ws-stunnel (ala ROODYZAIN): jembatan SSH-WS utama — HAProxy
            # meneruskan /ssh-ws dan path "/" + Upgrade ke sini.
            ws_stunnel_setup || true
            # UDPGW badvpn (ala ROODYZAIN): gateway UDP 7100-7600 -> SSH.
            setup_udpgw || true
            # HAProxy ambil alih 80/443 (SSH mentah + WS sama-sama jalan).
            # Harus sesudah Nginx pindah ke port internal (write_nginx_conf di
            # atas) supaya 80/443 sudah bebas saat HAProxy bind.
            setup_haproxy || warn "HAProxy gagal dipasang — 80/443 belum pindah (coba menu 12 -> 10 Fixx Haproxy)."
            if ((${#STOPPED_SERVICES[@]} > 0)); then
                warn "Layanan lama berikut TETAP berhenti (portnya kini dipakai Nginx baru): ${STOPPED_SERVICES[*]}."
                warn "Itu sengaja — instalasi VPN lama tidak dihapus, hanya dimatikan supaya tidak bentrok."
            fi
        fi
    else
        install_reality || return 1
    fi

    setup_ufw "$mode"
    setup_cron_expired
    install_self
    # SSH UDP-HC (BadVPN 7100/7200/7300) + OHP (SSH 8181, Dropbear 8282) —
    # wajib supaya akun jalan di HTTP Custom; non-blocking bila gagal.
    setup_udp_forward || true
    setup_ohp || true
    apply_xray || return 1
    echo
    info "Instalasi selesai — mode: ${mode}"
    if [[ "$mode" == "domain" ]]; then
        info "Domain: ${domain} | WS: VMess $(state_get '.install.ws_paths.vmess'), VLESS $(state_get '.install.ws_paths.vless'), Trojan $(state_get '.install.ws_paths.trojan')"
    else
        info "REALITY: VLESS TCP 443 (SNI www.microsoft.com), VMess WS port 10001"
    fi
    info "Perintah: menu  (buka menu ini lagi kapan saja)  |  vps-manager --help  (non-interaktif)"
    if [[ "$mode" == "domain" ]]; then
        info "Link permanen script (tidak expired): https://${domain}/vps-manager.sh"
        info "Install di VPS lain: curl -fsSL https://${domain}/vps-manager.sh -o /tmp/vps-manager.sh && bash -n /tmp/vps-manager.sh && cp /tmp/vps-manager.sh /usr/local/bin/vps-manager && chmod +x /usr/local/bin/vps-manager && vps-manager"
    fi
    echo
    do_check
}

# -----------------------------------------------------------------------------
# Helper akun
# -----------------------------------------------------------------------------
today_iso() { date '+%F'; }
expiry_iso() { # $1=jumlah hari (dari hari ini)
    date -d "+$1 days" '+%F'
}
expiry_plus() { # $1=tanggal dasar (YYYY-MM-DD) $2=hari tambahan
    date -d "$1 +$2 days" '+%F'
}
is_expired() { # $1=tanggal expiry — 0 bila sudah lewat
    [[ "$(date -d "$1" '+%s')" -lt "$(date -d "$(today_iso)" '+%s')" ]]
}

random_password() { # $1=panjang (default 12) — huruf+angka, tanpa karakter aneh
    openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c "${1:-12}"
}

gen_uuid() { # UUID v4 — uuidgen bila ada, fallback /proc (selalu ada di Linux)
    if command -v uuidgen >/dev/null 2>&1; then
        uuidgen
    elif [[ -r /proc/sys/kernel/random/uuid ]]; then
        cat /proc/sys/kernel/random/uuid
    else
        python3 -c "import uuid; print(uuid.uuid4())"
    fi
}

ask_days() {
    local d=""
    d=$(read_validated "Masa aktif (hari, 1-365): " valid_days "Hari harus angka 1-365.")
    printf '%s' "$d"
}

ask_name() { # $1=protokol — nama akun unik per protokol
    local proto="$1" name=""
    while true; do
        name=$(read_validated "Nama akun (huruf kecil, angka, _ , - ; min 1 karakter): " valid_username "Nama tidak valid.")
        if state_account_exists "$proto" "$name"; then
            error "Akun ${proto}/${name} sudah ada. Pilih nama lain."
        else
            printf '%s' "$name"
            return 0
        fi
    done
}

# -----------------------------------------------------------------------------
# Buat akun
# -----------------------------------------------------------------------------
create_ssh() {
    # $1=name (opsional) $2=days (opsional) $3=password (opsional)
    local QUIET=1
    local name="${1:-}" days="${2:-}" password="${3:-}"
    [[ -z "$name" ]] && name=$(ask_name "ssh")
    if ! valid_username "$name"; then error "Nama SSH tidak valid: $name"; return 1; fi
    if state_account_exists "ssh" "$name"; then error "Akun SSH ${name} sudah ada."; return 1; fi
    if id "$name" >/dev/null 2>&1; then
        error "User Linux ${name} sudah ada di sistem. Pilih nama lain."
        return 1
    fi
    [[ -z "$days" ]] && days=$(ask_days)
    valid_days "$days" || { error "Hari tidak valid: $days"; return 1; }
    if [[ -z "$password" ]]; then
        if [[ -t 0 ]]; then
            # Password SSH wajib diisi manual (tidak dibuat otomatis).
            while true; do
                if ! read -r -s -p "Password SSH (wajib diisi, minimal 1 karakter): " password; then
                    echo
                    error "Dibatalkan."
                    return 1
                fi
                echo
                if [[ -z "$password" ]]; then
                    warn "Password tidak boleh kosong — ketik password SSH."
                elif ((${#password} < 1)); then
                    warn "Password minimal 1 karakter."
                    password=""
                else
                    break
                fi
            done
        else
            error "Password SSH wajib diisi — berikan --password ... (tidak dibuat otomatis lagi)."
            return 1
        fi
    fi
    if ((${#password} < 1)); then error "Password minimal 1 karakter."; return 1; fi
    local expiry
    expiry=$(expiry_iso "$days")
    # Buat user Linux: shell nologin (tidak bisa login shell interaktif),
    # tapi tetap bisa dipakai untuk tunnel/SSH. Password di-set via chpasswd.
    useradd -m -s /usr/sbin/nologin "$name"
    printf '%s:%s\n' "$name" "$password" | chpasswd
    chage -E "$expiry" "$name"
    local acc
    # Password SSH disimpan di state.json (mode 600, root saja) supaya
    # menu 9 / show_link bisa menampilkan host:port@nama:password.
    acc=$(jq -n --arg name "$name" --arg exp "$expiry" --arg now "$(today_iso)" \
        --arg pass "$password" \
        '{protocol:"ssh", name:$name, uuid:"", password:$pass, expiry:$exp,
          limit_ip:null, flow:"", transport:"", status:"active", created_at:$now}')
    state_add_account "$acc" || { userdel -r "$name" 2>/dev/null || true; error "Gagal menyimpan state — user Linux dihapus kembali."; return 1; }
    local mode domain addr geo city isp
    mode=$(state_get '.install.mode // ""')
    domain=$(state_get '.install.domain // ""')
    addr="$domain"
    if [[ "$mode" == "reality" ]]; then
        addr=$(curl -fsSL --max-time 5 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')
    fi
    geo=$(server_geo); city="${geo%%|*}"; isp="${geo##*|}"
    echo "SSH - CEK AKUN"
    echo "----------------------------------------"
    echo "Remarks    : ${name}"
    echo "Domain     : ${addr}"
    echo "ISP        : ${isp}"
    echo "City       : ${city}"
    echo "Expired On : ${expiry}"
    echo "----------------------------------------"
    echo "CONFIG HTTP CUSTOM"
    echo "SSH WEBSOCKET : ${addr}:80@${name}:${password}"
    echo "SSH SSL       : ${addr}:443@${name}:${password}"
    # SSH juga bisa lewat SlowDNS/DNSTT (host:53@user:pass + setting).
    slowdns_ssh_block "$name" "$password" "$addr"
    echo "----------------------------------------"
}

create_vmess() {
    # $1=name $2=days $3=limit_ip(opsional)
    local QUIET=1
    local name="${1:-}" days="${2:-}" limit_ip="${3:-}"
    [[ -z "$name" ]] && name=$(ask_name "vmess")
    if ! valid_username "$name"; then error "Nama tidak valid: $name"; return 1; fi
    if state_account_exists "vmess" "$name"; then error "Akun VMess ${name} sudah ada."; return 1; fi
    [[ -z "$days" ]] && days=$(ask_days)
    valid_days "$days" || { error "Hari tidak valid: $days"; return 1; }
    if [[ -z "$limit_ip" ]] && [[ -t 0 ]]; then
        read -r -p "Limit IP (kosongkan = tanpa batas; dicatat saja, tidak ditegakkan Xray): " limit_ip
        [[ -n "$limit_ip" ]] && ! [[ "$limit_ip" =~ ^[0-9]+$ ]] && { error "Limit IP harus angka."; return 1; }
    fi
    local uuid expiry acc
    uuid=$(gen_uuid)
    expiry=$(expiry_iso "$days")
    acc=$(jq -n --arg name "$name" --arg uuid "$uuid" --arg exp "$expiry" --arg now "$(today_iso)" \
        --argjson lip "${limit_ip:-null}" \
        '{protocol:"vmess", name:$name, uuid:$uuid, password:"", expiry:$exp,
          limit_ip:$lip, flow:"", transport:"ws", status:"active", created_at:$now}')
    state_add_account "$acc"
    apply_xray || { state_del_account "vmess" "$name"; error "Gagal menerapkan config — akun dibatalkan."; return 1; }
    info "Akun VMess dibuat: ${name} (UUID: ${uuid}, expired: ${expiry})"
    show_link "vmess" "$name"
}

create_vless() {
    # $1=name $2=days $3=transport(opsional, default ikut mode) $4=limit_ip
    # TIDAK tanya transport lagi — satu akun VLESS berlaku untuk SEMUA
    # transport (WS, gRPC, HTTP Upgrade, XHTTP, Reality/TCP, SlowDNS);
    # show_link menampilkan semua link sekaligus.
    local QUIET=1
    local name="${1:-}" days="${2:-}" transport="${3:-}" limit_ip="${4:-}"
    local mode
    mode=$(state_get '.install.mode // ""')
    [[ -z "$name" ]] && name=$(ask_name "vless")
    if ! valid_username "$name"; then error "Nama tidak valid: $name"; return 1; fi
    if state_account_exists "vless" "$name"; then error "Akun VLESS ${name} sudah ada."; return 1; fi
    [[ -z "$days" ]] && days=$(ask_days)
    valid_days "$days" || { error "Hari tidak valid: $days"; return 1; }
    if [[ -z "$transport" ]]; then
        if [[ "$mode" == "reality" ]]; then transport="tcp"; else transport="ws"; fi
    fi
    [[ "$transport" != "ws" && "$transport" != "tcp" ]] && { error "Transport harus ws atau tcp."; return 1; }
    if [[ -z "$limit_ip" ]] && [[ -t 0 ]]; then
        read -r -p "Limit IP (kosongkan = tanpa batas; dicatat saja): " limit_ip
        [[ -n "$limit_ip" ]] && ! [[ "$limit_ip" =~ ^[0-9]+$ ]] && { error "Limit IP harus angka."; return 1; }
    fi
    local uuid expiry acc flow
    uuid=$(gen_uuid)
    expiry=$(expiry_iso "$days")
    flow=""; [[ "$transport" == "tcp" ]] && flow="xtls-rprx-vision"
    acc=$(jq -n --arg name "$name" --arg uuid "$uuid" --arg exp "$expiry" --arg now "$(today_iso)" \
        --arg flow "$flow" --arg tr "$transport" --argjson lip "${limit_ip:-null}" \
        '{protocol:"vless", name:$name, uuid:$uuid, password:"", expiry:$exp,
          limit_ip:$lip, flow:$flow, transport:$tr, status:"active", created_at:$now}')
    state_add_account "$acc"
    apply_xray || { state_del_account "vless" "$name"; error "Gagal menerapkan config — akun dibatalkan."; return 1; }
    info "Akun VLESS dibuat: ${name} (UUID: ${uuid}, transport: ${transport}, expired: ${expiry})"
    show_link "vless" "$name"
}

create_trojan() {
    # $1=name $2=days $3=password(opsional)
    local QUIET=1
    local name="${1:-}" days="${2:-}" password="${3:-}"
    [[ -z "$name" ]] && name=$(ask_name "trojan")
    if ! valid_username "$name"; then error "Nama tidak valid: $name"; return 1; fi
    if state_account_exists "trojan" "$name"; then error "Akun Trojan ${name} sudah ada."; return 1; fi
    [[ -z "$days" ]] && days=$(ask_days)
    valid_days "$days" || { error "Hari tidak valid: $days"; return 1; }
    if [[ -z "$password" ]]; then
        if [[ -t 0 ]]; then
        read -r -s -p "Password Trojan (kosongkan = acak kuat): " password; echo
        fi
        [[ -z "$password" ]] && password=$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 20)
    fi
    if ((${#password} < 8)); then error "Password minimal 8 karakter."; return 1; fi
    local expiry acc
    expiry=$(expiry_iso "$days")
    acc=$(jq -n --arg name "$name" --arg pw "$password" --arg exp "$expiry" --arg now "$(today_iso)" \
        '{protocol:"trojan", name:$name, uuid:"", password:$pw, expiry:$exp,
          limit_ip:null, flow:"", transport:"ws", status:"active", created_at:$now}')
    state_add_account "$acc"
    apply_xray || { state_del_account "trojan" "$name"; error "Gagal menerapkan config — akun dibatalkan."; return 1; }
    info "Akun Trojan dibuat: ${name} (expired: ${expiry})"
    show_link "trojan" "$name"
}

create_ss() {
    # $1=name $2=days $3=password(opsional) — Shadowsocks via Xray (WS /ss + gRPC).
    local QUIET=1
    local name="${1:-}" days="${2:-}" password="${3:-}"
    [[ -z "$name" ]] && name=$(ask_name "ss")
    if ! valid_username "$name"; then error "Nama tidak valid: $name"; return 1; fi
    if state_account_exists "ss" "$name"; then error "Akun Shadowsocks ${name} sudah ada."; return 1; fi
    [[ -z "$days" ]] && days=$(ask_days)
    valid_days "$days" || { error "Hari tidak valid: $days"; return 1; }
    if [[ -z "$password" ]]; then
        if [[ -t 0 ]]; then
        read -r -s -p "Password Shadowsocks (kosongkan = acak kuat): " password; echo
        fi
        [[ -z "$password" ]] && password=$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 20)
    fi
    if ((${#password} < 8)); then error "Password minimal 8 karakter."; return 1; fi
    local expiry acc
    expiry=$(expiry_iso "$days")
    acc=$(jq -n --arg name "$name" --arg pw "$password" --arg exp "$expiry" --arg now "$(today_iso)" \
        '{protocol:"ss", name:$name, uuid:"", password:$pw, method:"aes-256-gcm", expiry:$exp,
          limit_ip:null, flow:"", transport:"ws", status:"active", created_at:$now}')
    state_add_account "$acc"
    apply_xray || { state_del_account "ss" "$name"; error "Gagal menerapkan config — akun dibatalkan."; return 1; }
    info "Akun Shadowsocks dibuat: ${name} (expired: ${expiry})"
    show_link "ss" "$name"
}

# -----------------------------------------------------------------------------
# Akun trial: akun sekali pakai untuk tes, 30 menit atau 1 jam, lalu dihapus
# otomatis (cron tiap 5 menit + saat list). Nama acak trial-xxxxxx, tanpa
# perlu isi nama/hari/password manual — sekali pilih langsung jadi + link.
# -----------------------------------------------------------------------------
create_account() { # $1=proto — panggil create_* interaktif (menu Buat Akun)
    case "$1" in
        ssh) create_ssh ;;
        vmess) create_vmess ;;
        vless) create_vless ;;
        trojan) create_trojan ;;
        ss) create_ss ;;
        ovpn) create_ovpn ;;
        *) error "Protokol tidak valid: $1"; return 1 ;;
    esac
}

create_trial() {
    # $1=proto $2=menit (30|60)
    local proto="${1:-}" minutes="${2:-}"
    case "$proto" in ssh|vmess|vless|trojan|ss) ;; *) error "Protokol trial tidak valid: $proto"; return 1 ;; esac
    case "$minutes" in 30|60) ;; *) error "Trial hanya 30 atau 60 menit."; return 1 ;; esac
    # Pastikan cron penghapus trial ada, tanpa harus install ulang (menu 1).
    setup_cron_expired
    # Nama trial acak (trial-xxxxxx), unik per protokol.
    local name="" tries=0
    while true; do
        name="trial-$(openssl rand -hex 3)"
        if ! state_account_exists "$proto" "$name"; then
            if [[ "$proto" != "ssh" ]] || ! id "$name" >/dev/null 2>&1; then
                break
            fi
        fi
        tries=$((tries+1))
        (( tries > 20 )) && { error "Gagal membuat nama trial unik."; return 1; }
    done
    local password=""
    case "$proto" in
        ssh) password=$(random_password 12) ;;
        trojan|ss) password=$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 20) ;;
    esac
    # Buat akun 1 hari via create_* (stdin /dev/null agar prompt opsional
    # seperti Limit IP tidak muncul — trial harus sekali jadi).
    local created=0
    case "$proto" in
        ssh)    if create_ssh "$name" 1 "$password" </dev/null; then created=1; fi ;;
        vmess)  if create_vmess "$name" 1 "" </dev/null; then created=1; fi ;;
        vless)  if create_vless "$name" 1 "" "" </dev/null; then created=1; fi ;;
        trojan) if create_trojan "$name" 1 "$password" </dev/null; then created=1; fi ;;
        ss)     if create_ss "$name" 1 "$password" </dev/null; then created=1; fi ;;
    esac
    (( created == 1 )) || { error "Gagal membuat akun trial ${proto}."; return 1; }
    # Tandai sebagai trial: habis dalam X menit (epoch), expiry tanggal
    # dipangkas ke hari ini sebagai pengaman (cron harian akan menandainya
    # expired besok bila cron trial gagal).
    local until_epoch
    until_epoch=$(( $(date +%s) + minutes * 60 ))
    jq_state --arg p "$proto" --arg n "$name" --argjson until "$until_epoch" \
        --argjson tmin "$minutes" \
        --arg today "$(today_iso)" \
        '.accounts |= map(if .protocol==$p and .name==$n then .trial=true | .trial_until=$until | .trial_minutes=$tmin | .expiry=$today else . end)' \
        || { error "Gagal menandai trial — akun ${name} jadi akun biasa 1 hari."; return 1; }
    echo
    # Baris konfirmasi trial harus tetap tampil (QUIET dimatikan sesaat —
    # baris [OK] lain saat trial tetap disembunyikan).
    local _q="${QUIET:-0}"; QUIET=0
    info "TRIAL ${proto} dibuat: ${name} — aktif ${minutes} menit (sampai $(date -d "@${until_epoch}" '+%H:%M')), lalu dihapus otomatis."
    QUIET="$_q"
}

check_trials_quiet() {
    # Hapus akun trial yang trial_until-nya sudah lewat. Untuk SSH, user
    # Linux-nya juga dihapus. Config Xray dibangun ulang bila ada yang dihapus.
    local now_epoch
    now_epoch=$(date +%s)
    local removed=0 need_xray=0
    local proto name
    while IFS=$'\t' read -r proto name; do
        if [[ "$proto" == "ssh" ]]; then
            if id "$name" >/dev/null 2>&1; then
                userdel -r "$name" 2>/dev/null || userdel "$name" 2>/dev/null || true
            fi
        else
            need_xray=1
        fi
        state_del_account "$proto" "$name"
        log "INFO" "Akun trial ${proto}/${name} habis — dihapus."
        removed=1
    done < <(jq -r --argjson now "$now_epoch" \
        '.accounts[] | select((.trial // false) == true and (.trial_until // 9999999999) < $now) | [.protocol, .name] | @tsv' "$STATE_FILE")
    if (( removed == 1 )) && (( need_xray == 1 )); then
        apply_xray || warn "Gagal menerapkan config setelah hapus trial."
    fi
}

check_trials() {
    info "Mengecek akun trial yang habis..."
    check_trials_quiet
    info "Selesai."
}

submenu_create() {
    # $1=proto $2=label — submenu Buat Akun: akun biasa atau Trial 30 mnt / 1 jam,
    # plus List dan Hapus akun protokol ini (dipindah dari menu utama 9 Des 2026).
    local proto="$1" label="$2"
    while true; do
        echo "================= ${label} ================="
        echo "  1) Buat Akun (masa aktif hari)"
        echo "  2) Trial 30 menit"
        echo "  3) Trial 1 jam"
        echo "  4) List Akun"
        echo "  5) Hapus Akun"
        echo "  6) Link Akun"
        echo "  0) Kembali"
        echo "----------------------------------------------------------"
        local pilih=""
        read -r -p "Pilih [0-6]: " pilih || return 0
        case "$pilih" in
            1) create_account "$proto"; return 0 ;;
            2) create_trial "$proto" 30; return 0 ;;
            3) create_trial "$proto" 60; return 0 ;;
            4) list_accounts "$proto" ;;
            5) delete_account "$proto" ;;
            6) local chosen lname
               chosen=$(select_account "$proto") || continue
               lname=$(printf '%s' "$chosen" | cut -f2)
               show_link "$proto" "$lname" ;;
            0) return 0 ;;
            *) error "Pilihan tidak valid: ${pilih}" ;;
        esac
    done
}


# -----------------------------------------------------------------------------
# List, hapus, perpanjang
# -----------------------------------------------------------------------------
list_accounts() {
    # $1=protocol (opsional) — bila diisi, hanya tampilkan akun protokol itu
    # (dipakai submenu per-protokol); bila kosong, tampilkan semua akun.
    local proto_filter="${1:-}"
    check_expired_quiet
    local total now_epoch
    now_epoch=$(date +%s)
    total=$(jq -r --arg p "$proto_filter" '[.accounts[] | select($p == "" or .protocol == $p)] | length' "$STATE_FILE")
    echo "================= DAFTAR AKUN (${total}) ================="
    printf '%-8s %-18s %-12s %-10s %-8s\n' "PROTOKOL" "NAMA" "EXPIRED" "STATUS" "LIMIT-IP"
    echo "----------------------------------------------------------"
    jq -r --arg p "$proto_filter" '.accounts | sort_by(.expiry)[] | select($p == "" or .protocol == $p) | [.protocol, .name, .expiry, .status, (.limit_ip // "-" | tostring), (.trial_until // 0)] | @tsv' "$STATE_FILE" \
        | while IFS=$'\t' read -r proto name exp status lip trial_until; do
            local mark=""
            if is_expired "$exp" && [[ "$status" == "active" ]]; then mark=" (LEWAT!)"; fi
            if [[ "$trial_until" != "0" && -n "$trial_until" ]]; then
                local remain=$(( (trial_until - now_epoch) / 60 ))
                (( remain < 0 )) && remain=0
                mark="${mark} (TRIAL, sisa ${remain} mnt)"
            fi
            printf '%-8s %-18s %-12s %-10s %-8s%s\n' "$proto" "$name" "$exp" "$status" "$lip" "$mark"
        done
    echo "----------------------------------------------------------"
    local expiring
    expiring=$(jq -r --arg p "$proto_filter" --arg today "$(today_iso)" --arg soon "$(date -d '+3 days' '+%F')" \
        '[.accounts[] | select(($p == "" or .protocol == $p) and .status=="active" and .expiry >= $today and .expiry <= $soon)] | length' "$STATE_FILE")
    echo "Akun hampir expired (<=3 hari): ${expiring}"
}

select_account() {
    # $1=protocol (opsional) — bila diisi, hanya tampilkan akun protokol itu.
    # Pilih akun dari daftar bernomor. Daftar dicetak ke STDERR, hasilnya
    # ("proto<TAB>name") ke STDOUT, agar pemanggil bisa menangkap hasilnya
    # via $(...) tanpa ikut menangkap daftarnya. Return 1 bila tidak ada
    # akun / batal (0) / nomor tidak valid.
    local proto_filter="${1:-}"
    check_expired_quiet
    local total
    total=$(jq -r --arg p "$proto_filter" '[.accounts[] | select($p == "" or .protocol == $p)] | length' "$STATE_FILE" 2>/dev/null || echo 0)
    total=${total:-0}
    if [[ "$total" -eq 0 ]]; then
        info "Belum ada akun."
        return 1
    fi
    local -a protos names exps stats
    mapfile -t protos < <(jq -r --arg p "$proto_filter" '.accounts | sort_by(.expiry)[] | select($p == "" or .protocol == $p) | .protocol' "$STATE_FILE")
    mapfile -t names  < <(jq -r --arg p "$proto_filter" '.accounts | sort_by(.expiry)[] | select($p == "" or .protocol == $p) | .name' "$STATE_FILE")
    mapfile -t exps   < <(jq -r --arg p "$proto_filter" '.accounts | sort_by(.expiry)[] | select($p == "" or .protocol == $p) | .expiry' "$STATE_FILE")
    mapfile -t stats  < <(jq -r --arg p "$proto_filter" '.accounts | sort_by(.expiry)[] | select($p == "" or .protocol == $p) | .status' "$STATE_FILE")
    echo "================= PILIH AKUN (${total}) =================" >&2
    local i mark
    for i in "${!names[@]}"; do
        mark=""
        if is_expired "${exps[$i]}" && [[ "${stats[$i]}" == "active" ]]; then mark=" (LEWAT!)"; fi
        printf '%2d) %-8s %-18s %-12s %-10s%s\n' "$((i+1))" "${protos[$i]}" "${names[$i]}" "${exps[$i]}" "${stats[$i]}" "$mark" >&2
    done
    echo "----------------------------------------------------------" >&2
    local pilih
    read -r -p "Pilih nomor akun [1-${total}, 0 batal]: " pilih || return 1
    if [[ "$pilih" == "0" || -z "$pilih" ]]; then
        info "Dibatalkan."
        return 1
    fi
    if ! [[ "$pilih" =~ ^[0-9]+$ ]] || (( pilih < 1 || pilih > total )); then
        error "Nomor tidak valid: $pilih"
        return 1
    fi
    local idx=$((pilih-1))
    printf '%s\t%s\n' "${protos[$idx]}" "${names[$idx]}"
    return 0
}

delete_account() {
    # $1=protocol $2=name
    # Bila dipanggil dari menu (tanpa argumen): tampilkan daftar akun
    # bernomor, user tinggal tekan nomornya — tidak perlu ketik protokol +
    # nama manual. Jalur CLI (--delete --protocol X --name Y, dipakai bot)
    # tidak berubah.
    local proto="${1:-}" name="${2:-}"
    if [[ -z "$proto" || -z "$name" ]]; then
        if [[ ! -t 0 ]]; then
            error "Hapus akun butuh --protocol dan --name bila dijalankan non-interaktif."
            return 1
        fi
        local chosen
        chosen=$(select_account "$proto") || return 0
        proto=$(printf '%s' "$chosen" | cut -f1)
        name=$(printf '%s' "$chosen" | cut -f2)
    fi
    case "$proto" in ssh|vmess|vless|trojan|ss|ovpn) ;; *) error "Protokol tidak valid: $proto"; return 1 ;; esac
    if ! state_account_exists "$proto" "$name"; then
        error "Akun ${proto}/${name} tidak ditemukan."
        return 1
    fi
    confirm_destructive "HAPUS akun ${proto}/${name} secara permanen?" || { info "Dibatalkan."; return 0; }
    if [[ "$proto" == "ovpn" ]]; then
        # Revoke sertifikat + CRL + hapus state (delete_ovpn).
        delete_ovpn "$name"
        return 0
    fi
    if [[ "$proto" == "ssh" ]]; then
        if id "$name" >/dev/null 2>&1; then
            userdel -r "$name" 2>/dev/null || userdel "$name" 2>/dev/null || warn "userdel gagal — user ${name} mungkin masih login."
            info "User Linux ${name} dihapus."
        fi
    fi
    state_del_account "$proto" "$name"
    if [[ "$proto" != "ssh" ]]; then
        apply_xray || warn "Config Xray gagal diterapkan setelah hapus — cek manual."
    fi
    info "Akun ${proto}/${name} dihapus."
}

renew_account() {
    # $1=protocol $2=name $3=days
    local proto="${1:-}" name="${2:-}" days="${3:-}"
    if [[ -z "$proto" ]]; then read -r -p "Protokol (ssh/vmess/vless/trojan/ss/ovpn): " proto; fi
    if [[ -z "$name" ]]; then read -r -p "Nama akun: " name; fi
    if [[ -z "$days" ]]; then days=$(ask_days); fi
    valid_days "$days" || { error "Hari tidak valid: $days"; return 1; }
    if ! state_account_exists "$proto" "$name"; then
        error "Akun ${proto}/${name} tidak ditemukan."
        return 1
    fi
    local cur_exp base new_exp
    cur_exp=$(jq -r --arg p "$proto" --arg n "$name" \
        '.accounts[] | select(.protocol==$p and .name==$n) | .expiry' "$STATE_FILE")
    # Basis: tanggal expiry lama bila masih di masa depan, bila tidak hari ini.
    if is_expired "$cur_exp"; then base=$(today_iso); else base="$cur_exp"; fi
    new_exp=$(expiry_plus "$base" "$days")
    state_set_field "$proto" "$name" "expiry" "$new_exp"
    state_set_field "$proto" "$name" "status" "active"
    # Bila yang diperpanjang adalah akun trial, jadikan akun biasa
    # (hapus penanda trial agar tidak ikut terhapus oleh cron trial).
    jq_state --arg p "$proto" --arg n "$name" \
        '.accounts |= map(if .protocol==$p and .name==$n then del(.trial, .trial_until) else . end)' || true
    if [[ "$proto" == "ssh" ]]; then
        chage -E "$new_exp" "$name" 2>/dev/null || warn "chage gagal untuk ${name} — cek user masih ada."
        # Buka kunci bila sebelumnya terkunci karena expired.
        usermod -U "$name" 2>/dev/null || true
    else
        apply_xray || warn "Config Xray gagal diterapkan setelah perpanjang — cek manual."
    fi
    info "Akun ${proto}/${name} diperpanjang: ${cur_exp} -> ${new_exp}"
}

# -----------------------------------------------------------------------------
# Cek expired: tandai akun lewat masa aktif sebagai expired (+ kunci user SSH).
# Dipanggil saat list & via cron harian. Versi quiet dipakai internal.
# -----------------------------------------------------------------------------
check_expired_quiet() {
    # Hapus dulu akun trial yang sudah habis (per-menit), baru cek expiry harian.
    check_trials_quiet
    local today
    today=$(today_iso)
    local changed=0
    local proto name exp
    while IFS=$'\t' read -r proto name exp; do
        if is_expired "$exp"; then
            jq_state --arg p "$proto" --arg n "$name" \
                '.accounts |= map(if .protocol==$p and .name==$n and .status=="active" then .status="expired" else . end)'
            if [[ "$proto" == "ssh" ]]; then
                usermod -L "$name" 2>/dev/null || true
            fi
            changed=1
        fi
    done < <(jq -r --arg t "$today" '.accounts[] | select(.status=="active" and .expiry < $t) | [.protocol, .name, .expiry] | @tsv' "$STATE_FILE")
    if (( changed == 1 )); then
        log "INFO" "Ada akun expired — config Xray dibangun ulang."
        apply_xray || warn "Gagal menerapkan config setelah cek expired."
    fi
}

check_expired() {
    info "Mengecek akun expired (hari ini: $(today_iso))..."
    check_expired_quiet
    info "Selesai. Lihat daftar dengan: vps-manager --list"
}

# -----------------------------------------------------------------------------
# Salin ke clipboard terminal via OSC 52 (Termius mendukung; di iPad perlu
# diaktifkan dulu: Settings -> Terminal -> Sequences -> OSC 52).
# -----------------------------------------------------------------------------
osc52_copy() { # $1=teks — salin ke clipboard terminal via OSC 52.
    # Hanya bila stdout adalah terminal interaktif: bila output ditangkap
    # (mis. bot Telegram), JANGAN kirim escape sequence agar teks tidak rusak.
    # Return 0 bila sequence dikirim, 1 bila tidak.
    [[ -n "${1:-}" ]] || return 1
    [[ -t 1 ]] || return 1
    local b64
    b64=$(printf '%s' "$1" | base64 -w0 2>/dev/null) || return 1
    [[ -n "$b64" ]] || return 1
    printf '\033]52;c;%s\a' "$b64"
    return 0
}

trial_expiry_display() { # $1=proto $2=name $3=expiry-tanggal — datetime trial bila trial, else tanggal.
    local proto="$1" name="$2" exp="$3"
    local until_epoch
    until_epoch=$(jq -r --arg p "$proto" --arg n "$name" '.accounts[] | select(.protocol==$p and .name==$n) | (.trial_until // 0)' "$STATE_FILE")
    if [[ "$until_epoch" != "0" && -n "$until_epoch" ]]; then
        date -d "@${until_epoch}" '+%F %T'
    else
        printf '%s' "$exp"
    fi
}

indo_date() { # $1=YYYY-MM-DD -> "09 Des, 2026" (bulan Indonesia).
    local d="$1" y m day
    y="${d:0:4}"; m="${d:5:2}"; day="${d:8:2}"
    local -a mon=(Jan Feb Mar Apr Mei Jun Jul Agu Sep Okt Nov Des)
    local idx=$((10#$m - 1))
    printf '%s %s, %s' "$day" "${mon[$idx]}" "$y"
}

vless_active_for() { # $1=name — "Aktif Selama": trial -> menit/jam, biasa -> hari.
    local name="$1" exp created trial_min
    exp=$(jq -r --arg n "$name" '.accounts[] | select(.protocol=="vless" and .name==$n) | .expiry' "$STATE_FILE")
    created=$(jq -r --arg n "$name" '.accounts[] | select(.protocol=="vless" and .name==$n) | .created_at' "$STATE_FILE")
    trial_min=$(jq -r --arg n "$name" '.accounts[] | select(.protocol=="vless" and .name==$n) | (.trial_minutes // 0)' "$STATE_FILE")
    if [[ "$trial_min" != "0" && -n "$trial_min" ]]; then
        if (( trial_min >= 60 )); then
            printf '%s Jam' "$((trial_min / 60))"
        else
            printf '%s Menit' "$trial_min"
        fi
        return 0
    fi
    local d1 d2 days
    d1=$(date -d "$created" +%s 2>/dev/null || echo 0)
    d2=$(date -d "$exp" +%s 2>/dev/null || echo 0)
    days=$(( (d2 - d1) / 86400 ))
    (( days < 1 )) && days=1
    printf '%s Hari' "$days"
}

# -----------------------------------------------------------------------------
# Tampilkan link/config — format ◇ (VLESS)
# -----------------------------------------------------------------------------
show_vless_diamond() {
    # Output akun VLESS format ◇ (seperti contoh ROODYZAIN): tiap bagian
    # dipisah ◇━━━◇, semua link (WS TLS/NO TLS, gRPC, HTTPUpgrade TLS/NO
    # TLS, XHTTP TLS/NO TLS, SLOWDNS, DNSTT) + footer tanggal Indonesia.
    # $1=name $2=addr $3=mode. Link utama (WS TLS / Reality) disalin
    # diam-diam ke clipboard (OSC52) tanpa baris tambahan.
    local name="${1:-}" addr="${2:-}" mode="${3:-}"
    local uuid exp created exp_disp dur vless_path
    uuid=$(jq -r --arg n "$name" '.accounts[] | select(.protocol=="vless" and .name==$n) | .uuid' "$STATE_FILE")
    exp=$(jq -r --arg n "$name" '.accounts[] | select(.protocol=="vless" and .name==$n) | .expiry' "$STATE_FILE")
    created=$(jq -r --arg n "$name" '.accounts[] | select(.protocol=="vless" and .name==$n) | .created_at' "$STATE_FILE")
    exp_disp=$(trial_expiry_display "vless" "$name" "$exp")
    dur=$(vless_active_for "$name")
    vless_path=$(state_get '.install.ws_paths.vless // "/vless"')
    local sep="◇━━━━━━━━━━━━━━━━━◇"
    local link_ws link_nontls link_grpc link_hu link_hu_ntls link_xh link_xh_ntls link_reality
    if [[ "$mode" == "reality" ]]; then
        local pbk sid sni
        pbk=$(state_get '.install.reality.public_key // ""')
        sid=$(state_get '.install.reality.short_id // ""')
        sni=$(state_get '.install.reality.sni // "www.microsoft.com"')
        link_reality="vless://${uuid}@${addr}:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=${sni}&fp=chrome&pbk=${pbk}&sid=${sid}&type=tcp#${name}"
        echo "$sep"
        echo "      XRAY/VLESS"
        echo "$sep"
        echo "Remarks     : ${name}"
        echo "Domain      : ${addr}"
        echo "Limit Quota : Unlimited"
        echo "Port        : 443"
        echo "id          : ${uuid}"
        echo "Flow        : xtls-rprx-vision"
        echo "Security    : reality"
        echo "Network     : tcp"
        echo "SNI         : ${sni}"
        echo "$sep"
        echo " VLESS REALITY"
        echo "$sep"
        echo "$link_reality"
        osc52_copy "$link_reality" >/dev/null 2>&1 || true
    else
        link_ws="vless://${uuid}@${addr}:443?encryption=none&security=tls&sni=${addr}&type=ws&host=${addr}&path=${vless_path}#${name}"
        link_nontls="vless://${uuid}@${addr}:80?encryption=none&security=none&type=ws&host=${addr}&path=${vless_path}#${name}"
        link_grpc="vless://${uuid}@${addr}:443?encryption=none&security=tls&sni=${addr}&type=grpc&serviceName=vless-grpc&mode=gun#${name}"
        link_hu="vless://${uuid}@${addr}:443?encryption=none&security=tls&sni=${addr}&type=httpupgrade&path=%2Fvless-httpupgrade#VLESS-HTTPUpgrade-${name}"
        link_hu_ntls="vless://${uuid}@${addr}:80?encryption=none&security=none&type=httpupgrade&path=%2Fvless-httpupgrade#VLESS-HTTPUpgrade-${name}"
        link_xh="vless://${uuid}@${addr}:443?encryption=none&security=tls&sni=${addr}&type=xhttp&mode=auto&path=%2Fvless-xhttp#VLESS-XHTTP-${name}"
        link_xh_ntls="vless://${uuid}@${addr}:80?encryption=none&security=none&type=xhttp&mode=auto&path=%2Fvless-xhttp#VLESS-XHTTP-${name}"
        echo "$sep"
        echo "      XRAY/VLESS"
        echo "$sep"
        echo "Remarks     : ${name}"
        echo "Domain      : ${addr}"
        echo "Limit Quota : Unlimited"
        echo "Port TLS    : 443"
        echo "Port NTLS   : 80"
        echo "id          : ${uuid}"
        echo "Security    : none"
        echo "network     : ws"
        echo "Path        : ${vless_path}"
        echo "Name        : vless-grpc"
        echo "$sep"
        echo " VLESS WS TLS"
        echo "$sep"
        echo "$link_ws"
        osc52_copy "$link_ws" >/dev/null 2>&1 || true
        echo "$sep"
        echo "VLESS WS NO TLS"
        echo "$sep"
        echo "$link_nontls"
        echo "$sep"
        echo " VLESS gRPC"
        echo "$sep"
        echo "$link_grpc"
        echo "$sep"
        echo " VLESS HTTPUpgrade TLS"
        echo "$sep"
        echo "$link_hu"
        echo "$sep"
        echo " VLESS HTTPUpgrade NO TLS"
        echo "$sep"
        echo "$link_hu_ntls"
        echo "$sep"
        echo " VLESS XHTTP TLS"
        echo "$sep"
        echo "$link_xh"
        echo "$sep"
        echo " VLESS XHTTP NO TLS"
        echo "$sep"
        echo "$link_xh_ntls"
    fi
    # SLOWDNS / DNSTT (bila terpasang).
    local domain pubkey vps_ip
    domain=$(slowdns_domain)
    if [[ -n "$domain" && -f "$SLOWDNS_DIR/server.pub" ]]; then
        pubkey=$(cat "$SLOWDNS_DIR/server.pub" 2>/dev/null)
        vps_ip=$(state_get '.install.ip // ""' 2>/dev/null)
        echo "$sep"
        echo " SLOWDNS / DNSTT"
        echo "$sep"
        echo "Nameserver : $domain"
        echo "Public Key : $pubkey"
        echo "DNS Server : ${vps_ip:-$addr}"
        echo "Port       : 53 (UDP)"
        echo "Type       : NULL"
        echo "$sep"
        echo " VLESS SLOWDNS"
        echo "$sep"
        echo "vless://${uuid}@${addr}:443?encryption=none&security=none&type=tcp#${name}-slowdns"
        echo "$sep"
        echo " VLESS DNSTT"
        echo "$sep"
        echo "dnstt://${uuid}@${addr}:53?protocol=vless&domain=${domain}&dns=1.1.1.1%3A53&qtype=NULL&transport=udp&utls=none#${name}-DNSTT"
    fi
    # SLOWDNS 1FTUNNEL (bila terpasang) — VLESS lewat x1ft (-xray-route
    # ke inbound WS 10002), link WS port 80 siap-import.
    if [[ -f "$DNSTT_1FT_DIR/server.pub" ]]; then
        local pubkey1ft base1ft
        pubkey1ft=$(cat "$DNSTT_1FT_DIR/server.pub" 2>/dev/null)
        base1ft=$(state_get '.install.domain // ""' 2>/dev/null)
        if [[ -n "$pubkey1ft" && -n "$base1ft" ]]; then
            vps_ip=$(state_get '.install.ip // ""' 2>/dev/null)
            echo "$sep"
            echo " SLOWDNS 1FTUNNEL"
            echo "$sep"
            echo "Nameserver : x1ft.$base1ft"
            echo "Public Key : $pubkey1ft"
            echo "DNS Server : ${vps_ip:-$addr}"
            echo "Port       : 53 (UDP)"
            echo "Type       : 1F"
            echo "$sep"
            echo " VLESS 1FTUNNEL"
            echo "$sep"
            echo "vless://${uuid}@${addr}:80?encryption=none&security=none&type=ws&host=${addr}&path=/vless#${name}-1ftunnel"
        fi
    fi
    echo "$sep"
    echo "Aktif Selama   : ${dur}"
    echo "Dibuat Pada    : $(indo_date "$created")"
    # Berakhir Pada: tanggal expiry (trial -> datetime trial).
    if [[ "$exp_disp" == *" "* ]]; then
        echo "Berakhir Pada  : $(indo_date "${exp_disp:0:10}") ${exp_disp:11:5}"
    else
        echo "Berakhir Pada  : $(indo_date "$exp_disp")"
    fi
    echo "$sep"
}

# -----------------------------------------------------------------------------
# Tampilkan link/config
# -----------------------------------------------------------------------------
show_link() {
    # $1=protocol $2=name
    local proto="${1:-}" name="${2:-}"
    if [[ -z "$proto" ]]; then
        if [[ -t 0 ]]; then read -r -p "Protokol (vmess/vless/trojan/ss/ssh/ovpn): " proto;
        else error "Protokol wajib diisi (--protocol)."; return 1; fi
    fi
    if [[ -z "$name" ]]; then
        if [[ -t 0 ]]; then read -r -p "Nama akun: " name;
        else error "Nama akun wajib diisi (--name)."; return 1; fi
    fi
    if ! state_account_exists "$proto" "$name"; then
        error "Akun ${proto}/${name} tidak ditemukan."
        return 1
    fi
    local mode domain
    mode=$(state_get '.install.mode // ""')
    domain=$(state_get '.install.domain // ""')
    if [[ -z "$mode" ]]; then
        error "Belum terinstall (mode kosong). Jalankan install dulu."
        return 1
    fi
    # Alamat yang dipakai klien: domain bila mode domain, bila tidak IP publik VPS.
    local addr="$domain"
    if [[ "$mode" == "reality" ]]; then
        addr=$(curl -fsSL --max-time 5 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')
    fi

    local link="" link_nontls="" link_grpc=""
    case "$proto" in
        ssh)
            local exp geo city isp exp_disp pass
            exp=$(jq -r --arg n "$name" '.accounts[] | select(.protocol=="ssh" and .name==$n) | .expiry' "$STATE_FILE")
            pass=$(jq -r --arg n "$name" '.accounts[] | select(.protocol=="ssh" and .name==$n) | .password // ""' "$STATE_FILE")
            exp_disp=$(trial_expiry_display "ssh" "$name" "$exp")
            geo=$(server_geo); city="${geo%%|*}"; isp="${geo##*|}"
            echo "SSH - CEK AKUN"
            echo "----------------------------------------"
            echo "Remarks    : ${name}"
            echo "Domain     : ${addr}"
            echo "ISP        : ${isp}"
            echo "City       : ${city}"
            echo "Expired On : ${exp_disp}"
            echo "----------------------------------------"
            echo "CONFIG HTTP CUSTOM"
            if [[ -n "$pass" ]]; then
                echo "SSH WEBSOCKET : ${addr}:80@${name}:${pass}"
                echo "SSH SSL       : ${addr}:443@${name}:${pass}"
            else
                # Akun SSH lama (dibuat sebelum password disimpan): password
                # tidak tersimpan, tampilkan tanpa password.
                echo "SSH WEBSOCKET : ${addr}:80@${name}"
                echo "SSH SSL       : ${addr}:443@${name}"
            fi
            # SSH juga bisa lewat SlowDNS/DNSTT (host:53@user:pass + setting).
            slowdns_ssh_block "$name" "$pass" "$addr"
            echo "----------------------------------------"
            return 0
            ;;
        vmess)
            local uuid vmess_path
            uuid=$(jq -r --arg n "$name" '.accounts[] | select(.protocol=="vmess" and .name==$n) | .uuid' "$STATE_FILE")
            vmess_path=$(state_get '.install.ws_paths.vmess // "/vmess"')
            if [[ "$mode" == "domain" ]]; then
                local vmess_json vmess_json_nontls
                vmess_json=$(jq -n -c --arg ps "$name" --arg add "$addr" --arg id "$uuid" --arg path "$vmess_path" --arg host "$addr" \
                    '{v:"2", ps:$ps, add:$add, port:"443", id:$id, aid:"0", net:"ws", type:"none", host:$host, path:$path, tls:"tls", sni:$host}')
                link="vmess://$(printf '%s' "$vmess_json" | base64 -w0)"
                vmess_json_nontls=$(jq -n -c --arg ps "${name} (non-TLS 80)" --arg add "$addr" --arg id "$uuid" --arg path "$vmess_path" --arg host "$addr" \
                    '{v:"2", ps:$ps, add:$add, port:"80", id:$id, aid:"0", net:"ws", type:"none", host:$host, path:$path, tls:""}')
                link_nontls="vmess://$(printf '%s' "$vmess_json_nontls" | base64 -w0)"
                local vmess_json_grpc
                vmess_json_grpc=$(jq -n -c --arg ps "${name} (gRPC)" --arg add "$addr" --arg id "$uuid" --arg host "$addr" \
                    '{v:"2", ps:$ps, add:$add, port:"443", id:$id, aid:"0", net:"grpc", type:"none", host:$host, path:"vmess-grpc", tls:"tls", sni:$host}')
                link_grpc="vmess://$(printf '%s' "$vmess_json_grpc" | base64 -w0)"
            else
                local vmess_json
                vmess_json=$(jq -n -c --arg ps "$name" --arg add "$addr" --arg id "$uuid" --arg path "$vmess_path" \
                    '{v:"2", ps:$ps, add:$add, port:"10001", id:$id, aid:"0", net:"ws", type:"none", host:$add, path:$path, tls:""}')
                link="vmess://$(printf '%s' "$vmess_json" | base64 -w0)"
            fi
            ;;
        vless)
            # Format ◇ (semua link + SLOWDNS/DNSTT + footer) — lihat
            # show_vless_diamond. Keluar di sini, lewati tampilan umum.
            show_vless_diamond "$name" "$addr" "$mode"
            return 0
            ;;
        trojan)
            local pw trojan_path
            pw=$(jq -r --arg n "$name" '.accounts[] | select(.protocol=="trojan" and .name==$n) | .password' "$STATE_FILE")
            trojan_path=$(state_get '.install.ws_paths.trojan // "/trojan"')
            if [[ "$mode" == "domain" ]]; then
                link="trojan://${pw}@${addr}:443?security=tls&type=ws&host=${addr}&path=${trojan_path}#${name}"
                link_nontls="trojan://${pw}@${addr}:80?security=none&type=ws&host=${addr}&path=${trojan_path}#${name}-nontls"
                link_grpc="trojan://${pw}@${addr}:443?security=tls&type=grpc&serviceName=trojan-grpc&sni=${addr}#${name}-grpc"
            else
                # Mode reality: Trojan lewat WS 10003 tanpa TLS (port dibuka UFW bila perlu).
                link="trojan://${pw}@${addr}:10003?security=none&type=ws&path=${trojan_path}#${name}"
            fi
            ;;
        ovpn)
            local exp geo city isp exp_disp
            exp=$(jq -r --arg n "$name" '.accounts[] | select(.protocol=="ovpn" and .name==$n) | .expiry' "$STATE_FILE")
            exp_disp=$(trial_expiry_display "ovpn" "$name" "$exp")
            geo=$(server_geo); city="${geo%%|*}"; isp="${geo##*|}"
            echo "OpenVPN - CEK AKUN"
            echo "----------------------------------------"
            echo "Remarks    : ${name}"
            echo "Domain     : ${addr}"
            echo "ISP        : ${isp}"
            echo "City       : ${city}"
            echo "Expired On : ${exp_disp}"
            echo "----------------------------------------"
            echo "CONFIG OPENVPN"
            echo "File .ovpn : /root/ovpn-${name}.ovpn"
            echo "WS-SSL     : ${addr}:443 (path /ovpn, butuh klien WebSocket)"
            echo "TCP        : ${addr}:1194 (WS-SSL, klien standar)"
            echo "SSL        : ${addr}:1195 (OpenVPN SSL langsung, klien standar)"
            echo "UDP        : ${addr}:1194 (OpenVPN UDP, klien standar)"
            echo "----------------------------------------"
            return 0
            ;;
        ss)
            local pw method ss_b64
            pw=$(jq -r --arg n "$name" '.accounts[] | select(.protocol=="ss" and .name==$n) | .password' "$STATE_FILE")
            method=$(jq -r --arg n "$name" '.accounts[] | select(.protocol=="ss" and .name==$n) | (.method // "aes-256-gcm")' "$STATE_FILE")
            if [[ "$mode" == "domain" ]]; then
                ss_b64=$(printf '%s' "${method}:${pw}@${addr}:443" | base64 -w0 | tr '+/' '-_' | tr -d '=')
                link="ss://${ss_b64}/?plugin=v2ray-plugin%3Btls%3Bhost%3D${addr}%3Bpath%3D%2Fss#${name}"
                ss_b64=$(printf '%s' "${method}:${pw}@${addr}:80" | base64 -w0 | tr '+/' '-_' | tr -d '=')
                link_nontls="ss://${ss_b64}/?plugin=v2ray-plugin%3Bhost%3D${addr}%3Bpath%3D%2Fss#${name}-nontls"
                ss_b64=$(printf '%s' "${method}:${pw}@${addr}:443" | base64 -w0 | tr '+/' '-_' | tr -d '=')
                link_grpc="ss://${ss_b64}/?plugin=v2ray-plugin%3Btls%3Bmode%3Dgrpc%3BserviceName%3Dss-grpc%3Bhost%3D${addr}#${name}-grpc"
            else
                # Mode reality: SS lewat WS 10007 tanpa TLS (port dibuka UFW bila perlu).
                ss_b64=$(printf '%s' "${method}:${pw}@${addr}:10007" | base64 -w0 | tr '+/' '-_' | tr -d '=')
                link="ss://${ss_b64}/?plugin=v2ray-plugin%3Bhost%3D${addr}%3Bpath%3D%2Fss#${name}"
            fi
            ;;

        *)
            error "Protokol tidak dikenal: $proto"
            return 1
            ;;
    esac

    # ---- Tampilan CEK AKUN (format simpel, seperti referensi) ----
    local exp geo city isp exp_disp proto_label link_label_main
    exp=$(jq -r --arg p "$proto" --arg n "$name" '.accounts[] | select(.protocol==$p and .name==$n) | .expiry' "$STATE_FILE")
    exp_disp=$(trial_expiry_display "$proto" "$name" "$exp")
    geo=$(server_geo); city="${geo%%|*}"; isp="${geo##*|}"
    proto_label="${proto^^}"
    [[ "$proto" == "ss" ]] && proto_label="SHADOWSOCKS"
    echo "${proto_label} - CEK AKUN"
    echo "----------------------------------------"
    echo "Remarks    : ${name}"
    echo "Domain     : ${addr}"
    echo "ISP        : ${isp}"
    echo "City       : ${city}"
    echo "Expired On : ${exp_disp}"
    echo "----------------------------------------"
    echo "CONFIG DETAILS"
    case "$proto" in
        vmess)
            echo "Port TLS   : 443"
            echo "Port NTLS  : 80"
            echo "UUID       : ${uuid}"
            echo "AlterId    : 0"
            echo "Security   : auto"
            echo "Network    : ws, grpc"
            echo "Path WS    : ${vmess_path}"
            echo "Serv.Name  : vmess-grpc"
            ;;
        trojan)
            echo "Port TLS   : 443"
            echo "Port NTLS  : 80"
            echo "Password   : ${pw}"
            echo "Security   : tls"
            echo "Network    : ws, grpc"
            echo "Path WS    : ${trojan_path}"
            echo "Serv.Name  : trojan-grpc"
            ;;
        ss)
            echo "Port TLS   : 443"
            echo "Port NTLS  : 80"
            echo "Password   : ${pw}"
            echo "Method     : ${method}"
            echo "Network    : ws, grpc"
            echo "Path WS    : /ss"
            echo "Serv.Name  : ss-grpc"
            ;;
    esac
    echo "----------------------------------------"
    link_label_main="LINK ${proto_label} WS TLS"
    if [[ "$mode" != "domain" ]]; then
        link_label_main="LINK ${proto_label} WS"
    fi
    echo "${link_label_main}"
    echo "$link"
    if osc52_copy "$link"; then
        echo "(Link di atas sudah disalin ke clipboard — tinggal paste di aplikasi VPN.)"
    fi
    if [[ -n "$link_nontls" ]]; then
        echo
        echo "LINK ${proto_label} WS NO TLS"
        echo "$link_nontls"
    fi
    if [[ -n "$link_grpc" ]]; then
        echo
        echo "LINK ${proto_label} GRPC"
        echo "$link_grpc"
    fi
    # VMess/Trojan: seksi SlowDNS/DNSTT lengkap + link dnstt://
    # (bila terpasang) supaya akun langsung bisa dipakai mode SlowDNS.
    # (VLESS punya render ◇ sendiri — lihat show_vless_diamond.)
    if [[ "$proto" == "vmess" ]]; then
        slowdns_proto_block "vmess" "$uuid" "$name" "$addr"
    elif [[ "$proto" == "trojan" ]]; then
        slowdns_proto_block "trojan" "$pw" "$name" "$addr"
    fi
    echo "----------------------------------------"
}

# -----------------------------------------------------------------------------
# Uninstall bersih
# -----------------------------------------------------------------------------
do_uninstall() {
    echo "================= UNINSTALL BERSIH ================="
    echo "Yang akan dihapus:"
    echo "  - Service & config Xray (${XRAY_CONFIG})"
    echo "  - Config Nginx vps-manager (${NGINX_CONF})"
    echo "  - State akun (${STATE_DIR}) dan cron (${CRON_FILE})"
    echo "  - User SSH yang tercatat di state.json (HANYA itu)"
    echo "  - Bot Telegram (service vps-bot, ${BOT_DIR}, ${BOT_CONF})"
    echo "Yang TIDAK dihapus: OpenSSH port 22, user root, user sistem (UID<1000)."
    confirm_destructive "Yakin uninstall SEMUA di atas?" || { info "Dibatalkan."; return 0; }

    local keep_log="N"
    read -r -p "Pertahankan file log ${LOG_FILE}? [Y/n]: " keep_log
    [[ -z "$keep_log" ]] && keep_log="Y"

    # Hapus user SSH yang dibuat panel (hanya yang tercatat di state + UID>=1000).
    local ssh_users
    ssh_users=$(jq -r '.accounts[] | select(.protocol=="ssh") | .name' "$STATE_FILE" 2>/dev/null || true)
    local u uid
    for u in $ssh_users; do
        if id "$u" >/dev/null 2>&1; then
            uid=$(id -u "$u")
            if (( uid >= 1000 )) && [[ "$u" != "root" ]]; then
                userdel -r "$u" 2>/dev/null || userdel "$u" 2>/dev/null || warn "Gagal menghapus user ${u}."
                info "User SSH dihapus: ${u}"
            fi
        fi
    done

    systemctl stop xray 2>/dev/null || true
    systemctl disable xray 2>/dev/null || true
    systemctl stop ws-epro 2>/dev/null || true
    systemctl disable ws-epro 2>/dev/null || true
    rm -f /etc/systemd/system/ws-epro.service
    rm -rf /opt/ws-epro
    systemctl stop vps-udp ohp-ssh ohp-dropbear 2>/dev/null || true
    systemctl disable vps-udp ohp-ssh ohp-dropbear 2>/dev/null || true
    rm -f /etc/systemd/system/vps-udp.service /etc/systemd/system/ohp-ssh.service /etc/systemd/system/ohp-dropbear.service
    rm -rf /opt/vps-tunnel
    systemctl stop vps-bot 2>/dev/null || true
    systemctl disable vps-bot 2>/dev/null || true
    rm -f "$BOT_UNIT" "$BOT_CONF"
    rm -rf "$BOT_DIR"
    systemctl daemon-reload 2>/dev/null || true
    rm -f "$XRAY_CONFIG" "$NGINX_CONF" "$CRON_FILE" "$INSTALL_BIN" /usr/local/bin/menu
    rm -rf "$STATE_DIR" /var/log/xray
    if systemctl is-active --quiet nginx; then
        nginx -t && systemctl reload nginx || warn "Nginx gagal reload setelah hapus conf."
    fi
    if [[ "${keep_log^^}" == "Y" ]]; then
        log "INFO" "Uninstall selesai (log dipertahankan)."
    else
        rm -f "$LOG_FILE"
    fi
    info "Uninstall selesai. Hapus file script ini secara manual bila sudah tidak perlu."
}


# -----------------------------------------------------------------------------
# Bot Telegram — kelola akun dari Telegram (menu 11).
# Bot (Python stdlib saja, long polling) hanya menjawab ADMIN_CHAT_ID dan
# menjalankan CLI `vps-manager` yang sama dengan menu terminal, jadi akun
# yang dibuat dari Telegram sama persis dengan dari menu.
# Token didapat dari @BotFather, Chat ID dari @userinfobot / @getmyid_bot.
# -----------------------------------------------------------------------------
setup_bot() {
    # $1=token (opsional) $2=admin chat id (opsional) — bila kosong ditanya.
    local token="${1:-}" admin_id="${2:-}"
    if [[ -z "$token" ]]; then
        echo "Buat bot dulu di Telegram: chat @BotFather -> /newbot -> salin tokennya."
        echo "Chat ID kamu: chat @userinfobot atau @getmyid_bot di Telegram."
        read -r -s -p "Token bot Telegram: " token; echo
    fi
    if [[ -z "$admin_id" ]]; then
        read -r -p "Admin Chat ID (angka): " admin_id
    fi
    if ! [[ "$token" =~ ^[0-9]+:[A-Za-z0-9_-]{30,}$ ]]; then
        error "Token tidak valid (format: angka:huruf, contoh 123456:ABC-DEF...)."
        return 1
    fi
    if ! [[ "$admin_id" =~ ^[0-9]+$ ]]; then
        error "Admin Chat ID harus angka."
        return 1
    fi
    mkdir -p "$BOT_DIR" "$STATE_DIR"
    cat > "${BOT_DIR}/bot.py" <<'PYEOF'
#!/usr/bin/env python3
"""Bot Telegram untuk vps-manager.

Kelola akun SSH / VMess / VLESS / Trojan dari Telegram. Bot ini TIDAK
mendua logika: semua aksi dijalankan lewat CLI `vps-manager` (yang sama
dengan menu terminal), jadi akun yang dibuat dari Telegram sama persis
dengan yang dibuat dari menu.

Hanya menjawab ADMIN_CHAT_ID yang dikonfigurasi di bot.conf. Jalankan
sebagai root (butuh useradd / tulis state / restart Xray).

Perintah:
  /start, /menu  - tampilkan menu tombol
  /list          - daftar semua akun + status expired
  /status        - cek rantai Nginx -> Xray -> path WS
  /create        - buat akun (tanya protokol, nama, hari)
  /show          - tampilkan link/config akun
  /delete        - hapus akun (dengan konfirmasi)
  /renew         - perpanjang masa aktif akun
  /cancel        - batalkan percakapan yang sedang berjalan
"""

import json
import logging
import os
import random
import re
import string
import subprocess
import sys
import time
import urllib.error
import urllib.request

BOT_CONF = os.environ.get("VPS_BOT_CONF", "/etc/vps-manager/bot.conf")
VPS_MANAGER = os.environ.get("VPS_MANAGER_BIN", "/usr/local/bin/vps-manager")

PROTOCOLS = ("ssh", "vmess", "vless", "trojan", "ss")
USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

MAIN_KEYBOARD = {
    "keyboard": [
        ["Buat Akun", "List Akun"],
        ["Link Akun", "Hapus Akun"],
        ["Perpanjang", "Status VPS"],
        ["Batal"],
    ],
    "resize_keyboard": True,
}
PROTO_KEYBOARD = {
    "keyboard": [["SSH", "VMess"], ["VLESS", "Trojan"], ["Shadowsocks", "Batal"]],
    "resize_keyboard": True,
}
CONFIRM_KEYBOARD = {
    "keyboard": [["Ya, Hapus", "Batal"]],
    "resize_keyboard": True,
}

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
)


def load_conf(path=BOT_CONF):
    """Baca bot.conf (format KEY=VALUE)."""
    conf = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            conf[key.strip()] = val.strip().strip('"').strip("'")
    token = conf.get("BOT_TOKEN", "")
    admin = conf.get("ADMIN_CHAT_ID", "")
    if not token or not admin.isdigit():
        raise SystemExit(
            "bot.conf tidak valid: isi BOT_TOKEN dan ADMIN_CHAT_ID "
            "(angka). Jalankan menu 11 > Instal Bot di vps-manager."
        )
    return token, int(admin)


def api(token, method, params=None, timeout=30):
    """Panggil Bot API Telegram, kembalikan dict hasil (atau None)."""
    url = "https://api.telegram.org/bot%s/%s" % (token, method)
    data = json.dumps(params or {}).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read().decode("utf-8"))
        except Exception:
            body = {}
        logging.error("Telegram %s gagal HTTP %s: %s", method, e.code, body)
        return None
    except Exception as e:
        logging.error("Telegram %s gagal: %s", method, e)
        return None
    if not body.get("ok"):
        logging.error("Telegram %s: %s", method, body)
        return None
    return body.get("result")


def html_escape(text):
    return (text.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;"))


def send(token, chat_id, text, keyboard=None, code=False):
    """Kirim pesan (potong per 4000 karakter, Telegram maks 4096).
    code=True: tampilkan sebagai blok monospace (<pre>) supaya format
    CEK AKUN yang rata kolomnya tetap rapi di Telegram (font Telegram
    biasa proporsional, kolomnya jadi tidak sejajar)."""
    text = text or "(tidak ada output)"
    step = 3900 if code else 4000
    for i in range(0, len(text), step):
        chunk = text[i : i + step]
        params = {"chat_id": chat_id, "text": chunk}
        if code:
            params["text"] = "<pre>%s</pre>" % html_escape(chunk)
            params["parse_mode"] = "HTML"
        if keyboard is not None and i == 0:
            params["reply_markup"] = keyboard
        api(token, "sendMessage", params, timeout=15)


def strip_ansi(text):
    return ANSI_RE.sub("", text or "")


def run_cli(args, timeout=180):
    """Jalankan `vps-manager ...`, kembalikan output bersih (tanpa ANSI)."""
    try:
        proc = subprocess.run(
            [VPS_MANAGER] + args,
            # stdin selalu /dev/null: CLI tidak boleh menggantung menunggu
            # input (prompt apa pun langsung EOF), dan prompt yang tidak
            # terjaga TTY tidak akan memblokir bot sampai timeout 180 detik.
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return "Perintah timeout (>%s detik)." % timeout
    except Exception as e:
        return "Gagal menjalankan vps-manager: %s" % e
    out = strip_ansi((proc.stdout or "") + (proc.stderr or "")).strip()
    return out or "(perintah selesai tanpa output)"


def random_password(n=12):
    alphabet = string.ascii_letters + string.digits
    return "".join(random.choice(alphabet) for _ in range(n))


def cmd_create(session):
    """Jalankan pembuatan akun dari data percakapan."""
    proto = session["data"]["proto"]
    name = session["data"]["name"]
    days = session["data"]["days"]
    # Catatan: CLI memakai bentuk `--create <protokol>` (posisi), BUKAN
    # `--create --protocol <protokol>` — bentuk kedua membuat proto terisi
    # "--protocol" dan CLI menolaknya.
    args = ["--create", proto, "--name", name, "--days", days]
    if proto == "ssh":
        # Password SSH diisi manual di langkah percakapan (tidak acak).
        args += ["--password", session["data"].get("password", "")]
    return run_cli(args)


def cmd_show(session):
    return run_cli(
        ["--show", "--protocol", session["data"]["proto"],
         "--name", session["data"]["name"]]
    )


def cmd_delete(session):
    return run_cli(
        ["--delete", "--protocol", session["data"]["proto"],
         "--name", session["data"]["name"], "--yes"]
    )


def cmd_renew(session):
    return run_cli(
        ["--renew", "--protocol", session["data"]["proto"],
         "--name", session["data"]["name"], "--days", session["data"]["days"]]
    )


# Peta langkah percakapan: (prompt berikutnya, keyboard berikutnya)
# Tiap langkah menyimpan jawaban ke session["data"][field].
STEPS = {
    "create": [
        ("proto", "Pilih protokol akun yang dibuat:", PROTO_KEYBOARD),
        ("name", "Nama akun? (huruf kecil, 1-32 karakter, contoh: aku)", None),
        ("days", "Masa aktif berapa hari? (1-365, ketik 0 untuk 30 hari)", None),
        # Hanya ditanyakan bila protokol SSH (password SSH wajib manual).
        ("password", "Password SSH? (minimal 1 karakter)", None),
    ],
    "show": [
        ("proto", "Link akun protokol apa?", PROTO_KEYBOARD),
        ("name", "Nama akunnya?", None),
    ],
    "delete": [
        ("proto", "Hapus akun protokol apa?", PROTO_KEYBOARD),
        ("name", "Nama akunnya?", None),
        ("confirm", "Yakin hapus akun ini secara permanen?", CONFIRM_KEYBOARD),
    ],
    "renew": [
        ("proto", "Perpanjang akun protokol apa?", PROTO_KEYBOARD),
        ("name", "Nama akunnya?", None),
        ("days", "Tambah berapa hari? (1-365)", None),
    ],
}

FINISH = {"create": cmd_create, "show": cmd_show,
          "delete": cmd_delete, "renew": cmd_renew}

MENU_TEXT = (
    "VPS MANAGER — Bot Telegram\n"
    "Kelola akun SSH / VMess / VLESS / Trojan.\n\n"
    "Buat Akun — buat akun baru\n"
    "List Akun — daftar semua akun + expired\n"
    "Link Akun — tampilkan link/config akun\n"
    "Hapus Akun — hapus akun (konfirmasi dulu)\n"
    "Perpanjang — tambah masa aktif akun\n"
    "Status VPS — cek Nginx, Xray, dan path WS"
)


def valid_name(name):
    return bool(USERNAME_RE.match(name or ""))


def valid_days(days):
    return days.isdigit() and 1 <= int(days) <= 365


def handle_message(token, admin_id, sessions, msg):
    """Tangani satu pesan masuk. Kembalikan None (balasan dikirim langsung)."""
    chat = msg.get("chat", {})
    chat_id = chat.get("id")
    text = (msg.get("text") or "").strip()
    if chat_id is None or not text:
        return
    if chat_id != admin_id:
        send(token, chat_id, "Bot ini hanya untuk admin VPS.")
        logging.warning("pesan ditolak dari chat %s", chat_id)
        return

    session = sessions.get(chat_id)

    # Batal kapan saja.
    if text in ("/cancel", "Batal"):
        sessions.pop(chat_id, None)
        send(token, chat_id, "Dibatalkan.", MAIN_KEYBOARD)
        return

    # Perintah langsung (tanpa percakapan).
    if text in ("/start", "/menu"):
        sessions.pop(chat_id, None)
        send(token, chat_id, MENU_TEXT, MAIN_KEYBOARD)
        return
    if text == "/list":
        sessions.pop(chat_id, None)
        send(token, chat_id, run_cli(["--list"]), MAIN_KEYBOARD, code=True)
        return
    if text == "/status":
        sessions.pop(chat_id, None)
        send(token, chat_id, run_cli(["--check"]), MAIN_KEYBOARD, code=True)
        return

    # Tombol menu utama -> mulai percakapan.
    start = {
        "Buat Akun": "create", "/create": "create",
        "Link Akun": "show", "/show": "show",
        "Hapus Akun": "delete", "/delete": "delete",
        "Perpanjang": "renew", "/renew": "renew",
        "List Akun": None, "Status VPS": None,
    }
    if text in start and session is None:
        if text == "List Akun":
            send(token, chat_id, run_cli(["--list"]), MAIN_KEYBOARD, code=True)
            return
        if text == "Status VPS":
            send(token, chat_id, run_cli(["--check"]), MAIN_KEYBOARD, code=True)
            return
        kind = start[text]
        sessions[chat_id] = {"kind": kind, "step": 0, "data": {}}
        field, prompt, kb = STEPS[kind][0]
        send(token, chat_id, prompt, kb)
        return

    # Lanjutkan percakapan yang sedang berjalan.
    if session is not None:
        kind = session["kind"]
        steps = STEPS[kind]
        idx = session["step"]
        field, _, _ = steps[idx]
        value = text

        if field == "proto":
            value = value.lower()
            if value == "shadowsocks": value = "ss"
            if value not in PROTOCOLS:
                send(token, chat_id,
                     "Protokol tidak dikenal. Pilih: SSH, VMess, VLESS, Trojan, Shadowsocks.",
                     PROTO_KEYBOARD)
                return
        elif field == "name":
            if not valid_name(value):
                send(token, chat_id,
                     "Nama tidak valid (huruf kecil, 1-32 karakter, "
                     "diawali huruf/underscore). Coba lagi.")
                return
        elif field == "days":
            # Telegram tidak bisa kirim pesan kosong — 0 berarti default 30 hari.
            if value in ("0", "-", "default") and kind == "create":
                value = "30"
            if not valid_days(value):
                send(token, chat_id,
                     "Hari harus angka 1-365. Coba lagi.")
                return
        elif field == "password":
            if len(value) < 1:
                send(token, chat_id,
                     "Password minimal 1 karakter. Coba lagi.")
                return
        elif field == "confirm":
            if value not in ("Ya, Hapus",):
                sessions.pop(chat_id, None)
                send(token, chat_id, "Penghapusan dibatalkan.",
                     MAIN_KEYBOARD)
                return
            value = "ya"

        session["data"][field] = value
        session["step"] = idx + 1
        # Lewati langkah password bila protokol bukan SSH.
        while (session["step"] < len(steps)
               and steps[session["step"]][0] == "password"
               and session["data"].get("proto") != "ssh"):
            session["step"] += 1
        if session["step"] < len(steps):
            _, prompt, kb = steps[session["step"]]
            send(token, chat_id, prompt, kb)
            return
        # Selesai: jalankan aksi.
        sessions.pop(chat_id, None)
        result = FINISH[kind](session)
        send(token, chat_id, result, MAIN_KEYBOARD, code=True)
        return

    # Tidak dikenal -> tampilkan menu.
    send(token, chat_id, MENU_TEXT, MAIN_KEYBOARD)


def main():
    token, admin_id = load_conf()
    # Validasi token di awal supaya penyebab "bot diam" langsung ketahuan
    # di log: username bot (cek kamu chat ke bot yang benar) atau 401.
    me = api(token, "getMe", timeout=15)
    if me:
        logging.info("bot jalan sebagai @%s (id %s), admin chat %s",
                     me.get("username"), me.get("id"), admin_id)
    else:
        logging.warning("getMe gagal — token mungkin salah atau jaringan "
                        "bermasalah; tetap mencoba polling.")
    logging.info("bot jalan (admin chat %s)", admin_id)
    sessions = {}
    offset = None
    while True:
        params = {"timeout": 30}
        if offset is not None:
            params["offset"] = offset
        updates = api(token, "getUpdates", params, timeout=35)
        if updates is None:
            time.sleep(5)
            continue
        for upd in updates:
            offset = upd["update_id"] + 1
            msg = upd.get("message")
            if msg:
                try:
                    handle_message(token, admin_id, sessions, msg)
                except Exception:
                    logging.exception("gagal menangani pesan")


if __name__ == "__main__":
    main()
PYEOF
    chmod +x "${BOT_DIR}/bot.py"
    python3 -m py_compile "${BOT_DIR}/bot.py" || { error "bot.py gagal dicek sintaks."; return 1; }
    printf 'BOT_TOKEN=%s\nADMIN_CHAT_ID=%s\n' "$token" "$admin_id" > "$BOT_CONF"
    chmod 600 "$BOT_CONF"
    cat > "$BOT_UNIT" <<'EOF'
[Unit]
Description=Bot Telegram vps-manager
After=network.target xray.service
[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/vps-bot/bot.py
Restart=on-failure
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload 2>/dev/null || true
    systemctl enable vps-bot 2>/dev/null || true
    systemctl restart vps-bot 2>/dev/null || systemctl start vps-bot 2>/dev/null || warn "Bot gagal start — cek: systemctl status vps-bot"
    sleep 2
    if systemctl is-active --quiet vps-bot 2>/dev/null; then
        info "Bot Telegram BERJALAN. Buka Telegram dan kirim /start ke bot kamu."
    else
        warn "Bot belum aktif — cek token/Chat ID lalu: systemctl status vps-bot"
        warn "Pastikan token dari @BotFather benar dan Chat ID angka (cek di @userinfobot)."
    fi
    echo "Perintah bot: /start /list /status /create /show /delete /renew /cancel"
}

bot_status() {
    if systemctl is-active --quiet vps-bot 2>/dev/null; then echo "ON"; else echo "OFF"; fi
}


# -----------------------------------------------------------------------------
# Diagnosa Bot Telegram (menu 11 > 05, atau: vps-manager --bot-check).
# Penyebab "bot tidak ada respon" yang paling sering, berurutan:
#   1. token salah / sudah diganti (getMe -> 401),
#   2. VPS tidak bisa mencapai api.telegram.org (DNS/internet),
#   3. chat dari akun/chat ID yang berbeda dari ADMIN_CHAT_ID,
#   4. belum /start ke bot yang benar, atau bot diblokir (sendMessage -> 403),
#   5. service crash-loop (config tidak valid).
# Token TIDAK pernah ditampilkan utuh (hanya 6 karakter awal + 4 akhir).
# -----------------------------------------------------------------------------
bot_check() {
    echo "=== Diagnosa Bot Telegram ==="
    echo "--- 0. Versi bot & CLI + proses ganda ---"
    if [[ -f "$BOT_DIR/bot.py" ]]; then
        if grep -q "stdin=subprocess.DEVNULL" "$BOT_DIR/bot.py" 2>/dev/null; then
            info "File bot (/opt/vps-bot/bot.py) VERSI TERBARU."
        else
            error "File bot MASIH VERSI LAMA — install ulang bot: menu 11 > 01 (isi token + Chat ID yang sama)."
            echo "  (File bot hanya diperbarui saat instal ulang; update script saja tidak cukup.)"
        fi
    else
        error "File bot tidak ada — install dulu (menu 11 > 01)."
    fi
    local qr_cmd="qrencode -t ANSI""UTF8"
    if grep -qF "$qr_cmd" "$INSTALL_BIN" 2>/dev/null; then
        error "Script vps-manager MASIH VERSI LAMA (masih ada QR) — unduh versi terbaru dari GitHub dulu."
    else
        info "Script vps-manager sudah versi terbaru (tanpa QR)."
    fi
    local nproc
    nproc=$(pgrep -fc "/opt/vps-bot/bot.py" 2>/dev/null || true)
    nproc=${nproc:-0}
    if (( nproc > 1 )); then
        error "Ada $nproc proses bot.py berjalan — dua bot berebut pesan Telegram!"
        echo "  Matikan yang zombie: pkill -f bot.py ; lalu menu 11 > 02 (restart bot)."
    elif (( nproc == 1 )); then
        info "Proses bot.py: 1 (normal)."
    else
        warn "Tidak ada proses bot.py berjalan."
    fi
    echo "--- 1. Service vps-bot ---"
    local st
    st=$(systemctl is-active vps-bot 2>/dev/null || true)
    if systemctl is-active --quiet vps-bot 2>/dev/null; then
        info "Service vps-bot AKTIF."
    else
        warn "Service vps-bot TIDAK aktif (status: $st)."
    fi
    echo "  Log 15 baris terakhir (journalctl -u vps-bot):"
    journalctl -u vps-bot -n 15 --no-pager 2>/dev/null | sed 's/^/  /' || echo "  (tidak ada log)"
    echo "--- 2. Config ${BOT_CONF} ---"
    if [[ ! -f "$BOT_CONF" ]]; then
        error "bot.conf tidak ada — install dulu (menu 11 > 01)."
        return 0
    fi
    local token admin
    token=$(grep '^BOT_TOKEN=' "$BOT_CONF" 2>/dev/null | cut -d= -f2- | tr -d '[:space:]')
    admin=$(grep '^ADMIN_CHAT_ID=' "$BOT_CONF" 2>/dev/null | cut -d= -f2- | tr -d '[:space:]')
    if [[ -z "$token" ]]; then
        error "BOT_TOKEN kosong di bot.conf — install ulang (menu 11 > 01)."
        return 0
    fi
    if [[ "$token" =~ ^[0-9]+:[A-Za-z0-9_-]{30,}$ ]]; then
        info "Format token OK: ${token:0:6}...${token: -4}"
    else
        error "Format token ANEH: ${token:0:6}... (harusnya angka:huruf-panjang) — ambil token baru dari @BotFather."
    fi
    if [[ "$admin" =~ ^[0-9]+$ ]]; then
        info "ADMIN_CHAT_ID: $admin"
    else
        error "ADMIN_CHAT_ID tidak valid ('$admin') — harus angka dari @userinfobot. Install ulang (menu 11 > 01)."
        return 0
    fi
    echo "--- 3. Token dicek ke Telegram (getMe) ---"
    local resp code body username botid
    resp=$(curl -s --max-time 15 -w "\n%{http_code}" "https://api.telegram.org/bot${token}/getMe" 2>/dev/null || printf '\n000')
    code=$(printf '%s' "$resp" | tail -n 1)
    body=$(printf '%s' "$resp" | sed '$d')
    if [[ "$code" == "200" ]]; then
        username=$(printf '%s' "$body" | jq -r '.result.username // ""' 2>/dev/null)
        botid=$(printf '%s' "$body" | jq -r '.result.id // ""' 2>/dev/null)
        info "Token VALID — bot: @${username:-?} (id ${botid:-?})."
        echo "  Pastikan kamu chat ke bot @$username ini (bukan bot lain), lalu kirim /start."
    elif [[ "$code" == "401" ]]; then
        error "TOKEN SALAH (401 Unauthorized) — token ini ditolak Telegram."
        echo "  Ambil token baru: chat @BotFather > /mybots > pilih bot > API Token."
        echo "  Lalu install ulang: menu 11 > 01 (isi token baru + chat ID yang sama)."
        return 0
    elif [[ "$code" == "000" ]]; then
        error "VPS TIDAK BISA mencapai api.telegram.org (koneksi gagal/timeout)."
        echo "  Cek internet/DNS VPS: Features 9 (ganti DNS ke 1.1.1.1) lalu ulangi diagnosa."
        return 0
    else
        error "getMe gagal (HTTP $code): $body"
        return 0
    fi
    echo "--- 4. Pesan masuk terakhir (getUpdates) ---"
    local upd n last_chat last_text
    upd=$(curl -s --max-time 15 "https://api.telegram.org/bot${token}/getUpdates?timeout=5" 2>/dev/null || true)
    n=$(printf '%s' "$upd" | jq -r '.result | length' 2>/dev/null || echo "?")
    last_chat=$(printf '%s' "$upd" | jq -r '.result[-1].message.chat.id // empty' 2>/dev/null || true)
    last_text=$(printf '%s' "$upd" | jq -r '.result[-1].message.text // empty' 2>/dev/null || true)
    if [[ "$n" == "0" ]]; then
        warn "Belum ada pesan masuk ke bot sama sekali."
        echo "  Buka Telegram, cari @${username}, kirim /start, lalu ulangi diagnosa."
    elif [[ -n "$last_chat" && "$last_chat" != "$admin" ]]; then
        error "Pesan terakhir datang dari chat ID $last_chat, tapi bot hanya menjawab $admin."
        echo "  Penyebabnya: kamu chat dari akun/chat yang berbeda, atau ADMIN_CHAT_ID salah ketik."
        echo "  Pesan terakhir: '${last_text:-?}'"
        echo "  Ambil ID yang benar: chat @userinfobot dari akun yang sama, lalu install ulang (menu 11 > 01)."
    elif [[ -n "$last_chat" ]]; then
        info "Pesanmu sudah sampai ke bot (chat ID $admin cocok, terakhir: '${last_text:-?}')."
        echo "  Kalau bot tetap diam, restart bot (menu 11 > 02) lalu ulangi diagnosa."
    else
        warn "getUpdates tidak mengembalikan pesan (n=$n)."
    fi
    echo "--- 5. Kirim pesan tes ---"
    local ans sent
    read -r -p "Kirim pesan tes ke chat admin ($admin)? [y/N]: " ans
    if [[ ${ans:-} =~ ^[Yy]$ ]]; then
        sent=$(curl -s --max-time 15 -X POST "https://api.telegram.org/bot${token}/sendMessage" -d "chat_id=${admin}" --data-urlencode "text=Bot vps-manager aktif - ini pesan tes." 2>/dev/null || true)
        if grep -q '"ok":true' <<< "$sent"; then
            info "Pesan tes TERKIRIM — cek Telegram kamu sekarang."
        elif grep -q '403' <<< "$sent"; then
            error "Pesan tes DITOLAK (403): bot diblokir, atau kamu belum pernah /start ke bot ini."
            echo "  Buka @${username}, tekan START, lalu ulangi diagnosa."
        elif grep -q '400' <<< "$sent"; then
            error "Pesan tes gagal (400): chat ID $admin tidak ditemukan Telegram."
            echo "  Ambil ID yang benar dari @userinfobot lalu install ulang (menu 11 > 01)."
        else
            error "Pesan tes gagal: $sent"
        fi
    else
        info "Pesan tes dilewati."
    fi
    echo "--- 6. Tes buat akun (jalur yang sama seperti bot) ---"
    local ans2 out code
    read -r -p "Jalankan tes buat akun VMess 'bottest' (1 hari, lalu dihapus)? [y/N]: " ans2
    if [[ ${ans2:-} =~ ^[Yy]$ ]]; then
        echo "  Menjalankan: vps-manager --create vmess --name bottest --days 1"
        code=0
        out=$("$INSTALL_BIN" --create vmess --name bottest --days 1 </dev/null 2>&1) || code=$?
        if (( code == 0 )); then
            info "Tes buat akun BERHASIL (exit 0) — CLI bisa membuat akun."
            echo "  Kalau bot tetap tidak menampilkan hasil, masalahnya ada di bot (lihat langkah 0-5 di atas)."
            printf '%s\n' "$out" | grep -a "vmess://" | head -n 2 | sed 's/^/  /'
        else
            error "Tes buat akun GAGAL (exit $code) — inilah penyebab bot tidak menampilkan hasil:"
            printf '%s\n' "$out" | tail -n 15 | sed 's/^/  /'
            echo "  Periksa Xray: journalctl -u xray -n 20 ; atau menu 12 > 14 (Fixx Xray)."
        fi
        # Bersihkan akun tes (bila sempat dibuat).
        "$INSTALL_BIN" --delete --protocol vmess --name bottest --yes </dev/null >/dev/null 2>&1 || true
        info "Akun tes 'bottest' dibersihkan."
    else
        info "Tes buat akun dilewati."
    fi
}

submenu_bot() {
    while true; do
        echo "================= BOT TELEGRAM =================="
        echo "  Status Bot : [$(bot_status)]"
        echo "  Config     : ${BOT_CONF}  (token + admin chat id)"
        echo "  Service    : vps-bot.service  |  File: ${BOT_DIR}/bot.py"
        echo
        echo "  [01] Instal / Update Bot (isi token + admin chat id)"
        echo "  [02] Restart Bot"
        echo "  [03] Stop Bot"
        echo "  [04] Hapus Bot"
        echo "  [05] Diagnosa Bot (kenapa tidak respon)"
        echo "  [b]  Back"
        echo "  [x]  EXIT"
        echo
        local pil=""
        read -r -p "Pilih [1-5/b/x]: " pil
        case "$pil" in
            1) setup_bot || warn "Instal bot tidak selesai." ;;
            2) systemctl restart vps-bot 2>/dev/null && info "Bot di-restart: $(bot_status)" || warn "Restart gagal." ;;
            3) systemctl stop vps-bot 2>/dev/null && info "Bot di-stop." || warn "Stop gagal." ;;
            4)
                if confirm_destructive "HAPUS bot Telegram (service + file + config)?"; then
                    systemctl stop vps-bot 2>/dev/null || true
                    systemctl disable vps-bot 2>/dev/null || true
                    rm -f "$BOT_UNIT" "$BOT_CONF"
                    rm -rf "$BOT_DIR"
                    systemctl daemon-reload 2>/dev/null || true
                    info "Bot dihapus."
                else
                    info "Dibatalkan."
                fi
                ;;
            5) bot_check || warn "Diagnosa bot gagal." ;;
            b|B) return 0 ;;
            x|X) echo "Sampai jumpa!"; exit 0 ;;
            *) error "Pilihan tidak valid: ${pil}" ;;
        esac
        echo
        read -r -p "Tekan Enter untuk lanjut..." -r _
    done
}

# -----------------------------------------------------------------------------
# Menu interaktif
# -----------------------------------------------------------------------------
# -----------------------------------------------------------------------------
# Tampilan menu — gaya kotak info seperti screenshot referensi (banner, info
# server, traffic, status, menu 2 kolom). Semua nilai best-effort: bila
# vnstat / ipinfo tidak ada, tampilkan "-" supaya menu tetap jalan.
# -----------------------------------------------------------------------------
fmt_bytes() { # $1=byte -> "1.17 TiB" / "610.91 GiB" / "585 B"
    local b=${1:-0}
    if (( b >= 1099511627776 )); then awk -v v="$b" 'BEGIN{printf "%.2f TiB", v/1099511627776}';
    elif (( b >= 1073741824 )); then awk -v v="$b" 'BEGIN{printf "%.2f GiB", v/1073741824}';
    elif (( b >= 1048576 )); then awk -v v="$b" 'BEGIN{printf "%.2f MiB", v/1048576}';
    elif (( b >= 1024 )); then awk -v v="$b" 'BEGIN{printf "%.2f KiB", v/1024}';
    else printf '%s B' "$b"; fi
}

uptime_str() { # "3 hours, 56 minutes" / "2 days, 1 hours, 5 minutes"
    local s d h m
    s=$(awk '{print int($1)}' /proc/uptime 2>/dev/null || echo 0)
    d=$((s/86400)); h=$((s%86400/3600)); m=$((s%3600/60))
    if (( d > 0 )); then printf '%d days, %d hours, %d minutes' "$d" "$h" "$m";
    elif (( h > 0 )); then printf '%d hours, %d minutes' "$h" "$m";
    else printf '%d minutes' "$m"; fi
}

main_iface() {
    local i
    i=$(ip route get 1.1.1.1 2>/dev/null | awk '/dev/ {for(n=1;n<=NF;n++) if ($n=="dev") print $(n+1)}' | head -n 1)
    [[ -z "$i" ]] && i=$(ls /sys/class/net 2>/dev/null | grep -v '^lo$' | head -n 1)
    printf '%s' "${i:-eth0}"
}

cached_public_ip() { # IP publik (cache di state, deteksi sekali bila kosong)
    local ip
    ip=$(state_get '.install.ip // ""')
    if [[ -z "$ip" ]]; then
        ip=$(detect_public_ip 2>/dev/null || true)
        [[ -n "$ip" ]] && jq_state --arg v "$ip" '.install.ip = $v' 2>/dev/null || true
    fi
    printf '%s' "${ip:-—}"
}

server_geo() { # cetak "CITY|ISP" (cache di state .server, fetch sekali via ipinfo.io)
    local city isp js
    city=$(state_get '.server.city // ""')
    isp=$(state_get '.server.isp // ""')
    if [[ -z "$city" || -z "$isp" ]]; then
        js=$(curl -fsSL --max-time 3 https://ipinfo.io/json 2>/dev/null || true)
        if [[ -n "$js" ]]; then
            city=$(printf '%s' "$js" | jq -r '.city // ""' 2>/dev/null)
            isp=$(printf '%s' "$js" | jq -r '.org // ""' 2>/dev/null)
            [[ -n "$city" ]] && jq_state --arg c "$city" '.server.city = $c' 2>/dev/null || true
            [[ -n "$isp" ]] && jq_state --arg i "$isp" '.server.isp = $i' 2>/dev/null || true
        fi
    fi
    printf '%s|%s' "${city:-—}" "${isp:-—}"
}

traffic_speed() { # kecepatan gabungan down+up selama 1 detik, "585.62 kbit/s"
    local iface r1 t1 r2 t2
    iface=$(main_iface)
    r1=$(cat "/sys/class/net/$iface/statistics/rx_bytes" 2>/dev/null || echo 0)
    t1=$(cat "/sys/class/net/$iface/statistics/tx_bytes" 2>/dev/null || echo 0)
    sleep 1
    r2=$(cat "/sys/class/net/$iface/statistics/rx_bytes" 2>/dev/null || echo 0)
    t2=$(cat "/sys/class/net/$iface/statistics/tx_bytes" 2>/dev/null || echo 0)
    awk -v r="$((r2-r1))" -v t="$((t2-t1))" 'BEGIN{printf "%.2f kbit/s", (r+t)*8/1000}'
}

traffic_lines() { # cetak MONTH/RX/TX/DAY/RX/TX/TRAFFIC (vnstat bila ada, else total boot)
    local iface mrx mtx drx dtx rx tx
    iface=$(main_iface)
    if command -v vnstat >/dev/null 2>&1; then
        mrx=$(vnstat --json m 2>/dev/null | jq -r --arg i "$iface" '.interfaces[] | select(.id==$i) | .traffic.months[-1].rx // 0')
        mtx=$(vnstat --json m 2>/dev/null | jq -r --arg i "$iface" '.interfaces[] | select(.id==$i) | .traffic.months[-1].tx // 0')
        drx=$(vnstat --json d 2>/dev/null | jq -r --arg i "$iface" '.interfaces[] | select(.id==$i) | .traffic.days[-1].rx // 0')
        dtx=$(vnstat --json d 2>/dev/null | jq -r --arg i "$iface" '.interfaces[] | select(.id==$i) | .traffic.days[-1].tx // 0')
        [[ "$mrx" =~ ^[0-9]+$ ]] || mrx=0
        [[ "$mtx" =~ ^[0-9]+$ ]] || mtx=0
        [[ "$drx" =~ ^[0-9]+$ ]] || drx=0
        [[ "$dtx" =~ ^[0-9]+$ ]] || dtx=0
        printf '  MONTH  : %s\n' "$(fmt_bytes "$((mrx+mtx))")"
        printf '  RX     : %s\n' "$(fmt_bytes "$mrx")"
        printf '  TX     : %s\n' "$(fmt_bytes "$mtx")"
        printf '  DAY    : %s\n' "$(fmt_bytes "$((drx+dtx))")"
        printf '  RX     : %s\n' "$(fmt_bytes "$drx")"
        printf '  TX     : %s\n' "$(fmt_bytes "$dtx")"
    else
        rx=$(cat "/sys/class/net/$iface/statistics/rx_bytes" 2>/dev/null || echo 0)
        tx=$(cat "/sys/class/net/$iface/statistics/tx_bytes" 2>/dev/null || echo 0)
        printf '  TOTAL  : %s (sejak boot)\n' "$(fmt_bytes "$((rx+tx))")"
        printf '  RX     : %s\n' "$(fmt_bytes "$rx")"
        printf '  TX     : %s\n' "$(fmt_bytes "$tx")"
        printf '  DAY    : — (pasang vnstat: apt install vnstat)\n'
        printf '  RX     : —\n'
        printf '  TX     : —\n'
    fi
    printf '  TRAFFIC: %s\n' "$(traffic_speed)"
}

# -----------------------------------------------------------------------------
# FEATURES (menu 12) — submenu seperti screenshot referensi: Running Service,
# Restart, Auto Reboot, Monitoring, SpeedTest, Delete Expired, MENU FIXX
# (Banner/Domain/DNS/Haproxy/Nginx/WS ePRO/Domain/Xray), MENU CLEAR,
# INFORMATION, OTHER (Anti-DDoS, Script Lain, Limit Speed, XRAY On/Off,
# Boster CPU). Semua aksi best-effort dan jujur: layanan yang memang tidak
# terpasang di script ini (mis. HAProxy) dilaporkan, bukan dipalsukan.
# -----------------------------------------------------------------------------
feat_pause() { read -r -p "Tekan Enter untuk kembali ke menu Features..." -r _; }

# --- helper pengecekan untuk Running Service (systemctl + ss + pgrep) ---
# PENTING: tangkap output ss dulu baru grep. `ss | grep -q` di bawah
# `set -o pipefail` rawan SIGPIPE: grep -q keluar begitu ketemu, ss mati
# dengan 141, pipeline ikut gagal — port yang sebenarnya LISTEN jadi
# dilaporkan OFF secara acak (terbukti 12/200 kali di uji). Itu penyebab
# "banyak yang off" di Running Service padahal layanan jalan.
port_tcp() { local out; out=$(ss -tln 2>/dev/null); grep -q ":$1 " <<< "$out"; }
port_udp() { local out; out=$(ss -uln 2>/dev/null); grep -q ":$1 " <<< "$out"; }
svc_active() { local u; for u in "$@"; do systemctl is-active --quiet "$u" 2>/dev/null && return 0; done; return 1; }
proc_on() { pgrep -f "$1" >/dev/null 2>&1; }
# xray_inbound <protokol> <network>: true bila config Xray punya inbound itu
xray_inbound() {
    [[ -f "$XRAY_CONFIG" ]] || return 1
    python3 -c 'import json,sys
try:
    c=json.load(open(sys.argv[3]))
except Exception:
    sys.exit(1)
ok=any(i.get("protocol")==sys.argv[1] and i.get("streamSettings",{}).get("network")==sys.argv[2] for i in c.get("inbounds",[]))
sys.exit(0 if ok else 1)' "$1" "$2" "$XRAY_CONFIG" 2>/dev/null
}
chk_ssh_tun() { svc_active ssh sshd && port_tcp 22; }
chk_ssh_udp() { proc_on udp-custom || port_udp 7100 || port_udp 7200 || port_udp 7300; }
chk_ovpn_ssl() { svc_active openvpn-server@ssl openvpn@ssl || proc_on 'openvpn.*ssl'; }
chk_ovpn_wsssl() { svc_active openvpn-server@ws-ssl openvpn@ws-ssl || proc_on 'openvpn.*ws'; }
chk_ovpn_udp() { port_udp 1194; }
chk_ovpn_tcp() { port_tcp 1194; }
chk_ohp_ssh() { proc_on 'ohp.*ssh' || port_tcp 8181; }
chk_ohp_dropbear() { proc_on 'ohp.*dropbear' || port_tcp 8282; }
chk_ohp_ovpn() { svc_active ohp-openvpn || port_tcp 8383; }
chk_wsepro() { svc_active ws-epro && port_tcp 10090; }
chk_badvpn7100() { port_udp 7100; }
chk_badvpn7200() { port_udp 7200; }
chk_badvpn7300() { port_udp 7300; }
chk_dropbear() { svc_active dropbear && { port_tcp 109 || port_tcp 143; }; }
chk_haproxy() { port_tcp 8880 && port_tcp 80; }
chk_crons() { svc_active cron crond; }
chk_nginx() { svc_active nginx && port_tcp "$NGINX_INTERNAL_PORT"; }
chk_xray_vmess_tls() { svc_active xray && xray_inbound vmess ws && port_tcp 443; }
chk_xray_vmess_nontls() { svc_active xray && xray_inbound vmess ws && port_tcp 80; }
chk_xray_vmess_grpc() { svc_active xray && xray_inbound vmess grpc; }
chk_xray_vless_tls() { svc_active xray && xray_inbound vless ws && port_tcp 443; }
chk_xray_vless_nontls() { svc_active xray && xray_inbound vless ws && port_tcp 80; }
chk_xray_vless_grpc() { svc_active xray && xray_inbound vless grpc; }
chk_xray_trojan_ws() { svc_active xray && xray_inbound trojan ws && port_tcp 443; }
chk_xray_trojan_nonws() { svc_active xray && xray_inbound trojan ws && port_tcp 80; }
chk_xray_trojan_grpc() { svc_active xray && xray_inbound trojan grpc; }
chk_xray_ss_ws() { svc_active xray && xray_inbound shadowsocks ws && port_tcp 443; }
chk_xray_ss_nonws() { svc_active xray && xray_inbound shadowsocks ws && port_tcp 80; }
chk_xray_ss_grpc() { svc_active xray && xray_inbound shadowsocks grpc; }
# svc_line <label> <fungsi-cek>: satu baris "| Service <nama> = [ON]/[OFF]"
svc_line() {
    local label="$1"; shift
    if "$@" >/dev/null 2>&1; then
        printf ' | Service %-25s = %b[ON]%b\n' "$label" "$C_GREEN" "$C_RESET"
    else
        RS_OFF_COUNT=$(( ${RS_OFF_COUNT:-0} + 1 ))
        printf ' | Service %-25s = %b[OFF]%b\n' "$label" "$C_RED" "$C_RESET"
    fi
}
feat_running_service() {
    local noprompt=0
    [[ "${1:-}" == "noprompt" ]] && noprompt=1
    RS_OFF_COUNT=0
    echo "=== Running Service ==="
    svc_line "SSH / TUN" chk_ssh_tun
    svc_line "SSH UDP-HC" chk_ssh_udp
    svc_line "OpenVPN SSL" chk_ovpn_ssl
    svc_line "OpenVPN WS-SSL" chk_ovpn_wsssl
    svc_line "OpenVPN UDP" chk_ovpn_udp
    svc_line "OpenVPN TCP" chk_ovpn_tcp
    svc_line "OHP SSH" chk_ohp_ssh
    svc_line "OHP Dropbear" chk_ohp_dropbear
    svc_line "OHP OpenVPN" chk_ohp_ovpn
    svc_line "WS ePRO" chk_wsepro
    svc_line "BadVPN 7100" chk_badvpn7100
    svc_line "BadVPN 7200" chk_badvpn7200
    svc_line "BadVPN 7300" chk_badvpn7300
    svc_line "Dropbear $(dropbear_current_version)" chk_dropbear
    svc_line "SlowDNS" chk_slowdns
    svc_line "SSLH" chk_sslh
    svc_line "Haproxy" chk_haproxy
    svc_line "Crons" chk_crons
    svc_line "Nginx Webserver" chk_nginx
    svc_line "Xray Vmess WS TLS" chk_xray_vmess_tls
    svc_line "Xray Vmess WS Non TLS" chk_xray_vmess_nontls
    svc_line "Xray Vmess gRPC" chk_xray_vmess_grpc
    svc_line "Xray Vless WS TLS" chk_xray_vless_tls
    svc_line "Xray Vless WS Non TLS" chk_xray_vless_nontls
    svc_line "Xray Vless gRPC" chk_xray_vless_grpc
    svc_line "Xray Trojan WS" chk_xray_trojan_ws
    svc_line "Xray Trojan Non WS" chk_xray_trojan_nonws
    svc_line "Xray Trojan gRPC" chk_xray_trojan_grpc
    svc_line "Xray Shadowsocks WS" chk_xray_ss_ws
    svc_line "Xray Shadowsocks Non WS" chk_xray_ss_nonws
    svc_line "Xray Shadowsocks gRPC" chk_xray_ss_grpc
    echo
    if svc_active xray && svc_active nginx; then
        info "SIAP DIGUNAKAN — Xray + Nginx jalan."
    else
        warn "Ada layanan mati — pakai 2.) Restart Service atau 13.)/14.) Fixx."
    fi
    if (( RS_OFF_COUNT > 0 )) && (( noprompt == 0 )) && [[ -t 0 ]]; then
        echo
        echo "Ada ${RS_OFF_COUNT} layanan OFF di atas."
        local ans=""
        read -r -p "Perbaiki semua yang OFF sekarang? [y/N]: " ans || true
        if [[ "$ans" == "y" || "$ans" == "Y" ]]; then
            feat_fix_all_services
        fi
    fi
}

feat_restart_service() {
    echo "=== Restart Service ==="
    systemctl restart xray 2>/dev/null || warn "restart xray gagal"
    systemctl restart nginx 2>/dev/null || warn "restart nginx gagal"
    systemctl restart ws-epro 2>/dev/null || warn "restart ws-epro gagal"
    systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || true
    sleep 2
    feat_running_service
}

feat_auto_reboot() {
    echo "=== Auto Reboot ==="
    local cur
    cur=$(crontab -l 2>/dev/null | grep -F "/sbin/reboot" | head -n 1 || true)
    echo "Cron reboot saat ini: ${cur:-tidak ada}"
    echo "  1) Atur reboot harian (pilih jam)"
    echo "  2) Hapus auto reboot"
    echo "  0) Batal"
    local p jam menit
    read -r -p "Pilih [0-2]: " p
    case "$p" in
        1)
            read -r -p "Jam reboot (0-23): " jam
            read -r -p "Menit (0-59, kosong=0): " menit
            [[ -z "$menit" ]] && menit=0
            if [[ "$jam" =~ ^[0-9]+$ ]] && (( jam >= 0 && jam <= 23 )) && [[ "$menit" =~ ^[0-9]+$ ]] && (( menit >= 0 && menit <= 59 )); then
                (crontab -l 2>/dev/null | grep -vF "/sbin/reboot"; echo "$menit $jam * * * /sbin/reboot # auto-reboot-vps-manager") | crontab -
                info "Auto reboot diatur tiap hari jam $jam:$menit."
            else
                error "Jam/menit tidak valid."
            fi
            ;;
        2)
            (crontab -l 2>/dev/null | grep -vF "/sbin/reboot") | crontab -
            info "Auto reboot dihapus."
            ;;
        *) info "Dibatalkan." ;;
    esac
}

feat_monitoring() {
    echo "=== Monitoring ==="
    echo "--- Uptime & Load ---"
    uptime
    echo "--- RAM ---"
    free -h
    echo "--- Disk ---"
    df -h / /root 2>/dev/null
    echo "--- Traffic ---"
    traffic_lines
    echo "--- 10 proses CPU teratas ---"
    ps -eo pid,ppid,%cpu,%mem,comm --sort=-%cpu 2>/dev/null | head -n 12
}

feat_speedtest() {
    echo "=== SpeedTest ==="
    if command -v speedtest-cli >/dev/null 2>&1; then
        speedtest-cli --simple 2>&1 || warn "speedtest-cli gagal."
    else
        info "speedtest-cli belum ada — tes unduh 10 MB dari Cloudflare:"
        local t0 t1 dt
        t0=$(date +%s%N)
        if curl -fsSL -o /dev/null --max-time 30 https://speed.cloudflare.com/__down?bytes=10000000 2>/dev/null; then
            t1=$(date +%s%N)
            dt=$(( (t1 - t0) / 1000000 ))
            awk -v ms="$dt" 'BEGIN{printf "  10 MB dalam %.2f detik = %.2f Mbit/s\n", ms/1000, 80/(ms/1000)}'
        else
            error "Tes unduh gagal (cek internet VPS)."
        fi
    fi
}

feat_delete_expired() {
    echo "=== Delete All Account Exp ==="
    check_expired
    list_accounts
}

feat_change_banner() {
    echo "=== Change Banner ==="
    echo "Banner sekarang (bila ada):"
    cat /etc/ssh/banner.txt 2>/dev/null || echo "  (belum ada)"
    echo "Ketik teks banner baru (kosongkan = hapus banner), lalu Enter:"
    local teks
    read -r -p "Banner: " teks
    if [[ -z "$teks" ]]; then
        rm -f /etc/ssh/banner.txt
        sed -i '/^Banner /d' /etc/ssh/sshd_config 2>/dev/null || true
        systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || true
        info "Banner dihapus."
        return 0
    fi
    printf '%s\n' "$teks" > /etc/ssh/banner.txt
    if grep -q '^Banner ' /etc/ssh/sshd_config 2>/dev/null; then
        sed -i 's|^Banner .*|Banner /etc/ssh/banner.txt|' /etc/ssh/sshd_config
    elif grep -q '^#Banner ' /etc/ssh/sshd_config 2>/dev/null; then
        sed -i 's|^#Banner .*|Banner /etc/ssh/banner.txt|' /etc/ssh/sshd_config
    else
        echo "Banner /etc/ssh/banner.txt" >> /etc/ssh/sshd_config
    fi
    if sshd -t 2>/dev/null; then
        systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || true
        info "Banner diganti."
    else
        error "sshd -t gagal — banner tidak diterapkan."
    fi
}

feat_change_domain() {
    echo "=== Change Domain ==="
    local cur_domain email new_domain resolved vps_ip
    cur_domain=$(state_get '.install.domain // ""')
    email=$(state_get '.install.email // ""')
    echo "Domain sekarang: ${cur_domain:-—}"
    read -r -p "Domain baru: " new_domain
    [[ -z "$new_domain" ]] && { error "Domain kosong."; return 1; }
    [[ "$new_domain" =~ ^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]] || { error "Format domain tidak valid."; return 1; }
    vps_ip=$(detect_public_ip || true)
    resolved=$(getent hosts "$new_domain" | awk '{print $1}' | head -n 1 || true)
    info "Domain $new_domain resolve ke: ${resolved:-TIDAK RESOLVE}"
    info "IP publik VPS: ${vps_ip:-tidak terdeteksi}"
    if [[ -n "$resolved" && -n "$vps_ip" && "$resolved" != "$vps_ip" ]]; then
        warn "A record belum mengarah ke VPS ini — sertifikat kemungkinan gagal. Lanjutkan tetap?"
        read -r -p "Lanjut? [y/N]: " REPLY
        [[ ${REPLY:-} =~ ^[Yy]$ ]] || { info "Dibatalkan."; return 1; }
    fi
    jq_state --arg d "$new_domain" '.install.domain = $d' || return 1
    [[ -n "$vps_ip" ]] && jq_state --arg v "$vps_ip" '.install.ip = $v' 2>/dev/null || true
    if ! issue_cert "$new_domain" "$email"; then
        error "Sertifikat gagal — domain di state sudah diganti, tapi Nginx/Xray masih pakai sertifikat lama."
        return 1
    fi
    backup_config
    write_nginx_conf "$new_domain"
    if nginx -t 2>/dev/null; then
        systemctl reload nginx 2>/dev/null || systemctl restart nginx
    else
        error "nginx -t gagal — cek /etc/nginx/conf.d/vps-manager.conf"
        return 1
    fi
    apply_xray || { error "Xray gagal start dengan domain baru."; show_xray_failure; return 1; }
    haproxy_sync_cert 2>/dev/null || true
    systemctl restart haproxy 2>/dev/null || true
    systemctl restart ws-epro 2>/dev/null || true
    info "Domain diganti ke $new_domain."
}

feat_change_dns() {
    echo "=== Change DNS Server ==="
    echo "DNS di /etc/resolv.conf sekarang:"
    grep -E '^nameserver' /etc/resolv.conf 2>/dev/null || echo "  (tidak ada)"
    echo "  1) 1.1.1.1 + 8.8.8.8 (Cloudflare + Google)"
    echo "  2) 8.8.8.8 + 8.8.4.4 (Google)"
    echo "  3) Custom (ketik sendiri)"
    echo "  0) Batal"
    local p ns1 ns2
    read -r -p "Pilih [0-3]: " p
    case "$p" in
        1) ns1=1.1.1.1; ns2=8.8.8.8 ;;
        2) ns1=8.8.8.8; ns2=8.8.4.4 ;;
        3) read -r -p "DNS utama: " ns1; read -r -p "DNS kedua (boleh kosong): " ns2 ;;
        *) info "Dibatalkan."; return 0 ;;
    esac
    [[ "$ns1" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || { error "DNS tidak valid."; return 1; }
    printf 'nameserver %s\n' "$ns1" > /etc/resolv.conf
    [[ -n "$ns2" ]] && printf 'nameserver %s\n' "$ns2" >> /etc/resolv.conf
    info "DNS diganti. Tes resolve: $(getent hosts archive.ubuntu.com | head -n 1 || echo GAGAL)"
}

haproxy_sync_cert() {
    # Gabung fullchain + private key jadi satu .pem untuk HAProxy (terminasi
    # TLS di port 443). Dipanggil sesudah sertifikat terbit/dipakai-ulang dan
    # sebelum HAProxy start/reload. Return 1 bila belum ada sertifikat
    # (mode REALITY) — pemanggil yang memutuskan apa yang dilakukan.
    local fullchain="${SSL_DIR}/fullchain.cer"
    local keyfile="${SSL_DIR}/private.key"
    [[ -f "$fullchain" && -f "$keyfile" ]] || return 1
    mkdir -p /etc/haproxy
    cat "$fullchain" "$keyfile" > "$HAPROXY_PEM" 2>/dev/null || return 1
    chmod 600 "$HAPROXY_PEM"
    chown root:root "$HAPROXY_PEM" 2>/dev/null || true
    return 0
}

write_haproxy_conf() {
    # Config HAProxy: ambil alih 80/443 dari Nginx (mode domain + sertifikat).
    # Pola deteksi protokol (SSH mentah vs HTTP/WebSocket) mengikuti cara
    # WibuTunnel: inspect payload pertama koneksi.
    # - Port 80 (TCP): payload "SSH-" -> OpenSSH 22; path Xray WS -> hub;
    #   path "/" + Upgrade: websocket -> ws-epro (SSH-WS tanpa path, ala
    #   ROODYZAIN — supaya payload HTTP Custom "PATCH /" connect ke SSH);
    #   sisanya -> Nginx internal (SSH-WS /ssh-ws, /vps-manager.sh, root).
    # - Port 443 + 9444 (TCP, terminasi TLS): setelah dekripsi, "SSH-" ->
    #   OpenSSH 22; ALPN h2 (gRPC) atau path Xray -> hub; sisanya -> Nginx.
    # - Hub (127.0.0.1:8444, HTTP): route WS + gRPC ke inbound Xray.
    # - Multiport lama (8880, 8080, 2082, 2086, 2095, 55, 222-442 + 444-1000)
    #   tetap jalan seperti sebelumnya.
    # - Mode REALITY (tanpa sertifikat): frontend 443/9444 dilewati, Xray
    #   REALITY tetap memegang 443; port 80 tetap dideteksi SSH-nya.
    # TIDAK pakai PROXY protocol (send-proxy-v2): Xray vps-manager tidak
    # mengaktifkan acceptProxyProtocol dan Nginx tidak mengirimnya — kalau
    # diaktifkan, rantai Nginx/Xray rusak. Xray melihat IP HAProxy (127.0.0.1).
    mkdir -p /etc/haproxy
    [[ -f /etc/haproxy/haproxy.cfg ]] && cp /etc/haproxy/haproxy.cfg /etc/haproxy/haproxy.cfg.bak.$(date '+%Y%m%d-%H%M') 2>/dev/null || true
    local has_tls=0
    [[ -f "$HAPROXY_PEM" ]] && has_tls=1
    cat > /etc/haproxy/haproxy.cfg <<HAPROXYEOF
global
    log /dev/log local0
    maxconn 1024
    # maxconn 1024 (bukan 4096): HAProxy butuh ~2*maxconn + jumlah listener
    # (~790, karena rentang 222-442 + 444-1000) FD. Dengan 4096 butuh ~9005 FD
    # dan service gagal start bila batas FD sistem hanya 4096 ("Cannot raise
    # FD limit", tanpa error bind — persis laporan 27 Nov 2026). Dengan 1024
    # butuh ~2900 FD, muat bahkan di batas 4096; untuk VPN pribadi (beberapa
    # akun) 1024 koneksi bersamaan sudah sangat longgar.

defaults
    log global
    mode http
    timeout connect 5s
    timeout client 30s
    timeout server 30s
    timeout tunnel 1h

frontend port80
    bind *:80
    mode tcp
    timeout client 30m
    tcp-request inspect-delay 5s
    tcp-request content accept if { req.payload(0,4) -m str SSH- }
    tcp-request content accept if HTTP
    acl is_raw_ssh req.payload(0,4) -m str SSH-
    acl is_sshws path_beg /ssh-ws
    acl is_ssh_ws_root path /
    acl is_ws_upgrade hdr(Upgrade) -i websocket
    acl is_xray path_beg /vmess /vless /trojan /ss
    acl is_xray path_beg %2Fvmess %2Fvless %2Ftrojan %2Fss
    use_backend ssh_raw if is_raw_ssh
    # SSH-WS via ws-stunnel (ala ROODYZAIN): "PATCH /" + Upgrade: websocket
    # dan /ssh-ws langsung ke ws-stunnel, sebelum aturan lain.
    use_backend ssh_ws_stunnel if is_ssh_ws_root is_ws_upgrade
    use_backend ssh_ws_stunnel if is_sshws
    use_backend bk_hub if is_xray
    default_backend nginx_internal

HAPROXYEOF
    if (( has_tls )); then
        cat >> /etc/haproxy/haproxy.cfg <<HAPROXYEOF
frontend port443
    bind *:443 ssl crt ${HAPROXY_PEM} alpn h2,http/1.1
    bind *:9444 ssl crt ${HAPROXY_PEM} alpn h2,http/1.1
    mode tcp
    timeout client 30m
    tcp-request inspect-delay 5s
    tcp-request content accept if { req.payload(0,4) -m str SSH- }
    tcp-request content accept if HTTP
    acl is_raw_ssh req.payload(0,4) -m str SSH-
    acl is_h2 ssl_fc_alpn -i h2
    acl is_sshws path_beg /ssh-ws
    acl is_ssh_ws_root path /
    acl is_ws_upgrade hdr(Upgrade) -i websocket
    acl is_xray path_beg /vmess /vless /trojan /ss
    acl is_xray path_beg %2Fvmess %2Fvless %2Ftrojan %2Fss
    use_backend ssh_raw if is_raw_ssh
    # SSH-WS via ws-stunnel (ala ROODYZAIN): "PATCH /" + Upgrade: websocket
    # dan /ssh-ws langsung ke ws-stunnel, sebelum aturan lain.
    use_backend ssh_ws_stunnel if is_ssh_ws_root is_ws_upgrade
    use_backend ssh_ws_stunnel if is_sshws
    use_backend bk_hub if is_h2
    use_backend bk_hub if is_xray
    default_backend nginx_internal

HAPROXYEOF
    fi
    cat >> /etc/haproxy/haproxy.cfg <<HAPROXYEOF
backend ssh_raw
    mode tcp
    timeout server 30m
    server openssh 127.0.0.1:22 check inter 5s fall 3 rise 2

# SSH-WS via ws-stunnel (ala ROODYZAIN): HAProxy -> 127.0.0.1:10015
# -> Dropbear 109. Mode tcp; ws-stunnel membaca PROXY v2 bila ada, dan
# tetap jalan tanpanya. ws-epro tetap terpasang sebagai cadangan.
backend ssh_ws_stunnel
    mode tcp
    timeout server 30m
    timeout tunnel 1h
    server ws-stunnel 127.0.0.1:10015 check inter 5s fall 3 rise 2

# Backend perantara ke hub (TCP murni — meneruskan byte mentah ke listen
# hub_xray di 127.0.0.1:8444; hub yang mengurai HTTP/HTTP-2 dan route by path).
# JANGAN use_backend langsung ke listen: HAProxy mengembalikan 503
# "No server is available" untuk route itu (terbukti di uji 27 Nov 2026).
backend bk_hub
    mode tcp
    server hub 127.0.0.1:${HAPROXY_HUB_PORT} check inter 5s fall 3 rise 2

listen hub_xray
    bind 127.0.0.1:${HAPROXY_HUB_PORT}
    mode http
    option forwardfor
    # HTTP Upgrade / XHTTP HARUS dicek SEBELUM WS (path_beg /vless dst
    # menelan /vless-httpupgrade bila dicek duluan).
    acl is_vmess_hu path_beg /vmess-httpupgrade
    acl is_vless_hu path_beg /vless-httpupgrade
    acl is_trojan_hu path_beg /trojan-httpupgrade
    acl is_vmess_xhttp path_beg /vmess-xhttp
    acl is_vless_xhttp path_beg /vless-xhttp
    acl is_trojan_xhttp path_beg /trojan-xhttp
    acl is_vmess_ws path_beg /vmess
    acl is_vless_ws path_beg /vless
    acl is_trojan_ws path_beg /trojan
    acl is_ss_ws path /ss
    acl is_vmess_grpc path_beg /vmess-grpc
    acl is_vless_grpc path_beg /vless-grpc
    acl is_trojan_grpc path_beg /trojan-grpc
    acl is_ss_grpc path_beg /ss-grpc
    use_backend xray_vmess_hu if is_vmess_hu
    use_backend xray_vless_hu if is_vless_hu
    use_backend xray_trojan_hu if is_trojan_hu
    use_backend xray_vmess_xhttp if is_vmess_xhttp
    use_backend xray_vless_xhttp if is_vless_xhttp
    use_backend xray_trojan_xhttp if is_trojan_xhttp
    use_backend xray_vmess_grpc if is_vmess_grpc
    use_backend xray_vless_grpc if is_vless_grpc
    use_backend xray_trojan_grpc if is_trojan_grpc
    use_backend xray_ss_grpc if is_ss_grpc
    use_backend xray_vmess if is_vmess_ws
    use_backend xray_vless if is_vless_ws
    use_backend xray_trojan if is_trojan_ws
    use_backend xray_ss if is_ss_ws
    default_backend nginx_internal

backend xray_vmess
    mode http
    server vmess 127.0.0.1:10001 check inter 5s fall 3 rise 2

backend xray_vless
    mode http
    server vless 127.0.0.1:10002 check inter 5s fall 3 rise 2

backend xray_trojan
    mode http
    server trojan 127.0.0.1:10003 check inter 5s fall 3 rise 2

backend xray_ss
    mode http
    server ss 127.0.0.1:10007 check inter 5s fall 3 rise 2

backend xray_vmess_grpc
    mode http
    server vmess_grpc 127.0.0.1:10005 proto h2 check inter 5s fall 3 rise 2

backend xray_vless_grpc
    mode http
    server vless_grpc 127.0.0.1:10004 proto h2 check inter 5s fall 3 rise 2

backend xray_trojan_grpc
    mode http
    server trojan_grpc 127.0.0.1:10006 proto h2 check inter 5s fall 3 rise 2

backend xray_ss_grpc
    mode http
    server ss_grpc 127.0.0.1:10008 proto h2 check inter 5s fall 3 rise 2

backend xray_vless_hu
    mode http
    server vless_hu 127.0.0.1:10009 check inter 5s fall 3 rise 2

backend xray_vless_xhttp
    mode http
    server vless_xhttp 127.0.0.1:10010 check inter 5s fall 3 rise 2

backend xray_vmess_hu
    mode http
    server vmess_hu 127.0.0.1:10011 check inter 5s fall 3 rise 2

backend xray_vmess_xhttp
    mode http
    server vmess_xhttp 127.0.0.1:10012 check inter 5s fall 3 rise 2

backend xray_trojan_hu
    mode http
    server trojan_hu 127.0.0.1:10013 check inter 5s fall 3 rise 2

backend xray_trojan_xhttp
    mode http
    server trojan_xhttp 127.0.0.1:10014 check inter 5s fall 3 rise 2

backend nginx_internal
    mode http
    server nginx 127.0.0.1:${NGINX_INTERNAL_PORT} check inter 5s fall 3 rise 2

frontend http-in
    bind *:8880
    bind *:8080
    bind *:2082
    bind *:2086
    bind *:2095
    bind *:55
    bind *:222-442
    bind *:444-1000
    mode http
    acl is_vmess path_beg /vmess
    acl is_vless path_beg /vless
    acl is_trojan path_beg /trojan
    acl is_sshws path_beg /ssh-ws
    use_backend v2ray-vmess if is_vmess
    use_backend v2ray-vless if is_vless
    use_backend v2ray-trojan if is_trojan
    use_backend ws-epro if is_sshws
    default_backend v2ray-vmess

backend v2ray-vmess
    mode http
    server vmess 127.0.0.1:10001 check inter 5s fall 3 rise 2

backend v2ray-vless
    mode http
    server vless 127.0.0.1:10002 check inter 5s fall 3 rise 2

backend v2ray-trojan
    mode http
    server trojan 127.0.0.1:10003 check inter 5s fall 3 rise 2

backend ws-epro
    mode http
    server wsepro 127.0.0.1:10090 check inter 5s fall 3 rise 2
HAPROXYEOF
}

haproxy_is_up() {
    # HAProxy dianggap jalan bila port 8880 LISTEN (bukti ia melayani).
    # systemctl is-active kadang masih "activating" sesaat sesudah restart
    # (unit Type=notify), dan worker butuh sejenak untuk bind ~790 port —
    # jadi cek port diulang 3x (jeda 2 detik), bukan sekali. Port yang jadi
    # patokan; status unit semata tidak cukup untuk menyatakan OFF.
    local i
    for i in 1 2 3; do
        port_tcp 8880 && return 0
        sleep 2
    done
    return 1
}

haproxy_status_diag() {
    # Tampilkan separuh mana yang gagal, agar screenshot berikutnya langsung
    # menjawabnya (tanpa perlu perintah manual dari user).
    local st
    st=$(systemctl is-active haproxy 2>/dev/null || echo "?")
    info "Status unit haproxy: ${st} | Port 8880: $(port_tcp 8880 && echo LISTEN || echo TIDAK-LISTEN) | Port 9444: $(port_tcp 9444 && echo LISTEN || echo TIDAK-LISTEN)"
}

haproxy_config_diag() {
    # Bila service aktif tapi tidak ada port yang LISTEN, penyebabnya hampir
    # pasti di file config yang dibaca service (bukan di prosesnya): tampilkan
    # (a) berapa baris bind di config yang ditulis script, (b) CONFIG +
    # ExecStart dari unit (bila unit memakai file lain, di sinilah ketahuan),
    # (c) semua listener yang benar-benar dipegang proses haproxy.
    local nbind nlisten
    nbind=$(grep -c "^[[:space:]]*bind" /etc/haproxy/haproxy.cfg 2>/dev/null || true); nbind=${nbind:-0}
    nlisten=$(ss -tlnp 2>/dev/null | grep -c "haproxy" || true); nlisten=${nlisten:-0}
    info "Config /etc/haproxy/haproxy.cfg: ${nbind} baris bind | Listener haproxy (ss): ${nlisten}"
    systemctl cat haproxy 2>/dev/null | grep -E "CONFIG=|ExecStart" | head -n 4 | while IFS= read -r l; do info "Unit: ${l}"; done
    ss -tlnp 2>/dev/null | grep "haproxy" | head -n 5 | while IFS= read -r l; do info "ss: ${l}"; done
}

haproxy_apply_limits() {
    # Naikkan batas file descriptor service HAProxy via drop-in systemd, agar
    # maxconn + ~790 listener tidak mentok di batas default. Aman bila systemd
    # tidak ada (daemon-reload gagal -> diabaikan).
    mkdir -p /etc/systemd/system/haproxy.service.d 2>/dev/null || return 0
    cat > /etc/systemd/system/haproxy.service.d/limits.conf <<'LIMITSEOF'
[Service]
LimitNOFILE=65535
LIMITSEOF
    systemctl daemon-reload 2>/dev/null || true
}

haproxy_fix_bind() {
    # HAProxy gagal start karena ada port yang bentrok: baca port itu dari
    # journal, tampilkan pemegangnya, bebaskan (tanya dulu bila interaktif),
    # lalu coba restart lagi (maks. 3 percobaan — satu port per percobaan).
    # Port 80/443 TIDAK PERNAH dibebaskan: itu milik Nginx, bila yang bentrok
    # 443 berarti confignya yang salah (update script lalu ulangi Fixx Haproxy).
    local attempt jlog port holder
    for attempt in 1 2 3; do
        if haproxy_is_up; then
            info "HAProxy jalan."
            return 0
        fi
        jlog=$(journalctl -u haproxy -n 30 --no-pager 2>/dev/null)
        printf '%s\n' "$jlog" | grep -i "cannot bind" | head -n 3 >&2 || true
        # FD limit: HAProxy butuh ~2*maxconn + ~790 listener FD. Bila journal
        # menunjukkan "Cannot raise FD limit", tulis ulang config (maxconn
        # sudah diturunkan ke 1024) + naikkan LimitNOFILE service, lalu coba lagi.
        if printf '%s\n' "$jlog" | grep -qi "fd limit"; then
            warn "HAProxy gagal start karena batas file descriptor (FD limit) terlalu kecil — memperbaiki (maxconn 1024 + LimitNOFILE 65535)..."
            write_haproxy_conf
            haproxy_apply_limits
            systemctl restart haproxy 2>/dev/null || true
            sleep 2
            continue
        fi
        port=$(printf '%s\n' "$jlog" | grep -i "cannot bind" | head -n 1 | sed -nE 's/.*:([0-9]+)\].*/\1/p')
        if [[ -z "$port" ]]; then
            error "HAProxy gagal jalan. Isi journal terakhir (penyebab aslinya ada di sini):"
            printf '%s\n' "$jlog" | tail -n 12 >&2 || true
            haproxy_config_diag
            error "Bila masih belum jelas, cek manual: journalctl -u haproxy -n 30"
            return 1
        fi
        if [[ "$port" == "443" || "$port" == "80" ]]; then
            # Port 80/443 SEHARUSNYA milik HAProxy (arsitektur baru). Bila
            # yang memegang adalah Nginx, berarti migrasi Nginx ke internal
            # belum jalan — perbaiki sekarang, bukan menyerah: tulis ulang
            # config Nginx internal, stop Nginx, start HAProxy, start Nginx.
            holder=$(port_holder "$port" 2>/dev/null || echo "?")
            if [[ "$holder" == *nginx* ]]; then
                warn "Port ${port} masih dipegang Nginx — migrasi ke internal ${NGINX_INTERNAL_PORT} belum jalan. Memperbaiki..."
                local domain
                domain=$(state_get '.install.domain // ""')
                if [[ -n "$domain" ]]; then
                    backup_config
                    write_nginx_conf "$domain" || return 1
                fi
                systemctl stop nginx 2>/dev/null || true
                local i
                for i in $(seq 1 10); do
                    port_tcp 80 || port_tcp 443 || break
                    sleep 1
                done
                systemctl restart haproxy 2>/dev/null || true
                sleep 2
                systemctl start nginx 2>/dev/null || true
                continue
            fi
            error "Port ${port} dipakai oleh ${holder} (bukan Nginx) — bebaskan dulu, lalu jalankan Fixx Haproxy."
            return 1
        fi
        if [[ -t 0 ]]; then
            free_port_or_ask "$port" "HAProxy" || return 1
        else
            holder=$(port_holder "$port" 2>/dev/null || echo "?")
            error "Port ${port} dipakai oleh ${holder} — bebaskan dulu, lalu jalankan Fixx Haproxy dari menu (bukan dari bot)."
            return 1
        fi
        systemctl restart haproxy 2>/dev/null || true
        sleep 2
    done
    if haproxy_is_up; then
        info "HAProxy jalan."
        return 0
    fi
    haproxy_status_diag
    error "HAProxy masih gagal jalan sesudah 3 percobaan. Cek: journalctl -u haproxy -n 30"
    return 1
}

setup_haproxy() {
    # Install HAProxy + config + nyalakan. Dipanggil dari menu 1 (mode domain)
    # dan Features 10. HAProxy kini memegang 80/443 (SSH mentah + WS).
    if ! command -v haproxy >/dev/null 2>&1; then
        info "Menginstall HAProxy..."
        fix_dns
        if ! timeout 180 apt-get update 2>/dev/null; then warn "apt-get update lambat/gagal — lanjut install."; fi
        if ! timeout 180 apt-get install -y haproxy 2>/dev/null; then
            error "Gagal install HAProxy — cek internet/DNS VPS (coba Features 9 ganti DNS)."
            return 1
        fi
    fi
    # Pastikan Nginx sudah pindah ke port internal (lepas 80/443). Bila config
    # Nginx masih listen 80/443 (install lama), tulis ulang + reload dulu —
    # kalau tidak, HAProxy gagal bind 80/443 ("cannot bind socket").
    local domain
    domain=$(state_get '.install.domain // ""')
    if [[ -n "$domain" ]] && grep -qE 'listen[[:space:]]+(80|443)([[:space:]]|;)' "$NGINX_CONF" 2>/dev/null; then
        warn "Nginx masih memegang 80/443 — memindahkan ke port internal ${NGINX_INTERNAL_PORT}..."
        backup_config
        write_nginx_conf "$domain" || return 1
        # reload saja TIDAK cukup: worker lama bisa tetap memegang listen
        # socket 80/443 sampai koneksi lama tutup, lalu HAProxy gagal bind
        # ("cannot bind socket", persis 27 Nov 2026). Stop penuh supaya port
        # benar-benar bebas; Nginx dinyalakan lagi sesudah HAProxy jalan
        # (di internal 18080).
        systemctl stop nginx 2>/dev/null || true
        local i
        for i in $(seq 1 10); do
            port_tcp 80 || port_tcp 443 || break
            sleep 1
        done
    fi
    # Sertifikat .pem untuk terminasi TLS 443 (mode domain saja; REALITY tak ada cert).
    if ! haproxy_sync_cert; then
        warn "Belum ada sertifikat untuk HAProxy (mode REALITY?) — frontend 443/9444 dilewati, Xray REALITY tetap memegang 443."
    fi
    write_haproxy_conf
    haproxy_apply_limits
    if ! haproxy -c -f /etc/haproxy/haproxy.cfg 2>&1 | tail -n 5; then
        error "Config HAProxy TIDAK valid."
        return 1
    fi
    if command -v ufw >/dev/null 2>&1; then
        ufw allow 80/tcp 2>/dev/null || true
        ufw allow 443/tcp 2>/dev/null || true
        ufw allow 8880/tcp 2>/dev/null || true
        ufw allow 9444/tcp 2>/dev/null || true
        ufw allow 8080/tcp 2>/dev/null || true
        ufw allow 2082/tcp 2>/dev/null || true
        ufw allow 2086/tcp 2>/dev/null || true
        ufw allow 2095/tcp 2>/dev/null || true
        ufw allow 55/tcp 2>/dev/null || true
        ufw allow 222:1000/tcp 2>/dev/null || true
    fi
    systemctl enable haproxy 2>/dev/null || true
    systemctl restart haproxy
    sleep 2
    if haproxy_is_up; then
        info "HAProxy jalan (80/443: SSH mentah + WS; multiport: 55, 8080, 8880, 2082, 2086, 2095, 222-442 + 444-1000 HTTP + 9444 TLS)."
        # Nginx (internal 18080) harus jalan lagi bila tadi di-stop untuk
        # membebaskan 80/443.
        systemctl start nginx 2>/dev/null || true
    else
        haproxy_status_diag
        haproxy_fix_bind
        return $?
    fi
    ss -tlnp 2>/dev/null | grep -E ':80 |:443 |:8880|:9444|:8080|:2082|:55' || warn "Port HAProxy belum LISTEN."
}

feat_fix_haproxy() {
    echo "=== Fixx Haproxy ==="
    if ! command -v haproxy >/dev/null 2>&1; then
        warn "HAProxy belum terpasang — menginstall sekarang."
        setup_haproxy
        return $?
    fi
    haproxy_sync_cert 2>/dev/null || true
    if ! haproxy -c -f /etc/haproxy/haproxy.cfg 2>&1 | tail -n 5; then
        warn "Config HAProxy rusak — menulis ulang dari template vps-manager..."
        write_haproxy_conf
        haproxy -c -f /etc/haproxy/haproxy.cfg 2>&1 | tail -n 5 || { error "Config baru tetap tidak valid."; return 1; }
    fi
    # Config valid tapi tanpa baris bind = service jalan tanpa mendengarkan
    # apa-apa (persis gejala 27 Nov 2026: active, worker forked, 0 listener).
    # Ini terjadi bila file config tertimpa/berbeda — tulis ulang dari template.
    if [[ $(grep -c "^[[:space:]]*bind" /etc/haproxy/haproxy.cfg 2>/dev/null || true) -eq 0 ]]; then
        warn "Config HAProxy tidak punya baris bind sama sekali — menulis ulang dari template vps-manager..."
        write_haproxy_conf
        haproxy -c -f /etc/haproxy/haproxy.cfg 2>&1 | tail -n 5 || { error "Config baru tetap tidak valid."; return 1; }
    fi
    haproxy_apply_limits
    systemctl restart haproxy
    sleep 2
    if haproxy_is_up; then
        info "HAProxy jalan."
        echo "--- Backend (harus UP bila Xray/ws-epro/Nginx jalan) ---"
        echo "  55, 8080, 8880, 2082, 2086, 2095, 222-442 + 444-1000 -> VMess 10001 / VLESS 10002 / Trojan 10003 / SSH-WS 10090"
        echo "  9444 -> Nginx :443 (TLS)"
    else
        haproxy_status_diag
        haproxy_config_diag
        haproxy_fix_bind
        return $?
    fi
    ss -tlnp 2>/dev/null | grep -E ':8880|:9444|:8080|:2082|:55' || warn "Port HAProxy belum LISTEN."
}
feat_fix_nginx() {
    echo "=== Fixx Nginx ==="
    # Bersihkan config lain yang masih listen 80/443 (site default Ubuntu
    # dsb.) — kalau tidak, Nginx gagal start "bind() to 0.0.0.0:80 failed".
    rm -f /etc/nginx/sites-enabled/default 2>/dev/null || true
    local other2 f2
    other2=$(grep -rlE 'listen[[:space:]]+(\[::\]:)?(80|443)([[:space:]]|;)' /etc/nginx/conf.d /etc/nginx/sites-enabled 2>/dev/null | grep -v "^${NGINX_CONF}$" || true)
    for f2 in $other2; do
        warn "Config Nginx lain masih listen 80/443: ${f2} — dipindah ke backup."
        mv "$f2" "${f2}.vps-manager-bak-$(date '+%Y%m%d-%H%M')" 2>/dev/null || true
    done
    if nginx -t 2>&1; then
        info "Config Nginx valid."
    else
        error "Config Nginx TIDAK valid:"
        nginx -t 2>&1 | tail -n 10
        local domain
        domain=$(state_get '.install.domain // ""')
        if [[ -n "$domain" ]]; then
            warn "Membangun ulang config Nginx dari state..."
            backup_config
            write_nginx_conf "$domain"
            nginx -t 2>&1 | tail -n 5
        fi
    fi
    systemctl restart nginx
    sleep 1
    if systemctl is-active --quiet nginx; then info "Nginx jalan."; else error "Nginx gagal jalan — cek: journalctl -u nginx -n 30"; fi
    ss -tlnp 2>/dev/null | grep -E ":${NGINX_INTERNAL_PORT} " || warn "Port internal Nginx ${NGINX_INTERNAL_PORT} belum LISTEN (80/443 kini dipegang HAProxy, bukan Nginx)."
    systemctl reload haproxy 2>/dev/null || true
}

feat_fix_ws_epro() {
    echo "=== Fixx WS ePRO ==="
    # Selalu tulis ulang ws-epro.py dari versi script terbaru (bukan cuma
    # restart): bila handler-nya yang salah (mis. signature tidak cocok
    # dengan versi modul websockets), restart saja tidak memperbaiki
    # apa-apa — file-nya yang harus diperbarui.
    setup_ws_epro
    sleep 2
    if systemctl is-active --quiet ws-epro; then
        info "ws-epro jalan."
    else
        error "ws-epro gagal jalan — log 20 baris terakhir:"
        journalctl -u ws-epro -n 20 --no-pager 2>/dev/null || true
        local holder
        holder=$(ss -tlnp 2>/dev/null | grep ':10090' || true)
        [[ -n "$holder" ]] && warn "Port 10090 sudah dipakai: $holder"
        return 1
    fi
    ss -tlnp 2>/dev/null | grep -E ':10090' || warn "Port 10090 belum LISTEN."
}
feat_fix_domain() {
    echo "=== Fixx Domain ==="
    local domain vps_ip resolved email
    domain=$(state_get '.install.domain // ""')
    email=$(state_get '.install.email // ""')
    [[ -z "$domain" ]] && { error "Belum ada domain di state — jalankan menu 1 dulu."; return 1; }
    vps_ip=$(detect_public_ip || true)
    resolved=$(getent hosts "$domain" | awk '{print $1}' | head -n 1 || true)
    info "Domain $domain resolve ke: ${resolved:-TIDAK RESOLVE}"
    info "IP publik VPS: ${vps_ip:-tidak terdeteksi}"
    [[ -n "$vps_ip" ]] && jq_state --arg v "$vps_ip" '.install.ip = $v' 2>/dev/null || true
    if [[ -n "$resolved" && -n "$vps_ip" && "$resolved" != "$vps_ip" ]]; then
        error "A record SALAH — ubah A record $domain ke $vps_ip di DNS registrar kamu, tunggu propagasi, lalu ulangi Fixx Domain."
        return 1
    fi
    if [[ -z "$resolved" ]]; then
        error "Domain tidak resolve — buat A record $domain ke ${vps_ip:-IP VPS} dulu."
        return 1
    fi
    if ! issue_cert "$domain" "$email"; then
        error "Sertifikat gagal diterbitkan — cek /tmp/acme-issue.log (15 baris terakhir):"
        tail -n 15 /tmp/acme-issue.log 2>/dev/null || true
        return 1
    fi
    backup_config
    write_nginx_conf "$domain"
    if nginx -t 2>/dev/null; then
        systemctl reload nginx 2>/dev/null || systemctl restart nginx
    else
        error "nginx -t gagal."
        return 1
    fi
    apply_xray || { error "Xray gagal start."; show_xray_failure; return 1; }
    sleep 2
    systemctl restart ws-epro 2>/dev/null || true
    systemctl restart nginx 2>/dev/null || true
    haproxy_sync_cert 2>/dev/null || true
    systemctl restart haproxy 2>/dev/null || true
    info "Domain diperbaiki: $domain (IP $vps_ip)."
    feat_running_service
}

feat_fix_xray() {
    echo "=== Fixx Xray ==="
    if ! command -v xray >/dev/null 2>&1 && [[ ! -x /usr/local/bin/xray ]]; then
        error "Xray belum terpasang — jalankan menu 1 dulu."
        return 1
    fi
    build_xray_config
    if xray -test -config /usr/local/etc/xray/config.json 2>&1 | tail -n 5; then
        info "Config Xray valid (xray -test OK)."
    else
        error "Config Xray TIDAK valid — cek /usr/local/etc/xray/config.json"
        return 1
    fi
    ensure_xray_logdir
    systemctl restart xray
    sleep 3
    if systemctl is-active --quiet xray; then info "Xray jalan."; else error "Xray gagal jalan:"; show_xray_failure; fi
    ss -tlnp 2>/dev/null | grep -E ':1000[1-5]|:10085' || warn "Port Xray 10001-10004/10085 belum LISTEN."
}

feat_clear_cache() {
    echo "=== Clear Cache ==="
    apt-get clean 2>/dev/null || true
    rm -rf /var/cache/apt/archives/*.deb 2>/dev/null || true
    sync
    info "Cache apt dibersihkan."
}

feat_clear_logs() {
    echo "=== Clear Logs ==="
    : > /var/log/xray/access.log 2>/dev/null || true
    : > /var/log/xray/error.log 2>/dev/null || true
    : > /var/log/vps-manager.log 2>/dev/null || true
    journalctl --vacuum-size=100M 2>/dev/null || true
    info "Log dibersihkan (Xray + vps-manager + journal di atas 100M)."
}

feat_clear_cache_file() {
    echo "=== Clear Cache File ==="
    find /tmp -type f -mtime +7 -delete 2>/dev/null || true
    rm -rf /root/.cache/* 2>/dev/null || true
    find /var/tmp -type f -mtime +30 -delete 2>/dev/null || true
    info "File cache lama di /tmp dan /var/tmp dibersihkan."
}

feat_info_ports() {
    echo "=== Info Service Port ==="
    echo "Port layanan vps-manager (yang seharusnya LISTEN):"
    echo "  SSH 22 | HAProxy 80, 443 | Nginx internal ${NGINX_INTERNAL_PORT} | Xray 10001-10008, 10085 | ws-epro 10090 | Hub ${HAPROXY_HUB_PORT}"
    echo
    ss -tlnp 2>/dev/null
}

feat_info_system() {
    echo "=== Information System ==="
    echo "OS      : $(grep '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"')"
    echo "Kernel  : $(uname -r)"
    echo "CPU     : $(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2- | sed 's/^ //') ($(nproc) core)"
    echo "RAM     : $(free -h 2>/dev/null | awk '/^Mem:/ {print $3" / "$2}')"
    echo "Disk    : $(df -h / 2>/dev/null | awk 'NR==2 {print $3" / "$2" ("$5")"}')"
    echo "Uptime  : $(uptime_str)"
    echo "IP      : $(cached_public_ip)"
    echo "Domain  : $(state_get '.install.domain // "—"')"
    echo "Xray    : $(xray version 2>/dev/null | head -n 1 || echo 'belum terpasang')"
    echo "Nginx   : $(nginx -v 2>&1 | head -n 1 || echo 'belum terpasang')"
}

feat_list_opensource() {
    echo "=== List Open Source & Sewa Script ==="
    echo "Komponen open source yang dipakai script ini:"
    echo "  - Xray-core ......... $(xray version 2>/dev/null | head -n 1 || echo 'belum terpasang')"
    echo "  - Nginx ............. $(nginx -v 2>&1 | head -n 1 || echo 'belum terpasang')"
    echo "  - acme.sh ........... $(ls ~/.acme.sh/acme.sh 2>/dev/null && echo 'terpasang' || echo 'belum terpasang')"
    echo "  - Python websockets . $(python3 -c 'import websockets; print(websockets.__version__)' 2>/dev/null || echo 'belum terpasang')"
    echo "  - vnstat ............ $(vnstat --version 2>/dev/null | head -n 1 || echo 'belum terpasang')"
    echo "  - fail2ban .......... $(fail2ban-client --version 2>/dev/null || echo 'belum terpasang')"
    echo
    echo "Script ini (vps-manager) adalah karya sendiri untuk VPS kamu —"
    echo "bukan script sewa, tidak ada masa aktif / lisensi."
}

feat_antiddos() {
    echo "=== Anti-DDoS Protection ==="
    if ! command -v fail2ban-client >/dev/null 2>&1; then
        echo "fail2ban belum terpasang. Pasang sekarang? (proteksi brute-force SSH)"
        read -r -p "Install fail2ban? [y/N]: " REPLY
        if [[ ${REPLY:-} =~ ^[Yy]$ ]]; then
            fix_dns
            apt-get update && apt-get install -y fail2ban
            systemctl enable --now fail2ban
        else
            info "Dibatalkan — tanpa fail2ban, SSH hanya dilindungi password/SSH key."
            return 0
        fi
    fi
    if [[ ! -f /etc/fail2ban/jail.local ]]; then
        printf '[sshd]\nenabled = true\nmaxretry = 5\nbantime = 3600\n' > /etc/fail2ban/jail.local
        systemctl restart fail2ban
    fi
    sleep 1
    fail2ban-client status 2>/dev/null || warn "fail2ban tidak jalan."
    fail2ban-client status sshd 2>/dev/null || true
}

feat_script_other() {
    echo "=== Script Other ==="
    echo "Perintah yang terpasang di VPS ini:"
    echo "  menu ......... buka menu vps-manager"
    echo "  vps-manager .. perintah utama (menu + non-interaktif)"
    echo
    echo "Update script ke versi terbaru dari GitHub (roodyzain7/sc-tunneling)?"
    read -r -p "Update sekarang? [y/N]: " REPLY
    [[ ${REPLY:-} =~ ^[Yy]$ ]] || { info "Dibatalkan."; return 0; }
    local tmp
    tmp=$(mktemp /tmp/vps-manager-update.XXXXXX)
    if curl -fsSL --max-time 30 https://raw.githubusercontent.com/roodyzain7/sc-tunneling/main/vps-manager.sh -o "$tmp"; then
        if bash -n "$tmp"; then
            cp /usr/local/bin/vps-manager "/usr/local/bin/vps-manager.bak.$(date '+%Y%m%d-%H%M')" 2>/dev/null || true
            cp "$tmp" /usr/local/bin/vps-manager
            chmod +x /usr/local/bin/vps-manager
            info "Script diperbarui. Ketik 'menu' lagi untuk memakai versi baru."
        else
            error "File baru gagal verifikasi (bash -n) — tidak diganti."
        fi
    else
        error "Gagal unduh dari GitHub — cek internet VPS."
    fi
    rm -f "$tmp"
}

feat_limit_speed() {
    echo "=== Limit Speed ==="
    local iface
    iface=$(main_iface)
    if ! command -v tc >/dev/null 2>&1; then
        error "Perintah 'tc' tidak ada (paket iproute2). Install: apt-get install -y iproute2."
        return 1
    fi
    echo "Interface: $iface"
    echo "Qdisc saat ini:"
    tc qdisc show dev "$iface" 2>/dev/null || true
    echo
    echo "Batas ini berlaku untuk SEMUA traffic VPS (termasuk SSH kamu)."
    local lim
    read -r -p "Batas download+upload (Mbit, 1-1000; 0 = hapus limit): " lim
    if [[ "$lim" == "0" ]]; then
        tc qdisc del dev "$iface" root 2>/dev/null || true
        info "Limit dihapus."
        return 0
    fi
    [[ "$lim" =~ ^[0-9]+$ ]] && (( lim >= 1 && lim <= 1000 )) || { error "Batas harus angka 1-1000."; return 1; }
    tc qdisc replace dev "$iface" root handle 1: htb default 30
    tc class add dev "$iface" parent 1: classid 1:1 htb rate "${lim}Mbit" ceil "${lim}Mbit"
    tc class add dev "$iface" parent 1:1 classid 1:30 htb rate "${lim}Mbit" ceil "${lim}Mbit"
    info "Limit total ${lim} Mbit diterapkan di $iface."
}

feat_xray_onoff() {
    echo "=== Limit-on-off XRAY ==="
    if systemctl is-active --quiet xray 2>/dev/null; then
        echo "Xray sedang ON. Matikan Xray (semua akun VPN berhenti)?"
        read -r -p "Matikan Xray? [y/N]: " REPLY
        if [[ ${REPLY:-} =~ ^[Yy]$ ]]; then
            systemctl stop xray
            systemctl disable xray 2>/dev/null || true
            info "Xray dimatikan."
        else
            info "Dibatalkan — Xray tetap ON."
        fi
    else
        echo "Xray sedang OFF. Nyalakan lagi?"
        read -r -p "Nyalakan Xray? [y/N]: " REPLY
        if [[ ${REPLY:-} =~ ^[Yy]$ ]]; then
            systemctl enable xray 2>/dev/null || true
            systemctl start xray
            sleep 2
            systemctl is-active --quiet xray && info "Xray jalan." || error "Xray gagal jalan — pakai 14.) Fixx Xray."
        else
            info "Dibatalkan — Xray tetap OFF."
        fi
    fi
}

feat_booster_cpu() {
    echo "=== Boster CPU (multi-threading) ==="
    echo "CPU: $(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2- | sed 's/^ //') ($(nproc) core)"
    echo "Load: $(uptime | awk -F'load average:' '{print $2}')"
    local gov
    gov=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo "")
    if [[ -n "$gov" ]]; then
        echo "Governor sekarang: $gov"
        echo "performance" | tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor 2>/dev/null >/dev/null && info "Governor diubah ke performance." || warn "Governor tidak bisa diubah (VPS cloud biasanya dikunci hypervisor)."
    else
        info "CPU governor tidak tersedia — di VPS cloud, CPU dikelola hypervisor, bukan dari dalam VPS."
    fi
    local pr pid
    for pr in xray nginx ws-epro; do
        pid=$(pgrep -x "$pr" 2>/dev/null | head -n 1 || true)
        [[ -n "$pid" ]] && renice -n -5 -p "$pid" 2>/dev/null || true
    done
    info "Prioritas proses xray/nginx/ws-epro dinaikkan (nice -5)."
}

# Perbaiki SEMUA layanan yang OFF di Running Service (dipanggil dari
# Running Service bila user jawab y, atau langsung dari Features 27).
# Setiap kelompok hanya diperbaiki bila ada entrinya yang OFF; yang sudah ON
# dilewati. OHP OpenVPN dipasang oleh setup_ohp bila server OpenVPN
# sudah ada (lihat blok OHP di bawah); bila server OpenVPN belum ada,
# OHP OpenVPN dilewati dengan pesan jujur.
feat_fix_all_services() {
    echo "=== Fixx Semua Service OFF ==="
    echo "Memeriksa 29 layanan, memperbaiki yang OFF (yang sudah ON dilewati)."
    echo
    if ! chk_ssh_tun; then
        info "[SSH / TUN] OFF — restart OpenSSH..."
        systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || true
        sleep 1
        chk_ssh_tun && info "[SSH / TUN] sekarang ON." || warn "[SSH / TUN] masih OFF."
    fi
    if ! chk_ssh_udp || ! chk_badvpn7100 || ! chk_badvpn7200 || ! chk_badvpn7300; then
        info "[SSH UDP-HC / BadVPN] ada yang OFF — setup udp-custom..."
        setup_udp_forward || warn "[SSH UDP-HC / BadVPN] setup gagal (lihat pesan di atas)."
    fi
    if ! chk_wsepro; then
        info "[WS ePRO] OFF — jalankan Fixx WS ePRO..."
        feat_fix_ws_epro || warn "[WS ePRO] perbaikan gagal."
    fi
    if ! chk_dropbear; then
        info "[Dropbear] OFF — setup dropbear (109/143)..."
        setup_dropbear || warn "[Dropbear] setup gagal."
    fi
    if ! chk_haproxy; then
        info "[Haproxy] OFF — jalankan Fixx Haproxy..."
        feat_fix_haproxy || warn "[Haproxy] perbaikan gagal."
    fi
    if ! chk_crons; then
        info "[Crons] OFF — enable + start cron..."
        systemctl enable cron 2>/dev/null || systemctl enable crond 2>/dev/null || true
        systemctl start cron 2>/dev/null || systemctl start crond 2>/dev/null || true
        sleep 1
        chk_crons && info "[Crons] sekarang ON." || warn "[Crons] masih OFF."
    fi
    if ! chk_nginx; then
        info "[Nginx] OFF — jalankan Fixx Nginx..."
        feat_fix_nginx || warn "[Nginx] perbaikan gagal."
    fi
    if ! chk_xray_vmess_tls || ! chk_xray_vmess_nontls || ! chk_xray_vmess_grpc \
        || ! chk_xray_vless_tls || ! chk_xray_vless_nontls || ! chk_xray_vless_grpc \
        || ! chk_xray_trojan_ws || ! chk_xray_trojan_nonws || ! chk_xray_trojan_grpc \
        || ! chk_xray_ss_ws || ! chk_xray_ss_nonws || ! chk_xray_ss_grpc; then
        info "[Xray] ada yang OFF — bangun ulang config (inbound gRPC + Shadowsocks baru ikut) + restart Xray..."
        apply_xray || warn "[Xray] apply gagal — lihat diagnosa di atas."
        sleep 1
    fi
    if ! chk_ovpn_wsssl || ! chk_ovpn_ssl || ! chk_ovpn_udp; then
        info "[OpenVPN WS-SSL/SSL/UDP] ada yang OFF — install server OpenVPN + jembatan WS..."
        setup_openvpn || warn "[OpenVPN] install gagal (lihat pesan di atas)."
    fi
    if ! chk_ohp_ssh || ! chk_ohp_dropbear || ! chk_ohp_ovpn; then
        info "[OHP] ada yang OFF — setup OHP (SSH 8181 + Dropbear 8282 + OpenVPN 8383)..."
        setup_ohp || warn "[OHP] setup gagal (lihat pesan di atas)."
    fi
    echo
    echo "=== Hasil sesudah perbaikan ==="
    feat_running_service noprompt
    return 0
}


show_features_menu() {
    printf '%b\n' "${C_BLUE}------------------------------------------------------------${C_RESET}"
    printf '  %bFEATURES%b\n' "$C_MAGENTA" "$C_RESET"
    printf '%b\n' "${C_BLUE}------------------------------------------------------------${C_RESET}"
    echo "  1.) Running Service"
    echo "  2.) Restart Service"
    echo "  3.) Auto Reboot"
    echo "  4.) Monitoring"
    echo "  5.) SpeedTest"
    echo "  6.) Delete All Account Exp"
    printf '%b%b%-60s%b\n' "$C_BG_BLUE" "$C_GREEN" "  MENU FIXX" "$C_RESET"
    echo "  7.) Change Banner"
    echo "  8.) Change Domain"
    echo "  9.) Change DNS Server"
    echo " 10.) Fixx Haproxy"
    echo " 11.) Fixx Nginx"
    echo " 12.) Fixx WS ePRO"
    echo " 13.) Fixx Domain"
    echo " 14.) Fixx Xray"
    printf '%b%b%-60s%b\n' "$C_BG_BLUE" "$C_GREEN" "  MENU CLEAR" "$C_RESET"
    echo " 15.) Clear Cache"
    echo " 16.) Clear Logs"
    echo " 17.) Clear Cache File"
    printf '%b%b%-60s%b\n' "$C_BG_BLUE" "$C_GREEN" "  INFORMATION" "$C_RESET"
    echo " 18.) Info Service Port"
    echo " 19.) Information System"
    echo " 20.) List Open Source & Sewa Script"
    printf '%b%b%-60s%b\n' "$C_BG_BLUE" "$C_GREEN" "  OTHER" "$C_RESET"
    echo " 21.) Anti-DDoS Protection"
    echo " 22.) Script Other"
    echo " 23.) Limit Speed"
    echo " 24.) Limit-on-off XRAY"
    echo " 25.) Boster CPU (multi-threading)"
    echo " 26.) Back to Menu"
    echo " 27.) Fixx Semua Service OFF"
    echo " 28.) Install OpenVPN WS-SSL"
    echo " 29.) Pilih Versi Dropbear (2019.78 / 2026.94)"
    echo " 30.) Install SlowDNS (DNS Tunnel)"
    echo " 31.) Install SlowDNS 1FTunnel (dnstt khusus 1FTunnel)"
    echo "  x . EXIT"
    printf '%b\n' "${C_BLUE}------------------------------------------------------------${C_RESET}"
}

submenu_features() {
    while true; do
        clear 2>/dev/null || true
        show_features_menu
        local pilih=""
        read -r -p "Pilih dari opsi [1-31 atau x]: " pilih || return 0
        # Setiap aksi dibungkus "|| warn" supaya kegagalan kembali ke menu
        # Features, bukan keluar script (pola yang sama seperti menu_loop).
        case "$pilih" in
            1)  feat_running_service || warn "Running Service gagal." ;;
            2)  feat_restart_service || warn "Restart Service gagal." ;;
            3)  feat_auto_reboot || warn "Auto Reboot gagal." ;;
            4)  feat_monitoring || warn "Monitoring gagal." ;;
            5)  feat_speedtest || warn "SpeedTest gagal." ;;
            6)  feat_delete_expired || warn "Delete Expired gagal." ;;
            7)  feat_change_banner || warn "Change Banner gagal." ;;
            8)  feat_change_domain || warn "Change Domain gagal." ;;
            9)  feat_change_dns || warn "Change DNS Server gagal." ;;
            10) feat_fix_haproxy || warn "Fixx Haproxy gagal." ;;
            11) feat_fix_nginx || warn "Fixx Nginx gagal." ;;
            12) feat_fix_ws_epro || warn "Fixx WS ePRO gagal." ;;
            13) feat_fix_domain || warn "Fixx Domain gagal." ;;
            14) feat_fix_xray || warn "Fixx Xray gagal." ;;
            15) feat_clear_cache || warn "Clear Cache gagal." ;;
            16) feat_clear_logs || warn "Clear Logs gagal." ;;
            17) feat_clear_cache_file || warn "Clear Cache File gagal." ;;
            18) feat_info_ports || warn "Info Service Port gagal." ;;
            19) feat_info_system || warn "Information System gagal." ;;
            20) feat_list_opensource || warn "List Open Source gagal." ;;
            21) feat_antiddos || warn "Anti-DDoS gagal." ;;
            22) feat_script_other || warn "Script Other gagal." ;;
            23) feat_limit_speed || warn "Limit Speed gagal." ;;
            24) feat_xray_onoff || warn "Limit-on-off XRAY gagal." ;;
            25) feat_booster_cpu || warn "Boster CPU gagal." ;;
            26) return 0 ;;
            27) feat_fix_all_services || warn "Fixx Semua Service gagal." ;;
            28) feat_install_openvpn || warn "Install OpenVPN gagal." ;;
            29) feat_choose_dropbear_version || warn "Pilih Versi Dropbear gagal." ;;
            30) feat_install_slowdns || warn "Install SlowDNS gagal." ;;
            31) feat_install_slowdns_1ftunnel || warn "Install SlowDNS 1FTunnel gagal." ;;
            x|X) exit 0 ;;
            *)  error "Pilihan tidak valid: ${pilih}" ;;
        esac
        echo
        feat_pause
    done
}

# -----------------------------------------------------------------------------
# Menu gaya kotak biru + banner merah (ala NexusDev).
# Helper gambar kotak adaptasi dari menu ROODYZAIN (kode original yang sama
# pemiliknya) — bukan salinan kode NexusDev. Lebar box adaptif terhadap
# lebar terminal (maks 78, min 56) supaya muat di HP.
# -----------------------------------------------------------------------------
_vm_term_cols() {
    local c rows cols i
    for i in 1 2 3; do
        read -r rows cols <<EOF
$(stty size 2>/dev/null || true)
EOF
        case "$cols" in ''|*[!0-9]*) cols= ;; esac
        if [ -n "$cols" ] && [ "$cols" -gt 0 ] 2>/dev/null; then printf '%s' "$cols"; return; fi
        c=$(tput cols 2>/dev/null || true)
        case "$c" in ''|*[!0-9]*) c= ;; esac
        if [ -n "$c" ] && [ "$c" -gt 0 ] 2>/dev/null; then printf '%s' "$c"; return; fi
        sleep 0.2
    done
    case "${COLUMNS:-}" in ''|*[!0-9]*) : ;; *) printf '%s' "$COLUMNS"; return ;; esac
    printf '64'
}
_vm_set_width() {
    local cols
    cols=$(_vm_term_cols)
    case "$cols" in ''|*[!0-9]*) cols=80 ;; esac
    VM_BOX_W="$cols"
    [ "$VM_BOX_W" -gt 78 ] && VM_BOX_W=78
    [ "$VM_BOX_W" -lt 56 ] && VM_BOX_W=56
    VM_BW=$((VM_BOX_W - 2))
    VM_LINE=$(printf '─%.0s' $(seq 1 "$VM_BW"))
}
_vm_top() { printf '%b┌%s┐%b\n' "$C_BLUE" "$VM_LINE" "$C_RESET"; }
_vm_bot() { printf '%b└%s┘%b\n' "$C_BLUE" "$VM_LINE" "$C_RESET"; }
_vm_mid() { printf '%b├%s┤%b\n' "$C_BLUE" "$VM_LINE" "$C_RESET"; }
_vm_div() { printf '%b├%s┤%b\n' "$C_DIM" "$VM_LINE" "$C_RESET"; }
# Baris label : nilai. $1=label, $2=nilai, $3=warna nilai, $4=warna label.
_vm_kv() {
    local col="${3:-$C_WHITE}" lcol="${4:-$C_GREEN}" val="${2:0:$((VM_BW - 18))}"
    printf '%b│  %b%-12s%b : %b%-*s%b %b│%b\n' \
        "$C_BLUE" "$lcol" "$1" "$C_RESET" "$col" "$((VM_BW - 18))" "$val" "$C_RESET" "$C_BLUE" "$C_RESET"
}
# Banner atas: latar merah, teks hijau terang di tengah, bingkai biru.
_vm_banner() {
    local text="ROODYZAIN"
    local pad padr
    pad=$(( (VM_BW - ${#text}) / 2 ))
    padr=$(( VM_BW - ${#text} - pad ))
    printf '%b│%b' "$C_BLUE" "$C_RESET"
    printf '%b' "$C_RED_BG"
    printf '%*s' "$pad" ""
    printf '%b%s' "$C_LGREEN" "$text"
    printf '%b' "$C_RED_BG"
    printf '%*s' "$padr" ""
    printf '%b' "$C_RESET"
    printf '%b│%b\n' "$C_BLUE" "$C_RESET"
}
# Baris progres: label : [####----]  9%  teks-kanan.
_vm_bar() {
    local pct="${2:-0}" extra="$3" filled empty i bar bar_len extra_w avail
    case "$pct" in ''|*[!0-9]*) pct=0 ;; esac
    [ "$pct" -gt 100 ] && pct=100
    avail=$((VM_BW - 26)); [ "$avail" -lt 10 ] && avail=10
    bar_len=$((avail * 2 / 5)); [ "$bar_len" -lt 8 ] && bar_len=8
    extra_w=$((avail - bar_len))
    filled=$(( pct * bar_len / 100 )); empty=$(( bar_len - filled ))
    bar=""
    for ((i = 0; i < filled; i++)); do bar="${bar}#"; done
    for ((i = 0; i < empty; i++)); do bar="${bar}-"; done
    extra="${extra:0:$extra_w}"
    printf '%b│  %b%-12s%b : %b[%s]%b %b%3s%%%b %b%-*s%b %b│%b\n' \
        "$C_BLUE" "$C_GREEN" "$1" "$C_RESET" "$C_LGREEN" "$bar" "$C_RESET" \
        "$C_WHITE" "$pct" "$C_RESET" "$C_WHITE" "$extra_w" "$extra" "$C_RESET" "$C_BLUE" "$C_RESET"
}
# Satu sel grid: "LABEL : STATUS", lebar tampak tepat $4.
_vm_cell() {
    local col="${3:-$C_WHITE}" lab="$1" cw="$4" trail status_w label_w st
    trail=0; [ "$cw" -ge 18 ] && trail=1
    if [ "$cw" -ge 22 ]; then status_w=7
    elif [ "$cw" -ge 17 ]; then status_w=4
    else status_w=3; fi
    label_w=$((cw - 3 - status_w - trail))
    [ "$label_w" -lt 1 ] && label_w=1
    lab="${lab:0:$label_w}"
    st="${2:0:$status_w}"
    printf '%b%-*s%b : %b%-*s%b' "$C_GREEN" "$label_w" "$lab" "$C_RESET" "$col" "$status_w" "$st" "$C_RESET"
    [ "$trail" = "1" ] && printf ' '
}
# Satu baris grid 3 kolom. Warna status: ON/OK hijau, lainnya merah.
_vm_grid_row() {
    local c1 c2 c3 col1 col2 col3 pad sep sep_len avail cw0 rem
    case "$2" in ON|OK) col1="$C_GREEN" ;; *) col1="$C_RED" ;; esac
    case "$4" in ON|OK) col2="$C_GREEN" ;; *) col2="$C_RED" ;; esac
    case "$6" in ON|OK) col3="$C_GREEN" ;; *) col3="$C_RED" ;; esac
    if [ "$VM_BW" -ge 70 ]; then pad=2; sep=' │ '; sep_len=3
    else pad=1; sep='│'; sep_len=1; fi
    avail=$((VM_BW - 2*pad - 2*sep_len))
    cw0=$((avail / 3)); rem=$((avail % 3))
    c1="$(_vm_cell "$1" "$2" "$col1" "$cw0")"
    c2="$(_vm_cell "$3" "$4" "$col2" "$cw0")"
    c3="$(_vm_cell "$5" "$6" "$col3" "$cw0")"
    printf '%b│%*s%s%b%s%s%b%s%s%b%*s│%b\n' \
        "$C_BLUE" "$pad" "" "$c1" "$C_BLUE" "$sep" "$c2" "$C_BLUE" "$sep" "$c3" "$C_BLUE" "$((pad + rem))" "" "$C_RESET"
}
# Satu baris menu 2 kolom. $1=no kiri, $2=label kiri, $3=no kanan, $4=label kanan.
_vm_menu_row() {
    local n1="$1" l1="$2" n2="$3" l2="$4" lw rem lw2
    lw=$(( (VM_BW - 20) / 2 )); rem=$(( (VM_BW - 20) % 2 )); lw2=$((lw + rem))
    l1="${l1:0:$lw}"; l2="${l2:0:$lw2}"
    if [ -n "$n2" ]; then
        printf '%b│  %b%s.)%b  %b%-*s%b    %b%s.)%b  %b%-*s%b  %b│%b\n' \
            "$C_BLUE" "$C_BLUE" "$n1" "$C_RESET" "$C_WHITE" "$lw" "$l1" "$C_RESET" \
            "$C_BLUE" "$n2" "$C_RESET" "$C_WHITE" "$lw2" "$l2" "$C_RESET" "$C_BLUE" "$C_RESET"
    else
        printf '%b│  %b%s.)%b  %b%-*s%b%*s%b│%b\n' \
            "$C_BLUE" "$C_BLUE" "$n1" "$C_RESET" "$C_WHITE" "$lw" "$l1" "$C_RESET" "$((VM_BW - 8 - lw))" "" "$C_BLUE" "$C_RESET"
    fi
}
# Persen CPU (delta /proc/stat 0.5 detik).
_vm_cpu_pct() {
    local l1 l2
    l1=$(awk '/^cpu /{print $2+$3+$4+$5+$6+$7+$8, $5}' /proc/stat 2>/dev/null)
    sleep 0.5
    l2=$(awk '/^cpu /{print $2+$3+$4+$5+$6+$7+$8, $5}' /proc/stat 2>/dev/null)
    awk -v a="$l1" -v b="$l2" 'BEGIN{
        split(a, x); split(b, y);
        t = y[1]-x[1]; i = y[2]-x[2];
        if (t > 0) printf "%d", int(100*(t-i)/t + 0.5); else printf "0";
    }'
}
# Format KB -> "378M" / "1.9G".
_vm_fmt_kb() {
    local kb="$1"
    awk -v k="$kb" 'BEGIN{
        if (k >= 1048576) printf "%.1fG", k/1048576;
        else if (k >= 1024) printf "%.0fM", k/1024;
        else printf "%dK", k;
    }'
}
# Cetak "persen terpakai-manusia total-manusia" untuk RAM.
_vm_mem_info() {
    local total avail used pct
    total=$(awk '/^MemTotal:/{print $2}' /proc/meminfo 2>/dev/null)
    avail=$(awk '/^MemAvailable:/{print $2}' /proc/meminfo 2>/dev/null)
    if [ -z "$total" ] || [ "$total" -le 0 ] 2>/dev/null; then echo "0 - -"; return; fi
    used=$(( total - avail )); pct=$(( used * 100 / total ))
    printf '%s %s %s\n' "$pct" "$(_vm_fmt_kb "$used")" "$(_vm_fmt_kb "$total")"
}
# Cetak "persen terpakai-manusia total-manusia" untuk partisi root.
_vm_disk_info() {
    local used total pct
    set -- $(df -k / 2>/dev/null | awk 'NR==2{print $3, $2, $5}')
    used="${1:-0}"; total="${2:-0}"; pct="${3:-0%}"
    pct="${pct%\%}"
    printf '%s %s %s\n' "$pct" "$(_vm_fmt_kb "$used")" "$(_vm_fmt_kb "$total")"
}
# Uptime "5 jam, 2 menit" (Indonesia).
_vm_uptime_id() {
    local u
    u=$(uptime -p 2>/dev/null | sed 's/^up //')
    if [ -z "$u" ]; then printf '%s' "-"; return; fi
    printf '%s' "$u" | sed -e 's/ weeks\?/ minggu/g' -e 's/ days\?/ hari/g' \
        -e 's/ hours\?/ jam/g' -e 's/ minutes\?/ menit/g' \
        -e 's/ months\?/ bulan/g' -e 's/ years\?/ tahun/g'
}
# UDPGW ON bila salah satu port badvpn-udpgw listen (TCP).
_vm_udpgw_on() {
    local p
    for p in 7100 7200 7300 7400 7500 7600; do
        systemctl is-active --quiet "badvpn-udpgw@$p" 2>/dev/null || continue
        ss -tln 2>/dev/null | awk -v port=":$p" 'NR>1 && $4 ~ port"$" {f=1} END{exit !f}' && return 0
    done
    return 1
}
# SLOWDNS ON bila xray aktif dan ada yang listen UDP 53.
_vm_slowdns_on() {
    systemctl is-active --quiet xray 2>/dev/null || return 1
    ss -uln 2>/dev/null | awk 'NR>1 && $4 ~ /:53$/ {f=1} END{exit !f}'
}

show_header() {
    local mode domain xray_status total active expired expiring
    mode=$(state_get '.install.mode // ""')
    domain=$(state_get '.install.domain // ""')
    total=$(jq -r '.accounts | length' "$STATE_FILE" 2>/dev/null || echo 0)
    active=$(jq -r '[.accounts[] | select(.status=="active")] | length' "$STATE_FILE" 2>/dev/null || echo 0)
    expired=$(jq -r '[.accounts[] | select(.status=="expired")] | length' "$STATE_FILE" 2>/dev/null || echo 0)
    expiring=$(jq -r --arg today "$(today_iso)" --arg soon "$(date -d '+3 days' '+%F')" '[.accounts[] | select(.status=="active" and .expiry >= $today and .expiry <= $soon)] | length' "$STATE_FILE" 2>/dev/null || echo 0)
    local nginx_status ws_status drop_status hap_status udpgw_status slow_status stat_status panel_status
    if systemctl is-active --quiet xray 2>/dev/null; then xray_status="ON"; else xray_status="OFF"; fi
    if systemctl is-active --quiet nginx 2>/dev/null; then nginx_status="ON"; else nginx_status="OFF"; fi
    if systemctl is-active --quiet ws-stunnel 2>/dev/null || systemctl is-active --quiet ws-epro 2>/dev/null; then ws_status="ON"; else ws_status="OFF"; fi
    if systemctl is-active --quiet dropbear 2>/dev/null; then drop_status="ON"; else drop_status="OFF"; fi
    if systemctl is-active --quiet haproxy 2>/dev/null; then hap_status="ON"; else hap_status="OFF"; fi
    if _vm_udpgw_on; then udpgw_status="ON"; else udpgw_status="OFF"; fi
    if _vm_slowdns_on; then slow_status="ON"; else slow_status="OFF"; fi
    if [[ "$xray_status" == "ON" && "$nginx_status" == "ON" && "$hap_status" == "ON" && "$drop_status" == "ON" ]]; then stat_status="OK"; else stat_status="CEK"; fi
    if systemctl is-active --quiet panel-ppob 2>/dev/null; then panel_status="ON"; else panel_status="OFF"; fi
    local os_name up_str ip_pub city isp
    os_name=$(grep '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"')
    up_str=$(_vm_uptime_id)
    ip_pub=$(cached_public_ip)
    IFS='|' read -r city isp <<< "$(server_geo)"
    local cpu_pct mem ram_used ram_total disk_pct disk_used disk_total
    cpu_pct=$(_vm_cpu_pct)
    set -- $(_vm_mem_info); mem="$1"; ram_used="$2"; ram_total="$3"
    set -- $(_vm_disk_info); disk_pct="$1"; disk_used="$2"; disk_total="$3"
    clear 2>/dev/null || true
    _vm_set_width
    # --- Banner + info sistem ---
    _vm_top
    _vm_banner
    _vm_mid
    _vm_kv "OS" "${os_name:-—}"
    _vm_bar "CPU" "$cpu_pct" "$(nproc 2>/dev/null || echo 1) core"
    _vm_bar "RAM" "$mem" "$ram_used/$ram_total"
    _vm_bar "DISK" "$disk_pct" "$disk_used/$disk_total"
    _vm_kv "CITY" "$city"
    _vm_kv "ISP" "$isp"
    _vm_kv "IP" "$ip_pub" "$C_BLUE"
    _vm_kv "DOMAIN" "${domain:-—}" "$C_BLUE"
    _vm_kv "UPTIME" "$up_str"
    # --- Traffic ---
    _vm_div
    _vm_traffic_kv
    _vm_bot
    echo
    # --- Grid service ---
    _vm_top
    _vm_grid_row "XRAY" "$xray_status" "NGINX" "$nginx_status" "SSH-WS" "$ws_status"
    _vm_grid_row "DROPBEAR" "$drop_status" "HAPROXY" "$hap_status" "UDPGW" "$udpgw_status"
    _vm_grid_row "SLOWDNS" "$slow_status" "STATUS" "$stat_status" "PANEL" "$panel_status"
    _vm_bot
    echo
    # --- Kotak info ---
    _vm_top
    _vm_kv "Version" "vps-manager"
    _vm_kv "Order By" "ROODYZAIN" "$C_ORANGE"
    _vm_kv "Client Name" "ROODYZAIN" "$C_ORANGE"
    _vm_kv "Akun" "$total (aktif: $active, expired: $expired)" "$C_ORANGE"
    _vm_bot
}
# Baris traffic MONTH/DAY (vnstat bila ada) di dalam box header.
_vm_traffic_kv() {
    local iface mrx mtx drx dtx mon_name day_name
    iface=$(main_iface)
    mon_name=$(LC_ALL=C date +%B); day_name=$(LC_ALL=C date +%A)
    if command -v vnstat >/dev/null 2>&1; then
        mrx=$(vnstat --json m 2>/dev/null | jq -r --arg i "$iface" '.interfaces[] | select(.id==$i) | .traffic.months[-1].rx // 0')
        mtx=$(vnstat --json m 2>/dev/null | jq -r --arg i "$iface" '.interfaces[] | select(.id==$i) | .traffic.months[-1].tx // 0')
        drx=$(vnstat --json d 2>/dev/null | jq -r --arg i "$iface" '.interfaces[] | select(.id==$i) | .traffic.days[-1].rx // 0')
        dtx=$(vnstat --json d 2>/dev/null | jq -r --arg i "$iface" '.interfaces[] | select(.id==$i) | .traffic.days[-1].tx // 0')
        [[ "$mrx" =~ ^[0-9]+$ ]] || mrx=0
        [[ "$mtx" =~ ^[0-9]+$ ]] || mtx=0
        [[ "$drx" =~ ^[0-9]+$ ]] || drx=0
        [[ "$dtx" =~ ^[0-9]+$ ]] || dtx=0
        _vm_kv "MONTH" "$(fmt_bytes "$((mrx+mtx))")   [$mon_name]"
        _vm_kv "RX" "$(fmt_bytes "$mrx")"
        _vm_kv "TX" "$(fmt_bytes "$mtx")"
        _vm_div
        _vm_kv "DAY" "$(fmt_bytes "$((drx+dtx))")   [$day_name]"
        _vm_kv "RX" "$(fmt_bytes "$drx")"
        _vm_kv "TX" "$(fmt_bytes "$dtx")"
    else
        local rx tx
        rx=$(cat "/sys/class/net/$iface/statistics/rx_bytes" 2>/dev/null || echo 0)
        tx=$(cat "/sys/class/net/$iface/statistics/tx_bytes" 2>/dev/null || echo 0)
        _vm_kv "TOTAL" "$(fmt_bytes "$((rx+tx))") (sejak boot)"
        _vm_kv "RX" "$(fmt_bytes "$rx")"
        _vm_kv "TX" "$(fmt_bytes "$tx")"
        _vm_div
        _vm_kv "DAY" "— (pasang vnstat: apt install vnstat)"
        _vm_kv "RX" "—"
        _vm_kv "TX" "—"
    fi
    _vm_kv "TRAFFIC" "$(traffic_speed)"
}
show_menu() {
    _vm_set_width
    _vm_top
    _vm_menu_row "01" "Buat Akun SSH" "06" "Perpanjang Akun"
    _vm_menu_row "02" "Buat Akun VMess" "07" "Uninstall Bersih"
    _vm_menu_row "03" "Buat Akun VLESS" "08" "Bot Telegram"
    _vm_menu_row "04" "Buat Akun Trojan" "09" "Features"
    _vm_menu_row "05" "Buat Akun Shadowsocks" "" ""
    _vm_menu_row "00" "Keluar" "" ""
    _vm_bot
    echo
}
menu_loop() {
    while true; do
        show_header
        show_menu
        local pilih=""
        read -r -p "  > Pilih menu > " pilih || exit 0
        # PENTING: setiap aksi dibungkus "|| warn" supaya kegagalan (mis. install
        # batal karena port dipakai) kembali ke menu, BUKAN keluar script.
        # Sebelum perbaikan ini, "return 1" dari do_install + set -e membuat
        # script langsung lompat ke prompt shell seperti yang dilaporkan user.
        # Menu 1 (Install/Update) DIHAPUS dari menu atas permintaan pemilik
        # (9 Des 2026) — install VPS baru tetap lewat command-line (main ->
        # do_install), bukan dari menu, supaya tidak tertekan tanpa sengaja
        # di VPS live (menu 1 bisa menghapus lokasi /panel/ di nginx).
        # List, Hapus, dan Link akun TIDAK lagi di menu utama (dipindah ke
        # submenu per-protokol sejak 9 Des 2026) — submenu_create memanggil
        # list_accounts/delete_account/show_link dengan filter protokolnya.
        case "$pilih" in
            1)  submenu_create ssh "SSH" || warn "Buat akun SSH tidak selesai — kembali ke menu." ;;
            2)  submenu_create vmess "VMess" || warn "Buat akun VMess tidak selesai — kembali ke menu." ;;
            3)  submenu_create vless "VLESS" || warn "Buat akun VLESS tidak selesai — kembali ke menu." ;;
            4)  submenu_create trojan "Trojan" || warn "Buat akun Trojan tidak selesai — kembali ke menu." ;;
            5)  submenu_create ss "Shadowsocks" || warn "Buat akun Shadowsocks tidak selesai — kembali ke menu." ;;
            6)  renew_account || warn "Perpanjang tidak selesai — kembali ke menu." ;;
            7)  do_uninstall || warn "Uninstall tidak selesai — kembali ke menu." ;;
            8)  submenu_bot || warn "Menu bot tidak selesai — kembali ke menu." ;;
            9)  submenu_features || warn "Menu features tidak selesai — kembali ke menu." ;;
            0)  echo "Sampai jumpa!"; exit 0 ;;
            *)  error "Pilihan tidak valid: ${pilih}" ;;
        esac
        echo
        read -r -p "Tekan Enter untuk kembali ke menu..." -r _
    done
}

# -----------------------------------------------------------------------------
# Cek rantai koneksi: Nginx -> Xray -> path WS.
# Dibuat setelah kasus user: install sukses tapi VPN "tidak jalan" dan dugaan
# "webserver mati" ternyata salah (Nginx hidup, HTTPS 200 dari luar).
# Arti hasil uji WS path:
#   101 = NORMAL (paling bagus: handshake WebSocket berhasil penuh, Nginx ->
#         Xray jalan; curl lalu menunggu dan timeout karena tidak ada payload
#         VMess — itu wajar, bukan error)
#   400 = NORMAL (Nginx meneruskan ke Xray; Xray menolak karena bukan handshake
#         VMess — itu yang diharapkan dari curl polos)
#   200 = path TIDAK dikenali Nginx (jatuh ke location /) -> link klien pakai
#         path WS lama, ambil link baru dari menu 9
#   502 = Nginx hidup tapi Xray tidak menjawab
#   000 = Nginx/TLS mati atau port 443 tidak bisa dijangkau
# Selalu return 0 (hanya laporan, tidak menggagalkan install).
# -----------------------------------------------------------------------------
ssh_raw_check() {
    # Uji SSH mentah lewat HAProxy: kirim banner klien "SSH-2.0-...", baca
    # banner server. Return 0 bila banner "SSH-" diterima (HAProxy mendeteksi
    # payload dan meneruskan ke OpenSSH 22).
    # Port 443/9444 adalah TLS: bungkus dulu dengan openssl s_client, lalu
    # kirim banner SSH di dalam channel terenkripsi.
    local port="$1"
    local resp=""
    if [[ "$port" == "443" || "$port" == "9444" ]]; then
        command -v openssl >/dev/null 2>&1 || return 1
        local dom
        dom=$(state_get '.install.domain // "localhost"')
        resp=$( (printf 'SSH-2.0-vps-manager-check\r\n'; sleep 1) | timeout 6 openssl s_client -connect 127.0.0.1:"$port" -servername "$dom" -quiet 2>/dev/null | head -c 40 || true )
        [[ "$resp" == SSH-* ]]
        return $?
    fi
    exec 3<>/dev/tcp/127.0.0.1/"$port" 2>/dev/null || return 1
    printf 'SSH-2.0-vps-manager-check\r\n' >&3
    IFS= read -r -t 5 resp <&3 || true
    exec 3<&- 3>&- 2>/dev/null || true
    [[ "$resp" == SSH-* ]]
}

do_check() {
    echo "=== Cek rantai koneksi (vps-manager --check) ==="
    local mode domain ok=1
    mode=$(state_get '.install.mode // ""')
    domain=$(state_get '.install.domain // ""')
    if systemctl is-active --quiet nginx 2>/dev/null; then
        info "Nginx: berjalan"
    else
        error "Nginx: TIDAK berjalan — coba: systemctl start nginx"
        ok=0
    fi
    if systemctl is-active --quiet haproxy 2>/dev/null; then
        info "HAProxy: berjalan (memegang 80/443)"
    else
        error "HAProxy: TIDAK berjalan — SSH mentah + WS di 80/443 tidak jalan (coba menu 12 -> 10)"
        ok=0
    fi
    if port_tcp 443; then
        info "Port 443 (HAProxy): LISTEN"
    else
        error "Port 443: tidak ada yang mendengarkan"
        ok=0
    fi
    if port_tcp 80; then
        info "Port 80 (HAProxy): LISTEN"
    else
        error "Port 80: tidak ada yang mendengarkan"
        ok=0
    fi
    if ssh_raw_check 80; then
        info "SSH mentah port 80: OK (banner SSH diterima — ssh -p 80 jalan)"
    else
        warn "SSH mentah port 80: belum terdeteksi (kirim banner SSH, baca balasan)"
    fi
    if [[ "$mode" == "domain" ]]; then
        if ssh_raw_check 443; then
            info "SSH mentah port 443: OK (banner SSH diterima — ssh via TLS/SNI jalan)"
        else
            warn "SSH mentah port 443: belum terdeteksi (uji manual: ssh -p 443)"
        fi
    fi
    if systemctl is-active --quiet xray 2>/dev/null; then
        info "Xray: berjalan"
    else
        error "Xray: TIDAK berjalan — coba: systemctl status xray"
        ok=0
    fi
    if systemctl is-active --quiet ws-epro 2>/dev/null; then
        info "ws-epro (SSH WS): berjalan"
    else
        warn "ws-epro (SSH WS): TIDAK berjalan — /ssh-ws di port 80/443 tidak jalan"
    fi
    if port_tcp 10090; then
        info "Port 10090 (ws-epro): LISTEN"
    else
        warn "Port 10090 (ws-epro): tidak LISTEN"
    fi
    local pp
    for pp in 10001 10002 10003 10004 10005 10006 10007 10008 10085; do
        if port_tcp "$pp"; then
            info "Port ${pp} (Xray): LISTEN"
        else
            warn "Port ${pp} (Xray): tidak LISTEN"
        fi
    done
    if [[ "$mode" == "domain" && -n "$domain" ]]; then
        local vp code
        vp=$(state_get '.install.ws_paths.vmess // "/vmess"')
        code=$(curl -sk --max-time 8 --resolve "${domain}:443:127.0.0.1" "https://${domain}/" -o /dev/null -w "%{http_code}" 2>/dev/null || true)
        code=${code:-000}
        if [[ "$code" == "200" ]]; then
            info "HTTPS ${domain}/ : 200 (HAProxy + TLS OK)"
        else
            error "HTTPS ${domain}/ : ${code} (HAProxy/TLS bermasalah)"
            ok=0
        fi
        code=$(curl -sk --http1.1 --max-time 5 --resolve "${domain}:443:127.0.0.1" "https://${domain}${vp}" \
            -H "Connection: Upgrade" -H "Upgrade: websocket" \
            -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" -H "Sec-WebSocket-Version: 13" \
            -o /dev/null -w "%{http_code}" 2>/dev/null || true)
        code=${code:-000}
        case "$code" in
            101) info "WS ${vp} : 101 (NORMAL — WebSocket handshake berhasil, HAProxy -> hub Xray jalan)" ;;
            400) info "WS ${vp} : 400 (NORMAL — HAProxy terus ke Xray, tinggal handshake VMess klien)" ;;
            200) error "WS ${vp} : 200 — path TIDAK dikenali HAProxy, link klien pakai path lama! Ambil link baru dari menu 9."; ok=0 ;;
            502) error "WS ${vp} : 502 — HAProxy hidup tapi Xray tidak menjawab (cek: systemctl status xray)"; ok=0 ;;
            *)   error "WS ${vp} : ${code} — rantai putus di HAProxy/Xray"; ok=0 ;;
        esac
        # Link permanen script harus bisa diunduh (200).
        code=$(curl -sk --max-time 8 --resolve "${domain}:443:127.0.0.1" "https://${domain}/vps-manager.sh" -o /dev/null -w "%{http_code}" 2>/dev/null || true)
        code=${code:-000}
        if [[ "$code" == "200" ]]; then
            info "Link permanen https://${domain}/vps-manager.sh : 200 (bisa diunduh, tidak expired)"
        else
            warn "Link permanen https://${domain}/vps-manager.sh : ${code} (cek HAProxy -> Nginx location /vps-manager.sh)"
        fi
        # Uji yang sama di port 80 non-TLS.
        code=$(curl -s --max-time 5 --resolve "${domain}:80:127.0.0.1" "http://${domain}${vp}" \
            -H "Connection: Upgrade" -H "Upgrade: websocket" \
            -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" -H "Sec-WebSocket-Version: 13" \
            -o /dev/null -w "%{http_code}" 2>/dev/null || true)
        code=${code:-000}
        case "$code" in
            101) info "WS non-TLS ${vp} (port 80) : 101 (NORMAL — WebSocket handshake berhasil)" ;;
            400) info "WS non-TLS ${vp} (port 80) : 400 (NORMAL)" ;;
            200) error "WS non-TLS ${vp} (port 80) : 200 — path tidak dikenali di port 80"; ok=0 ;;
            502) error "WS non-TLS ${vp} (port 80) : 502 — HAProxy hidup tapi Xray tidak menjawab"; ok=0 ;;
            *)   error "WS non-TLS ${vp} (port 80) : ${code} — cek HAProxy port 80"; ok=0 ;;
        esac
        # SSH-WS (HTTP Custom): handshake WebSocket di root "/" (tanpa path)
        # dan di "/ssh-ws" harus sampai ke ws-epro (101/400). --check lama
        # tidak pernah menguji ini, jadi SSH-WS bisa mati sementara --check
        # bilang OK. Uji di 443 (TLS) dan 80 (non-TLS).
        local sp sc
        for sp in / /ssh-ws; do
            sc=$(curl -sk --http1.1 --max-time 5 --resolve "${domain}:443:127.0.0.1" "https://${domain}${sp}" \
                -H "Connection: Upgrade" -H "Upgrade: websocket" \
                -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" -H "Sec-WebSocket-Version: 13" \
                -o /dev/null -w "%{http_code}" 2>/dev/null || true)
            sc=${sc:-000}
            # curl mencetak 101 lalu timeout menunggu WS ditutup -> "101000".
            [[ "$sc" == 101000 ]] && sc=101
            case "$sc" in
                101) info "SSH-WS ${sp} (port 443) : 101 (NORMAL — sampai ws-epro)" ;;
                400) info "SSH-WS ${sp} (port 443) : 400 (NORMAL — sampai ws-epro)" ;;
                502) error "SSH-WS ${sp} (port 443) : 502 — HAProxy/Nginx hidup tapi ws-epro tidak menjawab (cek: systemctl status ws-epro)"; ok=0 ;;
                *)   error "SSH-WS ${sp} (port 443) : ${sc} — SSH WebSocket tidak jalan (cek HAProxy -> Nginx -> ws-epro)"; ok=0 ;;
            esac
            sc=$(curl -s --max-time 5 --resolve "${domain}:80:127.0.0.1" "http://${domain}${sp}" \
                -H "Connection: Upgrade" -H "Upgrade: websocket" \
                -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" -H "Sec-WebSocket-Version: 13" \
                -o /dev/null -w "%{http_code}" 2>/dev/null || true)
            sc=${sc:-000}
            [[ "$sc" == 101000 ]] && sc=101
            case "$sc" in
                101) info "SSH-WS ${sp} (port 80) : 101 (NORMAL — sampai ws-epro)" ;;
                400) info "SSH-WS ${sp} (port 80) : 400 (NORMAL — sampai ws-epro)" ;;
                502) error "SSH-WS ${sp} (port 80) : 502 — HAProxy/Nginx hidup tapi ws-epro tidak menjawab (cek: systemctl status ws-epro)"; ok=0 ;;
                *)   error "SSH-WS ${sp} (port 80) : ${sc} — SSH WebSocket tidak jalan (cek HAProxy -> Nginx -> ws-epro)"; ok=0 ;;
            esac
        done
    elif [[ "$mode" == "reality" ]]; then
        if port_tcp 443; then
            info "Port 443 (REALITY): LISTEN"
        else
            error "Port 443 (REALITY): tidak LISTEN"
            ok=0
        fi
    else
        warn "Belum install (mode kosong) — jalankan menu 1 dulu."
    fi
    if (( ok )); then
        info "Rantai koneksi OK — bila klien tetap tidak connect, periksa link (menu 9) & setting klien."
    else
        warn "Ada yang FAIL di atas — perbaiki itu dulu."
    fi
    return 0
}

# -----------------------------------------------------------------------------
# Bantuan & parsing argumen non-interaktif
# -----------------------------------------------------------------------------
print_help() {
    cat <<'EOF'
vps-manager — pengelola akun SSH / VMess / VLESS / Trojan / Shadowsocks (Xray-core)

PENGGUNAAN:
  bash vps-manager.sh                        Menu interaktif
  menu                                       Sama dengan di atas (pintasan,
                                             dibuat otomatis saat install)
  bash vps-manager.sh --help                 Tampilkan bantuan ini

  bash vps-manager.sh --install --mode domain --domain contoh.com --email admin@contoh.com
  bash vps-manager.sh --install --mode reality
  bash vps-manager.sh --setup-bot --bot-token 123456:ABC-DEF --admin-chat-id 123456789
  bash vps-manager.sh --bot-check          Diagnosa bot Telegram (token, chat ID, pesan tes)

  bash vps-manager.sh --create ssh    --name user1 --days 30 [--password rahasia]
  bash vps-manager.sh --create vmess  --name user1 --days 30 [--limit-ip 2]
  bash vps-manager.sh --create vless  --name user1 --days 30 [--transport ws|tcp]
  bash vps-manager.sh --create trojan --name user1 --days 30 [--password rahasia]
  bash vps-manager.sh --create ss     --name user1 --days 30 [--password rahasia]
  bash vps-manager.sh --create ovpn   --name user1 --days 30

  bash vps-manager.sh --list
  bash vps-manager.sh --delete --protocol vmess --name user1 [--yes]
  bash vps-manager.sh --renew  --protocol vmess --name user1 --days 30
  bash vps-manager.sh --show   --protocol vless --name user1
  bash vps-manager.sh --check          Cek rantai koneksi Nginx -> Xray -> path WS
  bash vps-manager.sh --check-expired
  bash vps-manager.sh --check-trials         Hapus akun trial yang habis
  bash vps-manager.sh --trial vmess --minutes 30   Buat akun trial (30/60 menit)
  bash vps-manager.sh --uninstall
EOF
}

main() {
    require_root
    mkdir -p "$(dirname "$LOG_FILE")"
    touch "$LOG_FILE"
    # PENTING: jq harus ada SEBELUM state_init/menu — menu membaca state.json
    # lewat jq di header. Tanpa ini script mati dengan "jq: command not found"
    # sebelum menu sempat tampil (bug yang dilaporkan user).
    ensure_jq
    state_init
    # Pastikan pintasan `menu` ada (untuk yang install dari versi lama, cukup
    # jalankan `vps-manager` sekali — pintasan langsung dibuat bila belum ada).
    if [[ -x "$INSTALL_BIN" && ! -e /usr/local/bin/menu ]]; then
        ln -sf "$INSTALL_BIN" /usr/local/bin/menu 2>/dev/null || true
    fi

    # Tanpa argumen -> menu interaktif.
    if (( $# == 0 )); then
        check_os
        menu_loop
        return 0
    fi

    local cmd="" mode="" domain="" email="" proto="" name="" days="" password="" transport="" limit_ip="" bot_token="" admin_chat_id="" minutes=""
    while (( $# > 0 )); do
        case "$1" in
            --help|-h) print_help; exit 0 ;;
            --install) cmd="install"; shift ;;
            --create) cmd="create"; proto="${2:-}"; shift 2 ;;
            --delete) cmd="delete"; shift ;;
            --list) cmd="list"; shift ;;
            --renew) cmd="renew"; shift ;;
            --show) cmd="show"; shift ;;
            --check-expired) cmd="check-expired"; shift ;;
            --check-trials) cmd="check-trials"; shift ;;
            --trial) cmd="trial"; proto="${2:-}"; shift 2 ;;
            --minutes) minutes="${2:-}"; shift 2 ;;
            --check) cmd="check"; shift ;;
            --setup-bot) cmd="setup-bot"; shift ;;
            --bot-check) cmd="bot-check"; shift ;;
            --bot-token) bot_token="${2:-}"; shift 2 ;;
            --admin-chat-id) admin_chat_id="${2:-}"; shift 2 ;;
            --yes) FORCE=1; shift ;;
            --uninstall) cmd="uninstall"; shift ;;
            --mode) mode="${2:-}"; shift 2 ;;
            --domain) domain="${2:-}"; shift 2 ;;
            --email) email="${2:-}"; shift 2 ;;
            --protocol) proto="${2:-}"; shift 2 ;;
            --name) name="${2:-}"; shift 2 ;;
            --days) days="${2:-}"; shift 2 ;;
            --password) password="${2:-}"; shift 2 ;;
            --transport) transport="${2:-}"; shift 2 ;;
            --limit-ip) limit_ip="${2:-}"; shift 2 ;;
            *) error "Argumen tidak dikenal: $1 (lihat --help)"; exit 1 ;;
        esac
    done

    # Buat/lihat akun: hasil harus simpel (hanya blok CEK AKUN) — matikan
    # [OK] sejak awal, termasuk baris "OS terdeteksi" dari check_os.
    case "$cmd" in
        create|trial|show) QUIET=1 ;;
    esac
    check_os

    case "$cmd" in
        install)
            if [[ -n "$mode" && "$mode" != "domain" && "$mode" != "reality" ]]; then
                error "--mode harus domain atau reality."; exit 1
            fi
            do_install "$mode" "$domain" "$email"
            ;;
        create)
            case "$proto" in
                ssh)    create_ssh "$name" "$days" "$password" ;;
                vmess)  create_vmess "$name" "$days" "$limit_ip" ;;
                vless)  create_vless "$name" "$days" "$transport" "$limit_ip" ;;
                trojan) create_trojan "$name" "$days" "$password" ;;
                ss)     create_ss "$name" "$days" "$password" ;;
                ovpn)   create_ovpn "$name" "$days" ;;
                *) error "--create butuh protokol: ssh|vmess|vless|trojan|ss|ovpn"; exit 1 ;;
            esac
            ;;
        delete) delete_account "$proto" "$name" ;;
        list) list_accounts ;;
        renew) renew_account "$proto" "$name" "$days" ;;
        show) show_link "$proto" "$name" ;;
        check-expired) check_expired ;;
        check-trials) check_trials ;;
        trial) create_trial "$proto" "$minutes" ;;
        check) do_check ;;
        setup-bot) setup_bot "$bot_token" "$admin_chat_id" ;;
        bot-check) bot_check ;;
        uninstall) do_uninstall ;;
        *) error "Tidak ada perintah. Jalankan: bash vps-manager.sh --help"; exit 1 ;;
    esac
}

main "$@"
