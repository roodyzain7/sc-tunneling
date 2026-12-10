#!/usr/bin/env bash
# install.sh — Instalasi Bot Telegram Remote Control VPS (khusus admin)
# v1.0.0 (10 Des 2026)
# Dijalankan di VPS (Ubuntu 22.04/24.04 atau Debian 12) sebagai root:
#   sudo bash install.sh
#
# Yang dilakukan (idempotent — aman dijalankan ulang):
#   1. Salin bot.py + README ke /opt/bot-remote
#   2. Buat config.json dari config.example.json bila belum ada (mode 600);
#      bila sudah ada, nilai lama (token, admin) dipertahankan.
#   3. Minta TOKEN bot Telegram + ADMIN_CHAT_ID (atau dari env
#      BOT_REMOTE_TOKEN / BOT_REMOTE_ADMIN_ID), simpan HANYA di config.json.
#   4. Tulis systemd unit bot-remote.service, enable + restart
#
# Token TIDAK PERNAH ditulis ke file lain dan tidak di-echo ke layar.
# Akun dibuat via CLI vps-manager (harus sudah terpasang di VPS ini);
# bot memanggil "vps-manager --create/--show/--renew/--delete/--list".

set -euo pipefail

INSTALL_DIR="${BOT_REMOTE_INSTALL_DIR:-/opt/bot-remote}"
SYSTEMD_DIR="${BOT_REMOTE_SYSTEMD_DIR:-/etc/systemd/system}"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVICE="bot-remote"

log()  { echo -e "\e[1;32m[+]\e[0m $*"; }
warn() { echo -e "\e[1;33m[!]\e[0m $*" >&2; }
die()  { echo -e "\e[1;31m[x]\e[0m $*" >&2; exit 1; }

[[ "$(id -u)" -eq 0 ]] || die "Jalankan sebagai root (sudo)."
[[ -f "$SRC_DIR/bot.py" ]] || die "bot.py tidak ditemukan di $SRC_DIR."
[[ -f "$SRC_DIR/config.example.json" ]] || die "config.example.json tidak ditemukan di $SRC_DIR."
command -v python3 >/dev/null 2>&1 || die "python3 tidak ditemukan."
python3 -m py_compile "$SRC_DIR/bot.py" || die "bot.py gagal py_compile."

mkdir -p "$INSTALL_DIR" "$SYSTEMD_DIR"
cp "$SRC_DIR/bot.py" "$INSTALL_DIR/bot.py"
chmod 755 "$INSTALL_DIR/bot.py"
cp "$SRC_DIR/config.example.json" "$INSTALL_DIR/config.example.json"
[[ -f "$SRC_DIR/README.md" ]] && cp "$SRC_DIR/README.md" "$INSTALL_DIR/README.md"

# --- config.json (jangan timpa nilai lama) ------------------------------
if [[ ! -f "$INSTALL_DIR/config.json" ]]; then
    cp "$INSTALL_DIR/config.example.json" "$INSTALL_DIR/config.json"
    chmod 600 "$INSTALL_DIR/config.json"
    log "config.json dibuat dari contoh (mode 600)."
else
    chmod 600 "$INSTALL_DIR/config.json"
    log "config.json sudah ada — nilai lama dipertahankan."
fi

# --- minta token + admin id (env didahulukan, lalu prompt) --------------
TOKEN="${BOT_REMOTE_TOKEN:-}"
ADMIN_ID="${BOT_REMOTE_ADMIN_ID:-}"
if python3 -c "import json,sys; sys.exit(0 if json.load(open('$INSTALL_DIR/config.json')).get('bot_token') else 1)"; then
    need_token=0
else
    need_token=1
fi
if python3 -c "import json,sys; sys.exit(0 if json.load(open('$INSTALL_DIR/config.json')).get('admin_chat_id') else 1)"; then
    need_admin=0
else
    need_admin=1
fi

if [[ "$need_token" -eq 1 ]]; then
    if [[ -z "$TOKEN" ]]; then
        if [[ -t 0 ]]; then
            echo "Masukkan TOKEN bot Telegram (dari @BotFather, tidak ditampilkan saat diketik):"
            read -r -s -p "Token: " TOKEN; echo
        else
            warn "bot_token kosong dan tidak ada input interaktif — set env BOT_REMOTE_TOKEN lalu jalankan ulang, atau isi manual di $INSTALL_DIR/config.json."
        fi
    fi
    if [[ -n "$TOKEN" ]]; then
        BOT_REMOTE_TOKEN_SET="$TOKEN" python3 - "$INSTALL_DIR/config.json" <<'PYEOF'
import json, os, sys
p = sys.argv[1]
cfg = json.load(open(p))
cfg["bot_token"] = os.environ["BOT_REMOTE_TOKEN_SET"]
json.dump(cfg, open(p, "w"), indent=2, ensure_ascii=False)
PYEOF
        chmod 600 "$INSTALL_DIR/config.json"
        unset TOKEN BOT_REMOTE_TOKEN_SET
        log "Token bot disimpan ke config.json (mode 600)."
    fi
fi

if [[ "$need_admin" -eq 1 ]]; then
    if [[ -z "$ADMIN_ID" ]]; then
        if [[ -t 0 ]]; then
            read -r -p "ADMIN_CHAT_ID Telegram kamu (angka, dari @userinfobot): " ADMIN_ID || true
        else
            warn "admin_chat_id kosong dan tidak ada input interaktif — set env BOT_REMOTE_ADMIN_ID atau isi manual di $INSTALL_DIR/config.json."
        fi
    fi
    if [[ -n "$ADMIN_ID" ]]; then
        if [[ "$ADMIN_ID" =~ ^[0-9]+$ ]]; then
            BOT_REMOTE_ADMIN_SET="$ADMIN_ID" python3 - "$INSTALL_DIR/config.json" <<'PYEOF'
import json, os, sys
p = sys.argv[1]
cfg = json.load(open(p))
cfg["admin_chat_id"] = int(os.environ["BOT_REMOTE_ADMIN_SET"])
json.dump(cfg, open(p, "w"), indent=2, ensure_ascii=False)
PYEOF
            chmod 600 "$INSTALL_DIR/config.json"
            log "admin_chat_id disimpan ke config.json."
        else
            warn "ADMIN_CHAT_ID harus angka — dilewati, isi manual di config.json."
        fi
    fi
fi
unset ADMIN_ID BOT_REMOTE_ADMIN_SET 2>/dev/null || true

# --- vps-manager -------------------------------------------------------
if command -v vps-manager >/dev/null 2>&1; then
    log "vps-manager terdeteksi: $(command -v vps-manager)"
    if ! vps-manager --check >/dev/null 2>&1; then
        warn "vps-manager ada tapi --check gagal. Pastikan menu 1 selesai dan Xray jalan (vps-manager --check)."
    fi
else
    warn "vps-manager TIDAK ditemukan di PATH. Bot tidak bisa buatkan akun sampai vps-manager terpasang (install dari repo roodyzain7/sc-tunneling, lalu menu 1 dengan domain). Bot tetap jalan tapi semua perintah akun akan gagal."
fi

# --- systemd -----------------------------------------------------------
cat > "$SYSTEMD_DIR/$SERVICE.service" <<EOF
[Unit]
Description=Bot Telegram Remote Control VPS (khusus admin) v1.0.0
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=$INSTALL_DIR
ExecStart=/usr/bin/python3 $INSTALL_DIR/bot.py $INSTALL_DIR/config.json
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

if [[ "${BOT_REMOTE_SKIP_SYSTEMD:-0}" != "1" ]] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
    systemctl enable --now "$SERVICE" 2>/dev/null || systemctl restart "$SERVICE" || true
    sleep 2
    if systemctl is-active --quiet "$SERVICE"; then
        log "Service $SERVICE AKTIF."
    else
        warn "Service $SERVICE belum aktif. Cek: journalctl -u $SERVICE -n 50 --no-pager"
        journalctl -u "$SERVICE" -n 20 --no-pager 2>/dev/null || true
    fi
else
    warn "systemctl dilewati (mode tes / tidak tersedia). Jalankan manual di VPS: systemctl daemon-reload && systemctl enable --now $SERVICE"
fi

echo
log "Selesai. File di $INSTALL_DIR, config di $INSTALL_DIR/config.json (mode 600)."
log "Perintah cek: systemctl status $SERVICE | journalctl -u $SERVICE -f"
