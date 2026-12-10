#!/bin/bash
# setup-1ftunnel-slowdns.sh — SlowDNS 1FTunnel untuk sc-tunneling.
#
# Mengganti listener UDP 53 dari SlowDNS HC (binary `slowdns`) ke dnstt-server
# khusus 1FTunnel (binary NEXUS/1FORCR, fork dnstt dengan app-lock +
# domain terpisah 1FTunnel / HC). Satu listener UDP 53 saja yang bisa
# jalan — jadi ini MODE SWITCH, bukan service paralel:
#
#   Mode 1FTunnel (script ini): dnstt-server pegang UDP 53 publik.
#     - SSH 1FTunnel: ns1ft.<domain> -> upstream sslh 127.0.0.1:2222
#       -> SSH 22.
#     - Xray 1FTunnel: x1ft.<domain> -> -xray-route langsung ke inbound
#       WS (VLESS 10002, VMess 10001, Trojan 10003). 1FTunnel pakai WS
#       port 80 untuk VLESS/VMess/Trojan SlowDNS (bukan TCP).
#       TERBUKTI JALAN di sg1 10 Des 2026 (VLESS connect 16:39 WIB).
#       Jangan arahkan -xray-route ke inbound TCP SlowDNS (10086/
#       10087/10088) — flag itu memang buat WebSocket. Jangan juga
#       lewat mux sslh (10089) untuk Xray — mux merusak header VLESS
#       ("invalid request version").
#     - domain HC   : slow.<domain>  -> didelegasikan dnstt ke binary HC
#       yang dipindah ke loopback 127.0.0.1:5301, jadi akun HC tetap jalan.
#   Mode HC (kembali): --back-to-hc — dnstt berhenti, binary HC kembali
#     pegang UDP 53 publik seperti sebelum script ini dijalankan.
#
# BINARY TIDAK DIBUNDEL DI REPO — dan memang tidak boleh: binary ini milik
# NEXUS/1FORCR, lisensinya terikat VPS terdaftar (38.17.125.126) dan berakhir
# 11 Des 2026. Operator menyalin sendiri binary itu dari VPS NEXUS-nya:
#
#   scp root@38.17.125.126:/usr/local/lib/sc-1forcr/dnstt-server \
#       /root/dnstt-server-1ftunnel
#
# lalu script ini memverifikasi SHA-256-nya sebelum memasang. Keypair dnstt
# dibuat FRESH di VPS target (bukan disalin dari VPS NEXUS) — tiap VPS
# punya kunci sendiri.
#
# Pakai:
#   bash setup-1ftunnel-slowdns.sh [--binary /root/dnstt-server-1ftunnel]
#       [--domain sg1.roodyzain.web.id] [--dry-run] [--back-to-hc]
#   --dry-run hanya mencetak rencana + cek SHA, tanpa mengubah sistem.
#
# Catatan: desain ini sudah diperbaiki dari hasil live sg1 10 Des 2026 —
# VLESS 1FTunnel connect 16:39 WIB (x1ft -> -xray-route -> vless-ws
# 10002, link WS port 80). VMess/Trojan pakai jalur sama (x1ft ->
# vmess-ws 10001 / trojan-ws 10003), belum dites HP.

set -euo pipefail

DNSTT_SHA256="f23b4453a07c128f130e3a01ad01bf63b172897ffa72f9df9a951f930c331b24"
DNSTT_DIR="/root/slowdns-1ftunnel"
DNSTT_BIN="/root/slowdns-1ftunnel/dnstt-server"
HC_DIR="/root/slowdns"
HC_BIN="/root/slowdns/slowdns"
HC_LOOPBACK_PORT=5301
STATE_FILE="/etc/vps-manager/state.json"

BIN_SRC="/root/dnstt-server-1ftunnel"
DOMAIN=""
DRY_RUN=0
BACK_TO_HC=0

info()  { echo "[1FTUNNEL] $*"; }
warn()  { echo "[1FTUNNEL] PERINGATAN: $*" >&2; }
error() { echo "[1FTUNNEL] GAGAL: $*" >&2; exit 1; }
run()   { if [[ "$DRY_RUN" == "1" ]]; then echo "  [dry-run] $*"; else eval "$*"; fi; }

usage() {
    sed -n '1,40p' "$0" | sed 's/^# \?//'
    echo "Opsi: --binary PATH --domain DOMAIN --dry-run --back-to-hc --help"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --binary)      BIN_SRC="$2"; shift 2 ;;
        --domain)      DOMAIN="$2"; shift 2 ;;
        --dry-run)     DRY_RUN=1; shift ;;
        --back-to-hc)  BACK_TO_HC=1; shift ;;
        --help|-h)     usage; exit 0 ;;
        *) error "Opsi tidak dikenal: $1 (coba --help)" ;;
    esac
done

[[ "$DRY_RUN" == "1" ]] || [[ "$(id -u)" == "0" ]] || error "Jalankan sebagai root (atau pakai --dry-run untuk melihat rencana)."

# --- Domain utama: dari --domain, atau state vps-manager -------------------
if [[ -z "$DOMAIN" ]]; then
    if [[ -f "$STATE_FILE" ]] && command -v jq >/dev/null 2>&1; then
        DOMAIN=$(jq -r '.install.domain // ""' "$STATE_FILE" 2>/dev/null || true)
    fi
fi
[[ -n "$DOMAIN" ]] || error "Domain utama belum ketahuan — isi --domain, mis. --domain sg1.roodyzain.web.id"
[[ "$DOMAIN" =~ ^[a-z0-9.-]+$ ]] || error "Format domain tidak valid: $DOMAIN"

SSH_DOMAIN="ns1ft.$DOMAIN"
XRAY_DOMAIN="x1ft.$DOMAIN"
HC_DOMAIN=$(jq -r '.install.slowdns_domain // ""' "$STATE_FILE" 2>/dev/null || true)
[[ -n "$HC_DOMAIN" ]] || HC_DOMAIN="slow.$DOMAIN"

# --- Kembali ke mode HC ------------------------------------------------------
if [[ "$BACK_TO_HC" == "1" ]]; then
    info "Kembali ke mode HC: dnstt berhenti, SlowDNS HC kembali ke UDP 53."
    run "systemctl stop slowdns-1ftunnel 2>/dev/null || true"
    run "systemctl disable slowdns-1ftunnel 2>/dev/null || true"
    run "systemctl stop slowdns-hc-loopback 2>/dev/null || true"
    run "systemctl disable slowdns-hc-loopback 2>/dev/null || true"
    run "systemctl restart slowdns 2>/dev/null || systemctl start slowdns 2>/dev/null || true"
    run "mkdir -p '$DNSTT_DIR'"
    run "echo hc > '$DNSTT_DIR/mode' 2>/dev/null || true"
    info "Mode HC aktif lagi (cek: systemctl status slowdns)."
    exit 0
fi

# --- 1. Binary: harus dari operator, verifikasi SHA -------------------------
[[ -f "$BIN_SRC" ]] || error "Binary dnstt tidak ada di $BIN_SRC — salin dulu dari VPS NEXUS (lihat header script)."
GOT=$(sha256sum "$BIN_SRC" 2>/dev/null | awk '{print $1}')
[[ "$GOT" == "$DNSTT_SHA256" ]] || error "Checksum binary TIDAK COCOK (dapat $GOT) — batal pasang. Jangan pakai binary lain."
info "Binary terverifikasi (SHA-256 cocok, dnstt khusus 1FTunnel)."

# --- 2. Bind IP publik (cloud NAT: IP publik tidak ada di interface lokal) ---
BIND_IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}')
[[ -n "$BIND_IP" ]] || BIND_IP=$(hostname -I 2>/dev/null | awk '{print $1}')
[[ -n "$BIND_IP" ]] || BIND_IP="0.0.0.0"
info "Rencana (domain utama $DOMAIN):"
info "  1FTunnel SSH : $SSH_DOMAIN (NS $SSH_DOMAIN -> $DOMAIN)"
info "  1FTunnel Xray: $XRAY_DOMAIN (NS $XRAY_DOMAIN -> $DOMAIN, -xray-route ke WS 10001/10002/10003)"
info "  HC domain  : $HC_DOMAIN (didelegasikan ke HC loopback 127.0.0.1:$HC_LOOPBACK_PORT)"
info "  dnstt listen UDP $BIND_IP:53 -> sslh 127.0.0.1:2222 (SSH) + xray-route (Xray WS)"

if [[ "$DRY_RUN" == "1" ]]; then
    info "Dry-run selesai — tidak ada yang diubah. Jalankan tanpa --dry-run untuk memasang."
    exit 0
fi

# --- 3. Pasang binary + keypair fresh ---------------------------------------
mkdir -p "$DNSTT_DIR"
install -m 0755 "$BIN_SRC" "$DNSTT_BIN"
if [[ ! -f "$DNSTT_DIR/server.key" || ! -f "$DNSTT_DIR/server.pub" ]]; then
    "$DNSTT_BIN" -gen-key -privkey-file "$DNSTT_DIR/server.key" -pubkey-file "$DNSTT_DIR/server.pub" \
        || error "Gagal buat keypair dnstt."
    chmod 600 "$DNSTT_DIR/server.key" 2>/dev/null || true
fi
PUBKEY=$(cat "$DNSTT_DIR/server.pub" 2>/dev/null || true)

# --- 4. HC binary pindah ke loopback (supaya UDP 53 bebas untuk dnstt) ------
# Service `slowdns` lama dimatikan; HC jalan lagi sebagai
# `slowdns-hc-loopback` di 127.0.0.1:5301 (tanpa iptables NOTRACK — loopback).
if [[ -x "$HC_BIN" && -f "$HC_DIR/server.key" ]]; then
    systemctl stop slowdns 2>/dev/null || true
    systemctl disable slowdns 2>/dev/null || true
    cat > /etc/systemd/system/slowdns-hc-loopback.service <<EOF
[Unit]
Description=SlowDNS HC (loopback, didelegasikan dnstt 1FTunnel)
After=network-online.target
Wants=network-online.target
[Service]
WorkingDirectory=$HC_DIR
ExecStart=$HC_BIN -udp 127.0.0.1:$HC_LOOPBACK_PORT -privkey-file $HC_DIR/server.key $HC_DOMAIN 127.0.0.1:2222
Restart=on-failure
RestartSec=5s
LimitNOFILE=1048576
[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload 2>/dev/null || true
    systemctl enable slowdns-hc-loopback 2>/dev/null || true
    systemctl restart slowdns-hc-loopback 2>/dev/null || systemctl start slowdns-hc-loopback 2>/dev/null \
        || warn "slowdns-hc-loopback gagal start — HC mungkin mati, dnstt tetap jalan (cek: systemctl status slowdns-hc-loopback)."
else
    warn "Binary/key HC tidak ditemukan ($HC_BIN) — delegasi HC dilewati; dnstt tetap dipasang tanpa -hc-domain."
    HC_DOMAIN=""
fi

# --- 4b. Buffer UDP besar (biar paket DNS tidak drop saat ramai) -----------
# MTU dnstt sudah optimal (default 1232); yang kecil adalah buffer UDP
# sistem (default 208KB). Naikkan ke 2MB, persisten lewat sysctl.d.
cat > /etc/sysctl.d/99-roodyzain-slowdns.conf <<'EOF'
# SlowDNS: buffer UDP besar supaya paket DNS tidak drop saat ramai.
net.core.rmem_max = 2097152
net.core.wmem_max = 2097152
net.core.rmem_default = 262144
net.core.wmem_default = 262144
net.ipv4.udp_mem = 4096 16384 33554432
EOF
sysctl -p /etc/sysctl.d/99-roodyzain-slowdns.conf 2>/dev/null || true

# --- 5. Service dnstt-1ftunnel di UDP 53 ------------------------------------
DNSTT_ARGS="-udp $BIND_IP:53 -privkey-file $DNSTT_DIR/server.key"
[[ -n "$HC_DOMAIN" ]] && DNSTT_ARGS="$DNSTT_ARGS -hc-domain $HC_DOMAIN -hc-upstream 127.0.0.1:$HC_LOOPBACK_PORT"
DNSTT_ARGS="$DNSTT_ARGS -xray-domain $XRAY_DOMAIN -xray-route /vless=127.0.0.1:10002,/vmess=127.0.0.1:10001,/trojan=127.0.0.1:10003"
cat > /etc/systemd/system/slowdns-1ftunnel.service <<EOF
[Unit]
Description=SlowDNS 1FTunnel (dnstt khusus 1FTunnel, UDP 53)
After=network-online.target
Wants=network-online.target
[Service]
WorkingDirectory=$DNSTT_DIR
ExecStart=$DNSTT_BIN $DNSTT_ARGS $SSH_DOMAIN 127.0.0.1:2222
Restart=on-failure
RestartSec=5s
LimitNOFILE=1048576
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload 2>/dev/null || true
systemctl enable slowdns-1ftunnel 2>/dev/null || true
systemctl restart slowdns-1ftunnel 2>/dev/null || systemctl start slowdns-1ftunnel 2>/dev/null \
    || error "slowdns-1ftunnel gagal start — cek: systemctl status slowdns-1ftunnel (port 53 mungkin dipakai layanan lain)."
sleep 1
echo "1ftunnel" > "$DNSTT_DIR/mode"
ufw allow 53/udp 2>/dev/null || true

# --- 6. Laporan --------------------------------------------------------------
echo
echo "=== SLOWDNS 1FTUNNEL AKTIF ==="
echo "Nameserver SSH (1FTunnel) : $SSH_DOMAIN"
echo "Nameserver Xray (1FTunnel): $XRAY_DOMAIN"
echo "DNS Server                : ${DOMAIN} / IP VPS ini"
echo "Public Key                : $PUBKEY"
[[ -n "$HC_DOMAIN" ]] && echo "HC domain (tetap jalan): $HC_DOMAIN"
echo
echo "Record DNS yang WAJIB ada di penyedia domain (Cloudflare):"
echo "  NS  ns1ft  -> $DOMAIN   (DNS Only)"
echo "  NS  x1ft   -> $DOMAIN   (DNS Only)"
echo
echo "Klien 1FTunnel: SSH pakai Nameserver $SSH_DOMAIN; VLESS/VMess/"
echo "Trojan pakai Nameserver $XRAY_DOMAIN. DNS Server = IP VPS,"
echo "Public Key di atas, Type 1F. Link 1FTunnel pakai WS port 80."
echo "Kembali ke HC kapan saja: bash $0 --back-to-hc"
