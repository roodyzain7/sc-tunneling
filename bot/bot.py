#!/usr/bin/env python3
# bot.py — Bot Telegram Remote Control VPS (khusus admin)
# v1.0.0 (10 Des 2026)
#
# Kelola akun VPN di VPS lewat Telegram: buat, lihat, perpanjang,
# hapus, dan kirim ulang config akun. Hanya admin (admin_chat_id di
# config.json) yang dilayani; chat lain diabaikan tanpa balasan sama
# sekali.
#
# Akun dibuat via CLI vps-manager (harus sudah terpasang di VPS ini).
# Python 3.10, stdlib saja, tanpa database — state percakapan hanya
# di memori (dict); restart bot menghilangkan input yang tertunda.
#
# Jalankan: python3 bot.py /opt/bot-remote/config.json
#   (tanpa argumen — default /opt/bot-remote/config.json)
# Install: bash install.sh (systemd service bot-remote).

import html
import json
import logging
import os
import re
import secrets
import shutil
import signal
import string
import subprocess
import sys
import time
import urllib.error
import urllib.request

VERSION = "1.0.0"
TG_API = "https://api.telegram.org"
TG_MSG_LIMIT = 3900
STATE_FILE = "/etc/vps-manager/state.json"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("bot-remote")

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

PROTO_LABEL = {"ssh": "SSH", "vless": "VLESS",
               "vmess": "VMess", "trojan": "Trojan"}
PROTO_ORDER = ("ssh", "vless", "vmess", "trojan")


def esc(s):
    return html.escape(str(s or ""), quote=False)


def clean_cli_error(stderr, limit=300):
    """Ambil pesan error vps-manager yang berguna: baris "[X] ..."
    (tanpa kode warna ANSI); bila tidak ada, baris terakhir yang
    tidak kosong."""
    text = ANSI_RE.sub("", stderr or "")
    xs = [ln.strip() for ln in text.splitlines()
          if ln.strip().startswith("[X]")]
    if xs:
        msg = " ".join(x[3:].strip() for x in xs)
    else:
        rest = [ln.strip() for ln in text.splitlines() if ln.strip()]
        msg = rest[-1] if rest else ""
    return msg[:limit] or "Perintah vps-manager gagal."


ACCOUNT_NAME_RE = re.compile(r"[a-z_][a-z0-9_-]{0,31}")


def valid_account_name(name):
    """(ok, alasan) — nama akun: 1-32 karakter, huruf kecil, angka,
    _ dan -, diawali huruf kecil atau _, tanpa spasi."""
    if not name:
        return False, "Nama tidak boleh kosong."
    if len(name) > 32:
        return False, "Nama terlalu panjang — maks 32 karakter."
    if not ACCOUNT_NAME_RE.fullmatch(name):
        return False, ("Nama hanya boleh huruf kecil, angka, _ dan -, "
                       "diawali huruf kecil atau _ (tanpa spasi).")
    return True, ""


def valid_days(text):
    """'30' -> 30; kosong -> 30 (default); None bila bukan angka
    atau di luar 1-365."""
    t = (text or "").strip()
    if t == "":
        return 30
    if not t.isdigit():
        return None
    n = int(t)
    return n if 1 <= n <= 365 else None


def gen_ssh_password(n=12):
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(n))


def keyboard(rows):
    return {"inline_keyboard": rows}


def btn(text, data):
    return {"text": text, "callback_data": data}


# ---------------------------------------------------------------- Telegram
class Telegram:
    """Wrapper raw Bot API (long polling), tanpa library luar."""

    def __init__(self, token):
        self.token = token

    def _url(self, method):
        return f"{TG_API}/bot{self.token}/{method}"

    def call(self, method, payload=None, timeout=30):
        data = None
        headers = {}
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(
            self._url(method), data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", "replace")
            log.warning("Telegram %s HTTP %s: %s", method, e.code,
                        body[:300])
            return {"ok": False, "error_code": e.code,
                    "description": body[:300]}
        except Exception as e:  # jaringan putus, timeout, dsb.
            log.warning("Telegram %s error: %s", method, e)
            return {"ok": False, "description": str(e)}

    def get_updates(self, offset, timeout=30):
        return self.call(
            "getUpdates",
            {"offset": offset, "timeout": timeout,
             "allowed_updates": ["message", "callback_query"]},
            timeout=timeout + 10)

    def send_message(self, chat_id, text, reply_markup=None):
        payload = {"chat_id": chat_id, "text": text, "parse_mode": "HTML"}
        if reply_markup:
            payload["reply_markup"] = reply_markup
        return self.call("sendMessage", payload)

    def answer_callback(self, callback_id, text=""):
        return self.call("answerCallbackQuery",
                         {"callback_query_id": callback_id, "text": text})

    def edit_text(self, chat_id, message_id, text, reply_markup=None):
        payload = {"chat_id": chat_id, "message_id": message_id,
                   "text": text, "parse_mode": "HTML"}
        if reply_markup is not None:
            payload["reply_markup"] = reply_markup
        return self.call("editMessageText", payload)

    def delete_message(self, chat_id, message_id):
        return self.call("deleteMessage",
                         {"chat_id": chat_id, "message_id": message_id})


# ------------------------------------------------------------- vps-manager
class VpsManager:
    """Backend akun via CLI vps-manager. Semua panggilan non-interaktif
    (stdin=/dev/null) dan dibatasi timeout; sukses dinilai dari
    exit code 0."""

    SCHEMES = {"vless": "vless://", "vmess": "vmess://",
               "trojan": "trojan://", "ss": "ss://",
               "dnstt": "dnstt://"}
    PROTOCOLS = ("ssh", "vless", "vmess", "trojan")

    def __init__(self, binary="vps-manager"):
        self.binary = (binary or "vps-manager").strip()
        self.path = shutil.which(self.binary) or (
            "/usr/local/bin/vps-manager"
            if os.path.isfile("/usr/local/bin/vps-manager") else "")

    def available(self):
        return bool(self.path)

    def describe(self):
        return f"vps-manager ({self.path or 'tidak ditemukan'})"

    def _run(self, args, timeout=120):
        if not self.path:
            return 1, "", "vps-manager tidak ditemukan di PATH."
        try:
            p = subprocess.run(
                [self.path] + args, stdin=subprocess.DEVNULL,
                capture_output=True, text=True, timeout=timeout)
            return p.returncode, p.stdout or "", p.stderr or ""
        except subprocess.TimeoutExpired:
            return 1, "", f"vps-manager timeout (>{timeout}s)."
        except Exception as e:
            return 1, "", f"Gagal jalankan vps-manager: {e}"

    def account_exists(self, proto, name):
        rc, out, err = self._run(
            ["--show", "--protocol", proto, "--name", name])
        return rc == 0, out, err

    def create(self, proto, name, days, password=None):
        args = ["--create", proto, "--name", name, "--days", str(days)]
        if password:
            args += ["--password", password]
        return self._run(args)

    def renew(self, proto, name, days):
        return self._run(["--renew", "--protocol", proto,
                          "--name", name, "--days", str(days)])

    def show(self, proto, name):
        return self._run(["--show", "--protocol", proto, "--name", name])

    def delete(self, proto, name):
        return self._run(["--delete", "--protocol", proto,
                          "--name", name, "--yes"])

    def list_accounts(self, proto):
        """[(nama, expiry, status)] untuk satu protokol, urut expiry.
        Baca state.json langsung (bot jalan sebagai root, file mode
        600); bila tidak bisa dibaca, fallback ke tabel
        `vps-manager --list`. Kembalikan None bila keduanya gagal."""
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            out = []
            for a in data.get("accounts", []):
                if (a.get("protocol") or "").lower() != proto:
                    continue
                out.append((a.get("name", ""), a.get("expiry", "-"),
                            a.get("status", "")))
            out.sort(key=lambda t: t[1])
            return out
        except Exception:
            pass
        rc, out, err = self._run(["--list"])
        if rc != 0:
            return None
        rows = []
        for ln in (out or "").splitlines():
            parts = ln.split()
            if len(parts) >= 3 and parts[0].lower() == proto:
                rows.append((parts[1], parts[2],
                             parts[3] if len(parts) > 3 else ""))
        rows.sort(key=lambda t: t[1])
        return rows

    @classmethod
    def clean_cek_block(cls, output):
        """Bersihkan blok CEK AKUN dari stdout vps-manager: buang kode
        warna ANSI dan baris kosong di tepi. Isi blok TIDAK diubah."""
        text = ANSI_RE.sub("", output or "")
        lines = text.splitlines()
        while lines and not lines[0].strip():
            lines.pop(0)
        while lines and not lines[-1].strip():
            lines.pop()
        return "\n".join(lines)

    @classmethod
    def extract_full_delivery(cls, proto, output):
        """Yang dikirim ke admin: SELURUH blok CEK AKUN dari stdout
        vps-manager, dibersihkan dari ANSI. Berlaku untuk semua
        protokol."""
        return cls.clean_cek_block(output)

    def create_or_extend(self, name, proto, days, password=None,
                         create_only=False):
        """Buat akun baru; bila akun sudah ada, perpanjang expiry-nya
        di tempat. Kembalikan (ok, pesan, teks config). create_only=True
        (pembelian pertama dengan nama pilihan): bila nama sudah ada di
        VPS — baik saat dicek maupun balapan saat --create — JANGAN
        me-renew akun itu; kembalikan error supaya admin memilih nama
        lain."""
        if not ACCOUNT_NAME_RE.fullmatch(name or ""):
            return False, f"Nama akun tidak valid: {name}", ""
        if proto not in self.PROTOCOLS:
            return False, f"Protokol tidak didukung: {proto}", ""
        if not self.available():
            return False, ("vps-manager tidak ditemukan. Install dulu "
                           "lalu restart bot."), ""
        exists, _out, _err = self.account_exists(proto, name)
        if exists:
            if create_only:
                return False, (
                    f"Nama akun {name} sudah dipakai — "
                    "pilih nama lain."), ""
            rc, _o, err = self.renew(proto, name, days)
            if rc != 0:
                return False, "Gagal perpanjang: " + clean_cli_error(err), ""
            rc, out, err = self.show(proto, name)
            if rc != 0:
                return False, ("Akun diperpanjang tapi config tidak "
                               "didapat: " + clean_cli_error(err)), ""
            return True, "Akun diperpanjang", \
                self.extract_full_delivery(proto, out)
        rc, out, err = self.create(proto, name, days, password)
        if rc == 0:
            return True, "Akun dibuat", \
                self.extract_full_delivery(proto, out)
        if "sudah ada" in err:
            if create_only:
                return False, (
                    f"Nama akun {name} sudah dipakai — "
                    "pilih nama lain."), ""
            rc2, _o, err2 = self.renew(proto, name, days)
            if rc2 == 0:
                rc3, out3, err3 = self.show(proto, name)
                if rc3 == 0:
                    return True, "Akun diperpanjang", \
                        self.extract_full_delivery(proto, out3)
                return False, ("Akun diperpanjang tapi config tidak "
                               "didapat: " + clean_cli_error(err3)), ""
        return False, "Gagal buat akun: " + clean_cli_error(err), ""


def delivery_html(block):
    """Ubah blok CEK AKUN teks polos jadi HTML Telegram: teks biasa,
    TANPA <pre> — tiap baris link dibungkus <code> (disentuh = salin
    link itu saja), nilai id/password di baris detail juga <code>,
    begitu juga nilai config SSH (WEBSOCKET/SSL/DNSTT). Baris lain
    teks biasa (di-escape)."""
    out = []
    for ln in (block or "").splitlines():
        s = ln.strip()
        is_link = any(s.startswith(sch)
                      for sch in VpsManager.SCHEMES.values())
        if is_link:
            out.append(f"<code>{esc(s)}</code>")
            continue
        m = re.match(r"^(\s*(?:id|Password)\s*:\s*)(\S+)\s*$", ln)
        if m:
            out.append(f"{esc(m.group(1))}"
                       f"<code>{esc(m.group(2))}</code>")
            continue
        m = re.match(
            r"^(\s*(?:SSH WEBSOCKET|SSH SSL|SSH DNSTT)\s*:\s*)"
            r"(\S+)\s*$", ln)
        if m:
            out.append(f"{esc(m.group(1))}"
                       f"<code>{esc(m.group(2))}</code>")
            continue
        out.append(esc(ln))
    return "\n".join(out)


def split_text(text, limit=TG_MSG_LIMIT):
    """Pecah teks panjang per baris supaya tiap pesan <= limit.
    Tidak pernah membelah satu baris (tag <code> tetap utuh)."""
    lines = (text or "").splitlines()
    chunks, cur = [], ""
    for ln in lines:
        add = ln if not cur else "\n" + ln
        if len(cur) + len(add) > limit and cur:
            chunks.append(cur)
            cur = ln
        else:
            cur += add
    if cur or not chunks:
        chunks.append(cur)
    return chunks


# ---------------------------------------------------------------- bot logic
class RemoteBot:
    """Bot remote control VPS — khusus admin. State percakapan hanya
    di memori (dict chat_id -> {step, proto, name}); restart bot
    menghilangkan input yang tertunda."""

    def __init__(self, cfg):
        self.cfg = cfg
        self.admin_id = int(cfg.get("admin_chat_id") or 0)
        self.tg = Telegram(cfg.get("bot_token") or "")
        self.backend = VpsManager()
        self.state = {}
        self.offset = 0

    # -- pengiriman --------------------------------------------------
    def _send_text(self, chat_id, text, reply_markup=None):
        chunks = split_text(text)
        for i, chunk in enumerate(chunks):
            kb = reply_markup if i == len(chunks) - 1 else None
            self.tg.send_message(chat_id, chunk, reply_markup=kb)

    def _edit_or_send(self, chat_id, message_id, text, reply_markup=None):
        res = self.tg.edit_text(chat_id, message_id, text, reply_markup)
        if not res.get("ok"):
            self._send_text(chat_id, text, reply_markup)

    def _send_delivery(self, chat_id, proto, name, block, header):
        """Kirim blok config akun dalam SATU pesan (dipecah bila
        melebihi batas Telegram): teks biasa tanpa <pre>, tiap link
        dan nilai config SSH dibungkus <code>."""
        label = PROTO_LABEL.get(proto, proto)
        head = f"{header} — <b>{esc(name)}</b> ({label})\n\n"
        if proto == "ssh":
            intro = "Config (HTTP Custom — SSH WebSocket/SSL/DNSTT):\n"
            outro = ("\n\nCara pakai: buka HTTP Custom → isi SSH Host "
                     "dengan baris SSH WEBSOCKET (port 80) atau SSH SSL "
                     "(port 443) di atas; untuk jalur DNS pakai baris "
                     "SSH DNSTT (port 53) + setting SlowDNS di bawahnya.")
        else:
            intro = ("Ketuk config di bawah untuk menyalin, lalu import "
                     "ke v2rayNG:\n")
            outro = ("\n\nCara pakai: buka v2rayNG → + → Import Config "
                     "from Clipboard → pilih salah satu config di atas "
                     "(TLS / NO TLS / GRPC) → Connect.")
        self._send_text(chat_id, f"{head}{intro}"
                        f"{delivery_html(block)}{outro}")

    # -- menu --------------------------------------------------------
    def _main_menu_text(self):
        return (
            "🤖 <b>Bot Remote VPS</b>\n"
            "Kelola akun VPN di VPS lewat Telegram.\n\n"
            "Pilih menu di bawah. Perintah:\n"
            "/start — menu utama\n"
            "/batal — batalkan input yang tertunda")

    def _main_menu_kb(self):
        return keyboard([
            [btn("➕ Buat Akun", "create")],
            [btn("📋 List Akun", "list")],
            [btn("🔄 Perpanjang", "renew")],
            [btn("🗑 Hapus Akun", "del")],
            [btn("🔗 Link Akun", "link")],
        ])

    def _send_main_menu(self, chat_id):
        self._send_text(chat_id, self._main_menu_text(),
                        self._main_menu_kb())

    def _edit_main_menu(self, chat_id, message_id):
        self._edit_or_send(chat_id, message_id, self._main_menu_text(),
                           self._main_menu_kb())

    def _proto_picker_kb(self, action):
        rows = [[btn(PROTO_LABEL[p], f"{action}:{p}")]
                for p in PROTO_ORDER]
        rows.append([btn("⬅️ Kembali", "menu:main")])
        return keyboard(rows)

    def _edit_proto_picker(self, chat_id, message_id, action, title):
        self._edit_or_send(
            chat_id, message_id,
            f"<b>{esc(title)}</b>\n\nPilih protokol:",
            self._proto_picker_kb(action))

    def _account_picker(self, chat_id, message_id, action, proto, title):
        """Tampilkan akun protokol sebagai tombol; None bila daftar
        tidak bisa dibaca, [] bila kosong."""
        accounts = self.backend.list_accounts(proto)
        if accounts is None:
            self._edit_or_send(
                chat_id, message_id,
                "❌ Tidak bisa membaca daftar akun "
                "(state.json / vps-manager tidak bisa dibaca).",
                keyboard([[btn("⬅️ Kembali", action)]]))
            return
        if not accounts:
            self._edit_or_send(
                chat_id, message_id,
                f"Belum ada akun {PROTO_LABEL[proto]}.",
                keyboard([[btn("⬅️ Kembali", action)]]))
            return
        rows = [[btn(f"{name} (exp {exp})",
                     f"{action}_pick:{proto}:{name}")]
                for name, exp, _st in accounts]
        rows.append([btn("⬅️ Kembali", action)])
        self._edit_or_send(
            chat_id, message_id,
            f"<b>{esc(title)}</b> — {PROTO_LABEL[proto]} "
            f"({len(accounts)} akun)\n\nPilih akun:",
            keyboard(rows))

    # -- alur buat akun ----------------------------------------------
    def _ask_name(self, chat_id, proto):
        self.state[chat_id] = {"step": "await_name", "proto": proto}
        self._send_text(
            chat_id,
            f"Buat akun <b>{PROTO_LABEL[proto]}</b> — ketik nama akun.\n\n"
            "Aturan nama: huruf kecil, angka, _ dan -, tanpa spasi, "
            "maks 32 karakter, diawali huruf kecil atau _.\n\n"
            "Ketik /batal untuk batalkan.",
            keyboard([[btn("❌ Batal", "menu:main")]]))

    def _on_name(self, chat_id, st, text):
        proto = st["proto"]
        name = (text or "").strip()
        ok, reason = valid_account_name(name)
        if not ok:
            self._send_text(
                chat_id,
                f"❌ {esc(reason)}\n\nKetik nama lain, atau /batal.")
            return
        exists, _out, _err = self.backend.account_exists(proto, name)
        if exists:
            self._send_text(
                chat_id,
                f"❌ Nama <b>{esc(name)}</b> sudah dipakai. "
                "Pilih nama lain, atau /batal.")
            return
        self.state[chat_id] = {"step": "await_days",
                               "proto": proto, "name": name}
        self._send_text(
            chat_id,
            f"Nama: <b>{esc(name)}</b> ({PROTO_LABEL[proto]})\n\n"
            "Ketik masa aktif (hari, 1-365).",
            keyboard([[btn("30 hari (default)", "cday:30")],
                      [btn("❌ Batal", "menu:main")]]))

    def _on_days(self, chat_id, st, text, renew=False):
        days = valid_days(text)
        if days is None:
            self._send_text(
                chat_id,
                "❌ Jumlah hari tidak valid — ketik angka 1-365, "
                "atau ketuk tombol default.")
            return
        if renew:
            self._do_renew(chat_id, st["proto"], st["name"], days)
        else:
            self._do_create(chat_id, st["proto"], st["name"], days)

    def _do_create(self, chat_id, proto, name, days):
        self.state.pop(chat_id, None)
        password = gen_ssh_password() if proto == "ssh" else None
        ok, msg, delivery = self.backend.create_or_extend(
            name, proto, days, password=password, create_only=True)
        if not ok:
            self._send_text(
                chat_id,
                f"❌ Gagal buat akun: {esc(msg)}")
            self._send_main_menu(chat_id)
            return
        self._send_delivery(chat_id, proto, name, delivery,
                            f"✅ Akun {PROTO_LABEL[proto]} dibuat "
                            f"({days} hari)")

    # -- alur perpanjang ----------------------------------------------
    def _ask_renew_days(self, chat_id, proto, name):
        self.state[chat_id] = {"step": "await_renew_days",
                               "proto": proto, "name": name}
        self._send_text(
            chat_id,
            f"Perpanjang <b>{esc(name)}</b> ({PROTO_LABEL[proto]}) — "
            "ketik tambahan hari (1-365).",
            keyboard([[btn("30 hari", "rday:30")],
                      [btn("❌ Batal", "menu:main")]]))

    def _do_renew(self, chat_id, proto, name, days):
        self.state.pop(chat_id, None)
        rc, _out, err = self.backend.renew(proto, name, days)
        if rc != 0:
            self._send_text(
                chat_id,
                f"❌ Gagal perpanjang: {esc(clean_cli_error(err))}")
            self._send_main_menu(chat_id)
            return
        rc2, out2, err2 = self.backend.show(proto, name)
        if rc2 != 0:
            self._send_text(
                chat_id,
                "✅ Akun diperpanjang, tapi config terbaru tidak "
                f"didapat: {esc(clean_cli_error(err2))}")
            self._send_main_menu(chat_id)
            return
        block = VpsManager.extract_full_delivery(proto, out2)
        self._send_delivery(chat_id, proto, name, block,
                            f"✅ Akun {PROTO_LABEL[proto]} diperpanjang "
                            f"({days} hari)")

    # -- routing update ----------------------------------------------
    def handle_update(self, update):
        msg = update.get("message") or {}
        query = update.get("callback_query") or {}
        if query:
            user = query.get("from", {})
            if int(user.get("id") or 0) != self.admin_id:
                return  # bukan admin: abaikan total, tanpa balasan
            self.handle_callback(query)
            return
        if msg:
            chat = msg.get("chat", {})
            if int(chat.get("id") or 0) != self.admin_id:
                return  # bukan admin: abaikan total, tanpa balasan
            self.handle_message(msg)

    def handle_message(self, msg):
        chat_id = msg["chat"]["id"]
        text = (msg.get("text") or "").strip()
        if text == "/start":
            self.state.pop(chat_id, None)
            self._send_main_menu(chat_id)
            return
        if text == "/batal":
            self.state.pop(chat_id, None)
            self._send_main_menu(chat_id)
            return
        st = self.state.get(chat_id)
        if not st:
            self._send_main_menu(chat_id)
            return
        step = st.get("step")
        if step == "await_name":
            self._on_name(chat_id, st, text)
        elif step == "await_days":
            self._on_days(chat_id, st, text, renew=False)
        elif step == "await_renew_days":
            self._on_days(chat_id, st, text, renew=True)
        else:
            self.state.pop(chat_id, None)
            self._send_main_menu(chat_id)

    def handle_callback(self, query):
        chat_id = query["message"]["chat"]["id"]
        message_id = query["message"]["message_id"]
        data = query.get("data") or ""
        self.tg.answer_callback(query["id"])
        parts = data.split(":")
        head = parts[0]

        if head == "menu" and len(parts) > 1 and parts[1] == "main":
            self.state.pop(chat_id, None)
            self._edit_main_menu(chat_id, message_id)
            return

        if head == "create":
            if len(parts) == 1:
                self._edit_proto_picker(chat_id, message_id,
                                        "create", "Buat Akun")
            else:
                self._ask_name(chat_id, parts[1])
            return

        if head == "cday":
            st = self.state.get(chat_id)
            if not st or st.get("step") != "await_days":
                self._send_main_menu(chat_id)
                return
            self._do_create(chat_id, st["proto"], st["name"],
                            int(parts[1]))
            return

        if head == "list":
            if len(parts) == 1:
                self._edit_proto_picker(chat_id, message_id,
                                        "list", "List Akun")
            else:
                accounts = self.backend.list_accounts(parts[1])
                if accounts is None:
                    self._edit_or_send(
                        chat_id, message_id,
                        "❌ Tidak bisa membaca daftar akun "
                        "(state.json / vps-manager tidak bisa dibaca).",
                        keyboard([[btn("⬅️ Kembali", "list")]]))
                elif not accounts:
                    self._edit_or_send(
                        chat_id, message_id,
                        f"Belum ada akun {PROTO_LABEL[parts[1]]}.",
                        keyboard([[btn("⬅️ Kembali", "list")]]))
                else:
                    lines = [f"📋 <b>Akun {PROTO_LABEL[parts[1]]}</b> "
                             f"({len(accounts)}):"]
                    for name, exp, stt in accounts:
                        lines.append(
                            f"• <b>{esc(name)}</b> — exp {esc(exp)}"
                            + (f" ({esc(stt)})" if stt else ""))
                    self._edit_or_send(
                        chat_id, message_id, "\n".join(lines),
                        keyboard([[btn("⬅️ Kembali", "list")]]))
            return

        if head == "renew":
            if len(parts) == 1:
                self._edit_proto_picker(chat_id, message_id,
                                        "renew", "Perpanjang")
            else:
                self._account_picker(chat_id, message_id, "renew",
                                     parts[1], "Perpanjang Akun")
            return

        if head == "renew_pick":
            self._ask_renew_days(chat_id, parts[1], parts[2])
            return

        if head == "rday":
            st = self.state.get(chat_id)
            if not st or st.get("step") != "await_renew_days":
                self._send_main_menu(chat_id)
                return
            self._do_renew(chat_id, st["proto"], st["name"],
                           int(parts[1]))
            return

        if head == "del":
            if len(parts) == 1:
                self._edit_proto_picker(chat_id, message_id,
                                        "del", "Hapus Akun")
            else:
                self._account_picker(chat_id, message_id, "del",
                                     parts[1], "Hapus Akun")
            return

        if head == "del_pick":
            self._edit_or_send(
                chat_id, message_id,
                f"Hapus akun <b>{esc(parts[2])}</b> "
                f"({PROTO_LABEL[parts[1]]})?\n"
                "Akun dan confignya akan dihapus permanen.",
                keyboard([
                    [btn("✅ Ya, hapus",
                         f"del_yes:{parts[1]}:{parts[2]}")],
                    [btn("❌ Batal", "menu:main")]]))
            return

        if head == "del_yes":
            rc, _out, err = self.backend.delete(parts[1], parts[2])
            if rc == 0:
                self._edit_or_send(
                    chat_id, message_id,
                    f"✅ Akun <b>{esc(parts[2])}</b> "
                    f"({PROTO_LABEL[parts[1]]}) sudah dihapus.",
                    keyboard([[btn("⬅️ Menu Utama", "menu:main")]]))
            else:
                self._edit_or_send(
                    chat_id, message_id,
                    "❌ Gagal hapus akun: "
                    f"{esc(clean_cli_error(err))}",
                    keyboard([[btn("⬅️ Menu Utama", "menu:main")]]))
            return

        if head == "link":
            if len(parts) == 1:
                self._edit_proto_picker(chat_id, message_id,
                                        "link", "Link Akun")
            else:
                self._account_picker(chat_id, message_id, "link",
                                     parts[1], "Link Akun")
            return

        if head == "link_pick":
            rc, out, err = self.backend.show(parts[1], parts[2])
            if rc != 0:
                self._send_text(
                    chat_id,
                    "❌ Gagal ambil config: "
                    f"{esc(clean_cli_error(err))}")
                return
            block = VpsManager.extract_full_delivery(parts[1], out)
            self._send_delivery(chat_id, parts[1], parts[2], block,
                                "🔗 Link Akun")
            return
        # callback tidak dikenal → abaikan

    # -- polling ------------------------------------------------------
    def _discard_pending(self):
        """Buang update yang menumpuk selama bot mati, supaya tidak
        ada aksi yang terulang saat start."""
        offset = 0
        for _ in range(20):
            res = self.tg.get_updates(offset, timeout=1)
            if not res.get("ok"):
                return
            result = res.get("result", [])
            if not result:
                return
            offset = max(int(u.get("update_id", 0))
                         for u in result) + 1
        self.offset = offset

    def run(self):
        log.info("Bot remote jalan. Admin: %s, backend: %s",
                 self.admin_id, self.backend.describe())
        if not self.backend.available():
            log.warning("vps-manager tidak ditemukan — buat akun akan "
                        "gagal sampai vps-manager terpasang.")
        self._discard_pending()
        while True:
            res = self.tg.get_updates(self.offset)
            if not res.get("ok"):
                desc = str(res.get("description", ""))
                if res.get("error_code") == 401:
                    log.error("Token bot salah (401). Periksa bot_token "
                              "di config.json lalu restart.")
                    sys.exit(1)
                log.warning("getUpdates gagal: %s — coba lagi 5 dtk",
                            desc[:200])
                time.sleep(5)
                continue
            for update in res.get("result", []):
                self.offset = max(
                    self.offset, int(update.get("update_id", 0)) + 1)
                try:
                    self.handle_update(update)
                except Exception:
                    log.exception("Gagal proses update %s",
                                  update.get("update_id"))


def load_config(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def main():
    cfg_path = sys.argv[1] if len(sys.argv) > 1 else \
        "/opt/bot-remote/config.json"
    try:
        cfg = load_config(cfg_path)
    except FileNotFoundError:
        log.error("Config tidak ditemukan: %s — jalankan install.sh dulu.",
                  cfg_path)
        sys.exit(1)
    except json.JSONDecodeError as e:
        log.error("Config rusak (%s): %s", cfg_path, e)
        sys.exit(1)
    if not cfg.get("bot_token"):
        log.error("bot_token kosong di %s — isi token bot Telegram dulu.",
                  cfg_path)
        sys.exit(1)
    if not cfg.get("admin_chat_id"):
        log.error("admin_chat_id kosong di %s — isi chat ID admin dulu.",
                  cfg_path)
        sys.exit(1)

    def _stop(signum, frame):
        log.info("Berhenti (sinyal %s).", signum)
        sys.exit(0)

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    RemoteBot(cfg).run()


if __name__ == "__main__":
    main()
