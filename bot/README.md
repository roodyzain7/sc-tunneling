# Bot Remote VPS — Telegram Remote Control (khusus admin)

**Versi: v1.0.0** (10 Des 2026)

Bot Telegram untuk mengelola akun VPN di VPS lewat Telegram. Khusus
admin — hanya `admin_chat_id` yang dilayani, chat lain diabaikan tanpa
balasan sama sekali. Bot ini tidak menjual akun: tidak ada pembayaran,
harga, atau top-up. Akun dibuat via CLI `vps-manager` (harus sudah
terpasang di VPS).

## Menu

Kirim `/start` ke bot, lalu pilih:

| Menu | Fungsi |
|---|---|
| ➕ Buat Akun | Pilih protokol (SSH/VLESS/VMess/Trojan) → ketik nama → ketik masa aktif hari (1-365, default 30) → akun langsung jadi, blok config dikirim. Password SSH dibuat acak otomatis (12 karakter). |
| 📋 List Akun | Pilih protokol → daftar akun (nama + tanggal expired). |
| 🔄 Perpanjang | Pilih protokol → pilih akun → ketik tambahan hari → blok config terbaru dikirim. |
| 🗑 Hapus Akun | Pilih protokol → pilih akun → konfirmasi → akun dihapus. |
| 🔗 Link Akun | Pilih protokol → pilih akun → blok config dikirim ulang. |

Perintah: `/start` (menu utama), `/batal` (batalkan input yang
tertunda, kembali ke menu). State percakapan hanya di memori —
restart bot menghilangkan input yang tertunda.

Blok config dikirim sebagai teks biasa (tanpa blok monospace): tiap
link dan nilai config SSH dibungkus kode — disentuh langsung menyalin
link/config itu saja.

## Install di VPS

```bash
# 1. Salin folder ini ke VPS (atau clone repo), lalu:
cd bot-remote
sudo bash install.sh
```

`install.sh` (idempotent, aman dijalankan ulang) akan:
- Menyalin `bot.py` + `README.md` ke `/opt/bot-remote`.
- Membuat `/opt/bot-remote/config.json` (mode 600) dari contoh bila
  belum ada; nilai lama tidak pernah ditimpa.
- Meminta token bot Telegram (dari @BotFather) dan `admin_chat_id`
  (angka, dari @userinfobot) bila belum terisi — bisa juga lewat env
  `BOT_REMOTE_TOKEN` / `BOT_REMOTE_ADMIN_ID`.
- Menulis dan menyalakan service systemd `bot-remote`.

Cek status: `systemctl status bot-remote` /
`journalctl -u bot-remote -f`.

## Config

`/opt/bot-remote/config.json` (mode 600):

```json
{
  "bot_token": "123456:ABC-DEF...",
  "admin_chat_id": 123456789
}
```

Hanya dua kunci itu. Token tidak pernah ditulis ke file lain.

## Update

Salin `bot.py` baru ke folder ini, lalu jalankan ulang
`sudo bash install.sh` (config lama dipertahankan), atau langsung:

```bash
sudo cp bot.py /opt/bot-remote/bot.py
sudo systemctl restart bot-remote
```

## Catatan

- Bot jalan sebagai `root` (systemd) supaya bisa membaca
  `/etc/vps-manager/state.json` (mode 600) untuk List Akun.
- Buat akun SSH: password dibuat acak 12 karakter dan tampil di blok
  config (WEBSOCKET/SSL/DNSTT).
- Saat bot start, update Telegram yang menumpuk selama bot mati
  dibuang supaya tidak ada aksi yang terulang.
