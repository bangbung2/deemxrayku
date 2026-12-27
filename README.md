# DeemXray Ku

Installer Xray + NoobzVPN dengan panel web untuk **VPS ber-IP publik**. Ini versi VPS dari DeemXray NAT: tidak memakai Cloudflare Tunnel.

## Kebutuhan

- Ubuntu 22.04+ atau Debian 12+, x86_64, akses root
- Port terbuka: TCP 80, TCP 443, dan UDP 53 (untuk DNSTT)
- Domain dengan record berikut, **DNS only / tanpa proxy**:

| Tipe | Nama | Isi |
|---|---|---|
| A | `vpn.contoh.com` | IP VPS |
| NS | `ns-vpn.contoh.com` | `vpn.contoh.com` (hanya untuk DNSTT) |

## Instal

### Installer Baru (v1.1.2 — Xray 26.11.9)

```bash
curl -fsSL https://github.com/bangbung2/deemxrayku/releases/latest/download/install.sh -o install.sh
bash install.sh --domain vpn.contoh.com --ns ns-vpn.contoh.com
```

### Installer Lama (v1.0.1 — Xray 25.10.15)

```bash
curl -fsSL https://github.com/bangbung2/deemxrayku/releases/download/v1.0.1/install.sh -o install-old.sh
bash install-old.sh --domain vpn.contoh.com --ns ns-vpn.contoh.com
```

Tersedia juga di rilis terbaru sebagai `install-new.sh` dan `install-old.sh`.

Tanpa opsi, installer akan bertanya. Di akhir muncul alamat panel dan password admin (sekali saja).
Menjalankan installer lagi berfungsi sebagai update: akun dan login tetap.

Sertifikat SSL langsung ditembak ke Let's Encrypt saat instalasi. Bila belum berhasil
(misalnya DNS belum mengarah ke VPS), installer memasang timer `deemxray-certauto` yang
menembak ulang otomatis tiap 15 menit sampai aktif, lalu nonaktif sendiri — tidak perlu
lagi menjalankan `deemxray cert` manual.

## Panel

`https://DOMAIN/panel/`

- Buat, ubah, perpanjang, blokir, dan hapus akun VPN
- Masa aktif, kuota, batas IP bersamaan, pemakaian trafik, status online
- Link siap salin, kode QR, dan link langganan
- Admin tambahan dan reseller dengan jatah akun; reseller hanya melihat akunnya sendiri
- Status server, restart service, riwayat aktivitas

## Protokol

| Protokol | Transport | Port |
|---|---|---|
| VLESS, VMess, Trojan | WebSocket, HTTPUpgrade | 443 TLS, 80 |
| VLESS | XHTTP (HTTP/2) | 443 TLS |
| VLESS | DNSTT | UDP 53 |
| NoobzVPN | TCP | 443 TLS, 80 |

Identifier NoobzVPN: `deemxray`.

Link DNSTT yang dihasilkan panel memakai `qtype=SPF` (respons raw, lebih cepat dan
lebih konsisten lewat resolver operator daripada TXT). Resolver pada link tetap
`1.1.1.1:53`; ganti dengan resolver operator bila perlu — yang penting ukuran
respons tidak melebihi EDNS yang diminta resolver, karena respons besar yang
terfragmentasi sering dibuang operator (gejala: hanya konek di operator tertentu).

Mode NAT / front terpisah (backend tanpa IP publik, misalnya di balik tunnel):
lihat [`front/README.md`](front/README.md).

## Perintah

```
deemxray status | restart | log
deemxray password [NAMA]     buat atau reset password admin
deemxray cert                ambil sertifikat Let's Encrypt (manual)
deemxray cert-auto           tembak sertifikat SSL otomatis (sekali jalan)
deemxray backup [FILE]
deemxray restore FILE
deemxray uninstall
```

## Yang perlu diketahui

- Akun yang diblokir atau habis langsung ditolak untuk koneksi baru. Koneksi yang sedang berjalan diputus dalam sekitar 1 menit dengan merestart Xray, jadi pengguna Xray lain ikut tersambung ulang sebentar.
- Batas IP: akun yang melewati batas pada 3 pemeriksaan berturut-turut (sekitar 90 detik) ditangguhkan 10 menit. Lewat DNSTT, IP yang terlihat adalah alamat koneksi yang dilaporkan Xray, bukan selalu IP asli pengguna.
- Trafik port 80 dan DNSTT tidak dienkripsi TLS. Pakai port 443 bila memungkinkan.
- Pengguna VPN tidak bisa menjangkau jaringan privat dan API internal server melalui Xray.
- Binary Xray yang dipakai adalah build custom dengan DNSTT. Lihat [NOTICE.md](NOTICE.md).
- Timer `deemxray-certauto` hanya berjalan selama sertifikat Let's Encrypt belum aktif; setelah aktif (termasuk perpanjangan otomatis oleh certbot) timer berhenti dengan sendirinya.

## Pengembangan

```bash
python3 -B -m unittest discover -s tests
scripts/build-release.sh /path/ke/xray
```

Lisensi: MIT untuk kode di repo ini, lihat [NOTICE.md](NOTICE.md) untuk komponen lain.
