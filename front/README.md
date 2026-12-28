# Mode front terpisah (backend tanpa IP publik)

Dipakai bila server DeemXray berjalan di mesin tanpa IP publik langsung
(NAT, PaaS, container). Satu VPS ber-IP publik menjadi "front" untuk
port 53/80/443, backend dihubungi lewat tunnel SSH terbalik (reverse).

```
client ──UDP/TCP 53──▶ front (dnsmix) ──TCP 5353──▶ tunnel SSH ──▶ backend: tcp2udp ──UDP──▶ xray :53
client ──TCP 80/443──▶ front (HAProxy passthrough) ──▶ tunnel SSH ──▶ backend HAProxy :80/:443
```

## Komponen

- `dnsmix/` — server DNS (UDP+TCP :53) di front. Menjawab lokal: A apex &
  ns-host, NS + SOA untuk apex dan ns-host, DS/DNSKEY kosong
  (selalu dengan bit **AA**, NOERROR — resolver ketat tidak menganggapnya lame). Query lain di bawah
  domain diteruskan ke backend; NXDOMAIN dari backend dilengkapi SOA
  agar resolver publik menerimanya sebagai jawaban otoritatif yang benar.
  Koneksi ke backend memakai pool persisten (setup koneksi/channel SSH
  per query sangat mahal). Ringkasan `stats60s` (jumlah forward, error,
  rata-rata/maks ukuran respons) ditulis ke log tiap menit.
- `tcp2udp/` — relay kecil di backend: listener TCP `127.0.0.1:5355`
  meneruskan query DNS ber-frame TCP ke UDP `127.0.0.1:53` milik xray,
  karena inbound DNSTT xray hanya mendengarkan UDP.

EDNS boost (`-boost-edns`, default **0 = mati**) membesarkan EDNS pada
query yang diteruskan. **Biarkan mati**: respons yang melebihi EDNS
resolver perantara (umumnya ±1232) dan terfragmentasi sering dibuang
operator — gejalanya DNSTT hanya konek di operator tertentu. Patuhi
EDNS client; kecepatan kemudian ditentukan RTT front↔backend.

## Backend (tanpa IP publik)

```bash
bash install.sh --domain vpn.contoh.com --ns ns-vpn.contoh.com --listen-ip 0.0.0.0
# build & jalankan relay (systemd / supervisor / watchdog sesuai platform):
go build -o /usr/local/bin/tcp2udp ./tcp2udp
/usr/local/bin/tcp2udp 127.0.0.1:5355 127.0.0.1:53
# tunnel keluar ke front (kunci SSH; port tujuan sesuaikan bila 22 diblokir platform):
ssh -N -T -p 2222 -o ServerAliveInterval=10 -o ExitOnForwardFailure=yes \
  -R 5353:127.0.0.1:5355 -R 18080:127.0.0.1:80 -R 18443:127.0.0.1:443 root@FRONT
```

Sertifikat Let's Encrypt diterbitkan lewat port 80 front →
tunnel → HAProxy backend (challenge standalone :8080 seperti biasa).

## Front (VPS ber-IP publik)

```bash
go build -trimpath -ldflags="-s -w" -o /usr/local/bin/dnsmix ./dnsmix
```

Unit systemd (`/etc/systemd/system/dnsmix.service`):

```ini
[Unit]
Description=DNS mix front (public 53 to deemxray backend via tunnel)
After=network.target

[Service]
ExecStart=/usr/local/bin/dnsmix -domain vpn.contoh.com -ns ns-vpn.contoh.com -apex-a FRONT_IP -backend 127.0.0.1:5353
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

HAProxy front cukup passthrough TCP:

```
listen http80
  bind *:80
  server be 127.0.0.1:18080
listen https443
  bind *:443
  server be 127.0.0.1:18443
```

Record DNS di zona parent:

| Tipe | Nama | Isi |
|---|---|---|
| A | `vpn.contoh.com` | IP front |
| A | `ns-vpn.contoh.com` | IP front (glue) |
| NS | `vpn.contoh.com` | `ns-vpn.contoh.com` |
| NS | `ns-vpn.contoh.com` | `ns-vpn.contoh.com` (delegasi mandiri; wajib agar subtree ns diteruskan ke front oleh resolver publik) |

Catatan: port 53 front harus bebas dari stub resolver (mis. systemd-resolved).
