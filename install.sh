#!/usr/bin/env bash
# Installer DeemXray Ku untuk VPS ber-IP publik (Ubuntu 22.04+ / Debian 12+, x86_64).
#   bash install.sh [--domain vpn.contoh.com] [--ns ns-vpn.contoh.com] [--admin admin] [--listen-ip IP]
set -Eeuo pipefail

RELEASE="@VERSION@"
BUNDLE_SHA256="@BUNDLE_SHA256@"
REPO="bangbung2/deemxrayku"
NOOBZ_COMMIT=1fa45a5d1c2034631b8df1d42dd12d8b9ef74a0f
NOOBZ_SHA256=43e21e6f148bf317c2ea704511fe6334cf58ab5750ebbbfd4c7877d13ede6777
LIB=/usr/local/lib/deemxray
ETC=/etc/deemxray
PEM=/etc/haproxy/certs/deemxray.pem

say() { printf '\n==> %s\n' "$*"; }
warn() { printf 'PERINGATAN: %s\n' "$*" >&2; }
die() { printf 'Gagal: %s\n' "$*" >&2; exit 1; }
trap 'echo "Instalasi berhenti di baris $LINENO. Aman untuk dijalankan ulang." >&2' ERR

DOMAIN=${DOMAIN:-} NS_DOMAIN=${NS_DOMAIN:-} ADMIN=${ADMIN:-admin} NS_SET=0 LISTEN_IP_OVERRIDE=${LISTEN_IP_OVERRIDE:-}
[ -z "$NS_DOMAIN" ] || NS_SET=1
while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN=${2:?}; shift 2 ;;
    --ns) NS_DOMAIN=${2?}; NS_SET=1; shift 2 ;;
    --admin) ADMIN=${2:?}; shift 2 ;;
    --listen-ip) LISTEN_IP_OVERRIDE=${2:?}; shift 2 ;;
    *) die "opsi tidak dikenal: $1" ;;
  esac
done

[ "$(id -u)" = 0 ] || die "jalankan sebagai root"
[ "$(uname -m)" = x86_64 ] || die "hanya mendukung x86_64"
[ -d /run/systemd/system ] || die "butuh systemd"
. /etc/os-release
case "$ID:${VERSION_ID%%.*}" in
  ubuntu:2[2-9]|debian:1[2-9]) ;;
  *) die "butuh Ubuntu 22.04+ atau Debian 12+ (terdeteksi $PRETTY_NAME)" ;;
esac

old() { [ ! -f "$ETC/config.json" ] || python3 -c 'import json,sys;print(json.load(open("/etc/deemxray/config.json")).get(sys.argv[1],""))' "$1"; }
[ -n "$DOMAIN" ] || DOMAIN=$(old domain)
[ "$NS_SET" = 1 ] || NS_DOMAIN=$(old ns_domain)
if [ -z "$DOMAIN" ]; then
  read -rp "Domain (record A ke IP VPS ini): " DOMAIN </dev/tty
  read -rp "Domain NS untuk DNSTT (kosongkan bila tidak dipakai): " NS_DOMAIN </dev/tty
fi
DOMAIN=${DOMAIN,,} NS_DOMAIN=${NS_DOMAIN,,}
RE='^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$'
[[ $DOMAIN =~ $RE ]] || die "domain tidak valid: $DOMAIN"
[ -z "$NS_DOMAIN" ] || [[ $NS_DOMAIN =~ $RE ]] || die "domain NS tidak valid: $NS_DOMAIN"
[ "$DOMAIN" != "$NS_DOMAIN" ] || die "domain NS harus berbeda dari domain utama"

LISTEN_IP=$(ip -4 route get 1.1.1.1 | grep -oP 'src \K[0-9.]+')
PUBLIC_IP=$(curl -4fsS -m 10 https://api.ipify.org || echo "$LISTEN_IP")
# --listen-ip menang; saat update, listen_ip lama dipertahankan (penting untuk server NAT).
if [ -n "$LISTEN_IP_OVERRIDE" ]; then
  LISTEN_IP=$LISTEN_IP_OVERRIDE
elif [ -n "$(old listen_ip)" ]; then
  LISTEN_IP=$(old listen_ip)
fi
[[ $LISTEN_IP =~ ^[0-9.]+$ || $LISTEN_IP = "*" ]] || die "listen_ip tidak valid: $LISTEN_IP"

busy() { ss -Hln"$1" "sport = :$2" | awk '{print $4}'; }
owner() { ss -Hlntp "sport = :$1" | { grep -oP 'users:\(\("\K[^"]+' || true; } | sort -u | tr '\n' ' '; }
for p in 80 443; do
  o=$(owner "$p"); [ -z "${o// /}" ] || [ "$o" = "haproxy " ] || die "port $p dipakai oleh $o- hentikan dulu"
done
if [ -n "$NS_DOMAIN" ] && ! systemctl is-active -q deemxray-xray; then
  for a in $(busy u 53); do
    case "$a" in 0.0.0.0:*|\*:*|"$LISTEN_IP":*) die "port UDP 53 sudah dipakai ($a)" ;; esac
  done
fi

say "Memasang paket"
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
apt-get -o DPkg::Lock::Timeout=300 update -qq
apt-get -o DPkg::Lock::Timeout=300 install -y -qq --no-install-recommends \
  haproxy certbot openssl curl ca-certificates python3 qrencode iproute2 >/dev/null </dev/null

RES=$(getent ahostsv4 "$DOMAIN" | awk 'NR==1{print $1}' || true)
[ "$RES" = "$PUBLIC_IP" ] || warn "$DOMAIN mengarah ke '${RES:-tidak ada}', bukan $PUBLIC_IP. Periksa record A (tanpa proxy)."

WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
SRC=$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || true)
if [ ! -f "$SRC/bin/xray" ]; then
  [ "${#BUNDLE_SHA256}" = 64 ] || die "unduh install.sh dari halaman Releases"
  say "Mengunduh deemxrayku $RELEASE"
  curl -fL --retry 3 -sS -o "$WORK/b.tgz" "https://github.com/$REPO/releases/download/v$RELEASE/deemxrayku-$RELEASE.tar.gz"
  echo "$BUNDLE_SHA256  $WORK/b.tgz" | sha256sum -c --quiet || die "checksum paket tidak cocok"
  tar xzf "$WORK/b.tgz" -C "$WORK" --no-same-owner
  SRC="$WORK/deemxrayku-$RELEASE"
fi
RELEASE=$(cat "$SRC/VERSION")
curl -fL --retry 3 -sS -o "$WORK/noobz" "https://raw.githubusercontent.com/noobz-id/noobzvpns/$NOOBZ_COMMIT/noobzvpns.x86-64"
echo "$NOOBZ_SHA256  $WORK/noobz" | sha256sum -c --quiet || die "checksum NoobzVPN tidak cocok"

say "Memasang file"
id deemxray >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin deemxray
install -d -m 755 "$LIB" "$LIB/panel" "$LIB/panel/static"
install -d -m 711 "$ETC"; install -d -m 750 -o root -g deemxray "$ETC/xray"
install -d -m 700 /etc/noobzvpns /etc/haproxy/certs
install -m 755 "$SRC/bin/xray" "$LIB/xray.new"; mv -f "$LIB/xray.new" "$LIB/xray"
install -m 644 "$SRC/panel/deemxray_panel.py" "$LIB/panel/"
install -m 644 "$SRC"/panel/static/* "$LIB/panel/static/"
install -m 755 "$SRC/scripts/deemxray" /usr/local/bin/deemxray
install -m 700 "$WORK/noobz" /usr/bin/noobzvpns.new; mv -f /usr/bin/noobzvpns.new /usr/bin/noobzvpns
install -m 644 "$SRC"/templates/*.service /etc/systemd/system/
for f in "$SRC"/templates/*.timer; do [ ! -f "$f" ] || install -m 644 "$f" /etc/systemd/system/; done
install -m 600 "$SRC/templates/noobzvpns.toml" /etc/noobzvpns/config.toml

SECRET=$(old proxy_secret); [ -n "$SECRET" ] || SECRET=$(openssl rand -hex 24)
export DOMAIN NS_DOMAIN LISTEN_IP PUBLIC_IP SECRET RELEASE
(umask 077; python3 - <<'P'
import json, os
e = os.environ
json.dump({"domain": e["DOMAIN"], "ns_domain": e["NS_DOMAIN"], "listen_ip": e["LISTEN_IP"],
           "public_ip": e["PUBLIC_IP"], "proxy_secret": e["SECRET"], "version": e["RELEASE"]},
          open("/etc/deemxray/config.json", "w"), indent=1)
P
)
selfsign() { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 -subj "/CN=$DOMAIN" -keyout "$1" -out "$2" 2>/dev/null; }
(umask 077
 [ -f /etc/noobzvpns/key.pem ] || selfsign /etc/noobzvpns/key.pem /etc/noobzvpns/cert.pem
 if [ ! -f "$PEM" ] || ! openssl x509 -in "$PEM" -noout -checkhost "$DOMAIN" | grep 'does match' >/dev/null; then
   selfsign "$WORK/k" "$WORK/c"; cat "$WORK/c" "$WORK/k" > "$PEM"
 fi)

if [ -f /etc/haproxy/haproxy.cfg ] && ! grep -q 'Dibuat oleh deemxrayku' /etc/haproxy/haproxy.cfg; then
  cp /etc/haproxy/haproxy.cfg "$ETC/haproxy.cfg.asli"
fi
sed "s/@PROXY_SECRET@/$SECRET/" "$SRC/templates/haproxy.cfg" > "$WORK/haproxy.cfg"
haproxy -c -q -f "$WORK/haproxy.cfg" || die "konfigurasi HAProxy tidak valid"
install -m 640 -g haproxy "$WORK/haproxy.cfg" /etc/haproxy/haproxy.cfg

if command -v ufw >/dev/null && ufw status | grep '^Status: active' >/dev/null; then
  ufw allow 80/tcp >/dev/null; ufw allow 443/tcp >/dev/null
  [ -z "$NS_DOMAIN" ] || ufw allow 53/udp >/dev/null
fi

say "Menjalankan service"
systemctl daemon-reload
systemctl enable -q haproxy deemxray-xray noobzvpns deemxray-panel
rm -f "$ETC/xray/config.json"   # dibuat ulang oleh panel dari database
systemctl restart haproxy noobzvpns deemxray-panel
for _ in $(seq 40); do systemctl is-active -q deemxray-xray && break; sleep 0.5; done
for s in haproxy noobzvpns deemxray-panel deemxray-xray; do
  systemctl is-active -q "$s" || { journalctl -n 20 --no-pager -u "$s" >&2; die "service $s tidak berjalan"; }
done

say "Sertifikat TLS"
install -d /etc/letsencrypt/renewal-hooks/deploy
printf '#!/bin/sh\nexec /usr/local/bin/deemxray cert-hook\n' > /etc/letsencrypt/renewal-hooks/deploy/deemxray.sh
chmod 755 /etc/letsencrypt/renewal-hooks/deploy/deemxray.sh
if deemxray cert >"$WORK/cert.log" 2>&1; then
  echo "Let's Encrypt aktif, diperpanjang otomatis."
  systemctl disable --now deemxray-certauto.timer >/dev/null 2>&1 || true
else
  tail -5 "$WORK/cert.log" >&2
  warn "Let's Encrypt belum berhasil, sementara memakai sertifikat buatan sendiri."
  systemctl enable --now deemxray-certauto.timer >/dev/null 2>&1 || true
  warn "Sertifikat SSL akan ditembak otomatis tiap 15 menit sampai berhasil (lihat: deemxray log)."
fi

NEWPW=""
if ! python3 -B "$LIB/panel/deemxray_panel.py" has-admin; then
  NEWPW=$(openssl rand -base64 18 | tr '+/' 'xy')
  printf '%s\n' "$NEWPW" | python3 -B "$LIB/panel/deemxray_panel.py" set-admin "$ADMIN"
fi
say "Selesai"
echo "Panel   : https://$DOMAIN/panel/"
if [ -n "$NEWPW" ]; then echo "Username: $ADMIN"; echo "Password: $NEWPW   (ditampilkan sekali, simpan sekarang)"
else echo "Login panel lama tetap berlaku. Lupa password: deemxray password"; fi
[ -z "$NS_DOMAIN" ] || echo "DNSTT   : record NS $NS_DOMAIN harus menunjuk ke $DOMAIN"
echo "Bantuan : deemxray help"
