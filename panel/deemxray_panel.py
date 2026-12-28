#!/usr/bin/env python3
"""DeemXray Ku - panel kontrol akun Xray + NoobzVPN untuk VPS ber-IP publik.

Hanya memakai pustaka standar Python (>= 3.9). Panel mendengarkan di loopback
dan hanya melayani permintaan yang diteruskan HAProxy (header rahasia).
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import uuid as uuidlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

ETC = os.environ.get("DEEMXRAY_ETC", "/etc/deemxray")
CONF_FILE = os.path.join(ETC, "config.json")
DB_FILE = os.path.join(ETC, "deemxray.db")
XRAY_CONF = os.environ.get("DEEMXRAY_XRAY_CONF", "/etc/deemxray/xray/config.json")
XRAY_BIN = os.environ.get("DEEMXRAY_XRAY_BIN", "/usr/local/lib/deemxray/xray")
NOOBZ_BIN = "/usr/bin/noobzvpns"
NOOBZ_DB = "/etc/noobzvpns/db_user.json"
STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
LISTEN = ("127.0.0.2", 3000)
XRAY_API = "127.0.0.2:10085"

PROTOCOLS = ("vless", "vmess", "trojan", "dnstt", "noobz")
SERVICES = ("haproxy", "deemxray-xray", "noobzvpns", "deemxray-panel")
GB = 1024 ** 3
DAY = 86400
TICK = 30
SESSION_TTL = 12 * 3600
IP_STRIKES = 3
IP_SUSPEND = 600
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{2,23}$")
PASS_RE = re.compile(r"^[A-Za-z0-9_.@-]{4,64}$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS admins(
  username TEXT PRIMARY KEY, pw TEXT NOT NULL, role TEXT NOT NULL,
  max_users INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS users(
  username TEXT PRIMARY KEY, uuid TEXT NOT NULL UNIQUE, password TEXT NOT NULL,
  sub TEXT NOT NULL UNIQUE, protocols TEXT NOT NULL, owner TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL,
  expires INTEGER NOT NULL DEFAULT 0, quota INTEGER NOT NULL DEFAULT 0,
  max_ips INTEGER NOT NULL DEFAULT 0, blocked INTEGER NOT NULL DEFAULT 0,
  up INTEGER NOT NULL DEFAULT 0, down INTEGER NOT NULL DEFAULT 0,
  noobz_up INTEGER NOT NULL DEFAULT 0, noobz_down INTEGER NOT NULL DEFAULT 0,
  strikes INTEGER NOT NULL DEFAULT 0, suspended_until INTEGER NOT NULL DEFAULT 0,
  last_seen INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sessions(
  token TEXT PRIMARY KEY, username TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL,
  action TEXT NOT NULL, target TEXT NOT NULL);
"""


class ApiError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def now():
    return int(time.time())


def log(*a):
    print(*a, file=sys.stderr, flush=True)


def load_conf():
    with open(CONF_FILE) as f:
        return json.load(f)


_local = threading.local()


def db():
    if getattr(_local, "con", None) is None:
        con = sqlite3.connect(DB_FILE, timeout=20, isolation_level=None)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA journal_mode=WAL")
        _local.con = con
    return _local.con


def close_db():
    if getattr(_local, "con", None) is not None:
        _local.con.close()
        _local.con = None


def init_db():
    old = os.umask(0o077)
    try:
        db().executescript(SCHEMA)
    finally:
        os.umask(old)


# ------------------------------------------------------------------ password

def hash_pw(pw):
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=16384, r=8, p=1)
    return salt.hex() + "$" + h.hex()


def check_pw(pw, stored):
    salt, h = stored.split("$")
    got = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=16384, r=8, p=1)
    return hmac.compare_digest(got.hex(), h)


DUMMY_HASH = hash_pw(secrets.token_hex(16))


def tok_hash(t):
    return hashlib.sha256(t.encode()).hexdigest()


# -------------------------------------------------------------------- status

def used(u):
    return u["up"] + u["down"]


def status_of(u, t=None):
    t = t or now()
    if u["blocked"]:
        return "blocked"
    if u["expires"] and u["expires"] <= t:
        return "expired"
    if u["quota"] and used(u) >= u["quota"]:
        return "quota"
    if u["suspended_until"] > t:
        return "suspended"
    return "active"


# --------------------------------------------------------------- xray config

# 198.18.0.0/15 (benchmark) dipakai banyak client sebagai fake-IP; tanpa rute
# block eksplisit, finalRules freedom menahannya 49-62 detik (blackhole-acak)
# sehingga client macet di tahap connecting. Ke block = gagal cepat, client
# langsung fallback.
PRIVATE = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
           "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15",
           "224.0.0.0/3", "::/127", "fc00::/7", "fe80::/10", "ff00::/8"]

# tag, protokol xray, grup protokol panel, port, transport
INBOUNDS = [
    ("vless-ws", "vless", "vless", 10000, "ws", "/vless-ws"),
    ("vmess-ws", "vmess", "vmess", 10001, "ws", "/vmess-ws"),
    ("trojan-ws", "trojan", "trojan", 10002, "ws", "/trojan-ws"),
    ("vless-hu", "vless", "vless", 10003, "httpupgrade", "/vless-h2"),
    ("vmess-hu", "vmess", "vmess", 10004, "httpupgrade", "/vmess-h2"),
    ("trojan-hu", "trojan", "trojan", 10005, "httpupgrade", "/trojan-h2"),
    ("vless-xhttp", "vless", "vless", 10006, "xhttp", "/vless-h2"),
    ("vless-dnstt", "vless", "dnstt", 53, "dnstt", None),
]


def client_entry(proto, u):
    if proto == "trojan":
        return {"password": u["uuid"], "level": 0, "email": u["username"]}
    return {"id": u["uuid"], "level": 0, "email": u["username"]}


def inbound_settings(proto, clients):
    s = {"clients": clients}
    if proto == "vless":
        s["decryption"] = "none"
    return s


def build_xray(conf, users):
    """Kembalikan (config, {tag: {username: uuid}})."""
    t = now()
    active = [u for u in users if status_of(u, t) == "active"]
    inbounds = [{"tag": "api", "listen": "127.0.0.2", "port": 10085,
                 "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1"}}]
    members = {}
    for tag, proto, group, port, net, path in INBOUNDS:
        if net == "dnstt" and not conf.get("ns_domain"):
            continue
        mine = [u for u in active if group in u["protocols"].split(",")]
        members[tag] = {u["username"]: u["uuid"] for u in mine}
        stream = {"network": net}
        if net == "ws":
            stream["wsSettings"] = {"path": path, "acceptProxyProtocol": True}
        elif net == "httpupgrade":
            stream["httpupgradeSettings"] = {"path": path, "acceptProxyProtocol": True}
        elif net == "xhttp":
            stream["xhttpSettings"] = {"path": path, "mode": "auto"}
            stream["sockopt"] = {"acceptProxyProtocol": True}
        else:
            stream["dnsttSettings"] = {"domain": conf["ns_domain"], "transport": "udp"}
        inbounds.append({
            "tag": tag, "protocol": proto, "port": port,
            "listen": conf["listen_ip"] if net == "dnstt" else "127.0.0.1",
            "settings": inbound_settings(proto, [client_entry(proto, u) for u in mine]),
            "streamSettings": stream})
    cfg = {
        "log": {"loglevel": "warning", "access": "none"},
        "api": {"tag": "api", "services": ["StatsService", "HandlerService"]},
        "stats": {},
        "policy": {"levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True,
                                    "statsUserOnline": True}}},
        "inbounds": inbounds,
        "outbounds": [{"protocol": "freedom", "tag": "direct"},
                      {"protocol": "blackhole", "tag": "block"}],
        "routing": {"domainStrategy": "IPIfNonMatch", "rules": [
            {"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
            {"type": "field", "ip": PRIVATE, "outboundTag": "block"}]},
    }
    return cfg, members


def run(cmd, timeout=25, stdin=None):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          input=stdin, timeout=timeout, universal_newlines=True)


def service_active(name):
    return run(["systemctl", "is-active", name]).stdout.strip() == "active"


def write_atomic(path, text, mode, like_dir_group=False):
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=d, suffix=".json")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, mode)
        if like_dir_group:
            os.chown(tmp, -1, os.stat(d).st_gid)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


class Engine:
    """Menyelaraskan database -> Xray dan NoobzVPN, serta mengumpulkan trafik."""

    def __init__(self, conf):
        self.conf = conf
        self.lock = threading.RLock()
        self.members = None     # keadaan yang sudah diterapkan ke xray berjalan
        self.online = {}
        self.removed_at = {}
        self.error = ""

    # -- xray
    def xapi(self, *args, timeout=8):
        return run([XRAY_BIN, "api", args[0], "--server=" + XRAY_API] + list(args[1:]),
                   timeout=timeout)

    def restart_xray(self):
        run(["systemctl", "reset-failed", "deemxray-xray"])
        r = run(["systemctl", "restart", "deemxray-xray"])
        if r.returncode:
            raise RuntimeError("Xray gagal restart: " + r.stdout[-300:])
        for _ in range(40):
            time.sleep(0.15)
            try:
                if self.xapi("statsquery").returncode == 0:
                    return
            except subprocess.TimeoutExpired:
                pass
        raise RuntimeError("Xray tidak merespons setelah restart")

    def sync_xray(self, force=False):
        users = db().execute("SELECT * FROM users ORDER BY created, username").fetchall()
        cfg, want = build_xray(self.conf, users)
        text = json.dumps(cfg, indent=1)
        try:
            with open(XRAY_CONF) as f:
                same = f.read() == text
        except OSError:
            same = False
        if not same:
            write_atomic(XRAY_CONF, text, 0o640, like_dir_group=True)
        if force or self.members is None:
            if not (same and not force and service_active("deemxray-xray")):
                if not force:
                    log("menerapkan konfigurasi xray baru")
                self.restart_xray()
            self.members = want
            return
        if want == self.members:
            return
        ok = True
        for tag, proto, *_ in INBOUNDS:
            if tag not in want:
                continue
            have, need = self.members.get(tag, {}), want[tag]
            gone = [n for n in have if need.get(n) != have[n]]
            new = [n for n in need if have.get(n) != need[n]]
            if gone:
                r = self.xapi("rmu", "-tag=" + tag, *gone)
                ok = ok and r.returncode == 0
                for n in gone:
                    self.removed_at[n] = now()
            if new:
                clients = [client_entry(proto, {"username": n, "uuid": need[n]}) for n in new]
                port = next(i[3] for i in INBOUNDS if i[0] == tag)
                body = {"inbounds": [{"tag": tag, "protocol": proto, "listen": "127.0.0.1",
                                      "port": port,
                                      "settings": inbound_settings(proto, clients)}]}
                fd, tmp = tempfile.mkstemp(suffix=".json")
                try:
                    with os.fdopen(fd, "w") as f:
                        json.dump(body, f)
                    r = self.xapi("adu", tmp)
                    ok = ok and r.returncode == 0
                finally:
                    os.unlink(tmp)
        if ok:
            cnt = {}
            for tag in want:
                r = self.xapi("inboundusercount", "-tag=" + tag)
                m = re.search(r'"?count"?\s*[:=]\s*"?(\d+)', r.stdout)
                cnt[tag] = int(m.group(1)) if m else 0
            ok = all(cnt[t] == len(want[t]) for t in want)
        if not ok:
            log("sinkron dinamis tidak cocok, xray direstart")
            self.restart_xray()
        self.members = want

    # -- noobzvpns
    def noobz_db(self):
        try:
            with open(NOOBZ_DB) as f:
                return json.load(f).get("users", {})
        except (OSError, ValueError):
            return {}

    def noobz(self, *args):
        r = run([NOOBZ_BIN] + list(args), timeout=10)
        if r.returncode:
            log("noobzvpns", args[0], args[1] if len(args) > 1 else "", "gagal:", r.stdout[-200:])
        return r.returncode == 0

    def sync_noobz(self):
        if not os.path.exists(NOOBZ_BIN):
            return
        have = self.noobz_db()
        want = {u["username"]: u for u in db().execute("SELECT * FROM users")
                if "noobz" in u["protocols"].split(",")}
        ok = True
        for name in [n for n in have if n not in want]:
            ok &= self.noobz("remove", name)
        for name, u in want.items():
            cur, on = have.get(name), status_of(u) == "active"
            hpw = None if cur is None else cur.get("password")
            hashed = hashlib.sha256(u["password"].encode()).hexdigest()
            if cur is None:
                if not on:
                    continue
                ok &= self.noobz("add", name, "-p", u["password"], "-d", str(u["max_ips"]))
                db().execute("UPDATE users SET noobz_up=0,noobz_down=0 WHERE username=?", (name,))
                continue
            if (hpw not in (u["password"], hashed)) or cur.get("devices", 0) != u["max_ips"]:
                ok &= self.noobz("edit", name, "-p", u["password"], "-d", str(u["max_ips"]))
            if on and cur.get("blocked"):
                ok &= self.noobz("unblock", name)
            elif not on and not cur.get("blocked"):
                ok &= self.noobz("block", name)
        if not ok:
            raise RuntimeError("Sebagian akun NoobzVPN gagal disinkronkan, cek log panel")

    def sync(self, force=False):
        with self.lock:
            errs = []
            for fn, kw in ((self.sync_xray, {"force": force}), (self.sync_noobz, {})):
                try:
                    fn(**kw)
                except Exception as e:  # satu mesin gagal tidak menghentikan yang lain
                    log("sync:", repr(e))
                    errs.append(str(e))
                    if fn == self.sync_xray:
                        self.members = None
            self.error = "; ".join(errs)

    # -- trafik
    def collect(self):
        with self.lock:
            delta = {}
            try:
                r = self.xapi("statsquery", "-pattern=user>>>", "-reset")
                if r.returncode == 0:
                    for s in json.loads(r.stdout or "{}").get("stat", []) or []:
                        p = s.get("name", "").split(">>>")
                        if len(p) == 4 and p[2] == "traffic":
                            d = delta.setdefault(p[1], {"uplink": 0, "downlink": 0})
                            d[p[3]] = d.get(p[3], 0) + int(s.get("value", 0) or 0)
            except (ValueError, subprocess.TimeoutExpired) as e:
                log("stats:", repr(e))
            ndb, t, online = self.noobz_db(), now(), {}
            stale = False
            for u in db().execute("SELECT * FROM users").fetchall():
                n = u["username"]
                d = delta.get(n, {"uplink": 0, "downlink": 0})
                up, down = d["uplink"], d["downlink"]
                nz = ndb.get(n, {}).get("statistic", {})
                b = nz.get("bytes_usage", {})
                nu, nd = int(b.get("up", 0)), int(b.get("down", 0))
                up += nu - u["noobz_up"] if nu >= u["noobz_up"] else nu
                down += nd - u["noobz_down"] if nd >= u["noobz_down"] else nd
                ips = set()
                moved = d["uplink"] + d["downlink"] > 0
                if moved or t - u["last_seen"] < 900:
                    ips = self.online_ips(n)
                count = max(len(ips), 1 if moved else 0) + len(nz.get("active_devices", []))
                if count:
                    online[n] = count
                strikes, susp = u["strikes"], u["suspended_until"]
                if u["max_ips"] and len(ips) > u["max_ips"]:
                    strikes += 1
                    if strikes >= IP_STRIKES:
                        strikes, susp = 0, t + IP_SUSPEND
                        audit("sistem", "tangguhkan 10 menit (IP %d > %d)" % (len(ips), u["max_ips"]), n)
                else:
                    strikes = 0
                if (up or down or strikes != u["strikes"] or susp != u["suspended_until"]
                        or nu != u["noobz_up"] or nd != u["noobz_down"]):
                    db().execute(
                        "UPDATE users SET up=up+?,down=down+?,noobz_up=?,noobz_down=?,strikes=?,"
                        "suspended_until=?,last_seen=? WHERE username=?",
                        (up, down, nu, nd, strikes, susp, t if up + down else u["last_seen"], n))
            # Koneksi lama milik akun yang sudah dicabut tetap hidup di xray: putuskan.
            for n, at in list(self.removed_at.items()):
                if any(n in m for m in (self.members or {}).values()):
                    del self.removed_at[n]
                    continue
                d = delta.get(n)
                if t - at >= TICK and d and d["uplink"] + d["downlink"] > 0:
                    stale = True
                elif t - at > 86400:
                    del self.removed_at[n]
            self.online = online
            if stale:
                log("memutus koneksi akun nonaktif")
                self.removed_at.clear()
                self.restart_xray()

    def online_ips(self, name):
        try:
            r = self.xapi("statsonlineiplist", "-email=" + name)
            data = json.loads(r.stdout) if r.returncode == 0 else {}
            return set((data.get("ips") or {}).keys())
        except (ValueError, subprocess.TimeoutExpired):
            return set()

    def loop(self, stop):
        while not stop.wait(TICK):
            try:
                self.collect()
                self.sync()
                db().execute("DELETE FROM sessions WHERE expires<?", (now(),))
                db().execute("DELETE FROM audit WHERE id < (SELECT MAX(id) FROM audit)-2000")
            except Exception as e:
                log("loop:", repr(e))


def audit(actor, action, target=""):
    db().execute("INSERT INTO audit(ts,actor,action,target) VALUES(?,?,?,?)",
                 (now(), actor, action, target))


# --------------------------------------------------------------------- links

def make_links(conf, u):
    d, uid, n = conf["domain"], u["uuid"], u["username"]
    protos, out = u["protocols"].split(","), []

    def add(group, label, value):
        out.append({"group": group, "label": label, "value": value})

    for proto in ("vless", "trojan"):
        if proto not in protos:
            continue
        P = proto.upper() if proto == "vless" else "Trojan"
        for net, lab, path in (("ws", "WS", "-ws"), ("httpupgrade", "HTTPUpgrade", "-h2")):
            for sec, port in (("tls", 443), ("none", 80)):
                q = "type=%s&host=%s&path=%%2F%s%s&security=%s" % (net, d, proto, path, sec)
                if proto == "vless":
                    q = "encryption=none&" + q
                if sec == "tls":
                    q += "&sni=" + d
                name = "%s-%s-%s-%s" % (n, P, lab, "TLS" if sec == "tls" else "NonTLS")
                add(P, "%s %s (%d)" % (lab, "TLS" if sec == "tls" else "Non-TLS", port),
                    "%s://%s@%s:%d?%s#%s" % (proto, uid, d, port, q, name))
        if proto == "vless":
            add(P, "XHTTP TLS (443)",
                "vless://%s@%s:443?encryption=none&type=xhttp&mode=stream-one&host=%s&path=%%2Fvless-h2"
                "&security=tls&sni=%s&alpn=h2#%s-VLESS-XHTTP-TLS" % (uid, d, d, d, n))
    if "vmess" in protos:
        for net, lab, path in (("ws", "WS", "/vmess-ws"), ("httpupgrade", "HTTPUpgrade", "/vmess-h2")):
            for tls, port in ((True, 443), (False, 80)):
                o = {"v": "2", "ps": "%s-VMess-%s-%s" % (n, lab, "TLS" if tls else "NonTLS"),
                     "add": d, "port": str(port), "id": uid, "aid": "0", "scy": "auto",
                     "net": net, "type": "none", "host": d, "path": path,
                     "tls": "tls" if tls else "", "sni": d if tls else ""}
                add("VMess", "%s %s (%d)" % (lab, "TLS" if tls else "Non-TLS", port),
                    "vmess://" + base64.b64encode(json.dumps(o).encode()).decode())
    if "dnstt" in protos and conf.get("ns_domain"):
        add("DNSTT", "VLESS DNSTT (UDP 53)",
            "dnstt://%s@%s:53?protocol=vless&domain=%s&dns=1.1.1.1%%3A53&qtype=SPF"
            "&transport=udp&utls=none#%s-DNSTT" % (uid, d, conf["ns_domain"], n))
    if "noobz" in protos:
        add("NoobzVPN", "Server", "%s (port 80 / 443 TLS)" % d)
        add("NoobzVPN", "Username", n)
        add("NoobzVPN", "Password", u["password"])
        add("NoobzVPN", "Identifier", "deemxray")
    return out


# ---------------------------------------------------------------- validation

def to_int(v, lo, hi, label):
    try:
        v = int(v)
    except (TypeError, ValueError):
        raise ApiError(400, label + " harus angka")
    if not lo <= v <= hi:
        raise ApiError(400, "%s harus antara %d dan %d" % (label, lo, hi))
    return v


def to_quota(v):
    try:
        g = float(v or 0)
    except (TypeError, ValueError):
        raise ApiError(400, "Kuota harus angka")
    if not 0 <= g <= 1000000:
        raise ApiError(400, "Kuota tidak valid")
    return int(g * GB)


def to_name(v):
    v = str(v or "").strip().lower()
    if not NAME_RE.match(v):
        raise ApiError(400, "Username 3-24 karakter: huruf kecil, angka, - atau _")
    return v


def to_protocols(v):
    if not isinstance(v, list) or not v or any(p not in PROTOCOLS for p in v):
        raise ApiError(400, "Pilih minimal satu protokol")
    return ",".join(p for p in PROTOCOLS if p in v)


def to_uuid(v):
    if not v:
        return str(uuidlib.uuid4())
    try:
        return str(uuidlib.UUID(str(v)))
    except ValueError:
        raise ApiError(400, "UUID tidak valid")


def to_vpn_pw(v):
    v = str(v or "") or secrets.token_hex(5)
    if not PASS_RE.match(v) or v.startswith("-"):
        raise ApiError(400, "Password 4-64 karakter: huruf, angka, . _ @ -")
    return v


def to_admin_pw(v):
    v = str(v or "")
    if not 8 <= len(v) <= 128:
        raise ApiError(400, "Password panel minimal 8 karakter")
    return v


# ------------------------------------------------------------------- service

class App:
    def __init__(self, conf):
        self.conf = conf
        self.engine = Engine(conf)
        self.fails = {}
        self.flock = threading.Lock()
        self.login_slots = threading.BoundedSemaphore(4)

    # -- auth
    def login(self, ip, body):
        name, pw = str(body.get("username", ""))[:64].lower(), str(body.get("password", ""))[:128]
        t = now()
        with self.flock:
            self.fails = {k: [x for x in v if x > t - 900] for k, v in self.fails.items()}
            self.fails = {k: v for k, v in self.fails.items() if v}
            if len(self.fails.get(ip, [])) >= 8:
                raise ApiError(429, "Terlalu banyak percobaan. Coba lagi 15 menit lagi.")
        if not self.login_slots.acquire(timeout=5):
            raise ApiError(503, "Server sibuk, coba lagi")
        try:
            row = db().execute("SELECT * FROM admins WHERE username=?", (name,)).fetchone()
            good = check_pw(pw, row["pw"] if row else DUMMY_HASH) and row and not row["disabled"]
        finally:
            self.login_slots.release()
        if not good:
            with self.flock:
                self.fails.setdefault(ip, []).append(t)
            raise ApiError(401, "Username atau password salah")
        with self.flock:
            self.fails.pop(ip, None)
        tok = secrets.token_urlsafe(32)
        db().execute("INSERT INTO sessions VALUES(?,?,?)", (tok_hash(tok), name, t + SESSION_TTL))
        audit(name, "login")
        return tok

    def session(self, tok):
        if not tok:
            return None
        return db().execute(
            "SELECT a.* FROM sessions s JOIN admins a ON a.username=s.username "
            "WHERE s.token=? AND s.expires>? AND a.disabled=0", (tok_hash(tok), now())).fetchone()

    # -- users
    def user_json(self, u):
        return {"username": u["username"], "protocols": u["protocols"].split(","),
                "owner": u["owner"], "note": u["note"], "created": u["created"],
                "expires": u["expires"], "quota": u["quota"], "max_ips": u["max_ips"],
                "up": u["up"], "down": u["down"], "status": status_of(u),
                "online": self.engine.online.get(u["username"], 0), "last_seen": u["last_seen"]}

    def get_user(self, me, name):
        u = db().execute("SELECT * FROM users WHERE username=?", (name,)).fetchone()
        if not u or (me["role"] != "admin" and u["owner"] != me["username"]):
            raise ApiError(404, "Akun tidak ditemukan")
        return u

    def list_users(self, me):
        q, a = "SELECT * FROM users", ()
        if me["role"] != "admin":
            q, a = q + " WHERE owner=?", (me["username"],)
        return [self.user_json(u) for u in db().execute(q + " ORDER BY created DESC, username", a)]

    def create_user(self, me, b):
        name = to_name(b.get("username"))
        days = to_int(b.get("days", 30), 0, 3650, "Masa aktif")
        t = now()
        row = (name, to_uuid(b.get("uuid")), to_vpn_pw(b.get("password")), secrets.token_urlsafe(18),
               to_protocols(b.get("protocols")), me["username"], str(b.get("note", ""))[:200], t,
               t + days * DAY if days else 0, to_quota(b.get("quota_gb")),
               to_int(b.get("max_ips", 0), 0, 100, "Batas IP"))
        with self.engine.lock:
            if me["role"] != "admin" and me["max_users"]:
                n = db().execute("SELECT COUNT(*) FROM users WHERE owner=?", (me["username"],)).fetchone()[0]
                if n >= me["max_users"]:
                    raise ApiError(403, "Jatah akun Anda habis (%d)" % me["max_users"])
            try:
                db().execute("INSERT INTO users(username,uuid,password,sub,protocols,owner,note,created,"
                             "expires,quota,max_ips) VALUES(?,?,?,?,?,?,?,?,?,?,?)", row)
            except sqlite3.IntegrityError:
                raise ApiError(409, "Username atau UUID sudah dipakai")
            audit(me["username"], "buat akun", name)
            self.engine.sync()
        return self.user_json(self.get_user(me, name))

    def edit_user(self, me, name, b):
        u = self.get_user(me, name)
        sets = {}
        if "protocols" in b:
            sets["protocols"] = to_protocols(b["protocols"])
        if "quota_gb" in b:
            sets["quota"] = to_quota(b["quota_gb"])
        if "max_ips" in b:
            sets["max_ips"] = to_int(b["max_ips"], 0, 100, "Batas IP")
        if "note" in b:
            sets["note"] = str(b["note"])[:200]
        if "expires" in b:
            sets["expires"] = to_int(b["expires"], 0, 4102444800, "Kedaluwarsa")
        if b.get("uuid"):
            sets["uuid"] = to_uuid(b["uuid"])
        if b.get("password"):
            sets["password"] = to_vpn_pw(b["password"])
        if sets:
            self.update(u["username"], sets, me, "ubah akun")
        return self.user_json(self.get_user(me, name))

    def update(self, name, sets, me, action):
        with self.engine.lock:
            try:
                db().execute("UPDATE users SET %s WHERE username=?" % ",".join(k + "=?" for k in sets),
                             list(sets.values()) + [name])
            except sqlite3.IntegrityError:
                raise ApiError(409, "UUID sudah dipakai akun lain")
            audit(me["username"], action, name)
            self.engine.sync()

    def user_action(self, me, name, act, b):
        u = self.get_user(me, name)
        if act == "block":
            self.update(name, {"blocked": 1}, me, "blokir")
        elif act == "unblock":
            self.update(name, {"blocked": 0, "suspended_until": 0, "strikes": 0}, me, "buka blokir")
        elif act == "renew":
            days = to_int(b.get("days", 30), 1, 3650, "Hari")
            base = max(u["expires"], now()) if u["expires"] else now()
            self.update(name, {"expires": base + days * DAY}, me, "perpanjang %d hari" % days)
        elif act == "reset":
            with self.engine.lock:
                self.engine.collect()
                self.update(name, {"up": 0, "down": 0}, me, "reset trafik")
        elif act == "rotate":
            self.update(name, {"uuid": str(uuidlib.uuid4()), "password": secrets.token_hex(5),
                               "sub": secrets.token_urlsafe(18)}, me, "ganti UUID")
        else:
            raise ApiError(404, "Aksi tidak dikenal")
        return self.user_json(self.get_user(me, name))

    def delete_user(self, me, name):
        self.get_user(me, name)
        with self.engine.lock:
            db().execute("DELETE FROM users WHERE username=?", (name,))
            audit(me["username"], "hapus akun", name)
            self.engine.sync()

    # -- admins
    def list_admins(self):
        return [{"username": a["username"], "role": a["role"], "max_users": a["max_users"],
                 "disabled": bool(a["disabled"]), "created": a["created"], "users": a["n"]}
                for a in db().execute("SELECT a.*,(SELECT COUNT(*) FROM users u WHERE u.owner=a.username) n "
                                      "FROM admins a ORDER BY created")]

    def save_admin(self, me, b, name=None):
        with self.engine.lock:
            if name is None:
                name = to_name(b.get("username"))
                if b.get("role") not in ("admin", "reseller"):
                    raise ApiError(400, "Role tidak valid")
                try:
                    db().execute("INSERT INTO admins VALUES(?,?,?,?,0,?)",
                                 (name, hash_pw(to_admin_pw(b.get("password"))), b["role"],
                                  to_int(b.get("max_users", 0), 0, 100000, "Jatah akun"), now()))
                except sqlite3.IntegrityError:
                    raise ApiError(409, "Username sudah dipakai")
                audit(me["username"], "buat pengelola", name)
                return
            if not db().execute("SELECT 1 FROM admins WHERE username=?", (name,)).fetchone():
                raise ApiError(404, "Pengelola tidak ditemukan")
            if "disabled" in b and name == me["username"]:
                raise ApiError(400, "Tidak bisa menonaktifkan diri sendiri")
            if "max_users" in b:
                db().execute("UPDATE admins SET max_users=? WHERE username=?",
                             (to_int(b["max_users"], 0, 100000, "Jatah akun"), name))
            if b.get("password"):
                db().execute("UPDATE admins SET pw=? WHERE username=?",
                             (hash_pw(to_admin_pw(b["password"])), name))
            if "disabled" in b:
                db().execute("UPDATE admins SET disabled=? WHERE username=?", (1 if b["disabled"] else 0, name))
            if b.get("password") or b.get("disabled"):
                db().execute("DELETE FROM sessions WHERE username=?", (name,))
            audit(me["username"], "ubah pengelola", name)

    def delete_admin(self, me, name):
        if name == me["username"]:
            raise ApiError(400, "Tidak bisa menghapus diri sendiri")
        with self.engine.lock:
            if not db().execute("DELETE FROM admins WHERE username=?", (name,)).rowcount:
                raise ApiError(404, "Pengelola tidak ditemukan")
            db().execute("DELETE FROM sessions WHERE username=?", (name,))
            db().execute("UPDATE users SET owner=? WHERE owner=?", (me["username"], name))
            audit(me["username"], "hapus pengelola", name)

    # -- server
    def overview(self, me):
        us = self.list_users(me)
        out = {"users": len(us), "active": sum(u["status"] == "active" for u in us),
               "online": sum(1 for u in us if u["online"]),
               "up": sum(u["up"] for u in us), "down": sum(u["down"] for u in us)}
        if me["role"] == "admin":
            mem = {}
            with open("/proc/meminfo") as f:
                for line in f:
                    k, v = line.split(":")
                    mem[k] = int(v.split()[0]) * 1024
            disk = shutil.disk_usage("/")
            with open("/proc/uptime") as f:
                up = int(float(f.read().split()[0]))
            out["server"] = {
                "load": round(os.getloadavg()[0], 2), "cpus": os.cpu_count(),
                "mem_total": mem["MemTotal"], "mem_used": mem["MemTotal"] - mem["MemAvailable"],
                "disk_total": disk.total, "disk_used": disk.used, "uptime": up,
                "services": {s: service_active(s) for s in SERVICES},
                "error": self.engine.error}
        return out

    def restart_service(self, me, name):
        if name == "deemxray-xray":
            with self.engine.lock:
                self.engine.collect()
                self.engine.sync(force=True)
                if self.engine.error:
                    raise ApiError(500, self.engine.error)
        elif name in ("haproxy", "noobzvpns"):
            r = run(["systemctl", "restart", name])
            if r.returncode:
                raise ApiError(500, "Gagal restart " + name)
        else:
            raise ApiError(400, "Service tidak dikenal")
        audit(me["username"], "restart", name)


# ---------------------------------------------------------------------- http

MIME = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
        ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml"}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "deemxray"
    sys_version = ""
    timeout = 30
    app = None

    def log_message(self, *a):
        pass

    def send(self, status, body=b"", ctype="application/json", headers=()):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                         "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def handle_any(self):
        try:
            self.route()
        except ApiError as e:
            self.send(e.status, {"error": str(e)})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            log("request:", self.command, self.path.split("?")[0], repr(e))
            self.send(500, {"error": "Kesalahan server, cek log panel"})

    do_GET = do_POST = do_PATCH = do_DELETE = do_HEAD = handle_any

    def body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        if not 0 <= n <= 65536:
            self.close_connection = True
            raise ApiError(413, "Permintaan terlalu besar")
        raw = self.rfile.read(n)
        if not raw:
            return {}
        try:
            v = json.loads(raw)
        except ValueError:
            raise ApiError(400, "JSON tidak valid")
        if not isinstance(v, dict):
            raise ApiError(400, "JSON tidak valid")
        return v

    def cookie(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "deemx":
                return v
        return ""

    def route(self):
        app = self.app
        body = self.body()
        if not hmac.compare_digest(self.headers.get("X-Deemx-Proxy", "").encode(),
                                   app.conf["proxy_secret"].encode()):
            raise ApiError(403, "Akses langsung ditolak")
        path = unquote(urlsplit(self.path).path)
        m = "GET" if self.command == "HEAD" else self.command
        if path == "/panel":
            return self.send(302, b"", headers=[("Location", "/panel/")])
        if m == "GET" and path.startswith("/panel/sub/"):
            u = db().execute("SELECT * FROM users WHERE sub=?", (path[11:],)).fetchone()
            if not u:
                raise ApiError(404, "Tidak ditemukan")
            links = [x["value"] for x in make_links(app.conf, u) if "://" in x["value"]
                     and x["group"] != "DNSTT"] if status_of(u) == "active" else []
            return self.send(200, base64.b64encode("\n".join(links).encode()), "text/plain", headers=[
                ("Subscription-Userinfo", "upload=%d; download=%d; total=%d; expire=%d"
                 % (u["up"], u["down"], u["quota"], u["expires"]))])
        if not path.startswith("/panel/api/"):
            return self.static(path)
        parts = path[len("/panel/api/"):].strip("/").split("/")
        if m != "GET" and self.headers.get("X-Requested-With") != "deemxray":
            raise ApiError(403, "Permintaan ditolak")
        if m == "POST" and parts == ["login"]:
            tok = app.login(self.headers.get("X-Forwarded-For", "?"), body)
            return self.send(200, {"ok": True}, headers=[
                ("Set-Cookie", "deemx=%s; Path=/panel; HttpOnly; Secure; SameSite=Strict; Max-Age=%d"
                 % (tok, SESSION_TTL))])
        me = app.session(self.cookie())
        if not me:
            raise ApiError(401, "Silakan login")
        self.send(200, self.api(app, me, m, parts, body))

    def api(self, app, me, m, p, b):
        ok = {"ok": True}
        n = len(p)
        if p == ["me"] and m == "GET":
            return {"username": me["username"], "role": me["role"], "max_users": me["max_users"],
                    "domain": app.conf["domain"], "ns_domain": app.conf.get("ns_domain", ""),
                    "version": app.conf.get("version", "")}
        if p == ["logout"] and m == "POST":
            db().execute("DELETE FROM sessions WHERE token=?", (tok_hash(self.cookie()),))
            return ok
        if p == ["password"] and m == "POST":
            if not check_pw(str(b.get("old", ""))[:128], me["pw"]):
                raise ApiError(400, "Password lama salah")
            db().execute("UPDATE admins SET pw=? WHERE username=?",
                         (hash_pw(to_admin_pw(b.get("new"))), me["username"]))
            db().execute("DELETE FROM sessions WHERE username=? AND token<>?",
                         (me["username"], tok_hash(self.cookie())))
            audit(me["username"], "ganti password panel")
            return ok
        if p == ["overview"] and m == "GET":
            return app.overview(me)
        if p == ["users"]:
            if m == "GET":
                return app.list_users(me)
            if m == "POST":
                return dict(app.create_user(me, b), warning=app.engine.error)
        if p[0] == "users" and n == 2:
            if m == "PATCH":
                return dict(app.edit_user(me, p[1], b), warning=app.engine.error)
            if m == "DELETE":
                app.delete_user(me, p[1])
                return dict(ok, warning=app.engine.error)
        if p[0] == "users" and n == 3:
            if m == "GET" and p[2] == "links":
                u = app.get_user(me, p[1])
                return {"uuid": u["uuid"], "links": make_links(app.conf, u),
                        "sub": "https://%s/panel/sub/%s" % (app.conf["domain"], u["sub"])}
            if m == "POST":
                return dict(app.user_action(me, p[1], p[2], b), warning=app.engine.error)
        if p == ["qr"] and m == "POST":
            text = str(b.get("text", ""))
            if not 0 < len(text) <= 1500:
                raise ApiError(400, "Teks tidak valid")
            r = run(["qrencode", "-t", "SVG", "-m", "2", "-l", "L"], stdin=text)
            if r.returncode:
                raise ApiError(500, "QR gagal dibuat")
            return {"svg": base64.b64encode(r.stdout.encode()).decode()}
        if me["role"] != "admin":
            raise ApiError(403, "Khusus admin")
        if p == ["admins"]:
            if m == "GET":
                return app.list_admins()
            if m == "POST":
                app.save_admin(me, b)
                return ok
        if p[0] == "admins" and n == 2:
            if m == "PATCH":
                app.save_admin(me, b, p[1])
                return ok
            if m == "DELETE":
                app.delete_admin(me, p[1])
                return ok
        if p == ["audit"] and m == "GET":
            return [dict(r) for r in db().execute("SELECT ts,actor,action,target FROM audit ORDER BY id DESC LIMIT 200")]
        if p[0] == "restart" and n == 2 and m == "POST":
            app.restart_service(me, p[1])
            return ok
        raise ApiError(404, "Tidak ditemukan")

    def static(self, path):
        name = {"/panel/": "index.html", "/panel/app.js": "app.js", "/panel/app.css": "app.css",
                "/panel/icon.svg": "icon.svg"}.get(path)
        if self.command not in ("GET", "HEAD") or not name:
            raise ApiError(404, "Tidak ditemukan")
        with open(os.path.join(STATIC, name), "rb") as f:
            self.send(200, f.read(), MIME[os.path.splitext(name)[1]])

    def finish(self):
        try:
            super().finish()
        finally:
            close_db()


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64

    def handle_error(self, request, client_address):
        pass


def serve():
    conf = load_conf()
    init_db()
    app = App(conf)
    Handler.app = app
    srv = Server(LISTEN, Handler)
    stop = threading.Event()

    def boot():
        app.engine.sync()
        app.engine.loop(stop)

    worker = threading.Thread(target=boot, daemon=True)
    worker.start()

    def bye(*_):
        stop.set()
        threading.Thread(target=srv.shutdown, daemon=True).start()
    signal.signal(signal.SIGTERM, bye)
    signal.signal(signal.SIGINT, bye)
    log("panel siap di %s:%d" % LISTEN)
    srv.serve_forever()


def cli_set_admin(name):
    """Buat admin atau reset password; password dibaca dari stdin."""
    init_db()
    name = to_name(name)
    pw = to_admin_pw(sys.stdin.readline().rstrip("\n"))
    db().execute("INSERT INTO admins VALUES(?,?,'admin',0,0,?) ON CONFLICT(username) "
                 "DO UPDATE SET pw=excluded.pw,role='admin',disabled=0", (name, hash_pw(pw), now()))
    db().execute("DELETE FROM sessions WHERE username=?", (name,))
    audit("cli", "atur admin", name)


def cli_backup(dest):
    old = os.umask(0o077)
    try:
        out = sqlite3.connect(dest)
        with out:
            db().backup(out)
        out.close()
    finally:
        os.umask(old)


def main(argv):
    if argv[:1] == ["serve"]:
        return serve()
    try:
        if argv[:1] == ["set-admin"] and len(argv) == 2:
            return cli_set_admin(argv[1])
        if argv[:1] == ["has-admin"]:
            init_db()
            return 0 if db().execute("SELECT 1 FROM admins WHERE role='admin'").fetchone() else 1
        if argv[:1] == ["backup"] and len(argv) == 2:
            return cli_backup(argv[1])
    except ApiError as e:
        log(str(e))
        return 1
    log("pakai: deemxray_panel.py serve | set-admin NAMA | has-admin | backup FILE")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
