import base64, json, os, sys, tempfile, time, unittest
from types import SimpleNamespace
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ["DEEMXRAY_ETC"] = tempfile.mkdtemp()
sys.path.insert(0, os.path.join(ROOT, "panel"))
import deemxray_panel as p  # noqa: E402

CONF = {"domain": "vpn.example.org", "ns_domain": "ns.example.org", "listen_ip": "192.0.2.1", "proxy_secret": "s"}


class Base(unittest.TestCase):
    def setUp(self):
        p.init_db()
        for t in ("admins", "users", "sessions", "audit"):
            p.db().execute("DELETE FROM " + t)
        self.app = p.App(CONF)
        self.app.engine.sync = lambda force=False: None
        self.app.engine.collect = lambda: None
        boss = {"username": "boss"}
        self.app.save_admin(boss, {"username": "boss", "password": "password1", "role": "admin"})
        self.app.save_admin(boss, {"username": "toko", "password": "password2", "role": "reseller", "max_users": 1})
        self.boss, self.toko = [p.db().execute("SELECT * FROM admins WHERE username=?", (n,)).fetchone() for n in ("boss", "toko")]

    def make(self, me=None, **kw):
        b = {"username": "budi", "protocols": list(p.PROTOCOLS), "days": 30}
        b.update(kw)
        return self.app.create_user(me or self.boss, b)

    def raw(self, name="budi"):
        return p.db().execute("SELECT * FROM users WHERE username=?", (name,)).fetchone()


class Accounts(Base):
    def test_status(self):
        self.make(quota_gb=1)
        self.assertEqual(p.status_of(self.raw()), "active")
        p.db().execute("UPDATE users SET down=?", (p.GB,))
        self.assertEqual(p.status_of(self.raw()), "quota")
        p.db().execute("UPDATE users SET expires=1")
        self.assertEqual(p.status_of(self.raw()), "expired")
        self.app.user_action(self.boss, "budi", "block", {})
        self.assertEqual(p.status_of(self.raw()), "blocked")

    def test_inactive_removed_from_xray(self):
        self.make()
        cfg, m = p.build_xray(CONF, [self.raw()])
        self.assertTrue(all("budi" in x for x in m.values()))
        self.assertEqual(len(m), 8)
        self.app.user_action(self.boss, "budi", "block", {})
        self.assertFalse(any(p.build_xray(CONF, [self.raw()])[1].values()))

    def test_no_dnstt_without_ns(self):
        cfg, m = p.build_xray(dict(CONF, ns_domain=""), [])
        self.assertNotIn("vless-dnstt", m)

    def test_renew_adds_to_remaining(self):
        self.make(days=10)
        u = self.app.user_action(self.boss, "budi", "renew", {"days": 5})
        self.assertAlmostEqual(u["expires"], time.time() + 15 * p.DAY, delta=5)

    def test_bad_input(self):
        for kw in ({"username": "../x"}, {"username": "a b c"}, {"protocols": ["ssh"]}, {"protocols": []}, {"days": -1},
                   {"quota_gb": "nan"}, {"quota_gb": "inf"}, {"uuid": "x"}, {"password": "-p; rm"}):
            with self.assertRaises(p.ApiError, msg=str(kw)):
                self.make(**kw)

    def test_duplicate(self):
        self.make()
        with self.assertRaises(p.ApiError) as e:
            self.make()
        self.assertEqual(e.exception.status, 409)

    def test_links(self):
        self.make()
        links = p.make_links(CONF, self.raw())
        vm = [x["value"] for x in links if x["value"].startswith("vmess://")]
        self.assertEqual(json.loads(base64.b64decode(vm[0][8:]))["add"], "vpn.example.org")
        self.assertTrue(any(x["value"].startswith("dnstt://") for x in links))
        self.assertTrue(any("qtype=SPF" in x["value"] for x in links))


class Access(Base):
    def test_reseller_isolated(self):
        self.make()
        self.assertEqual(self.app.list_users(self.toko), [])
        for f in (lambda: self.app.get_user(self.toko, "budi"), lambda: self.app.delete_user(self.toko, "budi"),
                  lambda: self.app.edit_user(self.toko, "budi", {"note": "x"}),
                  lambda: self.app.user_action(self.toko, "budi", "rotate", {})):
            with self.assertRaises(p.ApiError) as e:
                f()
            self.assertEqual(e.exception.status, 404)

    def test_reseller_limit(self):
        self.make(self.toko)
        with self.assertRaises(p.ApiError) as e:
            self.make(self.toko, username="lain")
        self.assertEqual(e.exception.status, 403)

    def test_reseller_no_admin_api(self):
        h = SimpleNamespace(cookie=lambda: "")
        for m, path in (("GET", ["admins"]), ("POST", ["admins"]), ("GET", ["audit"]), ("POST", ["restart", "haproxy"])):
            with self.assertRaises(p.ApiError) as e:
                p.Handler.api(h, self.app, self.toko, m, path, {})
            self.assertEqual(e.exception.status, 403)

    def test_login_and_lockout(self):
        tok = self.app.login("ip1", {"username": "boss", "password": "password1"})
        self.assertEqual(self.app.session(tok)["username"], "boss")
        self.assertIsNone(self.app.session("salah"))
        for _ in range(8):
            with self.assertRaises(p.ApiError):
                self.app.login("ip2", {"username": "boss", "password": "x"})
        with self.assertRaises(p.ApiError) as e:
            self.app.login("ip2", {"username": "boss", "password": "password1"})
        self.assertEqual(e.exception.status, 429)

    def test_disable_revokes_session(self):
        tok = self.app.login("ip", {"username": "toko", "password": "password2"})
        self.app.save_admin(self.boss, {"disabled": True}, "toko")
        self.assertIsNone(self.app.session(tok))

    def test_delete_admin_moves_users(self):
        self.make(self.toko)
        self.app.delete_admin(self.boss, "toko")
        self.assertEqual(self.raw()["owner"], "boss")
        with self.assertRaises(p.ApiError):
            self.app.delete_admin(self.boss, "boss")


if __name__ == "__main__":
    unittest.main()
