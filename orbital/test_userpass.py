"""Initial operator account and cookie permission boundary (loopback only)."""
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
from http.cookies import SimpleCookie
import json
from pathlib import Path
import secrets
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch

import hub
import orbital


def unused_adapter(action, node, sid, text, epoch, op_id=None):
    raise AssertionError("Auth must not call the executor")


class OperatorStoreTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db_path = Path(tmp.name) / "hub.db"
        self.clock = 1000
        self.password = secrets.token_urlsafe(24)

    def open_hub(self):
        store = hub.Hub(self.db_path, unused_adapter, now=lambda: self.clock)
        self.addCleanup(store.db.close)
        return store

    def test_setup_is_atomic_across_connections(self):
        stores = [self.open_hub(), self.open_hub()]
        barrier = threading.Barrier(2, timeout=5)

        def attempt(i):
            barrier.wait()
            try:
                stores[i].create_first_operator_user(f"admin{i}", self.password)
                return 201
            except hub.HubError as e:
                return e.code

        with ThreadPoolExecutor(2) as pool:
            self.assertEqual(sorted(pool.map(attempt, range(2))), [201, 409])
        self.assertTrue(all(store.has_operator_user() for store in stores))
        audit = stores[0].audit_tail()
        self.assertEqual([e["action"] for e in audit], ["operator_user_create"])
        self.assertNotIn(self.password, json.dumps(audit))

    def test_password_at_rest(self):
        store = self.open_hub()
        store.create_first_operator_user("admin", self.password)
        row = store.db.execute("SELECT * FROM operator_users").fetchone()
        algo, n, r, p, salt64, hash64 = row["pw_hash"].split("$")
        self.assertEqual((algo, n, r, p), ("scrypt", "16384", "8", "1"))
        salt = base64.b64decode(salt64, validate=True)
        self.assertEqual(len(salt), 16)
        expected = hashlib.scrypt(self.password.encode(), salt=salt,
                                  n=16384, r=8, p=1, dklen=32)
        self.assertEqual(base64.b64decode(hash64, validate=True), expected)
        for path in self.db_path.parent.glob("hub.db*"):
            self.assertFalse(self.password.encode() in path.read_bytes(), path.name)
        self.assertTrue(store.verify_operator_password("admin", self.password))

    def test_lockout_persists_and_success_resets_failures(self):
        store = self.open_hub()
        store.create_first_operator_user("admin", self.password)
        wrong = secrets.token_urlsafe(24)
        for _ in range(3):
            self.assertFalse(store.verify_operator_password("admin", wrong))
        self.assertTrue(store.verify_operator_password("admin", self.password))
        for _ in range(10):
            self.assertFalse(store.verify_operator_password("admin", wrong))
        reopened = self.open_hub()
        row = reopened.db.execute(
            "SELECT failed_count,locked_until FROM operator_users").fetchone()
        self.assertEqual(tuple(row), (10, 1300))
        self.clock = 1299
        self.assertFalse(reopened.verify_operator_password("admin", self.password))
        self.clock = 1300
        self.assertTrue(reopened.verify_operator_password("admin", self.password))
        self.assertEqual(tuple(reopened.db.execute(
            "SELECT failed_count,locked_until FROM operator_users").fetchone()), (0, 0))

    def test_unknown_username_performs_dummy_kdf(self):
        store = self.open_hub()
        store.create_first_operator_user("admin", self.password)
        with patch.object(hub, "_operator_scrypt", wraps=hub._operator_scrypt) as kdf:
            self.assertFalse(store.verify_operator_password("unknown", self.password))
        kdf.assert_called_once()
        self.assertEqual(len(kdf.call_args.args[1]), 16)

    def test_session_expiry(self):
        store = self.open_hub()
        store.create_first_operator_user("admin", self.password)
        sess = store.create_operator_session(60, username="admin")
        self.clock = 1059
        self.assertEqual(store.validate_operator_session(sess["token"])["username"], "admin")
        self.clock = 1060
        self.assertIsNone(store.validate_operator_session(sess["token"]))
        self.assertFalse(store.verify_operator_csrf(sess["token"], sess["csrf"]))

    def test_existing_session_migrates_in_place(self):
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        with sqlite3.connect(self.db_path) as db:
            db.execute("CREATE TABLE operator_sessions(token_hash TEXT PRIMARY KEY, "
                       "csrf_hash TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL)")
            db.execute("INSERT INTO operator_sessions VALUES(?,?,?,?)", (
                hashlib.sha256(token.encode()).hexdigest(),
                hashlib.sha256(csrf.encode()).hexdigest(), 1000, 1100))
        db.close()
        store = self.open_hub()
        self.assertIsNone(store.validate_operator_session(token)["username"])
        self.assertTrue(store.verify_operator_csrf(token, csrf))
        self.assertFalse(store.has_operator_user())


class RateLimitTest(unittest.TestCase):
    def test_peers_have_independent_budgets(self):
        limit = orbital._AuthRateLimit(1, capacity=2, now=lambda: 0)
        self.assertIsNotNone(limit.reserve("192.0.2.1"))
        self.assertIsNone(limit.reserve("192.0.2.1"))
        self.assertIsNotNone(limit.reserve("192.0.2.2"))

    def test_reservations_are_bounded_and_expire(self):
        clock = 0
        limit = orbital._AuthRateLimit(1, window=10, capacity=1, now=lambda: clock)
        old = limit.reserve("first")
        self.assertIsNotNone(old)
        self.assertIsNone(limit.reserve("first"))
        self.assertIsNone(limit.reserve("second"))
        clock = 10
        new = limit.reserve("first")
        self.assertIsNotNone(new)
        limit.release("first", old)  # late success cannot affect a new window
        self.assertIsNone(limit.reserve("first"))
        clock = 20
        self.assertIsNotNone(limit.reserve("second"))
        self.assertEqual(list(limit.entries), ["second"])


class UserPassHttpTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.bootstrap = secrets.token_urlsafe(24)
        self.password = secrets.token_urlsafe(24)
        self.operator_token = secrets.token_urlsafe(24)
        self.config = {"ORBITAL_BOOTSTRAP_SECRET": self.bootstrap}
        self.body = {"username": "operator.test", "password": self.password}
        self.store = hub.Hub(Path(tmp.name) / "hub.db", unused_adapter)
        self.addCleanup(self.store.db.close)
        for patcher in (
            patch.multiple(
                orbital, _hub=self.store, EXECUTOR_ON=False, EXECUTOR_STATE="OFF",
                OPERATOR_TOKEN=self.operator_token, _auth_kdf_slots=threading.BoundedSemaphore(4),
                _setup_limit=orbital._AuthRateLimit(5), _login_limit=orbital._AuthRateLimit(10)),
            patch.object(orbital, "_env", side_effect=lambda name: self.config.get(name, "")),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.srv = orbital.Server(("127.0.0.1", 0), orbital.H)
        self.srv.daemon_threads = False  # join workers before restoring globals
        self.addCleanup(self.srv.server_close)
        self.port = self.srv.server_address[1]
        thread = threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.srv.shutdown)

    def req(self, method, path, body=None, headers=None, raw=None):
        hdr = dict(headers or {})
        if body is not None:
            raw = json.dumps(body).encode()
            hdr.setdefault("Content-Type", "application/json")
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(method, path, raw, hdr)
            resp = conn.getresponse()
            return resp.status, resp.headers, resp.read()
        finally:
            conn.close()

    def setup_user(self, **changes):
        return self.req("POST", "/api/auth/setup", dict(
            dict(self.body, bootstrap_secret=self.bootstrap), **changes))

    def login(self, **changes):
        return self.req("POST", "/api/auth/login", dict(self.body, **changes))

    def assert_no_store(self, headers):
        self.assertEqual(headers.get_all("Cache-Control"), ["no-store"])

    def assert_session_cookies(self, headers, csrf, max_age=43200, secure=False):
        cookies = SimpleCookie()
        fields = headers.get_all("Set-Cookie", [])
        self.assertEqual(len(fields), 2)
        for field in fields:
            cookies.load(field)
        self.assertEqual(set(cookies), {"orbital_operator", "orbital_csrf"})
        operator, csrf_cookie = cookies["orbital_operator"], cookies["orbital_csrf"]
        self.assertEqual(bool(operator.value), max_age > 0)
        self.assertTrue(csrf_cookie.value == csrf)
        self.assertTrue(operator["httponly"])
        self.assertFalse(csrf_cookie["httponly"])
        for cookie in cookies.values():
            self.assertEqual(cookie["samesite"], "Strict")
            self.assertEqual(cookie["path"], "/")
            self.assertEqual(cookie["max-age"], str(max_age))
            self.assertEqual(bool(cookie["secure"]), secure)
        return operator.value, csrf_cookie.value

    def test_get_routes_with_queries(self):
        status, headers, raw = self.req("GET", "/?breakglass=1")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "text/html; charset=utf-8")
        self.assertIn(b'id="opToken"', raw)
        status, _, raw = self.req("GET", "/healthz?x=1")
        self.assertEqual((status, json.loads(raw)), (200, {"ok": True, "executor": "OFF"}))
        for path in ("/api/status", "/api/feed", "/api/queue", "/api/mailbox", "/api/acp"):
            self.assertEqual(self.req("GET", path + "?x=1")[0], 401, path)
            self.assertEqual(self.req("GET", path + "?x=1", headers={
                "X-Orbital-Operator": self.operator_token})[0], 200, path)
        for installed in (False, True):
            if installed:
                self.assertEqual(self.setup_user()[0], 201)
            for path in ("/install", "/setup", "/login", "/api/auth/state"):
                with self.subTest(path=path, installed=installed):
                    bare_status, bare_headers, bare_raw = self.req("GET", path)
                    status, headers, raw = self.req("GET", path + "?x=1")
                    self.assertEqual((status, headers["Location"], raw),
                                     (bare_status, bare_headers["Location"], bare_raw))
                    self.assert_no_store(headers)
                    if path == "/api/auth/state":
                        self.assertEqual(json.loads(raw), {"installed": installed})

    def test_setup_once_and_pages_redirect(self):
        for path in ("/install", "/setup"):
            status, headers, raw = self.req("GET", path)
            self.assertEqual(status, 200)
            self.assert_no_store(headers)
            for text in (b'lang="id"', b'name="viewport"', b'id="bootstrap"', b'id="confirm"'):
                self.assertIn(text, raw)
            self.assertFalse(self.bootstrap.encode() in raw)
        status, headers, _ = self.req("GET", "/login")
        self.assertEqual((status, headers["Location"]), (302, "/install"))
        self.assert_no_store(headers)
        status, headers, raw = self.req("GET", "/api/auth/state")
        self.assertEqual((status, json.loads(raw)), (200, {"installed": False}))
        self.assert_no_store(headers)
        status, headers, raw = self.setup_user()
        self.assertEqual(status, 201)
        self.assert_no_store(headers)
        payload = json.loads(raw)
        self.assertEqual(set(payload), {"csrf", "expires_at", "username"})
        self.assertEqual(payload["username"], self.body["username"])
        self.assert_session_cookies(headers, payload["csrf"])
        status, headers, _ = self.setup_user()
        self.assertEqual(status, 409)
        self.assert_no_store(headers)
        for path in ("/install", "/setup"):
            status, headers, _ = self.req("GET", path)
            self.assertEqual((status, headers["Location"]), (302, "/login"))
            self.assert_no_store(headers)
        status, headers, raw = self.req("GET", "/login")
        self.assertEqual(status, 200)
        self.assert_no_store(headers)
        self.assertIn(b"send token terpisah", raw)
        status, headers, raw = self.req("GET", "/api/auth/state")
        self.assertEqual((status, json.loads(raw)), (200, {"installed": True}))
        self.assert_no_store(headers)

    def test_wrong_bootstrap_does_not_install_or_leak(self):
        status, headers, raw = self.setup_user(bootstrap_secret=secrets.token_urlsafe(24))
        self.assertEqual(status, 401)
        self.assert_no_store(headers)
        self.assertIsNone(headers["Set-Cookie"])
        self.assertFalse(self.bootstrap.encode() in raw)
        self.assertFalse(self.store.has_operator_user())

    def test_setup_disabled_without_bootstrap(self):
        del self.config["ORBITAL_BOOTSTRAP_SECRET"]
        status, headers, raw = self.req("GET", "/install")
        self.assertEqual(status, 200)
        self.assert_no_store(headers)
        self.assertIn(b"Setup dinonaktifkan", raw)
        self.assertNotIn(b"<form", raw)
        status, headers, _ = self.setup_user()
        self.assertEqual(status, 503)
        self.assert_no_store(headers)
        self.assertFalse(self.store.has_operator_user())

    def test_weak_password(self):
        examples = (dict(password="too short"), dict(password="Password1234"),
                    dict(username="operator.test", password="OPERATOR.TEST"),
                    dict(password="malformed-\ud800-password"))
        for fields in examples:
            status, _, raw = self.setup_user(**fields)
            self.assertEqual((status, json.loads(raw)["error"]), (400, "weak password"))
        self.assertFalse(self.store.has_operator_user())

    def test_bad_username(self):
        for username in ("a", "admin\n", "admin%", "x" * 65):
            status, _, raw = self.setup_user(username=username)
            self.assertEqual((status, json.loads(raw)["error"]), (400, "bad username"))
        self.assertFalse(self.store.has_operator_user())

    def test_login_reads_csrf_and_logout_but_no_token_only_writes(self):
        self.assertEqual(self.setup_user()[0], 201)
        status, headers, raw = self.login()
        self.assertEqual(status, 200)
        self.assert_no_store(headers)
        token, csrf = self.assert_session_cookies(headers, json.loads(raw)["csrf"])
        self.assertEqual(self.store.validate_operator_session(token)["username"], self.body["username"])
        # Model a new tab: both cookies are shared, but no sessionStorage.
        cookie_header = {"Cookie": f"orbital_operator={token}; orbital_csrf={csrf}"}
        auth = dict(cookie_header, **{"X-Orbital-CSRF": csrf})
        self.assertEqual(self.req("GET", "/api/status", headers=cookie_header)[0], 200)
        steer = {"session_id": "sess1", "node_id": "node1", "text": "test steer"}
        key = {"Idempotency-Key": "userpass-steer"}
        self.assertEqual(self.req("POST", "/api/steer", steer, cookie_header | key)[0], 401)
        wrong_csrf = secrets.token_urlsafe(32)
        self.assertEqual(self.req("POST", "/api/steer", steer, {
            "Cookie": f"orbital_operator={token}; orbital_csrf={wrong_csrf}",
            "X-Orbital-CSRF": wrong_csrf, **key})[0], 401)
        self.assertEqual(self.req("POST", "/api/steer", steer, auth | key)[0], 201)
        status, _, raw = self.req("GET", "/api/steer?session_id=other", headers=cookie_header)
        self.assertEqual((status, json.loads(raw)), (200, {"steers": []}))
        status, _, raw = self.req("GET", "/api/steer?session_id=sess1", headers=cookie_header)
        self.assertEqual(status, 200)
        self.assertEqual(len(json.loads(raw)["steers"]), 1)
        for path in ("/api/decision", "/api/mailbox/compose", "/api/acp/action",
                     "/api/acp/reconcile", "/api/hub/command", "/api/hub/lease"):
            self.assertEqual(self.req("POST", path, {}, auth)[0], 401, path)
        self.assertEqual(self.req("POST", "/api/auth/logout", {}, cookie_header)[0], 401)
        status, headers, _ = self.req("POST", "/api/auth/logout", {}, auth)
        self.assertEqual(status, 200)
        self.assert_no_store(headers)
        self.assert_session_cookies(headers, "", max_age=0)
        self.assertIsNone(self.store.validate_operator_session(token))
        self.assertEqual(self.req("GET", "/api/status", headers=cookie_header)[0], 401)

    def test_cockpit_logout_clears_all_session_storage_credentials(self):
        status, _, html = self.req("GET", "/")
        self.assertEqual(status, 200)
        logout = html.split(b"$('logout').onclick=async()=>{", 1)[1].split(
            b"async function initAuth()", 1)[0]
        self.assertIn(
            b"for(const key of ['orbitalCsrf','orbitalOp','orbitalAcpSend','orbitalSend'])"
            b"sessionStorage.removeItem(key);\nlocation.assign('/login')", logout)

    def test_login_failures_are_generic(self):
        status, headers, expected = self.login()
        self.assertEqual(status, 401)
        self.assert_no_store(headers)
        self.assertEqual(self.setup_user()[0], 201)
        for fields in (dict(password=secrets.token_urlsafe(24)), dict(username="unknown"),
                       dict(username=[])):
            status, headers, raw = self.login(**fields)
            self.assertEqual((status, raw), (401, expected))
            self.assert_no_store(headers)
            self.assertIsNone(headers["Set-Cookie"])

    def test_unauth_control_routes_denied(self):
        for method, path in (("GET", "/api/status"), ("GET", "/api/steer"),
                             ("POST", "/api/steer"), ("POST", "/api/decision")):
            self.assertEqual(self.req(method, path)[0], 401, path)

    def test_rate_limits(self):
        wrong_bootstrap = secrets.token_urlsafe(24)
        for _ in range(5):
            self.assertEqual(self.setup_user(bootstrap_secret=wrong_bootstrap)[0], 401)
        status, headers, _ = self.setup_user()
        self.assertEqual(status, 429)
        self.assert_no_store(headers)
        self.assertFalse(self.store.has_operator_user())
        self.store.create_first_operator_user(self.body["username"], self.password)
        wrong_password = secrets.token_urlsafe(24)
        for _ in range(10):
            self.assertEqual(self.login(password=wrong_password)[0], 401)
        status, headers, _ = self.login()
        self.assertEqual(status, 429)
        self.assert_no_store(headers)
        self.assertEqual(self.login(username="different")[0], 429)

    def test_login_limit_responses_do_not_reveal_installed_username(self):
        self.assertEqual(self.setup_user()[0], 201)
        wrong = {"password": secrets.token_urlsafe(24)}
        clock = 0
        limit = orbital._AuthRateLimit(10, window=600, now=lambda: clock)
        with patch.object(orbital, "_login_limit", limit):
            for fields in (wrong, {"username": "different"}, {"username": []}):
                status, headers, raw = self.login(**fields)
                self.assertEqual((status, raw), (401, b'{"error":"invalid credentials"}'))
                self.assertIsNone(headers["Set-Cookie"])
                self.assert_no_store(headers)

            clock += 600  # Start a fresh budget exhausted solely by unknown names.
            for i in range(10):
                self.assertEqual(self.login(username=f"unknown-{i}")[0], 401, i)
            for fields in (wrong, {"username": "different"}, {"username": []}, {}):
                status, headers, raw = self.login(**fields)
                self.assertEqual((status, raw), (429, b'{"error":"too many attempts"}'))
                self.assertIsNone(headers["Set-Cookie"])
                self.assert_no_store(headers)
            self.assertEqual(list(limit.entries), ["127.0.0.1"])

            operator = {"X-Orbital-Operator": self.operator_token}
            self.assertEqual(self.req("GET", "/api/status", headers=operator)[0], 200)
            self.assertEqual(self.req("POST", "/api/operator/session", {}, operator)[0], 200)

            clock += 600
            status, headers, raw = self.login()
            self.assertEqual(status, 200)
            self.assert_session_cookies(headers, json.loads(raw)["csrf"])

    def test_origin_json_and_length_guards(self):
        for route in ("setup", "login"):
            path = "/api/auth/" + route
            for origin in ("https://other.invalid", "https://[", "null", "",
                           f"http://127.0.0.1:{self.port}/path"):
                status, headers, _ = self.req("POST", path, {}, {"Origin": origin})
                self.assertEqual(status, 403)
                self.assert_no_store(headers)
            self.assertEqual(self.req("POST", path, {}, {"Content-Type": "text/plain"})[0], 415)
            self.assertEqual(self.req("POST", path, {"data": "x" * orbital.MAX_POST_BYTES})[0], 413)
            self.assertEqual(self.req("POST", path, [], headers={"Content-Type": "application/json"})[0], 400)
        self.assertEqual(self.req("POST", "/api/auth/setup",
                                  dict(self.body, bootstrap_secret=self.bootstrap),
                                  {"Origin": f"http://127.0.0.1:{self.port}"})[0], 201)

    def test_auth_capacity_rejection_does_not_consume_attempts(self):
        for _ in range(4):
            self.assertTrue(orbital._auth_kdf_slots.acquire(blocking=False))
        try:
            for _ in range(6):
                status, headers, _ = self.setup_user()
                self.assertEqual(status, 429)
                self.assert_no_store(headers)
        finally:
            for _ in range(4):
                orbital._auth_kdf_slots.release()
        self.assertEqual(self.setup_user()[0], 201)

    def test_secure_cookie_on_all_paths(self):
        forwarded = {"X-Forwarded-Proto": "https"}
        operator = {"X-Orbital-Operator": self.operator_token}
        status, headers, raw = self.req("POST", "/api/auth/setup",
                                        dict(self.body, bootstrap_secret=self.bootstrap), forwarded)
        self.assertEqual(status, 201)
        self.assert_session_cookies(headers, json.loads(raw)["csrf"], secure=True)
        for path, body, max_age in (("/api/operator/session", {"ttl_s": 120}, 120),
                                    ("/api/auth/login", self.body, 43200),
                                    ("/api/operator/logout", {}, 0), ("/api/auth/logout", {}, 0)):
            for env_on in (False, True):
                self.config["ORBITAL_COOKIE_SECURE"] = "1" if env_on else ""
                status, headers, raw = self.req("POST", path, body, operator | ({} if env_on else forwarded))
                self.assertEqual(status, 200)
                csrf = json.loads(raw)["csrf"] if max_age else ""
                self.assert_session_cookies(headers, csrf, max_age, secure=True)
                self.assert_no_store(headers)


if __name__ == "__main__":
    unittest.main()
