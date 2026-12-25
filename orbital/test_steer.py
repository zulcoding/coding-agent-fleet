"""Slice1 steer inbox + deep-link + operator cookie tests.

Executor OFF / zero outbound: the adapter raises if ever called, so
any steer path reaching it fails the test. Fake clock via Hub(now=).
"""
import json, os, sys, tempfile, threading, unittest, urllib.error, urllib.request
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hub as hubmod
import orbital


def no_adapter(action, node, sid, text, epoch, op_id=None):
    raise AssertionError("adapter must never be called by steer paths")


class Clock:
    def __init__(self, t=1_700_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


class SteerHubTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "hub.db")
        self.clock = Clock()
        self.h = hubmod.Hub(self.db, no_adapter, now=self.clock)
        self.h.lease("node1", "holder1")
        self.bind_session("sess1", "node1")

    def bind_session(self, session, node):
        with self.h.lock, self.h.db:
            self.h.db.execute(
                "INSERT INTO sessions VALUES(?,?,?,?,?)"
                " ON CONFLICT(session_id) DO UPDATE SET"
                " node_id=excluded.node_id",
                (session, node, 1, "idle", self.clock.t))

    def enqueue(self, key="key-0001", text="steer left", ttl=900,
                session="sess1", node="node1"):
        return self.h.enqueue_steer("operator", session, node, text,
                                    key, ttl)

    def test_idempotent_same_and_conflict(self):
        a = self.enqueue()
        b = self.enqueue()
        self.assertEqual(a["id"], b["id"])
        self.assertFalse(a["deduped"]); self.assertTrue(b["deduped"])
        self.assertEqual(len(self.h.list_steers()), 1)
        with self.assertRaises(hubmod.HubError) as cm:
            self.enqueue(text="different")
        self.assertEqual(cm.exception.code, 409)

    def test_validation(self):
        for kw in ({"key": "short"}, {"text": ""}, {"text": "x" * 4001},
                   {"ttl": 10}, {"session": "bad session"},
                   {"node": "bad/node"}):
            with self.assertRaises(hubmod.HubError, msg=str(kw)):
                self.enqueue(**kw)

    def test_fifo_claim_deliver_ack_monotonic(self):
        a = self.enqueue(key="key-0001", text="first")
        self.enqueue(key="key-0002", text="second")
        got = self.h.claim_steer("operator", "node1", "holder1", 1)
        self.assertEqual(got["id"], a["id"])
        self.assertEqual(got["status"], "CLAIMED")
        self.assertEqual(got["text"], "first")
        with self.assertRaises(hubmod.HubError) as cm:  # ack before deliver
            self.h.ack_steer("operator", a["id"], "node1", "holder1", 1)
        self.assertEqual(cm.exception.code, 409)
        out = self.h.mark_steer_delivered("operator", a["id"], "node1",
                                          "holder1", 1)
        self.assertEqual(out["status"], "DELIVERED")
        self.assertIsNotNone(out["delivered_at"])
        out = self.h.ack_steer("operator", a["id"], "node1", "holder1", 1)
        self.assertEqual(out["status"], "ACKED")
        with self.assertRaises(hubmod.HubError):  # terminal cancel
            self.h.cancel_steer("operator", a["id"])
        nxt = self.h.claim_steer("operator", "node1", "holder1", 1)
        self.assertEqual(nxt["text"], "second")
        self.assertIsNone(self.h.claim_steer("operator", "node1",
                                             "holder1", 1))

    def test_claim_fencing(self):
        self.enqueue()
        for holder, epoch, code in (("other", 1, 409), ("holder1", 99, 409),
                                    ("holder1", "1", 400)):
            with self.assertRaises(hubmod.HubError) as cm:
                self.h.claim_steer("operator", "node1", holder, epoch)
            self.assertEqual(cm.exception.code, code)
        with self.assertRaises(hubmod.HubError) as cm:
            self.h.claim_steer("operator", "ghost", "holder1", 1)
        self.assertEqual(cm.exception.code, 404)
        self.clock.t += hubmod.STALL_AFTER + 1  # heartbeat stale
        with self.assertRaises(hubmod.HubError) as cm:
            self.h.claim_steer("operator", "node1", "holder1", 1)
        self.assertEqual(cm.exception.code, 503)

    def test_deliver_fenced_to_claimant(self):
        a = self.enqueue()
        self.h.claim_steer("operator", "node1", "holder1", 1)
        # Re-lease after stall: new epoch cannot deliver old claim.
        self.clock.t += hubmod.STALL_AFTER + 1
        lease = self.h.lease("node1", "holder2")
        with self.assertRaises(hubmod.HubError) as cm:
            self.h.mark_steer_delivered("operator", a["id"], "node1",
                                        "holder2", lease["lease_epoch"])
        self.assertEqual(cm.exception.code, 409)

    def test_ttl_expiry(self):
        a = self.enqueue(ttl=60)
        self.clock.t += 61
        self.assertEqual(self.h.get_steer(a["id"])["status"], "EXPIRED")
        # lease heartbeat is stale now; re-lease then claim sees empty
        lease = self.h.lease("node1", "holder1")
        self.assertIsNone(self.h.claim_steer(
            "operator", "node1", "holder1", lease["lease_epoch"]))

    def test_kill_switch_fences_queued_and_claimed(self):
        a = self.enqueue(key="key-0001")
        b = self.enqueue(key="key-0002")
        self.h.claim_steer("operator", "node1", "holder1", 1)
        out = self.h.bump_kill_switch("operator")
        self.assertEqual(out["kill_switch_gen"], 2)
        self.assertEqual(out["cancelled"], 2)
        self.assertEqual(self.h.get_steer(a["id"])["status"], "CANCELLED")
        self.assertEqual(self.h.get_steer(b["id"])["status"], "CANCELLED")
        self.assertIsNone(self.h.claim_steer("operator", "node1",
                                             "holder1", 1))
        c = self.enqueue(key="key-0003")  # new gen claimable
        self.assertEqual(c["kill_switch_gen"], 2)
        self.assertEqual(self.h.claim_steer(
            "operator", "node1", "holder1", 1)["id"], c["id"])

    def test_restart_durability_and_dedupe(self):
        a = self.enqueue()
        h2 = hubmod.Hub(self.db, no_adapter, now=self.clock)
        self.assertEqual(h2.get_steer(a["id"])["status"], "QUEUED")
        again = h2.enqueue_steer("operator", "sess1", "node1",
                                 "steer left", "key-0001", 900)
        self.assertTrue(again["deduped"])
        self.assertEqual(again["id"], a["id"])

    def test_cancel_and_unknown(self):
        a = self.enqueue()
        self.assertEqual(self.h.cancel_steer("operator", a["id"])["status"],
                         "CANCELLED")
        with self.assertRaises(hubmod.HubError) as cm:
            self.h.get_steer("0" * 26)
        self.assertEqual(cm.exception.code, 404)
        with self.assertRaises(hubmod.HubError) as cm:
            self.h.get_steer("not-an-id")
        self.assertEqual(cm.exception.code, 400)

    def test_deep_link_lifecycle(self):
        link = self.h.create_deep_link("operator", "sess1", ttl_s=60)
        self.assertTrue(link["url"].startswith("/s/"))
        self.assertEqual(self.h.resolve_deep_link(link["id"]), "sess1")
        self.assertIsNone(self.h.resolve_deep_link("x" * 32))
        self.assertIsNone(self.h.resolve_deep_link("../../etc"))
        self.clock.t += 61
        self.assertIsNone(self.h.resolve_deep_link(link["id"]))

    def test_operator_session_cookie_csrf(self):
        sess = self.h.create_operator_session(ttl_s=60)
        self.assertIsNotNone(
            self.h.validate_operator_session(sess["token"]))
        self.assertTrue(self.h.verify_operator_csrf(sess["token"],
                                                    sess["csrf"]))
        self.assertFalse(self.h.verify_operator_csrf(sess["token"],
                                                     "wrong"))
        self.assertFalse(self.h.verify_operator_csrf("wrong",
                                                     sess["csrf"]))
        # hashes at rest: raw token/csrf never stored
        rows = self.h.db.execute(
            "SELECT token_hash, csrf_hash FROM operator_sessions"
        ).fetchall()
        self.assertNotIn(sess["token"], rows[0][0])
        self.assertNotIn(sess["csrf"], rows[0][1])
        self.clock.t += 61
        self.assertIsNone(self.h.validate_operator_session(sess["token"]))
        sess2 = self.h.create_operator_session(ttl_s=60)
        self.assertTrue(self.h.revoke_operator_session(sess2["token"]))
        self.assertIsNone(self.h.validate_operator_session(sess2["token"]))

    def test_session_ownership_enforced(self):
        # Known session bound to nodeA: enqueue for node1 rejected.
        self.bind_session("sessA", "nodeA")
        with self.assertRaises(hubmod.HubError) as cm:
            self.enqueue(session="sessA")
        self.assertEqual(cm.exception.code, 409)
        # Parked unknown session, later bound elsewhere: claim fences
        # it CANCELLED and moves to the next steer, never delivers.
        a = self.enqueue(key="key-own1", session="sessP", text="parked")
        b = self.enqueue(key="key-own2", session="sess1", text="next")
        self.bind_session("sessP", "nodeA")
        got = self.h.claim_steer("operator", "node1", "holder1", 1)
        self.assertEqual(got["id"], b["id"])
        self.assertEqual(self.h.get_steer(a["id"])["status"], "CANCELLED")
        # Ownership changes after claim: deliver/ack fenced.
        self.bind_session("sess1", "nodeA")
        with self.assertRaises(hubmod.HubError) as cm:
            self.h.mark_steer_delivered("operator", b["id"], "node1",
                                        "holder1", 1)
        self.assertEqual(cm.exception.code, 409)
        self.assertEqual(self.h.get_steer(b["id"])["status"], "CANCELLED")

    def test_unknown_session_parked_until_bound(self):
        # Unknown-only: enqueue ok, claim returns None, stays QUEUED,
        # no receipt minted; bound to this node -> claimable.
        a = self.enqueue(key="key-park1", session="sessU", text="parked")
        b = self.enqueue(key="key-park2", session="sess1", text="ready")
        got = self.h.claim_steer("operator", "node1", "holder1", 1)
        self.assertEqual(got["id"], b["id"])  # head-of-queue no starve
        self.assertEqual(self.h.get_steer(a["id"])["status"], "QUEUED")
        self.assertIsNone(self.h.claim_steer("operator", "node1",
                                             "holder1", 1))
        self.bind_session("sessU", "node1")
        got = self.h.claim_steer("operator", "node1", "holder1", 1)
        self.assertEqual(got["id"], a["id"])
        # Unbind (row removed) before deliver: transition fenced.
        with self.h.lock, self.h.db:
            self.h.db.execute("DELETE FROM sessions WHERE session_id=?",
                              ("sessU",))
        with self.assertRaises(hubmod.HubError) as cm:
            self.h.mark_steer_delivered("operator", a["id"], "node1",
                                        "holder1", 1)
        self.assertEqual(cm.exception.code, 409)

    def test_audit_never_contains_text(self):
        self.enqueue(text="SECRET-STEER-TEXT")
        self.h.claim_steer("operator", "node1", "holder1", 1)
        details = " ".join(r["detail"] for r in self.h.audit_tail(50))
        self.assertNotIn("SECRET-STEER-TEXT", details)


class SteerHttpTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        patcher = patch.multiple(orbital, BASE=tmp.name, _hub=None,
                                 EXECUTOR_ON=False, OPERATOR_TOKEN=cls.OP["X-Orbital-Operator"])
        patcher.start()
        cls.addClassCleanup(patcher.stop)
        cls.addClassCleanup(cls.close_hub)
        from http.server import ThreadingHTTPServer
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), orbital.H)
        cls.srv.daemon_threads = False  # join workers before restoring globals
        cls.addClassCleanup(cls.srv.server_close)
        cls.port = cls.srv.server_address[1]
        cls.thread = threading.Thread(target=cls.srv.serve_forever,
                                      kwargs={"poll_interval": 0.01}, daemon=True)
        cls.thread.start()
        cls.addClassCleanup(cls.thread.join)
        cls.addClassCleanup(cls.srv.shutdown)

    @staticmethod
    def close_hub():
        if orbital._hub is not None:
            orbital._hub.db.close()

    def req(self, method, path, body=None, headers=None):
        data = json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", data=data,
            method=method, headers=headers or {})

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        opener = urllib.request.build_opener(NoRedirect)
        try:
            with opener.open(r, timeout=5) as resp:
                return resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read()

    OP = {"X-Orbital-Operator": "op-test",
          "Content-Type": "application/json"}

    def test_enqueue_off_dedupe_and_claim_503(self):
        body = {"session_id": "sess1", "node_id": "node1",
                "text": "hello steer"}
        code, _, raw = self.req("POST", "/api/steer", body, self.OP)
        self.assertEqual(code, 400)  # Idempotency-Key required
        h = dict(self.OP, **{"Idempotency-Key": "http-key-1"})
        code, _, raw = self.req("POST", "/api/steer", body, h)
        self.assertEqual(code, 201, raw)
        first = json.loads(raw)
        code, _, raw = self.req("POST", "/api/steer", body, h)
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw)["id"], first["id"])
        code, _, raw = self.req(
            "POST", "/api/steer", dict(body, text="changed"), h)
        self.assertEqual(code, 409)
        code, _, raw = self.req("GET", f"/api/steer/{first['id']}",
                                headers=self.OP)
        self.assertEqual(json.loads(raw)["status"], "QUEUED")
        # executor OFF: node delivery state cannot move
        code, _, _ = self.req("POST", "/api/steer/claim",
                              {"node_id": "node1", "lease_epoch": 1},
                              self.OP)
        self.assertEqual(code, 503)
        code, _, _ = self.req("POST", f"/api/steer/{first['id']}/ack",
                              {"node_id": "node1", "lease_epoch": 1},
                              self.OP)
        self.assertEqual(code, 503)

    def test_unauth_and_cookie_csrf_flow(self):
        code, _, _ = self.req("GET", "/api/steer")
        self.assertEqual(code, 401)
        code, headers, raw = self.req("POST", "/api/operator/session",
                                      {}, self.OP)
        self.assertEqual(code, 200, raw)
        cookie = next(c for c in headers.get_all("Set-Cookie")
                      if c.startswith("orbital_operator="))
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        token = cookie.split(";")[0].split("=", 1)[1]
        csrf = json.loads(raw)["csrf"]
        body = {"session_id": "sess1", "node_id": "node1", "text": "via cookie"}
        # cookie without CSRF on write -> 401
        code, _, _ = self.req("POST", "/api/steer", body, {
            "Cookie": f"orbital_operator={token}",
            "Idempotency-Key": "http-key-2",
            "Content-Type": "application/json"})
        self.assertEqual(code, 401)
        code, _, raw = self.req("POST", "/api/steer", body, {
            "Cookie": f"orbital_operator={token}",
            "X-Orbital-CSRF": csrf,
            "Idempotency-Key": "http-key-2",
            "Content-Type": "application/json"})
        self.assertEqual(code, 201, raw)
        # cookie read needs no CSRF
        code, _, _ = self.req("GET", "/api/steer",
                              headers={"Cookie": f"orbital_operator={token}"})
        self.assertEqual(code, 200)
        # logout revokes
        code, _, _ = self.req("POST", "/api/operator/logout", {}, {
            "Cookie": f"orbital_operator={token}",
            "X-Orbital-CSRF": csrf, "Content-Type": "application/json"})
        self.assertEqual(code, 200)
        code, _, _ = self.req("GET", "/api/steer",
                              headers={"Cookie": f"orbital_operator={token}"})
        self.assertEqual(code, 401)

    def test_deep_link_redirect_requires_auth(self):
        code, _, raw = self.req("POST", "/api/deep-link",
                                {"session_id": "sess9"}, self.OP)
        self.assertEqual(code, 201, raw)
        url = json.loads(raw)["url"]
        code, _, _ = self.req("GET", url)  # opaque id is not auth
        self.assertEqual(code, 401)
        for target in (url, url + "?x=1"):
            code, headers, _ = self.req("GET", target, headers=self.OP)
            self.assertEqual(code, 302)
            self.assertEqual(headers["Location"], "/#session=sess9")
            self.assertEqual(headers["Cache-Control"], "no-store")
        code, _, _ = self.req("GET", "/s/" + "x" * 32, headers=self.OP)
        self.assertEqual(code, 404)

    def test_kill_switch_and_cancel_http(self):
        h = dict(self.OP, **{"Idempotency-Key": "http-key-3"})
        code, _, raw = self.req("POST", "/api/steer",
                                {"session_id": "sess1", "node_id": "node1",
                                 "text": "to kill"}, h)
        sid = json.loads(raw)["id"]
        code, _, raw = self.req("POST", "/api/steer/kill-switch", {},
                                self.OP)
        self.assertEqual(code, 200)
        self.assertGreaterEqual(json.loads(raw)["cancelled"], 1)
        code, _, raw = self.req("GET", f"/api/steer/{sid}",
                                headers=self.OP)
        self.assertEqual(json.loads(raw)["status"], "CANCELLED")

    def test_cookie_read_projections_but_not_writes(self):
        code, headers, raw = self.req("POST", "/api/operator/session",
                                      {}, self.OP)
        cookie = next(c for c in headers.get_all("Set-Cookie")
                      if c.startswith("orbital_operator="))
        token = cookie.split(";")[0].split("=", 1)[1]
        csrf = json.loads(raw)["csrf"]
        ck = {"Cookie": f"orbital_operator={token}"}
        for path in ("/api/acp", "/api/status", "/api/feed"):
            code, _, _ = self.req("GET", path, headers=ck)
            self.assertEqual(code, 200, path)
        # Cookie alone (even + CSRF) does not authorize decision write:
        # that route stays header-token only.
        code, _, _ = self.req("POST", "/api/decision", {},
                              dict(ck, **{"X-Orbital-CSRF": csrf,
                                          "Content-Type":
                                          "application/json"}))
        self.assertEqual(code, 401)

    def test_deep_link_hash_selection_js(self):
        self.assertIn("hashSession", orbital.HTML)
        self.assertIn("tidak dialihkan ke session lain", orbital.HTML)
        # Real JS harness over the shipped acpSelect: link target B
        # present -> B; B disappears on refresh (A remains) -> null,
        # never A; B reappears -> B again; no hash -> first default.
        import re, shutil, subprocess
        node = shutil.which("node")
        if not node:
            self.skipTest("node unavailable")
        line = next((ln for ln in orbital.HTML.splitlines()
                     if ln.startswith("const acpSelect=")), None)
        self.assertIsNotNone(line)
        script = line + """
const A={id:'A'},B={id:'B'};
const assert=require('assert');
assert.strictEqual(acpSelect([A,B],'B',null),'B');
assert.strictEqual(acpSelect([A],'B','B'),null);
assert.strictEqual(acpSelect([A,B],'B',null),'B');
assert.strictEqual(acpSelect([],'B',null),null);
assert.strictEqual(acpSelect([A,B],null,null),'A');
assert.strictEqual(acpSelect([A,B],null,'B'),'B');
console.log('acpSelect ok');"""
        r = subprocess.run([node, "-e", script], capture_output=True,
                           text=True, timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("acpSelect ok", r.stdout)
        # Banner only when wanted target actually missing (P3 R3):
        # present target keeps wanted truthy but acpSel set -> no banner.
        self.assertIn("acpHashWanted&&acpSel===null", orbital.HTML)
        self.assertNotIn("innerHTML=(acpHashWanted?", orbital.HTML)

    def test_mobile_approval_band_css(self):
        # Consolidated #14/#15 visual (Dot 86/90): approval + composer are
        # in-flow collapsible/static, never sticky overlays covering the
        # transcript; mobile bottom tab bar stays safe-area aware.
        self.assertIn("@media(max-width:430px)", orbital.HTML)
        self.assertIn("100dvh", orbital.HTML)
        self.assertIn("safe-area-inset-bottom", orbital.HTML)
        self.assertNotIn(".approval{position:sticky", orbital.HTML)
        self.assertNotIn(".composer{position:sticky", orbital.HTML)
        self.assertIn('id="approvalToggle"', orbital.HTML)
        self.assertIn("--tabbar-h:calc(60px + env(safe-area-inset-bottom))",
                      orbital.HTML)


if __name__ == "__main__":
    unittest.main()
