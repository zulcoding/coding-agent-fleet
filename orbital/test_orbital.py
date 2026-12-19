#!/usr/bin/env python3
"""Tests: auth, feed validation, stale heads, dedupe, CI semantics, rendering safety."""
import json, os, sys, tempfile, time, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["ORBITAL_HOOK_TOKEN"] = "hook-test"
os.environ["ORBITAL_OPERATOR_TOKEN"] = "op-test"
import orbital, collector

SHA = "a" * 40
# Sentinel: default on-disk paths captured before any test class runs.
# Integration tests must never write these; asserted in Dot76Regression.
DEFAULT_PATHS = {n: getattr(orbital, n) for n in ("FEED", "QUEUE", "MAILBOX", "DECISIONS")}
DEFAULT_SENTINEL = {n: (open(p, "rb").read() if os.path.exists(p) else None)
                    for n, p in DEFAULT_PATHS.items()}

def good_feed(**kw):
    d = {"collected_at": int(time.time()), "pr_total": 1,
         "projects": [{"name": "X", "status": "pending", "repo": "o/r", "pr": 1,
                       "sha": SHA, "url": "https://github.com/o/r/pull/1",
                       "note": "<script>alert(1)</script>"}],
         "gates": [], "transcript": ["hi"],
         "approval": {"repo": "o/r", "pr": 1, "branch": "feat/x", "sha": SHA,
                      "additions": 3, "deletions": 1, "action": "MERGE-GATE"}}
    d.update(kw); return d

class FeedValidation(unittest.TestCase):
    def test_good(self):
        d = orbital.validate_feed(good_feed())
        self.assertEqual(d["approval"]["diff"], "+3 / -1")
        self.assertEqual(orbital.feed_state(d), "FRESH")
    def test_short_sha_rejected(self):
        f = good_feed(); f["approval"]["sha"] = "abc1234"
        self.assertIsNone(orbital.validate_feed(f))
    def test_bad_url_rejected(self):
        f = good_feed(); f["projects"][0]["url"] = "javascript:alert(1)"
        self.assertIsNone(orbital.validate_feed(f))
        f = good_feed(); f["projects"][0]["url"] = "https://evil.example/o/r/pull/1"
        self.assertIsNone(orbital.validate_feed(f))
    def test_stale_and_future(self):
        old = orbital.validate_feed(good_feed(collected_at=int(time.time()) - 3600))
        self.assertEqual(orbital.feed_state(old), "STALE")
        self.assertIsNone(orbital.validate_feed(good_feed(collected_at=int(time.time()) + 9999)))
        self.assertIsNone(orbital.validate_feed(good_feed(collected_at=None)))
    def test_oversize_and_bad_status(self):
        self.assertIsNone(orbital.validate_feed(good_feed(projects=[{"name": "x", "status": "passed"}] * 51)))
        f = good_feed(); f["projects"][0]["status"] = "green"
        self.assertIsNone(orbital.validate_feed(f))

class CiSemantics(unittest.TestCase):
    def pr(self, *states):
        return {"statusCheckRollup": [{"conclusion": s} for s in states]}
    def test_missing_not_pass(self):
        self.assertEqual(collector.ci_status({"statusCheckRollup": []})[0], "offline")
        self.assertEqual(collector.ci_status({})[0], "offline")
    def test_neutral_skipped_not_pass(self):
        self.assertEqual(collector.ci_status(self.pr("NEUTRAL", "SKIPPED"))[0], "pending")
    def test_success_passes_failure_fails(self):
        self.assertEqual(collector.ci_status(self.pr("SUCCESS", "SKIPPED"))[0], "passed")
        self.assertEqual(collector.ci_status(self.pr("SUCCESS", "FAILURE"))[0], "failed")
        self.assertEqual(collector.ci_status(self.pr("SUCCESS", "IN_PROGRESS"))[0], "running")

class HttpAuthDecision(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        orbital.FEED = os.path.join(cls.tmp, "feed.json")
        orbital.QUEUE = os.path.join(cls.tmp, "queue.json")
        orbital.MAILBOX = os.path.join(cls.tmp, "mailbox.json")
        orbital.DECISIONS = os.path.join(cls.tmp, "decisions.json")
        from http.server import ThreadingHTTPServer
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), orbital.H)
        cls.port = cls.srv.server_address[1]
        import threading; threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
    def req(self, method, path, body=None, headers=None):
        import urllib.request, urllib.error
        r = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Content-Type": "application/json", **(headers or {})})
        try:
            with urllib.request.urlopen(r, timeout=5) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")
    def test_auth_and_decision_flow(self):
        self.assertEqual(self.req("GET", "/api/feed")[0], 401)
        self.assertEqual(self.req("GET", "/api/status")[0], 401)
        self.assertEqual(self.req("POST", "/api/decision", {"decision": "approve"})[0], 401)
        self.assertEqual(self.req("POST", "/hook", good_feed())[0], 401)
        self.assertEqual(self.req("POST", "/hook", {"bogus": 1},
                                  {"Authorization": "Bearer hook-test"})[0], 400)
        code, _ = self.req("POST", "/hook", good_feed(), {"Authorization": "Bearer hook-test"})
        self.assertEqual(code, 200)
        op = {"X-Orbital-Operator": "op-test"}
        self.assertEqual(self.req("GET", "/api/feed", headers=op)[0], 200)
        dec = {"decision": "approve", "repo": "o/r", "pr": 1, "branch": "feat/x", "sha": SHA,
               "action": "MERGE-GATE", "additions": 3, "deletions": 1}
        stale = dict(dec, sha="b" * 40)
        self.assertEqual(self.req("POST", "/api/decision", stale, op)[0], 409)
        code, body = self.req("POST", "/api/decision", dec, op)
        self.assertEqual((code, body["executed"]), (200, False))
        code, body2 = self.req("POST", "/api/decision", dec, op)
        self.assertTrue(body2.get("deduped")); self.assertEqual(body["id"], body2["id"])
        saved = json.load(open(orbital.DECISIONS))
        self.assertEqual(len(saved), 1); self.assertEqual(saved[0]["operator"], "operator")
    def test_stale_feed_decision_rejected(self):
        self.req("POST", "/hook", good_feed(collected_at=int(time.time()) - 3600),
                 {"Authorization": "Bearer hook-test"})
        op = {"X-Orbital-Operator": "op-test"}
        dec = {"decision": "reject", "repo": "o/r", "pr": 1, "branch": "feat/x", "sha": SHA,
               "action": "MERGE-GATE", "additions": 3, "deletions": 1}
        self.assertEqual(self.req("POST", "/api/decision", dec, op)[0], 409)
    def test_rendering_safety_hooks_present(self):
        html = orbital.HTML
        self.assertIn("textContent", html)          # safe text insertion fleet/containers
        self.assertIn("refreshErr", html)           # visible failed-refresh
        self.assertIn("Escape", html)               # drawer keyboard close
        self.assertIn("aria-expanded", html)
        self.assertNotIn("innerHTML=[['Load'", html)
        # P2b: pending/receipt keyed per approval identity, not page-wide
        self.assertIn("approvalKey", html); self.assertIn("decisions[k]", html)
        self.assertNotIn("decided=true", html)
        # P3: missing vs invalid feed labelled distinctly in UI
        self.assertIn("MISSING", html); self.assertIn("INVALID", html)

class Dot85Regression(HttpAuthDecision):
    def setUp(self):
        for f in (orbital.FEED, orbital.DECISIONS):
            try: os.remove(f)
            except Exception: pass
        self.op = {"X-Orbital-Operator": "op-test"}
        self.hook = {"Authorization": "Bearer hook-test"}
        self.dec = {"decision": "approve", "repo": "o/r", "pr": 1, "branch": "feat/x",
                    "sha": SHA, "action": "MERGE-GATE", "additions": 3, "deletions": 1}
    def test_conflicting_outcome_rejected_same_outcome_deduped(self):
        self.assertEqual(self.req("POST", "/hook", good_feed(), self.hook)[0], 200)
        self.assertEqual(self.req("POST", "/api/decision", self.dec, self.op)[0], 200)
        conflict = dict(self.dec, decision="reject")
        self.assertEqual(self.req("POST", "/api/decision", conflict, self.op)[0], 409)
        code, body = self.req("POST", "/api/decision", self.dec, self.op)
        self.assertEqual(code, 200); self.assertTrue(body.get("deduped"))
        self.assertEqual(len(json.load(open(orbital.DECISIONS))), 1)
    def test_refresh_during_decision_revalidates_under_lock(self):
        # Deterministic race: decision blocks on LOCK while feed refreshes
        # to a new head; after release it must revalidate and 409, never
        # persist the stale approval.
        import threading
        self.assertEqual(self.req("POST", "/hook", good_feed(), self.hook)[0], 200)
        result = {}
        orbital.LOCK.acquire()
        try:
            t = threading.Thread(target=lambda: result.update(
                code=self.req("POST", "/api/decision", self.dec, self.op)[0]))
            t.start(); time.sleep(0.3)
            new = good_feed(); new["approval"] = dict(new["approval"], sha="b" * 40)
            orbital.atomic_write(orbital.FEED, orbital.validate_feed(new))
        finally:
            orbital.LOCK.release()
        t.join(5)
        self.assertEqual(result.get("code"), 409)
        self.assertFalse(os.path.exists(orbital.DECISIONS))
    def test_unauth_rejected_before_body_read(self):
        # Unauth request with declared huge/slow body gets 401 immediately,
        # without the server consuming the body.
        import socket
        for path, hdr in (("/hook", ""), ("/api/decision", "")):
            with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sk:
                sk.settimeout(5)
                sk.sendall(f"POST {path} HTTP/1.1\r\nHost: x\r\nContent-Length: 60000\r\n\r\n".encode())
                resp = sk.recv(4096).decode(errors="replace")
                self.assertIn("401", resp.splitlines()[0], path)
    def test_feed_missing_vs_invalid(self):
        code, body = self.req("GET", "/api/feed", headers=self.op)
        self.assertEqual((code, body["source"], body["state"]), (200, "MISSING", "OFFLINE"))
        with open(orbital.FEED, "w") as f: f.write("{corrupt")
        code, body = self.req("GET", "/api/feed", headers=self.op)
        self.assertEqual((code, body["source"], body["state"]), (200, "INVALID", "OFFLINE"))
        self.assertEqual(body["projects"], [])
    def test_ci_observed_label(self):
        st, note = collector.ci_status({"statusCheckRollup": [{"conclusion": "SUCCESS"}]})
        self.assertEqual(st, "passed")
        self.assertIn("observed checks", note); self.assertIn("belum terverifikasi", note)

class Dot82Regression(unittest.TestCase):
    def test_structured_score_requires_sha_and_reviewer(self):
        g = {"name": "X #1 Dot", "status": "pending", "repo": "o/r", "pr": 1,
             "sha": SHA, "reviewer": "Dot", "score": 82}
        d = orbital.validate_feed(good_feed(gates=[g]))
        self.assertEqual(d["gates"][0]["score"], 82)
        self.assertEqual(d["gates"][0]["reviewer"], "Dot")
        for bad in (dict(g, sha=None), {k: v for k, v in g.items() if k != "sha"},
                    dict(g, score=101), dict(g, score=True),
                    {k: v for k, v in g.items() if k != "reviewer"},
                    dict(g, reviewer="")):
            bad = {k: v for k, v in bad.items() if v is not None}
            self.assertIsNone(orbital.validate_feed(good_feed(gates=[bad])), bad)
    def test_approval_pr_preserved_and_validated(self):
        f = good_feed(); f["approval"]["pr"] = 7
        self.assertEqual(orbital.validate_feed(f)["approval"]["pr"], 7)
        for bad in ("7", 0, -1, True, None):
            f["approval"]["pr"] = bad
            self.assertIsNone(orbital.validate_feed(f), bad)
        del f["approval"]["pr"]  # missing PR: no decidable approval
        self.assertIsNone(orbital.validate_feed(f))
    def test_status_host_denominators(self):
        st = orbital.status()
        self.assertIn("mem_total_mb", st); self.assertIn("cpu_count", st)
        self.assertGreaterEqual(st["cpu_count"], 1)
    def test_collector_structured_reviewer_gates(self):
        pr = {"number": 3, "headRefOid": SHA}
        gs = collector.reviewer_gates("X", "o/r", pr, {"Dot": 82, "Astra": {"score": 93},
                                                       "Bad": "82/100", "Over": 101})
        self.assertEqual([(g["reviewer"], g["score"], g["status"]) for g in gs],
                         [("Dot", 82, "pending"), ("Astra", 93, "passed")])
        self.assertTrue(all(g["sha"] == SHA for g in gs))
        self.assertEqual(collector.reviewer_gates("X", "o/r", pr, "Dot 82/100"), [])
    def test_ui_approval_bound_to_selected_and_honest_meters(self):
        html = orbital.HTML
        self.assertIn("approvalMatches", html); self.assertIn("renderApproval", html)
        self.assertIn("Approval queue — project lain", html)
        self.assertIn("jumpApproval", html)
        self.assertNotIn("5600", html)
        self.assertIn("mem_total_mb", html); self.assertIn("cpu_count", html)
        self.assertIn("skala: total host", html)
        # score meter structured only: no free-text note regex
        self.assertNotIn(r"match(/(\d{1,3})", html)
        self.assertIn("Number.isInteger(g.score)", html)

class Dot88Regression(unittest.TestCase):
    def test_receipt_cleared_for_new_approval_key_two_prs(self):
        # Exercise selection+refresh across two PRs in node: receipt class/text
        # must derive only from the selected approval key's saved state.
        import re, shutil, subprocess
        node = shutil.which("node")
        if not node: self.skipTest("node unavailable")
        html = orbital.HTML
        key_fn = re.search(r"const approvalKey=.*?;", html).group(0)
        view_fn = html[html.index("function receiptView"):html.index("function renderApproval")]
        script = key_fn + view_fn + """
const decisions={};
const apA={repo:'o/r',pr:1,branch:'feat/a',sha:'a'.repeat(40),action:'MERGE-GATE',additions:3,deletions:1};
const apB={repo:'o/r',pr:2,branch:'feat/b',sha:'b'.repeat(40),action:'MERGE-GATE',additions:5,deletions:2};
decisions[approvalKey(apA)]={state:'done',v:'approve',id:'rec-a'};
const show=(ap,can)=>receiptView(decisions[approvalKey(ap)],can,'milik project lain');
let out=[show(apA,true),show(apB,true),show(apB,true),show(apA,true),show(apB,false)];
console.log(JSON.stringify(out));"""
        r = subprocess.run([node, "-e", script], capture_output=True, text=True, timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        self.assertEqual(out[0]["cls"], "st passed"); self.assertIn("rec-a", out[0]["text"])
        # switch to PR B (no saved state) + refresh: receipt cleared, no leak
        for v in out[1:3]:
            self.assertEqual(v["cls"], "st pending")
            self.assertNotIn("Approved", v["text"]); self.assertNotIn("rec-a", v["text"])
        self.assertEqual(out[3]["cls"], "st passed")   # back to A restores its receipt
        self.assertEqual(out[4]["cls"], "st offline")  # B not decidable: offline, cleared
        self.assertNotIn("rec-a", out[4]["text"])
        # renderApproval always assigns both class and text from receiptView
        self.assertIn("$('decisionState').className=rv.cls;$('decisionState').textContent=rv.text", html)

    def test_active_connection_bound_before_handler_thread(self):
        # Exhaust the connection semaphore: excess connection is closed in
        # process_request, no handler thread spawned, no response served.
        import socket, threading
        srv = orbital.make_server(0)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
        acquired = 0
        try:
            while orbital.CONN_SEM.acquire(blocking=False):
                acquired += 1
            self.assertEqual(acquired, orbital.MAX_CONN)
            before = threading.active_count()
            with socket.create_connection(("127.0.0.1", port), timeout=5) as c:
                c.settimeout(5)
                c.sendall(b"GET /healthz HTTP/1.0\r\n\r\n")
                try:
                    data = c.recv(4096)
                except ConnectionResetError:
                    data = b""  # reset == closed pre-handler, no response
                self.assertEqual(data, b"")
            self.assertLessEqual(threading.active_count(), before + 1)
        finally:
            for _ in range(acquired): orbital.CONN_SEM.release()
        # bound released -> normal request served again
        import urllib.request
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5) as resp:
            self.assertEqual(json.loads(resp.read()), {"ok": True, "executor": "OFF"})
        srv.shutdown()

class Dot89Regression(HttpAuthDecision):
    def setUp(self):
        for f in (orbital.FEED, orbital.DECISIONS):
            try: os.remove(f)
            except Exception: pass
        self.op = {"X-Orbital-Operator": "op-test"}
        self.hook = {"Authorization": "Bearer hook-test"}
        self.dec = {"decision": "approve", "repo": "o/r", "pr": 1, "branch": "feat/x",
                    "sha": SHA, "action": "MERGE-GATE", "additions": 3, "deletions": 1}
    def test_decision_requires_exact_pr_identity(self):
        self.assertEqual(self.req("POST", "/hook", good_feed(), self.hook)[0], 200)
        missing = {k: v for k, v in self.dec.items() if k != "pr"}
        self.assertEqual(self.req("POST", "/api/decision", missing, self.op)[0], 409)
        self.assertEqual(self.req("POST", "/api/decision", dict(self.dec, pr=2), self.op)[0], 409)
        self.assertEqual(self.req("POST", "/api/decision", dict(self.dec, pr="1"), self.op)[0], 409)
        self.assertFalse(os.path.exists(orbital.DECISIONS))
        code, body = self.req("POST", "/api/decision", self.dec, self.op)
        self.assertEqual((code, body["executed"]), (200, False))
        saved = json.load(open(orbital.DECISIONS))
        self.assertEqual(saved[0]["pr"], 1)  # PR in server identity/dedupe record
        code, body2 = self.req("POST", "/api/decision", self.dec, self.op)
        self.assertTrue(body2.get("deduped"))
    def test_malformed_pr_types_rejected(self):
        # True == 1 and 1.0 == 1: strict type(pr) is int required everywhere
        for bad in (True, False, 1.0, "1", None, 0, -1, 10**7):
            f = good_feed(); f["approval"]["pr"] = bad
            self.assertIsNone(orbital.validate_feed(f), f"approval pr={bad!r}")
            f = good_feed(); f["projects"][0]["pr"] = bad
            self.assertIsNone(orbital.validate_feed(f), f"project pr={bad!r}")
        self.assertEqual(self.req("POST", "/hook", good_feed(), self.hook)[0], 200)
        for bad in (True, False, 1.0, "1", None):
            self.assertEqual(self.req("POST", "/api/decision", dict(self.dec, pr=bad), self.op)[0], 409, f"decision pr={bad!r}")
        self.assertFalse(os.path.exists(orbital.DECISIONS))
    def test_feed_without_pr_rejected_decisions_disabled(self):
        f = good_feed(); del f["approval"]["pr"]
        self.assertEqual(self.req("POST", "/hook", f, self.hook)[0], 400)
        code, body = self.req("GET", "/api/feed", headers=self.op)
        self.assertEqual(body["source"], "MISSING")  # nothing fresh stored
        self.assertEqual(self.req("POST", "/api/decision", self.dec, self.op)[0], 409)
    def test_ui_strict_pr_match_two_identities_and_missing(self):
        import re, shutil, subprocess
        node = shutil.which("node")
        if not node: self.skipTest("node unavailable")
        html = orbital.HTML
        self.assertIn("pr:ap.pr", html)  # decision payload carries PR
        key_fn = re.search(r"const approvalKey=.*?;", html).group(0)
        match_fn = html[html.index("function approvalMatches"):html.index("function receiptView")]
        script = key_fn + match_fn + """
const ap={repo:'o/r',pr:1,branch:'feat/x',sha:'a'.repeat(40),action:'MERGE-GATE',additions:3,deletions:1};
const p1={repo:'o/r',pr:1,sha:'a'.repeat(40)}, p2={repo:'o/r',pr:2,sha:'a'.repeat(40)};
const pNo={repo:'o/r',sha:'a'.repeat(40)}, apNo={repo:'o/r',branch:'feat/x',sha:'a'.repeat(40),action:'MERGE-GATE',additions:3,deletions:1};
let out=[approvalMatches(ap,p1),approvalMatches(ap,p2),approvalMatches(ap,pNo),
approvalMatches(apNo,p1),approvalMatches(apNo,pNo),
approvalKey(ap)===approvalKey({...ap,pr:2})];
console.log(JSON.stringify(out));"""
        r = subprocess.run([node, "-e", script], capture_output=True, text=True, timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        # only exact repo+PR+SHA matches; missing PR either side never matches;
        # different PR -> different approval/dedupe key
        self.assertEqual(json.loads(r.stdout), [True, False, False, False, False, False])

def good_queue(**kw):
    d = {"collected_at": int(time.time()),
         "counts": {"queued": 1, "running": 1, "suspect": 0, "done": 2, "failed": 0, "cancelled": 0},
         "capacity": {"native_used": 1, "external_used": 0, "slots_used": 1, "max_running": 6,
                      "external_cap": 4, "worker_cap": 4, "watcher_cap": 1, "reserve_cap": 1},
         "pressure": {"level": 1, "load1": 13.0, "mem_avail_gib": 1.2, "tmp_pct": 86.0},
         "jobs": [{"id": "abc123", "dedupe": "x-1", "owner_thread": "owner", "priority": 0,
                   "category": "worker", "title": "Job", "status": "running", "created": 1,
                   "attempts": 1, "dispatcher": "agent-dispatcher-1", "lease_until": 9999999999,
                   "heartbeat_age_s": 700, "claim_token": "SECRET", "brief": "hidden"}]}
    d.update(kw); return d

class QueueProjection(unittest.TestCase):
    def test_validate_whitelist_strips_secrets(self):
        q = orbital.validate_queue(good_queue())
        self.assertIsNotNone(q)
        self.assertNotIn("claim_token", q["jobs"][0])
        self.assertNotIn("brief", q["jobs"][0])
        self.assertEqual(q["counts"]["running"], 1)
    def test_invalid_rejected(self):
        self.assertIsNone(orbital.validate_queue(good_queue(jobs=[{"id": "x"}])))
        bad = good_queue(); bad["jobs"][0]["priority"] = True
        self.assertIsNone(orbital.validate_queue(bad))
        bad = good_queue(); bad["pressure"]["level"] = 9
        self.assertIsNone(orbital.validate_queue(bad))
    def test_collector_snapshot_whitelist(self):
        import tempfile as tf
        with tf.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump({"jobs": [{"id": "j1", "dedupe": "d", "owner_thread": "o", "priority": 1,
                                 "category": "worker", "title": "T", "status": "running",
                                 "created": 1, "attempts": 1, "owner_dispatcher": "disp",
                                 "lease_until": int(time.time()) + 900, "claim_token": "S",
                                 "brief": "B"}]}, f)
            path = f.name
        os.environ["ORBITAL_QUEUE_STATE"] = path
        try:
            q = collector.queue_snapshot()
        finally:
            del os.environ["ORBITAL_QUEUE_STATE"]; os.unlink(path)
        self.assertEqual(q["counts"]["running"], 1)
        self.assertNotIn("claim_token", json.dumps(q))
        self.assertIsNotNone(orbital.validate_queue(q))

class QueueHttp(HttpAuthDecision):
    def test_queue_auth_and_hook_roundtrip(self):
        code, _ = self.req("GET", "/api/queue")
        self.assertEqual(code, 401)
        code, body = self.req("POST", "/hook", good_feed(queue=good_queue()),
                              {"Authorization": "Bearer hook-test"})
        self.assertEqual(code, 200, body)
        code, body = self.req("GET", "/api/queue", None, {"X-Orbital-Operator": "op-test"})
        self.assertEqual(code, 200)
        q = body if isinstance(body, dict) else json.loads(body)
        self.assertEqual(q["state"], "FRESH")
        self.assertEqual(q["jobs"][0]["heartbeat_age_s"], 700)
        self.assertNotIn("SECRET", body)
    def test_hook_invalid_queue_rejected(self):
        # invalid optional snapshot keeps last valid; core feed still lands
        code, _ = self.req("POST", "/hook", good_feed(queue={"bogus": 1}),
                           {"Authorization": "Bearer hook-test"})
        self.assertEqual(code, 200)

def good_mailbox(**kw):
    d = {"collected_at": int(time.time()), "messages": [
        {"id": "m1", "sender": "mui", "recipient": "muse", "subject": "Halo",
         "ts": int(time.time()), "thread_id": "m1", "done": False, "body": "SECRET"},
        {"id": "m2", "sender": "muse", "recipient": "dot", "subject": "Review",
         "ts": int(time.time()), "done": True}]}
    d.update(kw); return d

class MailboxProjection(unittest.TestCase):
    def test_validate_whitelist_counts(self):
        m = orbital.validate_mailbox(good_mailbox())
        self.assertIsNotNone(m)
        self.assertNotIn("body", m["messages"][0])
        self.assertEqual(m["counts"], {"total": 2, "inbox": 1, "sent": 1, "unread": 1})
        self.assertEqual(m["audit_by_sender"], {"mui": 1, "muse": 1})
    def test_invalid_persona_rejected(self):
        bad = good_mailbox(); bad["messages"][0]["sender"] = "evil"
        self.assertIsNone(orbital.validate_mailbox(bad))
    def test_collector_snapshot(self):
        import tempfile as tf
        with tf.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump([{"id": "x1", "sender": "mia-mia", "recipient": "muse",
                        "subject": "S", "ts": int(time.time()), "body": "B"}], f)
            path = f.name
        os.environ["ORBITAL_MAILBOX_SNAPSHOT"] = path
        try:
            m = collector.mailbox_snapshot()
        finally:
            del os.environ["ORBITAL_MAILBOX_SNAPSHOT"]; os.unlink(path)
        self.assertNotIn("body", json.dumps(m))
        self.assertIsNotNone(orbital.validate_mailbox(m))

class MailboxHttp(HttpAuthDecision):
    def test_mailbox_auth_hook_roundtrip_compose_gated(self):
        code, _ = self.req("GET", "/api/mailbox")
        self.assertEqual(code, 401)
        code, body = self.req("POST", "/hook", good_feed(mailbox=good_mailbox()),
                              {"Authorization": "Bearer hook-test"})
        self.assertEqual(code, 200, body)
        code, body = self.req("GET", "/api/mailbox", None, {"X-Orbital-Operator": "op-test"})
        self.assertEqual(code, 200)
        self.assertNotIn("SECRET", body)
        code, _ = self.req("POST", "/api/mailbox/compose",
                           {"recipient": "mui", "subject": "x", "body": "y"})
        self.assertEqual(code, 401)
        code, body = self.req("POST", "/api/mailbox/compose",
                              {"recipient": "mui", "subject": "x", "body": "y"},
                              {"X-Orbital-Operator": "op-test"})
        self.assertEqual(code, 403)  # separate send permission required, no fake send

class Dot76Regression(HttpAuthDecision):
    def test_compose_wired_send_permission_and_confirm(self):
        html = orbital.HTML
        self.assertIn("mbSendToken", html)            # separate send permission input
        self.assertIn("'X-Orbital-Send':sendTok", html)  # actually sent by browser
        self.assertIn("confirm('Kirim mailbox ke '", html)  # click-to-confirm
        self.assertIn("$('mbBody').disabled=!composeOk", html)  # read-only when unconfigured
        # backend_configured needs full send path, not URL alone
        for k in ("ORBITAL_MAILBOX_COMPOSE_URL", "ORBITAL_MAILBOX_SEND_TOKEN", "ORBITAL_MAILBOX_TOKEN"):
            os.environ.pop(k, None)
        self.assertFalse(orbital._compose_configured())
        os.environ["ORBITAL_MAILBOX_COMPOSE_URL"] = "http://127.0.0.1:9/x"
        try:
            self.assertFalse(orbital._compose_configured())
            m = orbital.validate_mailbox(good_mailbox())
            self.assertFalse(m["compose"]["backend_configured"])
        finally:
            del os.environ["ORBITAL_MAILBOX_COMPOSE_URL"]
    def test_old_mailbox_producer_ts_ages_stale_not_fresh(self):
        import tempfile as tf
        old = int(time.time()) - 7200
        with tf.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump({"collected_at": old, "messages": [
                {"id": "x1", "sender": "mui", "recipient": "muse",
                 "subject": "S", "ts": old}]}, f)
            path = f.name
        os.environ["ORBITAL_MAILBOX_SNAPSHOT"] = path
        try:
            m = collector.mailbox_snapshot()
        finally:
            del os.environ["ORBITAL_MAILBOX_SNAPSHOT"]; os.unlink(path)
        self.assertEqual(m["collected_at"], old)  # producer ts, not polling now
        v = orbital.validate_mailbox(m)
        self.assertEqual(orbital.feed_state(v), "STALE")
    def test_malformed_optional_isolated_core_and_other_land(self):
        # collector: malformed entries never raise
        import tempfile as tf
        with tf.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump([{"id": "bad", "sender": "mui", "recipient": "muse",
                        "subject": "S", "ts": "bukan-angka"},
                       {"id": "ok", "sender": "mui", "recipient": "muse",
                        "subject": "S2", "ts": int(time.time())}], f)
            path = f.name
        os.environ["ORBITAL_MAILBOX_SNAPSHOT"] = path
        try:
            m = collector._safe(collector.mailbox_snapshot)
        finally:
            del os.environ["ORBITAL_MAILBOX_SNAPSHOT"]; os.unlink(path)
        self.assertEqual([x["id"] for x in m["messages"]], ["ok"])
        self.assertIsNone(collector._safe(lambda: (_ for _ in ()).throw(ValueError())))
        # hook: invalid queue + valid mailbox -> core feed AND mailbox land
        code, _ = self.req("POST", "/hook",
                           good_feed(queue={"bogus": 1}, mailbox=good_mailbox()),
                           {"Authorization": "Bearer hook-test"})
        self.assertEqual(code, 200)
        op = {"X-Orbital-Operator": "op-test"}
        self.assertEqual(self.req("GET", "/api/feed", headers=op)[1]["source"], "REAL-FEED")
        mb = self.req("GET", "/api/mailbox", headers=op)[1]
        self.assertEqual(mb["counts"]["total"], 2)
        # and the reverse: valid queue + invalid mailbox
        code, _ = self.req("POST", "/hook",
                           good_feed(queue=good_queue(), mailbox={"bogus": 1}),
                           {"Authorization": "Bearer hook-test"})
        self.assertEqual(code, 200)
        q = self.req("GET", "/api/queue", headers=op)[1]
        self.assertEqual(q["counts"]["running"], 1)
    def test_integration_paths_isolated_sentinel_untouched(self):
        for n in ("FEED", "QUEUE", "MAILBOX", "DECISIONS"):
            self.assertTrue(getattr(orbital, n).startswith(self.tmp), n)
        code, _ = self.req("POST", "/hook",
                           good_feed(queue=good_queue(), mailbox=good_mailbox()),
                           {"Authorization": "Bearer hook-test"})
        self.assertEqual(code, 200)
        for n, p in DEFAULT_PATHS.items():
            now = open(p, "rb").read() if os.path.exists(p) else None
            self.assertEqual(now, DEFAULT_SENTINEL[n], f"default {n} path was written by tests")

class HubSingleton(unittest.TestCase):
    def test_concurrent_first_hub_calls_share_one_instance(self):
        import threading
        tmp = tempfile.mkdtemp()
        old_base, old_hub = orbital.BASE, orbital._hub
        orbital.BASE, orbital._hub = tmp, None
        try:
            barrier = threading.Barrier(8); got = []
            def grab():
                barrier.wait(5); got.append(orbital.hub())
            ts = [threading.Thread(target=grab) for _ in range(8)]
            [t.start() for t in ts]; [t.join(5) for t in ts]
            self.assertEqual(len(got), 8)
            self.assertTrue(all(h is got[0] for h in got))
        finally:
            if orbital._hub is not None:
                orbital._hub.db.close()
            orbital.BASE, orbital._hub = old_base, old_hub

if __name__ == "__main__":
    unittest.main(verbosity=2)
