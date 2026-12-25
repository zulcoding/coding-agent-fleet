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
        gs = collector.reviewer_gates("X", "o/r", pr, {"Dot": 94, "Astra": {"score": 95},
                                                       "Bad": "82/100", "Over": 101})
        self.assertEqual([(g["reviewer"], g["score"], g["status"]) for g in gs],
                         [("Dot", 94, "pending"), ("Astra", 95, "passed")])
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

class QueueStaleProducer(unittest.TestCase):
    def test_old_producer_stale_and_age_exact_no_double_count(self):
        # Dot P2: polling an old state file must age to STALE, never
        # FRESH-forever; heartbeat age stays now-last_heartbeat exact.
        import tempfile as tf
        old = int(time.time()) - 7200
        with tf.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump({"collected_at": old, "jobs": [
                {"id": "j1", "dedupe": "d", "owner_thread": "o",
                 "priority": 1, "category": "worker", "title": "T",
                 "status": "running", "created": 1, "attempts": 1,
                 "owner_dispatcher": "disp",
                 "lease_until": old + 900}]}, f)  # heartbeat = old-900
            path = f.name
        os.environ["ORBITAL_QUEUE_STATE"] = path
        old_queue = orbital.QUEUE
        try:
            for _ in range(2):  # repeated polls stay STALE
                q = collector.queue_snapshot(now=old + 7200)
                self.assertEqual(q["collected_at"], old)
                self.assertEqual(q["jobs"][0]["heartbeat_age_s"], 900)
                with tf.NamedTemporaryFile("w", suffix=".json",
                                           delete=False) as qf:
                    json.dump(q, qf); qpath = qf.name
                orbital.QUEUE = qpath
                try:
                    proj = orbital.queue_projection(now=old + 7200)
                finally:
                    orbital.QUEUE = old_queue; os.unlink(qpath)
                self.assertEqual(proj["state"], "STALE")
                # (old+7200) - (old-900) = 8100, no double count
                self.assertEqual(proj["jobs"][0]["heartbeat_age_s"], 8100)
        finally:
            del os.environ["ORBITAL_QUEUE_STATE"]; os.unlink(path)

class QueueExternalStatus(unittest.TestCase):
    def test_external_assignment_roundtrip_not_ignored(self):
        import tempfile as tf
        now = int(time.time())
        with tf.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump({"collected_at": now, "jobs": [
                {"id": "j1", "dedupe": "d", "owner_thread": "o",
                 "priority": 1, "category": "worker", "title": "T",
                 "status": "external", "external_lane": "dot",
                 "created": 1, "attempts": 1,
                 "owner_dispatcher": "disp",
                 "lease_until": now + 900}]}, f)
            path = f.name
        os.environ["ORBITAL_QUEUE_STATE"] = path
        try:
            q = collector.queue_snapshot(now=now)
        finally:
            del os.environ["ORBITAL_QUEUE_STATE"]; os.unlink(path)
        self.assertEqual(q["counts"]["external"], 1)
        self.assertEqual(q["capacity"]["external_used"], 1)
        self.assertEqual(q["capacity"]["native_used"], 0)
        v = orbital.validate_queue(q, now=now)
        self.assertIsNotNone(v)  # hook must not ignore whole snapshot
        self.assertEqual(v["jobs"][0]["status"], "external")
        self.assertEqual(v["counts"]["external"], 1)
        # Renderer: external is active -- same sort rank + STALE
        # warning as running, never buried below done jobs.
        html = orbital.HTML
        self.assertIn("external:'● External'", html)
        self.assertIn("order={running:0,external:0,", html)
        self.assertIn("(j.status==='running'||j.status==='external')", html)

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
        self.assertEqual(code, 503)  # executor OFF: monitor-only, zero outbound
        for path in ("/api/acp/action", "/api/acp/reconcile"):
            code, _ = self.req("POST", path, {"operation_id": "x"},
                               {"X-Orbital-Operator": "op-test"})
            self.assertEqual(code, 503, path)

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
    def test_monitor_only_and_node_binding_fail_closed(self):
        from hub import AdapterRejected
        env = {"ORBITAL_MAILBOX_COMPOSE_URL": "http://127.0.0.1:9/x",
               "ORBITAL_MAILBOX_SEND_TOKEN": "s", "ORBITAL_MAILBOX_TOKEN": "t",
               "ORBITAL_ACP_BACKEND_URL": "http://127.0.0.1:9",
               "ORBITAL_ACP_SEND_TOKEN": "s", "ORBITAL_ACP_TOKEN": "t"}
        old = {k: os.environ.get(k) for k in env}
        os.environ.update(env)
        try:
            self.assertFalse(orbital.EXECUTOR_ON)
            self.assertFalse(orbital._compose_configured())  # OFF wins
            self.assertFalse(orbital._acp_configured())
            orbital.EXECUTOR_ON = True
            try:
                self.assertTrue(orbital._compose_configured())
                self.assertTrue(orbital._acp_configured())
            finally:
                orbital.EXECUTOR_ON = False
        finally:
            for k, v in old.items():
                os.environ.pop(k, None) if v is None else os.environ.update({k: v})
        # Node binding: unconfigured or wrong node rejected pre-effect.
        os.environ.pop("ORBITAL_NODE_ID", None)
        with self.assertRaises(AdapterRejected):
            orbital.pi_adapter("send", "pi-laptop", "s1", "x", 1)
        os.environ["ORBITAL_NODE_ID"] = "pi-laptop"
        try:
            with self.assertRaises(AdapterRejected):
                orbital.pi_adapter("send", "other-node", "s1", "x", 1)
        finally:
            del os.environ["ORBITAL_NODE_ID"]
        # Collector receipt: JSON whitespace success, junk/False failure.
        self.assertTrue(collector._receipt_ok('{ "ok" : true }'))
        self.assertFalse(collector._receipt_ok('{"ok": false}'))
        self.assertFalse(collector._receipt_ok('ok true'))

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

class HubReconcileRoute(unittest.TestCase):
    """Operator reconcile route on the SAME hub singleton."""
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.old = (orbital.BASE, orbital._hub, orbital.EXECUTOR_ON)
        orbital.BASE, orbital._hub, orbital.EXECUTOR_ON = cls.tmp, None, True
        h = orbital.hub()
        with h.lock:
            h.db.execute("INSERT INTO reconciliations VALUES(?,?,?,?,?,?,?)",
                         ("op-route-1", "node1", "s1", 1, "send",
                          "completed_uncommitted", time.time()))
            h.db.commit()
        from http.server import ThreadingHTTPServer
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), orbital.H)
        cls.port = cls.srv.server_address[1]
        import threading
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        if orbital._hub is not None:
            orbital._hub.db.close()
        orbital.BASE, orbital._hub, orbital.EXECUTOR_ON = cls.old
    def req(self, method, path, body=None, headers=None):
        import urllib.request, urllib.error
        r = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Content-Type": "application/json", **(headers or {})})
        try:
            with urllib.request.urlopen(r, timeout=5) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")
    def test_list_resolve_auth_off_and_strict_body(self):
        op = {"X-Orbital-Operator": "op-test"}
        self.assertEqual(self.req("GET", "/api/hub/reconciliations")[0], 401)
        self.assertEqual(self.req("POST", "/api/hub/reconcile",
            {"op_id": "op-route-1", "resolution": "applied"})[0], 401)
        code, body = self.req("GET", "/api/hub/reconciliations", headers=op)
        self.assertEqual(code, 200)
        self.assertEqual([r["op_id"] for r in body["reconciliations"]],
                         ["op-route-1"])
        # Strict body: extra keys / non-bool attestation / bad resolution.
        for bad in ({"op_id": "op-route-1", "resolution": "applied", "x": 1},
                    {"op_id": "op-route-1", "resolution": "applied",
                     "confirm_terminated": "true"},
                    {"op_id": "op-route-1", "resolution": "retry"},
                    {"op_id": "", "resolution": "applied"}):
            self.assertEqual(
                self.req("POST", "/api/hub/reconcile", bad, op)[0], 400, bad)
        self.assertEqual(self.req("POST", "/api/hub/reconcile",
            {"op_id": "nope", "resolution": "applied"}, op)[0], 404)
        code, body = self.req("POST", "/api/hub/reconcile",
            {"op_id": "op-route-1", "resolution": "applied"}, op)
        self.assertEqual((code, body["resolution"]), (200, "applied"))
        code, body = self.req("GET", "/api/hub/reconciliations", headers=op)
        self.assertEqual(body["reconciliations"], [])
        # Executor OFF: auth still first, then 503 (no hub touched).
        orbital.EXECUTOR_ON = False
        try:
            self.assertEqual(
                self.req("GET", "/api/hub/reconciliations")[0], 401)
            self.assertEqual(self.req(
                "GET", "/api/hub/reconciliations", headers=op)[0], 503)
            self.assertEqual(self.req("POST", "/api/hub/reconcile",
                {"op_id": "x", "resolution": "applied"}, op)[0], 503)
        finally:
            orbital.EXECUTOR_ON = True
    def test_wrong_node_refusals_audited_no_lease(self):
        op = {"X-Orbital-Operator": "op-test"}
        os.environ["ORBITAL_NODE_ID"] = "pi-laptop"
        try:
            h = orbital.hub()
            before = h.db.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
            for path, body in (
                    ("/api/hub/lease", {"node_id": "other-node"}),
                    ("/api/hub/heartbeat",
                     {"node_id": "other-node", "lease_epoch": 1}),
                    ("/api/hub/command",
                     {"action": "send", "node_id": "other-node",
                      "lease_epoch": 1, "session_id": "s1", "text": "x"}),
                    ("/api/hub/command",
                     {"action": "lease", "node_id": "other-node",
                      "lease_epoch": 1, "session_id": "s1", "text": "x"})):
                self.assertEqual(self.req("POST", path, body, op)[0], 403, path)
            rows = h.db.execute(
                "SELECT action,node_id,ok,detail FROM audit"
                " ORDER BY rowid DESC LIMIT 4").fetchall()
            self.assertEqual(
                h.db.execute("SELECT COUNT(*) FROM audit").fetchone()[0],
                before + 4)
            # Invalid command action "lease" audits as "command",
            # never impersonating a lease-route entry.
            self.assertEqual([r[0] for r in reversed(rows)],
                             ["lease", "heartbeat", "send", "command"])
            self.assertTrue(all(r[1] == "other-node" and r[2] == 0
                                and "not bound" in r[3] for r in rows))
            self.assertIsNone(h.db.execute(
                "SELECT 1 FROM nodes WHERE node_id='other-node'").fetchone())
        finally:
            del os.environ["ORBITAL_NODE_ID"]

def good_acp(**kw):
    now = int(time.time())
    d = {"collected_at": now, "sessions": [{
        "id": "s1", "label": "Claude laptop", "adapter": "claude", "state": "running",
        "capabilities": {"steer": True, "interrupt": True, "cancel": True, "permission": True},
        "transcript": ["halo"], "token": "secret-never-projected",
        "pending_permissions": [{"request_id": "r1", "tool": "bash", "summary": "run tests",
                                 "action_hash": "b" * 64, "expires_at": now + 120}]}]}
    d.update(kw); return d

class AcpIntercept(unittest.TestCase):
    def test_validate_whitelist_and_caps(self):
        d = orbital.validate_acp(good_acp())
        self.assertEqual(d["sessions"][0]["label"], "Claude laptop")
        self.assertNotIn("token", json.dumps(d))
        self.assertEqual(d["steer_semantics"], "queued-next-turn")
        bad = good_acp(); bad["sessions"][0]["capabilities"]["steer"] = "yes"
        self.assertIsNone(orbital.validate_acp(bad))
        dup = good_acp(); dup["sessions"] = dup["sessions"] * 2
        self.assertIsNone(orbital.validate_acp(dup))
    def test_action_binding_hash_expiry_capability(self):
        proj = orbital.validate_acp(good_acp()); now = int(time.time())
        ok, err = orbital.validate_acp_action(
            {"session_id": "s1", "action": "approve", "request_id": "r1",
             "action_hash": "b" * 64, "expires_at": proj["sessions"][0]["pending_permissions"][0]["expires_at"]},
            proj, now=now)
        self.assertIsNone(err); self.assertEqual(ok["action"], "approve")
        for mutate in ({"action_hash": "c" * 64}, {"request_id": "nope"},
                       {"expires_at": now + 9999}):
            body = {"session_id": "s1", "action": "deny", "request_id": "r1",
                    "action_hash": "b" * 64,
                    "expires_at": proj["sessions"][0]["pending_permissions"][0]["expires_at"]}
            body.update(mutate)
            self.assertIsNotNone(orbital.validate_acp_action(body, proj, now=now)[1], mutate)
        expired = orbital.validate_acp(good_acp())
        expired["sessions"][0]["pending_permissions"][0]["expires_at"] = now - 1
        body = {"session_id": "s1", "action": "approve", "request_id": "r1",
                "action_hash": "b" * 64, "expires_at": now - 1}
        self.assertIsNotNone(orbital.validate_acp_action(body, expired, now=now)[1])
        nocap = orbital.validate_acp(good_acp())
        nocap["sessions"][0]["capabilities"]["steer"] = False
        self.assertIsNotNone(orbital.validate_acp_action(
            {"session_id": "s1", "action": "steer", "text": "x"}, nocap, now=now)[1])
        ok, err = orbital.validate_acp_action(
            {"session_id": "s1", "action": "steer", "text": "lanjut"}, proj, now=now)
        self.assertIsNone(err)
    def test_ui_intercept_honest_and_floating_mailbox(self):
        h = orbital.HTML
        for needle in ("ACP Sessions — Intercept", "antre turn berikutnya",
                       "one-turn tidak bisa", "deny-by-default", "floatMailbox",
                       "read-only jujur", "X-Orbital-Acp-Send",
                       "operation_id", "pending/unknown", "orbitalAcpPending"):
            self.assertIn(needle, h)

    def test_ui_cockpit_hierarchy_contract(self):
        h = orbital.HTML
        # Cockpit: status bar (executor/nodes/admin), rail, center, inspector,
        # queue/mailbox views, mobile bottom tabs; approval band sticky above
        # the sticky composer, no floating mailbox overlay.
        for needle in ('data-view="sessions"', 'id="nodeHealth"', 'id="authState"',
                       'class="cockpit"', 'class="panel rail"', 'class="panel center"',
                       'class="panel inspector"', 'id="queuePanel"', 'id="mailboxPanel"',
                       'class="tabbar"', 'data-view-btn="queue"',
                       'data-view-btn="nodes"', 'data-view-btn="mailbox"',
                       "function setView(v)", "position:static;border:1px solid var(--accent)",
                       "EXECUTOR <b>OFF</b>"):
            self.assertIn(needle, h)
        self.assertNotIn("#floatMailbox{position:fixed", h)
        # Dot R1 P2s: approval evidence never hidden on mobile; node
        # health chip must go explicit OFFLINE/STALE, never false-healthy.
        self.assertNotIn(".approval .kv:nth-child", h)
        self.assertNotIn(".approval>p small{display:none}", h)
        self.assertIn("nodes OFFLINE", h)
        self.assertIn('id="approveBtn" disabled', h)
        self.assertIn('id="rejectBtn" disabled', h)
        self.assertIn("n.stale?'STALE'", h)
        # Consolidated #14/#15 visual fix (Dot 86/90): approval is an
        # in-flow collapsible card, never a sticky overlay on mobile;
        # offline/no-approval state is neutral, banner wraps, theme
        # control is labelled, every view button (incl. desktop
        # mailbox) syncs selected state through one setView path.
        self.assertNotIn(".approval{position:sticky", h)
        self.assertNotIn(".composer{position:sticky", h)
        self.assertNotIn("bottom:calc(var(--composer-h) + var(--tabbar-h))", h)
        for needle in ('id="approvalToggle"', 'aria-controls="approvalDetails"',
                       'id="approvalDetails"', "function setApprovalOpen(open)",
                       'class="approval idle" id="approvalCard"',
                       "○ Tidak ada approval menunggu",
                       "#refreshErr{color:var(--fail);border-color:var(--fail);flex:1 1 100%",
                       "white-space:normal;overflow-wrap:anywhere",
                       "Tema: Gelap", "Tema: Terang",
                       'id="floatMailbox" data-view-btn="mailbox" aria-pressed="false"',
                       "b.setAttribute('aria-current','page')",
                       'class="actions composeRow"',
                       "#mailboxPanel .composeRow{display:grid;grid-template-columns:minmax(0,1fr)}"):
            self.assertIn(needle, h)
        self.assertNotIn("⚠ Approval required — record-only</div>", h)
        self.assertNotIn("$('floatMailbox').onclick", h)
        self.assertNotIn("scrollIntoView({behavior:'smooth',block:'start'})", h)

class FakeAcpBackend:
    """Authoritative backend: applies by operation_id once, can report
    status per operation. Modes simulate accept-then-timeout etc."""
    def __init__(self, mode="ok"):
        self.mode = mode; self.posts = []; self.applied = {}
    def post(self, payload):
        self.posts.append(payload)
        op = payload["operation_id"]
        if self.mode == "reject":
            return 400, None
        if self.mode == "error5xx":
            return 503, None
        self.applied.setdefault(op, payload["action"])  # apply first
        if self.mode == "accept_then_timeout":
            raise TimeoutError("response lost after accept")
        return 200, {"ok": True}
    def status(self, operation_id):
        return "confirmed" if operation_id in self.applied else "not_found"

class AcpOperationIdentity(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.old = orbital.ACP_ACTIONS
        orbital.ACP_ACTIONS = os.path.join(self.tmp, "acp_actions.json")
    def tearDown(self):
        orbital.ACP_ACTIONS = self.old
    def clean(self, action="steer", **kw):
        d = {"session_id": "s1", "action": action}
        if action == "steer": d["text"] = "lanjut"
        if action in ("approve", "deny"):
            d.update(request_id="r1", action_hash="b" * 64,
                     expires_at=int(time.time()) + 120)
        d.update(kw); return d
    def test_accept_then_timeout_retry_reconciles_no_resend(self):
        be = FakeAcpBackend("accept_then_timeout")
        code, body = orbital.acp_dispatch(self.clean(), "op-timeout-1", be.post, be.status)
        self.assertEqual((code, body["state"]), (202, "unknown"))  # not definite failure
        code, body = orbital.acp_dispatch(self.clean(), "op-timeout-1", be.post, be.status)
        self.assertEqual((code, body["state"], body["deduped"]), (200, "confirmed", True))
        self.assertEqual(len(be.posts), 1)  # never re-sent
        self.assertEqual(list(be.applied.values()), ["steer"])
    def test_audit_persist_failure_before_send_sends_nothing(self):
        be = FakeAcpBackend()
        real = orbital.atomic_write
        orbital.atomic_write = lambda *a: (_ for _ in ()).throw(OSError("disk"))
        try:
            code, body = orbital.acp_dispatch(self.clean(), "op-disk-1", be.post, be.status)
        finally:
            orbital.atomic_write = real
        self.assertEqual(code, 500); self.assertEqual(be.posts, [])
    def test_audit_failure_after_accept_unknown_then_reconcile(self):
        be = FakeAcpBackend()
        real = orbital.atomic_write; calls = {"n": 0}
        def flaky(path, obj):
            calls["n"] += 1
            if calls["n"] == 2: raise OSError("disk full on confirm")
            return real(path, obj)
        orbital.atomic_write = flaky
        try:
            code, body = orbital.acp_dispatch(self.clean("approve"), "op-disk-2", be.post, be.status)
        finally:
            orbital.atomic_write = real
        self.assertEqual((code, body["state"]), (202, "unknown"))
        code, body = orbital.acp_dispatch(self.clean("approve"), "op-disk-2", be.post, be.status)
        self.assertEqual((code, body["state"]), (200, "confirmed"))
        self.assertEqual(len(be.posts), 1)
    def test_confirmed_retry_deduped_and_identity_conflict(self):
        be = FakeAcpBackend()
        self.assertEqual(orbital.acp_dispatch(self.clean(), "op-00001", be.post, be.status)[0], 200)
        code, body = orbital.acp_dispatch(self.clean(), "op-00001", be.post, be.status)
        self.assertTrue(body["deduped"]); self.assertEqual(len(be.posts), 1)
        code, _ = orbital.acp_dispatch(self.clean(text="beda"), "op-00001", be.post, be.status)
        self.assertEqual(code, 409); self.assertEqual(len(be.posts), 1)
        self.assertEqual(orbital.acp_dispatch(self.clean(), "", be.post, be.status)[0], 400)
    def test_unknown_approve_blocks_deny_and_same_action_resend(self):
        be = FakeAcpBackend("accept_then_timeout")
        orbital.acp_dispatch(self.clean("approve"), "op-a0001", be.post, be.status)
        # No status fn: unknown stays unknown, no blind re-send.
        code, body = orbital.acp_dispatch(self.clean("approve"), "op-a0002", be.post, None)
        self.assertEqual((code, body["state"]), (202, "unknown"))
        code, _ = orbital.acp_dispatch(self.clean("deny"), "op-d0001", be.post, None)
        self.assertEqual(code, 409)
        self.assertEqual(len(be.posts), 1)
    def test_dedupe_alias_receipt_correlates_requested_id(self):
        # Dot R3 P3: stored op A dedupes requested op B; receipt must
        # carry requested_operation_id=B so UI clears B, not retain it.
        be = FakeAcpBackend()
        orbital.acp_dispatch(self.clean("approve"), "op-alias-a", be.post, be.status)
        code, body = orbital.acp_dispatch(self.clean("approve"), "op-alias-b", be.post, be.status)
        self.assertEqual((code, body["state"], body["deduped"]), (200, "confirmed", True))
        self.assertEqual(body["operation_id"], "op-alias-a")
        self.assertEqual(body["requested_operation_id"], "op-alias-b")
        self.assertEqual(len(be.posts), 1)
        # Reconcile path: unknown A, requested B resolves terminal alias.
        be2 = FakeAcpBackend("accept_then_timeout")
        clean2 = dict(self.clean("approve"), request_id="req-alias-2")
        orbital.acp_dispatch(clean2, "op-alias-c", be2.post, be2.status)
        shape, err = orbital.validate_acp_action_shape(
            dict(clean2, operation_id="op-alias-d"))
        self.assertIsNone(err)
        code, body = orbital.acp_reconcile(shape, "op-alias-d", be2.status)
        self.assertEqual((code, body["state"]), (200, "confirmed"))
        self.assertEqual(body["operation_id"], "op-alias-c")
        self.assertEqual(body["requested_operation_id"], "op-alias-d")
    def test_alias_not_found_redispatch_keeps_requested_id(self):
        # Astra R4 P3: stored A unknown, backend not_found, handler
        # redispatches stored A for caller B; receipt requested=B.
        rec = {"id": "x", "operation_id": "op-alias-e", "state": "unknown",
               "fingerprint": orbital._acp_fingerprint(self.clean("approve")),
               "dedupe": orbital._acp_dedupe(self.clean("approve")),
               "attempts": 1, "action": "approve",
               "session_id": "s1", "request_id": "req-1",
               "action_hash": "hash-1"}
        json.dump([rec], open(orbital.ACP_ACTIONS, "w"))
        be = FakeAcpBackend()
        code, body = orbital.acp_dispatch(
            self.clean("approve"), "op-alias-e", be.post, be.status,
            requested_id="op-alias-f")
        self.assertEqual((code, body["state"]), (200, "confirmed"))
        self.assertEqual(body["operation_id"], "op-alias-e")
        self.assertEqual(body["requested_operation_id"], "op-alias-f")
        self.assertEqual([p["operation_id"] for p in be.posts], ["op-alias-e"])
    def test_rejected_and_5xx_semantics(self):
        be = FakeAcpBackend("reject")
        code, body = orbital.acp_dispatch(self.clean("cancel"), "op-r0001", be.post, be.status)
        self.assertEqual((code, body["state"]), (502, "rejected"))
        code, body = orbital.acp_dispatch(self.clean("cancel"), "op-r0001", be.post, be.status)
        self.assertTrue(body["deduped"]); self.assertEqual(len(be.posts), 1)
        be5 = FakeAcpBackend("error5xx")
        code, body = orbital.acp_dispatch(self.clean("interrupt"), "op-r0002", be5.post, be5.status)
        self.assertEqual((code, body["state"]), (202, "unknown"))
    def test_not_found_reconcile_resends_same_identity(self):
        # First attempt died before backend saw it (record pending only).
        rec = {"id": "x", "operation_id": "op-nf-001", "state": "pending",
               "fingerprint": orbital._acp_fingerprint(self.clean()),
               "dedupe": None, "attempts": 1, "action": "steer",
               "session_id": "s1", "request_id": None, "action_hash": None}
        json.dump([rec], open(orbital.ACP_ACTIONS, "w"))
        be = FakeAcpBackend()
        code, body = orbital.acp_dispatch(self.clean(), "op-nf-001", be.post, be.status)
        self.assertEqual((code, body["state"]), (200, "confirmed"))
        self.assertEqual([p["operation_id"] for p in be.posts], ["op-nf-001"])
    def test_reconcile_split_all_actions_no_projection(self):
        # Stored unknown ops reconcile by identity+fingerprint alone for
        # every mutating action; no status -> stays unknown, never sends.
        for i, action in enumerate(("steer", "interrupt", "cancel",
                                    "approve", "deny")):
            be = FakeAcpBackend("accept_then_timeout")
            op = f"op-rec-{i:04d}"
            clean = self.clean(action)
            if action in ("approve", "deny"):
                clean["request_id"] = f"r{i}"
            orbital.acp_dispatch(clean, op, be.post, be.status)
            shape, err = orbital.validate_acp_action_shape(
                dict(clean, operation_id=op))
            self.assertIsNone(err)
            code, body = orbital.acp_reconcile(shape, op, be.status)
            self.assertEqual((code, body["state"]), (200, "confirmed"), action)
            self.assertEqual(len(be.posts), 1, action)
        be = FakeAcpBackend("accept_then_timeout")
        orbital.acp_dispatch(self.clean(), "op-rec-nostatus", be.post, be.status)
        code, body = orbital.acp_reconcile(self.clean(), "op-rec-nostatus", None)
        self.assertEqual((code, body["state"]), (202, "unknown"))
        self.assertIsNone(orbital.acp_reconcile(self.clean(), "op-absent-1", be.status))
    def test_corrupt_store_fails_closed_no_send(self):
        open(orbital.ACP_ACTIONS, "w").write("{corrupt")
        be = FakeAcpBackend()
        code, _ = orbital.acp_dispatch(self.clean(), "op-c0001", be.post, be.status)
        self.assertEqual(code, 500); self.assertEqual(be.posts, [])

class AcpReconcileHttp(unittest.TestCase):
    """Dot R2 P2: retry/reconcile must not go through current-projection
    pending-permission validation. Accepted approval + proxy timeout +
    projection drops the permission -> same-identity retry must resolve
    via authoritative status, zero second dispatch."""
    def setUp(self):
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        self.tmp = tempfile.mkdtemp()
        self.old = (orbital.ACP, orbital.ACP_ACTIONS, orbital.EXECUTOR_ON)
        orbital.EXECUTOR_ON = True  # ON-path intercept tests
        orbital.ACP = os.path.join(self.tmp, "acp.json")
        orbital.ACP_ACTIONS = os.path.join(self.tmp, "acp_actions.json")
        self.posts = []; self.applied = {}
        outer = self
        class Backend(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_POST(self):
                n = int(self.headers["Content-Length"])
                payload = json.loads(self.rfile.read(n))
                outer.posts.append(payload)
                outer.applied.setdefault(payload["operation_id"], payload["action"])
                self.connection.close()  # accept, then response lost
            def do_GET(self):
                from urllib.parse import urlparse, parse_qs
                op = parse_qs(urlparse(self.path).query)["operation_id"][0]
                body = json.dumps({"state": "confirmed" if op in outer.applied
                                   else "not_found"}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers(); self.wfile.write(body)
        self.backend = ThreadingHTTPServer(("127.0.0.1", 0), Backend)
        threading.Thread(target=self.backend.serve_forever, daemon=True).start()
        bport = self.backend.server_address[1]
        self.env_old = {k: os.environ.get(k) for k in (
            "ORBITAL_ACP_BACKEND_URL", "ORBITAL_ACP_STATUS_URL",
            "ORBITAL_ACP_SEND_TOKEN", "ORBITAL_ACP_TOKEN")}
        os.environ["ORBITAL_ACP_BACKEND_URL"] = f"http://127.0.0.1:{bport}/action"
        os.environ["ORBITAL_ACP_STATUS_URL"] = f"http://127.0.0.1:{bport}/status"
        os.environ["ORBITAL_ACP_SEND_TOKEN"] = "send-test"
        os.environ["ORBITAL_ACP_TOKEN"] = "backend-test"
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), orbital.H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.port = self.srv.server_address[1]
    def tearDown(self):
        self.srv.shutdown(); self.backend.shutdown()
        orbital.ACP, orbital.ACP_ACTIONS, orbital.EXECUTOR_ON = self.old
        for k, v in self.env_old.items():
            if v is None: os.environ.pop(k, None)
            else: os.environ[k] = v
    def act(self, body, headers=None):
        import urllib.request, urllib.error
        h = {"Content-Type": "application/json", "X-Orbital-Operator": "op-test",
             "X-Orbital-Acp-Send": "send-test", **(headers or {})}
        r = urllib.request.Request(f"http://127.0.0.1:{self.port}/api/acp/action",
                                   method="POST", data=json.dumps(body).encode(),
                                   headers=h)
        try:
            with urllib.request.urlopen(r, timeout=5) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")
    def test_retry_after_permission_removed_reconciles_no_second_dispatch(self):
        snap = good_acp()
        exp = snap["sessions"][0]["pending_permissions"][0]["expires_at"]
        json.dump(snap, open(orbital.ACP, "w"))
        body = {"session_id": "s1", "action": "approve", "request_id": "r1",
                "action_hash": "b" * 64, "expires_at": exp,
                "operation_id": "op-retry-1"}
        code, resp = self.act(body)
        self.assertEqual((code, resp["state"]), (202, "unknown"))  # accept+timeout
        self.assertEqual(len(self.posts), 1)
        # Projection now drops the pending permission (it was decided).
        snap["sessions"][0]["pending_permissions"] = []
        snap["collected_at"] = int(time.time()) - 3600  # even stale snapshot
        json.dump(snap, open(orbital.ACP, "w"))
        code, resp = self.act(body)  # same identity retry
        self.assertEqual((code, resp["state"]), (200, "confirmed"))
        self.assertEqual(len(self.posts), 1)  # zero second dispatch
        # Unauthenticated reconcile is still refused (auth before status).
        code, _ = self.act(body, {"X-Orbital-Acp-Send": "wrong"})
        self.assertEqual(code, 403)
        # Identity conflict still 409 even with permission gone.
        code, _ = self.act(dict(body, action="deny"))
        self.assertEqual(code, 409)
        self.assertEqual(len(self.posts), 1)
    def test_reload_unknown_entry_visible_status_only_reconcile(self):
        # Dot R3 P2: accepted-then-timeout + refresh removes the
        # permission card; the durable unknown entry must stay visible
        # with an authenticated status-only control, no new dispatch.
        import urllib.request, urllib.error
        snap = good_acp()
        exp = snap["sessions"][0]["pending_permissions"][0]["expires_at"]
        json.dump(snap, open(orbital.ACP, "w"))
        body = {"session_id": "s1", "action": "approve", "request_id": "r1",
                "action_hash": "b" * 64, "expires_at": exp,
                "operation_id": "op-reload-1"}
        code, resp = self.act(body)
        self.assertEqual((code, resp["state"]), (202, "unknown"))
        self.assertEqual(len(self.posts), 1)
        snap["sessions"][0]["pending_permissions"] = []  # card removed
        snap["collected_at"] = int(time.time())
        json.dump(snap, open(orbital.ACP, "w"))
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/api/acp",
            headers={"X-Orbital-Operator": "op-test"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            proj = json.loads(resp.read())
        ops = proj["operations"]
        self.assertEqual([(o["operation_id"], o["state"], o["action"])
                          for o in ops],
                         [("op-reload-1", "unknown", "approve")])
        blob = json.dumps(proj)
        for secret in ("send-test", "backend-test", "secret-never-projected",
                       "b" * 64):
            self.assertNotIn(secret, blob)
        self.assertIn("data-reconcile", orbital.HTML)
        def reconcile(payload, headers=None):
            h = {"Content-Type": "application/json",
                 "X-Orbital-Operator": "op-test",
                 "X-Orbital-Acp-Send": "send-test", **(headers or {})}
            r = urllib.request.Request(
                f"http://127.0.0.1:{self.port}/api/acp/reconcile",
                method="POST", data=json.dumps(payload).encode(), headers=h)
            try:
                with urllib.request.urlopen(r, timeout=5) as resp:
                    return resp.status, json.loads(resp.read() or b"{}")
            except urllib.error.HTTPError as e:
                return e.code, json.loads(e.read() or b"{}")
        # Extra client-supplied identity fields are refused: stored
        # operation identity is the only source of truth.
        code, _ = reconcile({"operation_id": "op-reload-1",
                             "action": "deny", "text": "x"})
        self.assertEqual(code, 400)
        code, _ = reconcile({"operation_id": "op-reload-1"},
                            {"X-Orbital-Acp-Send": "wrong"})
        self.assertEqual(code, 403)
        code, resp = reconcile({"operation_id": "op-reload-1"})
        self.assertEqual((code, resp["state"]), (200, "confirmed"))
        self.assertEqual(len(self.posts), 1)  # no new dispatch
        # Confirmed entry leaves the pending/unknown list.
        with urllib.request.urlopen(req, timeout=5) as resp:
            self.assertEqual(json.loads(resp.read())["operations"], [])
    def test_not_found_redispatch_revalidates_current_permission(self):
        snap = good_acp()
        exp = snap["sessions"][0]["pending_permissions"][0]["expires_at"]
        json.dump(snap, open(orbital.ACP, "w"))
        clean = {"session_id": "s1", "action": "approve", "request_id": "r1",
                 "action_hash": "b" * 64, "expires_at": exp}
        # Stored pending op the backend never saw (status -> not_found).
        rec = {"id": "x", "operation_id": "op-nf-http", "state": "unknown",
               "fingerprint": orbital._acp_fingerprint(clean),
               "dedupe": None, "attempts": 1, "action": "approve",
               "session_id": "s1", "request_id": "r1", "action_hash": "b" * 64}
        json.dump([rec], open(orbital.ACP_ACTIONS, "w"))
        # Permission removed: re-dispatch is a NEW mutation, must revalidate
        # current projection and refuse, sending nothing.
        snap["sessions"][0]["pending_permissions"] = []
        snap["collected_at"] = int(time.time())
        json.dump(snap, open(orbital.ACP, "w"))
        code, resp = self.act(dict(clean, operation_id="op-nf-http"))
        self.assertEqual(code, 409)
        self.assertEqual(self.posts, [])

    def test_render_unknown_independent_session_absent_stale(self):
        # Dot R4 P2: actual renderAcp with session absent + STALE
        # projection: durable unknown still rendered, reconcile enabled
        # (auth/backend gate, not freshness), zero dispatch on render.
        import shutil, subprocess
        node = shutil.which("node")
        if not node: self.skipTest("node unavailable")
        html = orbital.HTML
        esc = html[html.index("const esc="):html.index("const stHtml=")]
        fn = html[html.index("let acpCache"):html.index("async function acpReconcile")]
        script = esc + """
const els={};const mk=()=>({textContent:'',innerHTML:'',disabled:false,value:'',dataset:{}});
const $=id=>els[id]||(els[id]=mk());
let dispatch=0;const acpAction=()=>dispatch++;const acpReconcile=()=>dispatch++;
global.document={querySelectorAll:()=>[]};
""" + fn + """
acpCache={state:'STALE',backend_configured:true,sessions:[],
 operations:[{operation_id:'op-absent-1',state:'unknown',action:'approve',
              session_id:'gone',request_id:'r9'}]};
renderAcp();
console.log(JSON.stringify({perms:els.acpPerms.innerHTML,
 tokenDisabled:els.acpSendToken.disabled,dispatch}));"""
        r = subprocess.run([node, "-e", script], capture_output=True,
                           text=True, timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        self.assertIn('data-reconcile="op-absent-1"', out["perms"])
        self.assertIn("Session gone", out["perms"])
        self.assertNotIn("disabled", out["perms"].split("data-reconcile")[1])
        self.assertFalse(out["tokenDisabled"])
        self.assertEqual(out["dispatch"], 0)

    def test_reconcile_rejected_receipt_survives_session_restoration(self):
        import shutil, subprocess
        node = shutil.which("node")
        if not node: self.skipTest("node unavailable")
        html = orbital.HTML
        esc = html[html.index("const esc="):html.index("const stHtml=")]
        fn = html[html.index("let acpCache"):html.index("async function acpAction")]
        script = esc + """
const assert=require('node:assert/strict');
const els={};const $=id=>els[id]||(els[id]={value:'tok'});
const store=new Map();global.sessionStorage={getItem:k=>store.get(k),setItem:(k,v)=>store.set(k,v)};
const button={dataset:{reconcile:'op-rej-1'}};
global.document={querySelectorAll:q=>q==='[data-reconcile]'?[button]:[]};
const op={session_id:'s1',operation_id:'op-rej-1',state:'unknown',action:'steer'};
const projection={state:'FRESH',backend_configured:true};
const session=id=>({id,label:id,state:'idle',capabilities:{},pending_permissions:[]});
let requests=[];
const authFetch=async(url,opt)=>{
 requests.push(url);
 if(url==='/api/acp/reconcile'){
  assert.deepEqual(JSON.parse(opt.body),{operation_id:op.operation_id});
  return {status:502,json:async()=>({...op,state:'rejected'})};
 }
 return {ok:true,json:async()=>({...projection,sessions:[session('s2'),session('s1')]})};
};
""" + fn + """
(async()=>{
 acpCache={...projection,sessions:[],operations:[op]};renderAcp();
 assert.equal(acpSel,null);
 button.onclick();
 await new Promise(setImmediate); // terminal receipt refresh completes
 assert.deepEqual(requests,['/api/acp/reconcile','/api/acp']);
 assert.equal(acpSel,'s2');
 assert.doesNotMatch($('acpPerms').innerHTML,/op-rej-1/);
 assert.match($('acpNote').textContent,/session s1 · op op-rej-1.*rejected.*tidak diterapkan/);
 acpSel='s1';renderAcp();
 assert.match($('acpNote').textContent,/session s1 · op op-rej-1.*rejected/);
})().catch(e=>{console.error(e);process.exitCode=1});"""
        r = subprocess.run([node, "-e", script], capture_output=True,
                           text=True, timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_terminal_acp_refresh_supersedes_older_response(self):
        import shutil, subprocess
        node = shutil.which("node")
        if not node: self.skipTest("node unavailable")
        html = orbital.HTML
        esc = html[html.index("const esc="):html.index("const stHtml=")]
        fn = html[html.index("let acpCache"):html.index("async function acpAction")]
        script = esc + """
const assert=require('node:assert/strict');
const els={};const $=id=>els[id]||(els[id]={value:''});
global.sessionStorage={getItem:()=>null};
global.document={querySelectorAll:()=>[]};
const op={session_id:'s1',operation_id:'op-race-1',state:'unknown',action:'steer'};
const session={id:'s1',label:'S1',state:'idle',capabilities:{steer:true},pending_permissions:[]};
const fresh={state:'FRESH',backend_configured:true,sessions:[session],operations:[op]};
const stale={...fresh,state:'STALE',operations:[]};
const reply=data=>({ok:true,json:async()=>data});
let reads=0,resolveOld,rejectOld;
const oldBody=new Promise((resolve,reject)=>{resolveOld=resolve;rejectOld=reject});
const authFetch=async(url,opt)=>{
 if(url==='/api/acp/reconcile'){
  assert.deepEqual(JSON.parse(opt.body),{operation_id:op.operation_id});
  return reply({...op,state:'confirmed'});
 }
 assert.equal(url,'/api/acp');
 return ++reads===1?{ok:true,json:()=>oldBody}:reply(stale);
};
""" + fn + """
function assertTerminalView(){
 assert.equal($('acpState').textContent,'STALE');
 assert.doesNotMatch($('acpPerms').innerHTML,/data-reconcile/);
 assert.equal($('acpSteer').disabled,true);
 assert.equal($('acpSendToken').disabled,false);
 assert.match($('acpNote').textContent,/op op-race-.*Terkonfirmasi backend.*terminal/);
}
(async()=>{
 $('acpSendToken').value='tok';acpCache=fresh;renderAcp();
 assert.match($('acpPerms').innerHTML,/data-reconcile="op-race-1"/);
 assert.equal($('acpSteer').disabled,false);
 const older=loadAcp();
 await acpReconcile(op.operation_id,op.session_id);
 await new Promise(setImmediate); // let the terminal reconciliation refresh finish
 assert.equal(reads,2);
 assertTerminalView();
 if(process.argv[1]==='failure')rejectOld(new Error('older response body failed'));
 else resolveOld(fresh);
 await older;
 assertTerminalView();
})().catch(e=>{console.error(e);process.exitCode=1});"""
        for result in ("success", "failure"):
            with self.subTest(superseded=result):
                r = subprocess.run([node, "-e", script, result], capture_output=True,
                                   text=True, timeout=20)
                self.assertEqual(r.returncode, 0, r.stderr)

    def test_acp_permission_handlers_survive_rendering_unknown_operations(self):
        import shutil, subprocess
        node = shutil.which("node")
        if not node: self.skipTest("node unavailable")
        html = orbital.HTML
        esc = html[html.index("const esc="):html.index("const stHtml=")]
        fn = html[html.index("let acpCache"):html.index("async function acpReconcile")]
        script = esc + """
const assert=require('node:assert/strict');
let buttons=[],markup='';
const els={acpPerms:{
 get innerHTML(){return markup},
 set innerHTML(html){ // Assigning innerHTML replaces the existing button nodes.
  markup=html;
  buttons=Array.from(html.matchAll(/data-perm="(\\d+)" data-dec="(approve|deny)"/g),
    ([_,perm,dec])=>({dataset:{perm,dec},onclick:null}));
 }
}};
const $=id=>els[id]||(els[id]={});
global.document={querySelectorAll:q=>q==='[data-perm]'?buttons:[]};
const actions=[];const acpAction=body=>actions.push(body);
""" + fn + """
const permission={tool:'tool',summary:'summary',request_id:'r1',action_hash:'ab'.repeat(32),expires_at:1234};
acpCache={state:'FRESH',backend_configured:true,sessions:[{id:'s1',label:'S1',state:'idle',
 capabilities:{permission:true},pending_permissions:[permission]}],
 operations:[{session_id:'s1',operation_id:'op-other-1',state:'unknown',action:'interrupt'}]};
renderAcp();
assert.match(markup,/data-reconcile="op-other-1"/);
assert.equal(buttons.length,2);
for(const button of buttons)button.onclick();
const {request_id,action_hash,expires_at}=permission;
assert.deepEqual(actions,['approve','deny'].map(action=>({action,request_id,action_hash,expires_at})));"""
        r = subprocess.run([node, "-e", script], capture_output=True,
                           text=True, timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_acp_terminal_feedback_states(self):
        # Dot R1 P2: rejected/confirmed/deduped/unknown separated in UI;
        # pending ID cleared only on terminal matching operation_id,
        # preserved on ambiguous transport; status-only confirmed then
        # identical steer mints a NEW operation_id.
        import shutil, subprocess
        node = shutil.which("node")
        if not node: self.skipTest("node unavailable")
        html = orbital.HTML
        fn = html[html.index("let acpDraftView"):
                  html.index("\n$('acpSendToken').value=sessionStorage")]
        script = """
const store={};global.sessionStorage={getItem:k=>store[k]||null,
 setItem:(k,v)=>store[k]=v};
const els={acpSendToken:{value:'tok'},acpNote:{textContent:''},
 acpText:{value:'halo'}};
const $=id=>els[id];let loads=0,acpSel='s1';
const acpSess=()=>({id:'s1',label:'S1'});
global.confirm=()=>true;
let queue=[],sent=[];
const authFetch=async(url,opt)=>{const b=JSON.parse(opt.body);sent.push(b);
 const q=queue.shift();if(q.throw)throw new Error('timeout');
 return {status:q.status,ok:q.status<300,
  json:async()=>({...q.body,operation_id:b.operation_id})}};
""" + fn + """
loadAcp=()=>loads++;
(async()=>{const out={};
 acpRenderDraft(acpSel);els.acpText.value='halo';
 // rejected: terminal note, ID cleared, retry mints new ID
 queue=[{status:502,body:{state:'rejected'}}];
 await acpAction({action:'steer',text:'halo'});
 out.rejNote=els.acpNote.textContent;out.rejPend=store.orbitalAcpPending;
 queue=[{status:200,body:{state:'confirmed',deduped:false,id:'a1'}}];
 await acpAction({action:'steer',text:'halo'});
 out.retryNewId=sent[1].operation_id!==sent[0].operation_id;
 out.confNote=els.acpNote.textContent;
 // timeout: ID preserved, retry reuses same identity
 queue=[{throw:true}];await acpAction({action:'steer',text:'lagi'});
 out.timeoutNote=els.acpNote.textContent;
 queue=[{status:200,body:{state:'confirmed',deduped:true,id:'a2'}}];
 await acpAction({action:'steer',text:'lagi'});
 out.timeoutSameId=sent[3].operation_id===sent[2].operation_id;
 out.dedupNote=els.acpNote.textContent;
 // status-only confirmed clears the pending ID and matching draft
 els.acpText.value='tiga';
 queue=[{throw:true}];await acpAction({action:'steer',text:'tiga'});
 const opId=sent[4].operation_id;
 queue=[{status:200,body:{state:'confirmed',deduped:true}}];
 await acpReconcile(opId,'s1');out.reconNote=els.acpNote.textContent;
 out.reconDraft=els.acpText.value;
 els.acpText.value='tiga'; // deliberate new intent
 queue=[{status:200,body:{state:'confirmed',deduped:false,id:'a3'}}];
 await acpAction({action:'steer',text:'tiga'});
 out.afterReconNewId=sent[6].operation_id!==opId;
 console.log(JSON.stringify(out))})();
"""
        r = subprocess.run([node, "-e", script], capture_output=True,
                           text=True, timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        self.assertIn("rejected, terminal", out["rejNote"])
        self.assertIn("tidak diterapkan", out["rejNote"])
        self.assertEqual(json.loads(out["rejPend"]), {})
        self.assertTrue(out["retryNewId"])
        self.assertIn("Terkirim", out["confNote"])
        self.assertIn("pending/unknown", out["timeoutNote"])
        self.assertTrue(out["timeoutSameId"])
        self.assertIn("deduped, terminal", out["dedupNote"])
        self.assertIn("tidak ada aksi baru", out["dedupNote"])
        self.assertIn("terminal", out["reconNote"])
        self.assertEqual(out["reconDraft"], "")
        self.assertTrue(out["afterReconNewId"])

    def test_acp_overlapping_identical_steer_does_not_leave_retry(self):
        import shutil, subprocess
        node = shutil.which("node")
        if not node: self.skipTest("node unavailable")
        html = orbital.HTML
        fn = html[html.index("let acpDraftView"):
                  html.index("\nasync function loadNodes")]
        script = """
const assert=require('node:assert/strict');
const els={acpSendToken:{value:'tok'},acpNote:{textContent:''},acpText:{value:'hello'},
 acpSteer:{},acpInterrupt:{},acpCancel:{}};
const $=id=>els[id];const acpSel='s1';const acpSess=()=>({id:acpSel,label:'S1'});
const store=new Map();global.sessionStorage={getItem:k=>store.get(k),setItem:(k,v)=>store.set(k,v)};
let sends=[],finish;
global.confirm=()=>true;
const authFetch=async(url,opt)=>{
 const body=JSON.parse(opt.body);sends.push(body);
 if(sends.length===2)throw new Error('timeout');
 if(sends.length===1)return new Promise(resolve=>{
  finish=()=>resolve({status:200,json:async()=>({state:'confirmed',operation_id:body.operation_id})});
 });
 return {status:200,json:async()=>({state:'confirmed',operation_id:body.operation_id})};
};
""" + fn + """
loadAcp=()=>{};
(async()=>{
 $('acpSendToken').value='tok';
 acpRenderDraft(acpSel);$('acpText').value='hello';
 const first=$('acpSteer').onclick();
 await $('acpSteer').onclick();
 await acpReconcile(sends[0].operation_id,'s1'); // same identity is also busy for status-only
 finish();await first;
 assert.match($('acpNote').textContent,/Terkirim/);
 assert.equal($('acpText').value,'');
 assert.deepEqual(JSON.parse(store.get('orbitalAcpPending')),{});
 await $('acpSteer').onclick(); // queued click cannot send the cleared draft
 assert.equal(sends.length,1);
 $('acpText').value='hello';
 await $('acpSteer').onclick(); // explicitly re-entering the same text is a new intent
 assert.equal(sends.length,2);
 assert.notEqual(sends[1].operation_id,sends[0].operation_id);
})().catch(e=>{console.error(e);process.exitCode=1});"""
        r = subprocess.run([node, "-e", script], capture_output=True,
                           text=True, timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_acp_confirmation_clears_only_the_submitted_session_draft_revision(self):
        import shutil, subprocess
        node = shutil.which("node")
        if not node: self.skipTest("node unavailable")
        html = orbital.HTML
        esc = html[html.index("const esc="):html.index("const stHtml=")]
        fn = html[html.index("let acpCache"):html.index("\nasync function loadNodes")]
        script = esc + """
const assert=require('node:assert/strict');
const els={};const $=id=>els[id]||(els[id]={value:''});
const store=new Map();global.sessionStorage={getItem:k=>store.get(k),setItem:(k,v)=>store.set(k,v)};
const buttons=['s1','s2'].map(acp=>({dataset:{acp}}));
global.document={querySelectorAll:q=>q==='[data-acp]'?buttons:[]};global.confirm=()=>true;
const sessions=buttons.map(({dataset:{acp:id}})=>({id,label:id,state:'idle',
 capabilities:{steer:true},pending_permissions:[]}));
const projection={state:'FRESH',backend_configured:true,sessions};
const reply=(data,status=200)=>({status,ok:status===200,json:async()=>data});
const sends=[];let mode,finish;
const authFetch=async(url,opt)=>{
 if(url==='/api/acp')return reply(projection);
 const body=JSON.parse(opt.body);
 if(url==='/api/acp/action')sends.push(body);
 else {assert.equal(url,'/api/acp/reconcile');assert.deepEqual(body,{operation_id:sends.at(-1).operation_id})}
 const terminal=reply({state:'confirmed',operation_id:body.operation_id});
 if(mode==='unknown')return reply({state:'unknown'},202);
 if(mode==='delay')return new Promise(resolve=>{finish=()=>resolve(terminal)});
 return terminal;
};
""" + fn + """
const select=id=>buttons.find(b=>b.dataset.acp===id).onclick();
const input=text=>{const field=$('acpText');field.value=text;field.oninput?.({target:field})};
async function exercise({reconcile=false,otherDraft=false,edit=false}={}){
 select('s1');input('hello');
 mode=reconcile?'unknown':'delay';
 let terminal=$('acpSteer').onclick();
 assert.equal(sends.at(-1).session_id,'s1');
 if(edit){input('changed');input('hello')} // same text, but not the sent revision
 select('s2');
 if(otherDraft)input('hello'); // same text, but a different owner
 if(reconcile){
  await terminal;mode='delay';terminal=acpReconcile(sends.at(-1).operation_id,'s1');
 }
 mode='confirmed';finish();await terminal;
 if(otherDraft)assert.equal($('acpText').value,'hello','s2 draft survives s1 confirmation');
 select('s1');
 if(edit){assert.equal($('acpText').value,'hello','edited s1 draft survives');return}
 const before=sends.length;
 await $('acpSteer').onclick();
 assert.equal(sends.length,before,'untouched confirmed s1 draft cannot be sent again');
 assert.equal($('acpText').value,'');
 if(otherDraft){select('s2');assert.equal($('acpText').value,'hello')}
}
(async()=>{
 $('acpSendToken').value='tok';await loadAcp();
 await exercise();
 await exercise({reconcile:true,otherDraft:true});
 await exercise({edit:true});
})().catch(e=>{console.error(e);process.exitCode=1});"""
        r = subprocess.run([node, "-e", script], capture_output=True,
                           text=True, timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_acp_feedback_survives_refresh_and_stays_in_operation_context(self):
        import shutil, subprocess
        node = shutil.which("node")
        if not node: self.skipTest("node unavailable")
        html = orbital.HTML
        esc = html[html.index("const esc="):html.index("const stHtml=")]
        fn = html[html.index("let acpCache"):
                  html.index("\n$('acpSendToken').value=sessionStorage")]
        script = esc + """
const assert=require('node:assert/strict');
const els={};const $=id=>els[id]||(els[id]={textContent:'',innerHTML:'',disabled:false,value:''});
const store=new Map();global.sessionStorage={getItem:k=>store.get(k),setItem:(k,v)=>store.set(k,v)};
global.document={querySelectorAll:()=>[]};global.confirm=()=>true;
const session=id=>({id,label:id,state:'idle',capabilities:{steer:true},pending_permissions:[]});
const sessions=[session('s1'),session('s2')];
let projection={state:'FRESH',backend_configured:true,sessions};
let mode='rejected', delayed, posts=0;
const reply=(d,status=200)=>({status,ok:status===200,json:async()=>d});
const authFetch=async(url,opt)=>{
 if(!opt){if(!projection)throw new Error('offline');return reply(projection)}
 posts++;
 const {operation_id}=JSON.parse(opt.body);
 if(mode==='delay')return new Promise(resolve=>{delayed=()=>resolve(reply({state:'confirmed',operation_id}))});
 return reply({state:mode,operation_id},mode==='rejected'?502:200);
};
""" + fn + """
(async()=>{
 $('acpSendToken').value='fixture';
 await loadAcp();
 await acpAction({action:'steer',text:'one'});
 const rejected=$('acpNote').textContent;
 assert.match(rejected,/session s1 · op .{8} · steer — .*rejected, terminal/);
 projection={...projection,state:'STALE'};await loadAcp();
 assert.equal($('acpNote').textContent,rejected);
 assert.match($('acpHealth').textContent,/STALE/);assert.equal($('acpSteer').disabled,true);
 projection=null;await loadAcp();
 assert.equal($('acpNote').textContent,rejected);
 assert.match($('acpHealth').textContent,/offline/);assert.equal($('acpSteer').disabled,true);
 projection={state:'FRESH',backend_configured:false,sessions};await loadAcp();
 assert.equal($('acpNote').textContent,rejected);
 assert.match($('acpHealth').textContent,/read-only/);assert.equal($('acpSteer').disabled,true);
 acpSel='s2';renderAcp();assert.equal($('acpNote').textContent,rejected);
 acpSel='s1';renderAcp();assert.equal($('acpNote').textContent,rejected);
 projection={state:'FRESH',backend_configured:true,sessions};await loadAcp();
 mode='delay';const old=acpAction({action:'steer',text:'older'});
 mode='rejected';await acpReconcile('op-newer-1','s2');
 const newest=$('acpNote').textContent;
 assert.match(newest,/session s2 · op op-newer.*rejected/);
 $('acpText').value='new draft';delayed();await old;
 // Overlapping terminal receipts are both retained, keyed per operation.
 assert.match($('acpNote').textContent,/session s2 · op op-newer.*rejected/);
 assert.match($('acpNote').textContent,/session s1 · op .{8} · steer — .*Terkirim ke backend/);
 assert.equal($('acpText').value,'new draft');
 assert.equal(posts,3);
 // Cap eviction: hold A in flight while 8 newer checks settle, then
 // A's terminal receipt must re-insert and stay visible.
 mode='delay';const held=acpReconcile('op-held-a','s1');
 mode='rejected';
 for(let i=0;i<8;i++)await acpReconcile('op-fill-'+i,'s2');
 delayed();await held;
 assert.match($('acpNote').textContent,/op op-held-.*Terkonfirmasi/);
})().catch(e=>{console.error(e);process.exitCode=1});
"""
        r = subprocess.run([node, "-e", script], capture_output=True,
                           text=True, timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)

if __name__ == "__main__":
    unittest.main(verbosity=2)
