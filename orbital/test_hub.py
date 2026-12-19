#!/usr/bin/env python3
import os, sys, tempfile, threading, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hub import (Hub, HubError, AdapterUnknown, AdapterRejected,
                 STALL_AFTER, parse_disposition)

class Clock:
    def __init__(self): self.t = 1000.0
    def __call__(self): return self.t

class FakeAdapter:
    def __init__(self): self.calls = []; self.fail = False
    def __call__(self, action, node, sid, text, epoch=None, op_id=None):
        self.calls.append((action, node, sid, text))
        if self.fail: raise RuntimeError("boom")
        return {"echo": action, "text": text}

class HubTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(); self.clock = Clock()
        self.adapter = FakeAdapter()
        self.hub = Hub(os.path.join(self.dir, "hub.db"), self.adapter, now=self.clock)

    def test_lease_epoch_monotonic_and_fencing(self):
        a = self.hub.lease("pi-laptop", "holder-a")
        self.assertEqual(a["lease_epoch"], 1)
        # same holder renew live: same epoch
        self.assertEqual(self.hub.lease("pi-laptop", "holder-a")["lease_epoch"], 1)
        # takeover fences old holder
        b = self.hub.lease("pi-laptop", "holder-b")
        self.assertEqual(b["lease_epoch"], 2)
        with self.assertRaises(HubError) as e:
            self.hub.heartbeat("pi-laptop", "holder-a", 1)
        self.assertEqual(e.exception.code, 409)
        with self.assertRaises(HubError) as e:
            self.hub.command("holder-a", "start", "pi-laptop", 1)
        self.assertEqual(e.exception.code, 409)
        self.assertEqual(self.adapter.calls, [])  # fenced before adapter

    def test_stalled_after_30s_fails_closed(self):
        self.hub.lease("pi-laptop", "h")
        self.clock.t += STALL_AFTER + 1
        self.assertEqual(self.hub.node_state("pi-laptop")["state"], "STALLED")
        with self.assertRaises(HubError) as e:
            self.hub.command("h", "send", "pi-laptop", 1, "s1", "hi")
        self.assertEqual(e.exception.code, 503)
        self.assertEqual(self.adapter.calls, [])
        # re-lease after stall bumps epoch
        self.assertEqual(self.hub.lease("pi-laptop", "h")["lease_epoch"], 2)

    def test_command_flow_and_audit(self):
        self.hub.lease("pi-laptop", "h")
        r = self.hub.command("h", "start", "pi-laptop", 1, "sess1")
        self.assertEqual(r["session_id"], "sess1")
        self.hub.command("h", "send", "pi-laptop", 1, "sess1", "hello")
        self.hub.command("h", "stop", "pi-laptop", 1, "sess1")
        self.hub.command("h", "resume", "pi-laptop", 1, "sess1")
        actions = [c[0] for c in self.adapter.calls]
        self.assertEqual(actions, ["start", "send", "stop", "resume"])
        audit = self.hub.audit_tail()
        self.assertTrue(all(a["ok"] for a in audit))
        self.assertGreaterEqual(len(audit), 5)

    def test_adapter_error_audited_not_faked(self):
        self.hub.lease("pi-laptop", "h"); self.adapter.fail = True
        with self.assertRaises(HubError) as e:
            self.hub.command("h", "start", "pi-laptop", 1, "s1")
        self.assertEqual(e.exception.code, 502)
        self.assertFalse(self.hub.audit_tail(1)[0]["ok"])

    def test_bad_inputs(self):
        with self.assertRaises(HubError): self.hub.lease("../etc", "h")
        self.hub.lease("pi-laptop", "h")
        with self.assertRaises(HubError):
            self.hub.command("h", "exec", "pi-laptop", 1)
        with self.assertRaises(HubError):
            self.hub.command("h", "send", "pi-laptop", 1, "s1", None)

    def test_late_heartbeat_cannot_revive_stalled_same_epoch(self):
        self.hub.lease("pi-laptop", "h")
        self.clock.t += STALL_AFTER + 1
        with self.assertRaises(HubError) as e:
            self.hub.heartbeat("pi-laptop", "h", 1)
        self.assertEqual(e.exception.code, 409)
        self.assertEqual(self.hub.node_state("pi-laptop")["state"], "STALLED")
        # re-lease is the only way back, and it bumps the epoch
        self.assertEqual(self.hub.lease("pi-laptop", "h")["lease_epoch"], 2)
        self.assertEqual(self.hub.heartbeat("pi-laptop", "h", 2)["state"], "live")

    def test_fenced_heartbeat_audit_persists(self):
        self.hub.lease("pi-laptop", "holder-a")
        self.hub.lease("pi-laptop", "holder-b")  # epoch 2
        with self.assertRaises(HubError):
            self.hub.heartbeat("pi-laptop", "holder-a", 1)
        rows = [a for a in self.hub.audit_tail()
                if a["action"] == "heartbeat" and not a["ok"]]
        self.assertEqual(len(rows), 1)  # not rolled back by the raise
        self.assertEqual(rows[0]["detail"], "fenced")

    def test_takeover_drains_in_flight_before_new_epoch(self):
        # Dummy-executor invariant (Dot P1): a new epoch is never issued
        # while a command admitted under the old epoch is in flight.
        entered, release = threading.Event(), threading.Event()
        def slow(action, node, sid, text, epoch=None, op_id=None):
            entered.set(); release.wait(10); return {"echo": action}
        hub = Hub(os.path.join(self.dir, "slow.db"), slow, now=self.clock)
        hub.lease("pi-laptop", "holder-a")
        outcome = {}
        def run():
            try:
                outcome["r"] = hub.command("holder-a", "send", "pi-laptop", 1,
                                           "s1", "hi")
            except HubError as e:
                outcome["code"] = e.code
        t = threading.Thread(target=run); t.start()
        try:
            self.assertTrue(entered.wait(5))
            with self.assertRaises(HubError) as e:
                hub.lease("pi-laptop", "holder-b")  # takeover mid-effect
            self.assertEqual(e.exception.code, 409)
            self.assertIn("draining", e.exception.msg)
            self.assertEqual(hub.node_state("pi-laptop")["lease_epoch"], 1)
        finally:
            release.set()
        t.join(5)
        self.assertFalse(t.is_alive())
        self.assertIn("r", outcome)  # admitted command commits under epoch 1
        # After drain, takeover succeeds and fences the old holder.
        self.assertEqual(hub.lease("pi-laptop", "holder-b")["lease_epoch"], 2)
        rows = [a for a in hub.audit_tail()
                if a["action"] == "lease" and not a["ok"]]
        self.assertEqual(len(rows), 1)
        self.assertIn("draining", rows[0]["detail"])

    def test_adapter_exception_during_drain_is_502_not_faked(self):
        entered, release = threading.Event(), threading.Event()
        def slow_fail(action, node, sid, text, epoch=None, op_id=None):
            entered.set(); release.wait(10); raise RuntimeError("timeout")
        hub = Hub(os.path.join(self.dir, "slowfail.db"), slow_fail,
                  now=self.clock)
        hub.lease("pi-laptop", "holder-a")
        outcome = {}
        def run():
            try:
                hub.command("holder-a", "send", "pi-laptop", 1, "s1", "hi")
            except HubError as e:
                outcome["code"] = e.code
        t = threading.Thread(target=run); t.start()
        try:
            self.assertTrue(entered.wait(5))
            with self.assertRaises(HubError) as e:
                hub.lease("pi-laptop", "holder-b")
            self.assertEqual(e.exception.code, 409)  # draining
        finally:
            release.set()
        t.join(5)
        self.assertEqual(outcome.get("code"), 502)  # outcome unknown
        # Generic failure after submission retains drain until reconciled.
        with self.assertRaises(HubError) as e:
            hub.lease("pi-laptop", "holder-b")
        self.assertEqual(e.exception.code, 409)
        recon = hub.reconciliations()
        self.assertEqual(len(recon), 1)
        self.assertEqual(recon[0]["disposition"], "unknown")
        hub.reconcile("holder-a", recon[0]["op_id"], "discarded",
                      confirm_terminated=True)
        self.assertEqual(hub.lease("pi-laptop", "holder-b")["lease_epoch"], 2)

    def test_stop_busy_honest_409_then_close_after_completion(self):
        entered, release = threading.Event(), threading.Event()
        def adapter(action, node, sid, text, epoch=None, op_id=None):
            if action == "send":
                entered.set(); release.wait(10)
            return {"echo": action}
        hub = Hub(os.path.join(self.dir, "order.db"), adapter, now=self.clock)
        hub.lease("pi-laptop", "h")
        hub.command("h", "start", "pi-laptop", 1, "s1")
        send_t = threading.Thread(
            target=lambda: hub.command("h", "send", "pi-laptop", 1, "s1", "x"))
        send_t.start()
        try:
            self.assertTrue(entered.wait(5))
            # Stop is close-after-completion, not interrupt: fail fast.
            with self.assertRaises(HubError) as e:
                hub.command("h", "stop", "pi-laptop", 1, "s1")
            self.assertEqual(e.exception.code, 409)
            self.assertIn("not interrupt", e.exception.msg)
        finally:
            release.set()
        send_t.join(5)
        hub.command("h", "stop", "pi-laptop", 1, "s1")
        row = hub.db.execute(
            "SELECT state FROM sessions WHERE session_id='s1'").fetchone()
        self.assertEqual(row[0], "closed")

    def test_lease_expiry_during_adapter_wait_discards_result(self):
        # Fake clock, no takeover/epoch change: expiry alone fences commit.
        def slow(action, node, sid, text, epoch=None, op_id=None):
            self.clock.t += STALL_AFTER + 1  # lease expires mid-wait
            return {"echo": action}
        hub = Hub(os.path.join(self.dir, "expiry.db"), slow, now=self.clock)
        hub.lease("pi-laptop", "h")
        with self.assertRaises(HubError) as e:
            hub.command("h", "send", "pi-laptop", 1, "s1", "hi")
        self.assertEqual(e.exception.code, 503)
        row = hub.db.execute(
            "SELECT state FROM sessions WHERE session_id='s1'").fetchone()
        self.assertIsNone(row)  # result not persisted as success
        rows = [a for a in hub.audit_tail() if a["action"] == "send"]
        self.assertEqual(len(rows), 1); self.assertFalse(rows[0]["ok"])
        self.assertIn("expired", rows[0]["detail"])
        # Completed-but-uncommitted: durable recon entry, retry and
        # re-lease blocked until resolved (no repeat of the action).
        recon = hub.reconciliations()
        self.assertEqual(len(recon), 1)
        self.assertEqual(recon[0]["disposition"], "completed_uncommitted")
        with self.assertRaises(HubError) as e:
            hub.lease("pi-laptop", "h")
        self.assertEqual(e.exception.code, 409)
        hub.reconcile("h", recon[0]["op_id"], "applied")
        row = hub.db.execute(
            "SELECT state FROM sessions WHERE session_id='s1'").fetchone()
        self.assertEqual(row[0], "idle")  # confirmed effect persisted
        self.assertEqual(hub.lease("pi-laptop", "h")["lease_epoch"], 2)

    def test_validation_rejections_audited_without_prompt(self):
        self.hub.lease("pi-laptop", "h")
        for args in [("h", "exec", "pi-laptop", 1),
                     ("h", "send", "pi-laptop", 1, "s1", None),
                     ("h", "send", "ghost-node", 1, "s1", "secret-prompt"),
                     ("h", "send", "../etc", 1, "s1", "secret-prompt")]:
            with self.assertRaises(HubError):
                self.hub.command(*args)
        rows = [a for a in self.hub.audit_tail() if not a["ok"]]
        self.assertEqual(len(rows), 4)  # every rejection audited
        self.assertTrue(all("secret" not in a["detail"] for a in rows))

    def test_pi_adapter_executor_side_fence(self):
        import subprocess
        self.hub.lease("pi-laptop", "h")  # epoch 1 in hub.db
        env = dict(os.environ, ORBITAL_NODE="pi-laptop",
                   ORBITAL_HUB_DB=os.path.join(self.dir, "hub.db"),
                   ORBITAL_OP_ID="a"*32,
                   ORBITAL_ACP_SESSION="/nonexistent/acp_session.py")
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "pi_adapter.py")
        stale = subprocess.run(
            [sys.executable, script, "stop", "s1", "", "99"],
            capture_output=True, text=True, env=env)
        self.assertEqual(stale.returncode, 9)  # fenced before ACP call
        self.assertIn("fenced", stale.stderr)
        missing = subprocess.run(
            [sys.executable, script, "stop", "s1"],
            capture_output=True, text=True, env=env)
        self.assertEqual(missing.returncode, 9)  # epoch is mandatory

    def test_cross_instance_drain_and_stop_busy(self):
        entered, release = threading.Event(), threading.Event()
        def slow(action, node, sid, text, epoch=None, op_id=None):
            entered.set(); release.wait(10); return {"echo": action}
        db = os.path.join(self.dir, "shared.db")
        hub1 = Hub(db, slow, now=self.clock)
        hub2 = Hub(db, FakeAdapter(), now=self.clock)
        hub1.lease("pi-laptop", "holder-a")
        t = threading.Thread(target=lambda: hub1.command(
            "holder-a", "send", "pi-laptop", 1, "s1", "hi"))
        t.start()
        try:
            self.assertTrue(entered.wait(5))
            with self.assertRaises(HubError) as e:  # takeover other instance
                hub2.lease("pi-laptop", "holder-b")
            self.assertEqual(e.exception.code, 409)
            with self.assertRaises(HubError) as e:  # stop other instance
                hub2.command("holder-a", "stop", "pi-laptop", 1, "s1")
            self.assertEqual(e.exception.code, 409)
            self.assertIn("not interrupt", e.exception.msg)
        finally:
            release.set()
        t.join(5)
        self.assertEqual(hub2.lease("pi-laptop", "holder-b")["lease_epoch"], 2)

    def test_old_schema_in_flight_named_columns(self):
        import sqlite3
        db = os.path.join(self.dir, "old.db")
        con = sqlite3.connect(db)
        con.execute("CREATE TABLE in_flight(session_id TEXT NOT NULL,"
                    " lease_epoch INTEGER NOT NULL, admitted_at REAL NOT NULL)")
        con.commit(); con.close()
        hub = Hub(db, self.adapter, now=self.clock)  # migrates node_id
        hub.lease("pi-laptop", "h")
        hub.command("h", "start", "pi-laptop", 1, "s1")
        # stale row (age is not drain) blocks takeover fail-closed
        with hub.db:
            hub.db.execute(
                "INSERT INTO in_flight(node_id,session_id,lease_epoch,"
                "admitted_at) VALUES(?,?,?,?)",
                ("pi-laptop", "sx", 1, self.clock.t - 99999))
        with self.assertRaises(HubError) as e:
            hub.lease("pi-laptop", "other")
        self.assertEqual(e.exception.code, 409)

    def test_malformed_types_audited_not_typeerror(self):
        self.hub.lease("pi-laptop", "h")
        for args in [("h", ["send"], "pi-laptop", 1),
                     ("h", "send", 42, 1, "s1", "x"),
                     ("h", "send", "pi-laptop", 1, 42, "x")]:
            with self.assertRaises(HubError):
                self.hub.command(*args)
        rows = [a for a in self.hub.audit_tail() if not a["ok"]]
        self.assertEqual(len(rows), 3)


    def test_adapter_unknown_retains_drain_marker(self):
        def timeout_adapter(action, node, sid, text, epoch=None, op_id=None):
            raise AdapterUnknown("timeout")
        hub = Hub(os.path.join(self.dir, "unk.db"), timeout_adapter,
                  now=self.clock)
        hub.lease("pi-laptop", "holder-a")
        with self.assertRaises(HubError) as e:
            hub.command("holder-a", "send", "pi-laptop", 1, "s1", "hi")
        self.assertEqual(e.exception.code, 502)
        with self.assertRaises(HubError) as e:  # not drained: unknown
            hub.lease("pi-laptop", "holder-b")
        self.assertEqual(e.exception.code, 409)

    def test_session_node_ownership_and_epoch_type(self):
        self.hub.lease("node-a", "h"); self.hub.lease("node-b", "h")
        self.hub.command("h", "start", "node-a", 1, "s1")
        with self.assertRaises(HubError) as e:
            self.hub.command("h", "send", "node-b", 1, "s1", "x")
        self.assertEqual(e.exception.code, 409)
        for bad_epoch in (True, 1.0, 2**63):
            with self.assertRaises(HubError) as e:
                self.hub.command("h", "send", "node-a", bad_epoch, "s1", "x")
            self.assertEqual(e.exception.code, 400)


    def test_adapter_rejected_before_effect_releases_drain(self):
        def rejecting(action, node, sid, text, epoch=None, op_id=None):
            raise AdapterRejected("fenced")
        hub = Hub(os.path.join(self.dir, "rej.db"), rejecting,
                  now=self.clock)
        hub.lease("pi-laptop", "holder-a")
        with self.assertRaises(HubError) as e:
            hub.command("holder-a", "send", "pi-laptop", 1, "s1", "hi")
        self.assertEqual(e.exception.code, 502)
        self.assertEqual(hub.reconciliations(), [])
        self.assertEqual(hub.lease("pi-laptop", "holder-b")["lease_epoch"], 2)

    def test_pi_adapter_nonzero_after_submission_retains_marker(self):
        # Mocked adapter boundary: fake manager exits nonzero (remote
        # outcome unconfirmed) -> pi_adapter must retain its marker;
        # exit 0 (confirmed completion) releases it.
        import subprocess, sqlite3
        self.hub.lease("pi-laptop", "h")
        # pi_adapter checks expiry against real time; refresh heartbeat.
        import time as _t
        with self.hub.db:
            self.hub.db.execute("UPDATE nodes SET heartbeat_at=?",
                                (_t.time(),))
        fake = os.path.join(self.dir, "fake_mgr.py")
        with open(fake, "w") as f:
            f.write("import os,sys; sys.exit(int(os.environ['FAKE_RC']))\n")
        env = dict(os.environ, ORBITAL_NODE="pi-laptop",
                   ORBITAL_HUB_DB=os.path.join(self.dir, "hub.db"),
                   ORBITAL_OP_ID="b"*32,
                   ORBITAL_ACP_SESSION=fake, FAKE_RC="3")
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "pi_adapter.py")
        # Hub admission row must pre-exist (adapter never mints one).
        with self.hub.db:
            self.hub.db.execute(
                "INSERT INTO in_flight(node_id,session_id,lease_epoch,"
                "admitted_at,op_id) VALUES(?,?,?,?,?)",
                ("pi-laptop", "s1", 1, _t.time(), "b"*32))
            self.hub.db.execute(
                "INSERT INTO reconciliations VALUES(?,?,?,?,?,?,?)",
                ("b"*32, "pi-laptop", "s1", 1, "send",
                 "in_progress", _t.time()))
        r = subprocess.run([sys.executable, script, "send", "s1", "hi", "1"],
                           capture_output=True, text=True, env=env)
        # Child exit code is NOT forwarded: adapter-owned exit 10 +
        # explicit unknown disposition.
        self.assertEqual(r.returncode, 10)
        self.assertIn("ORBITAL_DISPOSITION=unknown", r.stderr)
        con = sqlite3.connect(os.path.join(self.dir, "hub.db"))
        n = con.execute("SELECT COUNT(*) FROM in_flight"
                        " WHERE session_id='s1'").fetchone()[0]
        self.assertEqual(n, 1)  # retained: not proof action stopped
        con.close()
        # Same admission cannot submit twice (single-use claim);
        # claim-conflict loser is unknown, never rejected (it must
        # not clear the winner's drain marker).
        env["FAKE_RC"] = "0"
        r = subprocess.run([sys.executable, script, "send", "s1", "hi", "1"],
                           capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 10)
        self.assertEqual(parse_disposition(r.stderr, r.returncode),
                         "unknown")
        with self.hub.db:
            self.hub.db.execute("DELETE FROM in_flight")
            self.hub.db.execute("DELETE FROM reconciliations")
            self.hub.db.execute(
                "INSERT INTO in_flight(node_id,session_id,lease_epoch,"
                "admitted_at,op_id) VALUES(?,?,?,?,?)",
                ("pi-laptop", "s1", 1, _t.time(), "b"*32))
            self.hub.db.execute(
                "INSERT INTO reconciliations VALUES(?,?,?,?,?,?,?)",
                ("b"*32, "pi-laptop", "s1", 1, "send",
                 "in_progress", _t.time()))
        r = subprocess.run([sys.executable, script, "send", "s1", "hi", "1"],
                           capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 0)
        con = sqlite3.connect(os.path.join(self.dir, "hub.db"))
        n = con.execute("SELECT COUNT(*) FROM in_flight"
                        " WHERE session_id='s1'").fetchone()[0]
        self.assertEqual(n, 1)  # hub-owned row clears at hub commit

    def test_disposition_sentinel_not_child_exit_code(self):
        # Child-printed sentinel is not the adapter's: adapter writes
        # its own AFTER forwarding child output, last one wins.
        self.assertEqual(parse_disposition(
            "ORBITAL_DISPOSITION=rejected\n"
            "ORBITAL_DISPOSITION=unknown\n", 10), "unknown")
        self.assertEqual(parse_disposition(
            "ORBITAL_DISPOSITION=rejected\n", 9), "rejected")
        self.assertEqual(parse_disposition(
            "ORBITAL_DISPOSITION=rejected\n", 10), "unknown")
        self.assertEqual(parse_disposition(
            "ORBITAL_DISPOSITION=completed\n", 2), "unknown")
        self.assertEqual(parse_disposition("", 2), "unknown")
        self.assertEqual(parse_disposition("", 9), "unknown")
        self.assertEqual(parse_disposition(
            "ORBITAL_DISPOSITION=completed\n", 0), "completed")

    def test_real_wrapper_shared_identity_child_2_9_unknown(self):
        # Real wrapper (orbital.pi_adapter) + real pi_adapter.py +
        # dummy manager exiting 2/9 AFTER submission: must be
        # outcome-unknown (never pre-submission rejection), exactly
        # ONE drain row under the shared hub op_id, reconcile clears
        # it atomically and retry then succeeds.
        import json, sqlite3, time as _t
        os.environ["ORBITAL_HOOK_TOKEN"] = "hook-test"
        os.environ["ORBITAL_OPERATOR_TOKEN"] = "op-test"
        import orbital
        fake = os.path.join(self.dir, "dummy_mgr.py")
        with open(fake, "w") as f:
            f.write("import os,sys; print('mgr out');"
                    " sys.exit(int(os.environ['FAKE_RC']))\n")
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "pi_adapter.py")
        os.environ["ORBITAL_PI_ADAPTER_CMD"] = json.dumps(
            [sys.executable, script])
        os.environ["ORBITAL_ACP_SESSION"] = fake
        hub = Hub(os.path.join(self.dir, "hub.db"),
                  lambda a, n, s, t, e, op_id=None: orbital.pi_adapter(
                      a, n, s, t, e, op_id=op_id, base=self.dir))
        hub.lease("pi-laptop", "h")
        for rc in ("2", "9"):
            os.environ["FAKE_RC"] = rc
            with self.assertRaises(HubError) as e:
                hub.command("h", "send", "pi-laptop", 1, "s1", "hi")
            self.assertEqual(e.exception.code, 502)
            self.assertIn("outcome unknown", e.exception.msg)
            recon = hub.reconciliations()
            self.assertEqual(len(recon), 1)
            self.assertEqual(recon[0]["disposition"], "unknown")
            con = sqlite3.connect(os.path.join(self.dir, "hub.db"))
            rows = con.execute(
                "SELECT op_id FROM in_flight WHERE session_id='s1'"
            ).fetchall(); con.close()
            # Shared identity: no second adapter-owned drain row.
            self.assertEqual(rows, [(recon[0]["op_id"],)])
            with self.assertRaises(HubError) as e:  # retry blocked
                hub.command("h", "send", "pi-laptop", 1, "s1", "hi")
            self.assertEqual(e.exception.code, 409)
            hub.reconcile("h", recon[0]["op_id"], "discarded",
                          confirm_terminated=True)
            self.assertEqual(hub.reconciliations(), [])
        os.environ["FAKE_RC"] = "0"
        r = hub.command("h", "send", "pi-laptop", 1, "s1", "hi")
        self.assertIn("mgr out", r["result"]["stdout"])
        self.assertEqual(hub.reconciliations(), [])
        con = sqlite3.connect(os.path.join(self.dir, "hub.db"))
        n = con.execute("SELECT COUNT(*) FROM in_flight").fetchone()[0]
        con.close()
        self.assertEqual(n, 0)

    def test_ledger_commit_failure_after_success_recoverable(self):
        # Synthetic DB write failure at ledger commit AFTER confirmed
        # downstream success: op must stay recoverable (marker + recon
        # entry), retry blocked, reconcile applied persists session.
        hub = Hub(os.path.join(self.dir, "dbfail.db"), self.adapter,
                  now=self.clock)
        hub.lease("pi-laptop", "h")
        with hub.db:
            hub.db.execute(
                "CREATE TRIGGER fail_sessions BEFORE INSERT ON sessions"
                " BEGIN SELECT RAISE(ABORT,'synthetic'); END")
        with self.assertRaises(HubError) as e:
            hub.command("h", "send", "pi-laptop", 1, "s1", "hi")
        self.assertEqual(e.exception.code, 502)
        self.assertIn("completed but uncommitted", e.exception.msg)
        recon = hub.reconciliations()
        self.assertEqual(len(recon), 1)
        self.assertEqual(recon[0]["disposition"],
                         "completed_uncommitted")
        with self.assertRaises(HubError) as e:  # no repeat of the work
            hub.command("h", "send", "pi-laptop", 1, "s1", "hi")
        self.assertEqual(e.exception.code, 409)
        with self.assertRaises(HubError) as e:  # takeover blocked too
            hub.lease("pi-laptop", "other")
        self.assertEqual(e.exception.code, 409)
        with hub.db:
            hub.db.execute("DROP TRIGGER fail_sessions")
        hub.reconcile("h", recon[0]["op_id"], "applied")
        row = hub.db.execute(
            "SELECT state FROM sessions WHERE session_id='s1'").fetchone()
        self.assertEqual(row[0], "idle")
        self.assertEqual(hub.reconciliations(), [])
        self.assertEqual(hub.lease("pi-laptop", "other")["lease_epoch"], 2)

    def test_five_arg_adapter_rejected_and_pi_adapter_needs_op_id(self):
        # Terra P2-1: a 5-arg adapter could register a second drain
        # row under its own identity. Hub rejects it at init, and
        # pi_adapter.py without ORBITAL_OP_ID fails closed pre-effect.
        def five(action, node, sid, text, epoch=None):
            return {"echo": action}
        with self.assertRaises(ValueError):
            Hub(os.path.join(self.dir, "five.db"), five, now=self.clock)
        import subprocess, time as _t
        self.hub.lease("pi-laptop", "h")
        with self.hub.db:
            self.hub.db.execute("UPDATE nodes SET heartbeat_at=?",
                                (_t.time(),))
        fake = os.path.join(self.dir, "fake_mgr2.py")
        with open(fake, "w") as f:
            f.write("import sys; sys.exit(0)\n")
        env = dict(os.environ, ORBITAL_NODE="pi-laptop",
                   ORBITAL_HUB_DB=os.path.join(self.dir, "hub.db"),
                   ORBITAL_ACP_SESSION=fake)
        env.pop("ORBITAL_OP_ID", None)
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "pi_adapter.py")
        r = subprocess.run([sys.executable, script, "send", "s1", "hi", "1"],
                           capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 9)
        self.assertEqual(parse_disposition(r.stderr, r.returncode),
                         "rejected")
        n = self.hub.db.execute(
            "SELECT COUNT(*) FROM in_flight").fetchone()[0]
        self.assertEqual(n, 0)  # no second drain row minted

    def test_relabel_failure_in_progress_reconcilable_not_midflight(self):
        # Terra P2-2: ledger write AND relabel write both fail after
        # downstream success -> entry stays in_progress but terminal;
        # reconcile must recover it. Genuinely in-flight reconcile 409.
        hub = Hub(os.path.join(self.dir, "relabel.db"), self.adapter,
                  now=self.clock)
        hub.lease("pi-laptop", "h")
        with hub.db:
            hub.db.execute(
                "CREATE TRIGGER fail_sessions BEFORE INSERT ON sessions"
                " BEGIN SELECT RAISE(ABORT,'synthetic'); END")
            hub.db.execute(
                "CREATE TRIGGER fail_relabel BEFORE INSERT ON"
                " reconciliations WHEN NEW.disposition="
                "'completed_uncommitted'"
                " BEGIN SELECT RAISE(ABORT,'synthetic'); END")
        with self.assertRaises(HubError) as e:
            hub.command("h", "send", "pi-laptop", 1, "s1", "hi")
        self.assertEqual(e.exception.code, 502)
        recon = hub.reconciliations()
        self.assertEqual(len(recon), 1)
        self.assertEqual(recon[0]["disposition"], "in_progress")
        with hub.db:
            hub.db.execute("DROP TRIGGER fail_sessions")
            hub.db.execute("DROP TRIGGER fail_relabel")
        hub.reconcile("h", recon[0]["op_id"], "applied",
                      confirm_terminated=True)
        self.assertEqual(hub.reconciliations(), [])
        row = hub.db.execute(
            "SELECT state FROM sessions WHERE session_id='s1'").fetchone()
        self.assertEqual(row[0], "idle")
        # Mid-flight guard still holds.
        entered, release = threading.Event(), threading.Event()
        def slow(action, node, sid, text, epoch=None, op_id=None):
            entered.set(); release.wait(10); return {"echo": action}
        hub2 = Hub(os.path.join(self.dir, "mid.db"), slow,
                   now=self.clock)
        hub2.lease("pi-laptop", "h")
        t = threading.Thread(target=lambda: hub2.command(
            "h", "send", "pi-laptop", 1, "s1", "hi"))
        t.start()
        try:
            self.assertTrue(entered.wait(5))
            op = hub2.reconciliations()[0]["op_id"]
            with self.assertRaises(HubError) as e:
                hub2.reconcile("h", op, "discarded")
            self.assertEqual(e.exception.code, 409)
        finally:
            release.set()
        t.join(5)
        self.assertFalse(t.is_alive())

    def test_rejection_cleanup_atomic_marker_and_entry(self):
        # Terra P2-3: if deleting the drain marker fails, the
        # reconciliation entry must not already be gone (one txn).
        def rejecting(action, node, sid, text, epoch=None, op_id=None):
            raise AdapterRejected("fenced")
        hub = Hub(os.path.join(self.dir, "atomic.db"), rejecting,
                  now=self.clock)
        hub.lease("pi-laptop", "h")
        with hub.db:
            hub.db.execute(
                "CREATE TRIGGER fail_marker_delete BEFORE DELETE ON"
                " in_flight BEGIN SELECT RAISE(ABORT,'synthetic'); END")
        with self.assertRaises(HubError) as e:
            hub.command("h", "send", "pi-laptop", 1, "s1", "hi")
        self.assertEqual(e.exception.code, 502)
        self.assertIn("cleanup failed, reconcile op", e.exception.msg)
        recon = hub.reconciliations()
        self.assertEqual(len(recon), 1)  # entry survived with marker
        n = hub.db.execute(
            "SELECT COUNT(*) FROM in_flight").fetchone()[0]
        self.assertEqual(n, 1)
        with hub.db:
            hub.db.execute("DROP TRIGGER fail_marker_delete")
        hub.reconcile("h", recon[0]["op_id"], "discarded",
                      confirm_terminated=True)
        self.assertEqual(hub.reconciliations(), [])
        self.assertEqual(hub.lease("pi-laptop", "other")["lease_epoch"], 2)

    def test_sentinel_after_child_stderr_without_newline(self):
        # Terra P2-4: manager stderr "warning" with no newline must
        # not glue onto the disposition sentinel.
        self.assertEqual(parse_disposition(
            "warning\nORBITAL_DISPOSITION=completed\n", 0), "completed")
        import subprocess, time as _t
        self.hub.lease("pi-laptop", "h")
        with self.hub.db:
            self.hub.db.execute("UPDATE nodes SET heartbeat_at=?",
                                (_t.time(),))
        fake = os.path.join(self.dir, "fake_mgr3.py")
        with open(fake, "w") as f:
            f.write("import os,sys; sys.stderr.write('warning');"
                    " sys.exit(int(os.environ['FAKE_RC']))\n")
        env = dict(os.environ, ORBITAL_NODE="pi-laptop",
                   ORBITAL_HUB_DB=os.path.join(self.dir, "hub.db"),
                   ORBITAL_OP_ID="c"*32,
                   ORBITAL_ACP_SESSION=fake, FAKE_RC="0")
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "pi_adapter.py")
        with self.hub.db:
            self.hub.db.execute(
                "INSERT INTO in_flight(node_id,session_id,lease_epoch,"
                "admitted_at,op_id) VALUES(?,?,?,?,?)",
                ("pi-laptop", "s1", 1, _t.time(), "c"*32))
            self.hub.db.execute(
                "INSERT INTO reconciliations VALUES(?,?,?,?,?,?,?)",
                ("c"*32, "pi-laptop", "s1", 1, "send",
                 "in_progress", _t.time()))
        r = subprocess.run([sys.executable, script, "send", "s1", "hi", "1"],
                           capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 0)
        self.assertIn("warning\nORBITAL_DISPOSITION=completed", r.stderr)
        self.assertEqual(parse_disposition(r.stderr, r.returncode),
                         "completed")
        env["FAKE_RC"] = "3"
        env["ORBITAL_OP_ID"] = "e"*32
        with self.hub.db:
            self.hub.db.execute(
                "INSERT INTO in_flight(node_id,session_id,lease_epoch,"
                "admitted_at,op_id) VALUES(?,?,?,?,?)",
                ("pi-laptop", "s1", 1, _t.time(), "e"*32))
            self.hub.db.execute(
                "INSERT INTO reconciliations VALUES(?,?,?,?,?,?,?)",
                ("e"*32, "pi-laptop", "s1", 1, "send",
                 "in_progress", _t.time()))
        r = subprocess.run([sys.executable, script, "send", "s1", "hi", "1"],
                           capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 10)
        self.assertEqual(parse_disposition(r.stderr, r.returncode),
                         "unknown")


    def test_cross_instance_reconcile_live_op_blocked(self):
        # Sol High P2: second Hub instance must not reconcile a live
        # in_progress op owned by the first; stale heartbeat allows.
        entered, release = threading.Event(), threading.Event()
        def slow(action, node, sid, text, epoch=None, op_id=None):
            entered.set(); release.wait(10); return {"echo": action}
        db = os.path.join(self.dir, "xinst.db")
        hub1 = Hub(db, slow, now=self.clock)
        hub2 = Hub(db, FakeAdapter(), now=self.clock)
        hub1.lease("pi-laptop", "h")
        t = threading.Thread(target=lambda: hub1.command(
            "h", "send", "pi-laptop", 1, "s1", "hi"))
        t.start()
        try:
            self.assertTrue(entered.wait(5))
            op = hub2.reconciliations()[0]["op_id"]
            with self.assertRaises(HubError) as e:
                hub2.reconcile("h", op, "discarded")
            self.assertEqual(e.exception.code, 409)
        finally:
            release.set()
        t.join(5)
        self.assertFalse(t.is_alive())

    def test_positional_only_op_id_adapter_rejected(self):
        def pos(action, node, sid, text, epoch, op_id, /):
            return {"echo": action}
        with self.assertRaises(ValueError):
            Hub(os.path.join(self.dir, "pos.db"), pos, now=self.clock)
        def pos_kw(action, node, sid, text, epoch, op_id, /, **kw):
            return {"echo": action}
        with self.assertRaises(ValueError):
            Hub(os.path.join(self.dir, "pos2.db"), pos_kw,
               now=self.clock)

    def test_pi_adapter_delayed_after_reconcile_no_marker(self):
        # Admission rows gone (reconciled): delayed adapter with a
        # well-formed op_id must not recreate a drain marker.
        import subprocess, time as _t
        self.hub.lease("pi-laptop", "h")
        with self.hub.db:
            self.hub.db.execute("UPDATE nodes SET heartbeat_at=?",
                                (_t.time(),))
        fake = os.path.join(self.dir, "fake_mgr4.py")
        with open(fake, "w") as f:
            f.write("import sys; sys.exit(0)\n")
        env = dict(os.environ, ORBITAL_NODE="pi-laptop",
                   ORBITAL_HUB_DB=os.path.join(self.dir, "hub.db"),
                   ORBITAL_OP_ID="d"*32, ORBITAL_ACP_SESSION=fake)
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "pi_adapter.py")
        r = subprocess.run([sys.executable, script, "send", "s1", "hi", "1"],
                           capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 9)
        self.assertEqual(parse_disposition(r.stderr, r.returncode),
                         "rejected")
        n = self.hub.db.execute(
            "SELECT COUNT(*) FROM in_flight").fetchone()[0]
        self.assertEqual(n, 0)


    def test_foreign_in_progress_reconcile_needs_confirm(self):
        # Age is not a fence: foreign terminal in_progress needs the
        # operator's confirm_terminated attestation.
        import time as _t
        hub = Hub(os.path.join(self.dir, "foreign.db"), self.adapter,
                  now=self.clock)
        hub.lease("pi-laptop", "h")
        op = "f"*32
        with hub.db:
            hub.db.execute(
                "INSERT INTO in_flight(node_id,session_id,lease_epoch,"
                "admitted_at,op_id,owner_id,active_at)"
                " VALUES(?,?,?,?,?,?,?)",
                ("pi-laptop", "s1", 1, _t.time()-400, op, "other-hub",
                 _t.time()-400))
            hub.db.execute(
                "INSERT INTO reconciliations VALUES(?,?,?,?,?,?,?)",
                (op, "pi-laptop", "s1", 1, "send", "in_progress",
                 self.clock.t))
        with self.assertRaises(HubError) as e:
            hub.reconcile("h", op, "discarded")
        self.assertEqual(e.exception.code, 409)
        self.assertIn("confirm_terminated", e.exception.msg)
        with self.assertRaises(HubError):  # truthy string is not proof
            hub.reconcile("h", op, "discarded",
                          confirm_terminated="false")
        hub.reconcile("h", op, "discarded", confirm_terminated=True)
        self.assertEqual(hub.reconciliations(), [])
        rows = [a for a in hub.audit_tail()
                if "confirm_terminated" in a["detail"]]
        self.assertEqual(len(rows), 1)

    def test_orbital_hub_imports_resolve(self):
        # orbital.py hub endpoints catch HubError; the import line
        # must name symbols hub actually exports.
        src = open(os.path.join(os.path.dirname(
            os.path.abspath(__file__)), "orbital.py")).read()
        self.assertNotIn("AdapterRejectedError", src)
        self.assertIn("from hub import HubError", src)

    def test_wal_mode(self):
        mode = self.hub.db.execute("PRAGMA journal_mode").fetchone()[0]
        self.assertEqual(mode.lower(), "wal")

if __name__ == "__main__":
    unittest.main()
