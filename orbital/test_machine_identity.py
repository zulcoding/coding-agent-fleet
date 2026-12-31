"""Machine identity is display metadata, never a new action or auth path."""
from contextlib import ExitStack
import hashlib
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import collector
import orbital


class MachineIdentityTest(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        tmp = stack.enter_context(tempfile.TemporaryDirectory())
        self.env = {}
        stack.enter_context(patch.object(orbital, "_env", lambda k: self.env.get(k, "")))
        stack.enter_context(patch.multiple(
            orbital, FEED=os.path.join(tmp, "feed.json"), DECISIONS=os.path.join(tmp, "decisions.json"),
            ACP=os.path.join(tmp, "acp.json"), ACP_ACTIONS=os.path.join(tmp, "acp_actions.json"),
            OPERATOR_TOKEN="fixture-op", HOOK_TOKEN="fixture-hook",
            EXECUTOR_ON=False, EXECUTOR_STATE="OFF"))
        self.now = int(time.time())
        self.sha = "a" * 40
        self.dec = {"decision": "approve", "repo": "a/b", "pr": 17,
                    "branch": "feat/x", "sha": self.sha, "action": "MERGE-GATE",
                    "additions": 3, "deletions": 1}
        self.op = {"X-Orbital-Operator": "fixture-op"}
        self.hook = {"Authorization": "Bearer fixture-hook"}
        self.srv = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), orbital.H))
        t = threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": .02})
        t.start()
        stack.callback(t.join)
        stack.callback(self.srv.shutdown)

    def request(self, path, body=None, headers=None):
        addr, port = self.srv.server_address
        req = Request(f"http://{addr}:{port}{path}",
                      data=json.dumps(body).encode() if body is not None else None,
                      headers={"Content-Type": "application/json", **(headers or {})})
        try:
            response = urlopen(req, timeout=3)
        except HTTPError as error:
            response = error
        with response:
            return response.status, json.load(response)

    def publish(self, *, acp=None, expected=200, **extra):
        ap = {k: v for k, v in self.dec.items() if k != "decision"}
        d = {"collected_at": self.now, "projects": [], "gates": [],
             "approval": {**ap, **extra}}
        if acp is not None:
            d["acp"] = acp
        self.assertEqual(self.request("/hook", d, self.hook)[0], expected)

    def test_bound_decision_and_reload_use_recorded_identity_not_current_registry(self):
        self.publish(node_id="laptop", machine_path={"work": "forged hook label"})
        self.assertEqual(self.request("/api/feed")[0], 401)
        _, feed = self.request("/api/feed", headers=self.op)
        path = feed["approval"]["machine_path"]
        self.assertEqual(path, {
            "client": {"kind": "operator-client"},
            "service": {"state": "registered", "node_id": "oracle",
                        "label": "Oracle", "machine": "ther12k"},
            "work": {"state": "registered", "node_id": "laptop",
                     "label": "Laptop", "machine": "kiranitrore"},
        })
        self.assertEqual(self.request("/api/decision", self.dec)[0], 401)
        self.assertEqual(self.request("/api/decision", self.dec, self.op)[0], 409)
        wrong = dict(self.dec, node_id="oracle")
        self.assertEqual(self.request("/api/decision", wrong, self.op)[0], 409)
        right = dict(self.dec, node_id="laptop", machine_path={"work": "forged"})
        status, receipt = self.request("/api/decision", right, self.op)
        self.assertEqual(status, 200)
        self.assertFalse(receipt["executed"])
        self.assertEqual(receipt["machine_path"], path)

        nodes = [dict(n, machine="new-laptop") if n["node_id"] == "laptop"
                 else n for n in orbital.DEFAULT_NODES]
        self.env.update(ORBITAL_NODES=json.dumps(nodes), ORBITAL_SERVICE_NODE_ID="muse-vm")
        _, shared_feed = self.request("/api/feed", headers=self.op)
        ap = shared_feed["approval"]
        self.assertEqual(ap["machine_path"]["work"]["machine"], "new-laptop")
        self.assertEqual(ap["machine_path"]["service"]["node_id"], "muse-vm")
        self.assertEqual(ap["receipt"], receipt)
        self.assertEqual(self.request("/api/decision", right, self.op),
                         (200, {**receipt, "deduped": True}))
        self.assertEqual(self.request("/api/decision", dict(right, decision="reject"), self.op)[0], 409)

        self.publish(sha="b" * 40)
        _, next_feed = self.request("/api/feed", headers=self.op)
        self.assertNotIn("receipt", next_feed["approval"])
        self.assertEqual(next_feed["approval"]["machine_path"]["work"]["state"], "unbound")
        self.assertEqual(self.request("/healthz"), (200, {"ok": True, "executor": "OFF"}))

    def test_legacy_decision_is_not_attributed_to_a_later_binding(self):
        self.publish()
        self.assertEqual(self.request("/api/decision", self.dec, self.op)[0], 200)
        records = orbital._decision_records()
        del records[0]["machine_path"], records[0]["node_id"]
        orbital.atomic_write(orbital.DECISIONS, records)
        self.publish(node_id="laptop")
        _, feed = self.request("/api/feed", headers=self.op)
        receipt = feed["approval"]["receipt"]
        self.assertEqual(receipt["machine_path"]["work"]["state"], "not_recorded")
        self.assertEqual(receipt["machine_path"]["service"]["state"], "not_recorded")
        code, replay = self.request("/api/decision", dict(self.dec, node_id="laptop"), self.op)
        self.assertEqual((code, replay), (200, {**receipt, "deduped": True}))
        self.assertEqual(len(orbital._decision_records()), 1)
        self.publish(node_id={"node": "laptop"}, expected=400)

    def test_pre_pr_receipts_preserved_without_binding_to_a_current_pr(self):
        self.publish()
        old_tuple = {k: v for k, v in self.dec.items() if k not in ("decision", "pr")}
        records = []
        for identity in (dict(old_tuple, decision="reject"), old_tuple):
            digest = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
            records.append({**old_tuple, "dedupe": digest, "id": digest[:16], "decision": "reject",
                            "ts": self.now, "operator": "operator", "executed": False})
        orbital.atomic_write(orbital.DECISIONS, records)
        _, feed = self.request("/api/feed", headers=self.op)
        self.assertNotIn("receipt_unavailable", feed["approval"])
        self.assertNotIn("receipt", feed["approval"])
        self.assertEqual(self.request("/api/decision", self.dec, self.op)[0], 200)
        self.assertEqual(orbital._decision_records()[:-1], records)

    def test_conflicting_pre_pr_records_with_distinct_digests_fail_closed(self):
        self.publish()
        old_tuple = {k: v for k, v in self.dec.items() if k not in ("decision", "pr")}
        records = []
        for decision, identity in (("approve", dict(old_tuple, decision="approve")),
                                   ("reject", old_tuple)):
            digest = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
            records.append({**old_tuple, "decision": decision, "dedupe": digest, "id": digest[:16],
                            "ts": self.now, "operator": "operator", "executed": False})
        orbital.atomic_write(orbital.DECISIONS, records)
        self.assert_store_unavailable(self.dec)

    def assert_store_unavailable(self, decision):
        store = Path(orbital.DECISIONS)
        before = store.read_bytes()
        status, feed = self.request("/api/feed", headers=self.op)
        self.assertEqual(status, 200)
        self.assertTrue(feed["approval"]["receipt_unavailable"])
        self.assertNotIn("receipt", feed["approval"])
        status, body = self.request("/api/decision", decision, self.op)
        self.assertEqual(status, 500)
        self.assertTrue(body["receipt_unavailable"])
        self.assertNotIn("id", body)
        self.assertEqual(store.read_bytes(), before)

    def test_unreadable_decision_store_does_not_overwrite_receipts(self):
        self.publish()
        for corrupt in (b'{"bad": "shape"}', b'[{', b'\xff'):
            with self.subTest(corrupt=corrupt):
                Path(orbital.DECISIONS).write_bytes(corrupt)
                self.assert_store_unavailable(self.dec)

    def test_corrupt_record_blocks_conflicting_decision_and_hides_receipts(self):
        self.publish(node_id="laptop")
        approve = dict(self.dec, node_id="laptop")
        self.assertEqual(self.request("/api/decision", dict(approve, deletions=True), self.op)[0], 409)
        self.assertEqual(self.request("/api/decision", approve, self.op)[0], 200)
        rec, = orbital._decision_records()
        invalid_tuple = dict(approve, additions=True)
        fields = {k: v for k, v in invalid_tuple.items() if k not in ("decision", "node_id")}
        digest = hashlib.sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest()
        cases = {
            "truncated digest": [dict(rec, dedupe=rec["dedupe"][:-1])],
            "wrong canonical-length digest": [dict(rec, dedupe="0" * 64, id="0" * 16)],
            "wrong receipt id": [dict(rec, id="0" * 16)],
            "changed tuple": [dict(rec, sha="b" * 40)],
            "malformed tuple with matching digest": [dict(rec, additions=True, dedupe=digest, id=digest[:16])],
            "unexpected execution claim": [dict(rec, executed=True)],
            "work node mismatch": [dict(rec, node_id="oracle")],
            "missing work path": [{k: v for k, v in rec.items() if k != "machine_path"}],
            "conflicting duplicate": [rec, dict(rec, decision="reject")],
        }
        reject = dict(approve, decision="reject")
        for case, records in cases.items():
            with self.subTest(case=case):
                orbital.atomic_write(orbital.DECISIONS, records)
                self.assert_store_unavailable(reject)
        # Repeated JSON keys must not allow the parser to hide a contradiction.
        Path(orbital.DECISIONS).write_text('[{"decision":"reject",' + json.dumps(rec)[1:] + ']')
        self.assert_store_unavailable(reject)

    def test_corrupt_machine_snapshots_fail_closed_without_rewriting(self):
        self.publish(node_id="laptop")
        approve = dict(self.dec, node_id="laptop")
        self.assertEqual(self.request("/api/decision", approve, self.op)[0], 200)
        rec, = orbital._decision_records()
        path = rec["machine_path"]
        service, work = path["service"], path["work"]
        cases = {
            "same node id with different labels": dict(path, service=dict(service, node_id="laptop")),
            "same node id with different registration": dict(path, service=orbital._machine_role("unregistered", "laptop")),
            "invalid registered service id": dict(path, service=dict(service, node_id="Not a node")),
            "null registered service id": dict(path, service=dict(service, node_id=None)),
            "missing service id": dict(path, service={k: v for k, v in service.items() if k != "node_id"}),
            "empty registered service label": dict(path, service=dict(service, label="")),
            "unbound service": dict(path, service=orbital._machine_role("unbound")),
            "unrecorded service in a recorded path": dict(path, service=orbital._machine_role("not_recorded")),
            "unregistered service with identity metadata": dict(path, service=dict(service, state="unregistered")),
            "wrong client kind": dict(path, client={"kind": "work-machine"}),
            "unexpected client metadata": dict(path, client={**path["client"], "node_id": "oracle"}),
            "unexpected work metadata": dict(path, work=dict(work, extra=True)),
            "missing client": {k: v for k, v in path.items() if k != "client"},
            "missing service": {k: v for k, v in path.items() if k != "service"},
        }
        for case, snapshot in cases.items():
            with self.subTest(case=case):
                orbital.atomic_write(orbital.DECISIONS, [dict(rec, machine_path=snapshot)])
                self.assert_store_unavailable(approve)

    def test_recorded_service_roles_accept_valid_writer_snapshots(self):
        for index, (service_id, node_id, state) in enumerate((
                ("laptop", "laptop", "registered"),
                ("unknown-node", "unknown-node", "unregistered"),
                ("invalid service id", None, "unregistered"))):
            with self.subTest(service_id=service_id):
                self.env["ORBITAL_SERVICE_NODE_ID"] = service_id
                sha = str(index) * 40
                self.publish(sha=sha, node_id=node_id)
                approve = dict(self.dec, sha=sha, node_id=node_id)
                status, receipt = self.request("/api/decision", approve, self.op)
                self.assertEqual(status, 200)
                service = receipt["machine_path"]["service"]
                self.assertEqual(service["state"], state)
                self.assertEqual(service["node_id"], node_id)
                if node_id is not None:
                    self.assertEqual(service, receipt["machine_path"]["work"])
                self.env["ORBITAL_SERVICE_NODE_ID"] = "oracle"
                self.assertEqual(self.current_feed()["approval"]["receipt"], receipt)
                self.assertEqual(self.request("/api/decision", approve, self.op),
                                 (200, {**receipt, "deduped": True}))

    def run_approval_ui(self, inputs, assertions):
        node = shutil.which("node")
        if not node:
            self.skipTest("node unavailable")
        html = orbital.HTML

        def js(start, end):
            return html[html.index(start):html.index(end)]

        script = """
const assert=require('node:assert/strict');
const inputs=JSON.parse(process.argv[1]);
const els=new Map();
const $=id=>{if(id==='jumpApproval')return null;
 if(!els.has(id))els.set(id,{classList:{toggle(){}},setAttribute(){},style:{}});
 return els.get(id)};
let postCount=0,postResult,getResult;
const authFetch=async(path,opts)=>{
 if(opts?.method==='POST'){postCount++;return postResult}
 return getResult(path);
};
// Isolate the feed and approval renderers from unrelated panels.
const loadQueue=()=>{},loadMailbox=()=>{},loadAcp=()=>{},loadNodes=()=>{};
const renderProjects=()=>{},renderThread=()=>{},renderGates=()=>{},meter=()=>'';
""" + js("let approval=null", "const opTok=") + js("const esc=", "const stHtml=") + js(
            "function selProject", "function renderProjects") + js("function approvalMatches", "const qIcon=") + js(
            "function renderDecisionList", "async function loadQueue") + js("let feedRefreshGeneration=", "$('approveBtn').onclick") + """
const show=feed=>{feedCache=feed;approval=feed.approval;renderApproval();renderDecisionList()};
""" + assertions
        result = subprocess.run([node, "-e", script, json.dumps(inputs)], capture_output=True,
                                text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)

    def current_feed(self):
        status, feed = self.request("/api/feed", headers=self.op)
        self.assertEqual(status, 200)
        feed["projects"] = [self.dec]
        return feed

    def test_collapsed_receipt_distinguishes_original_work_machine_after_rebind(self):
        self.publish(node_id="laptop")
        initial = self.current_feed()
        status, receipt = self.request("/api/decision", dict(self.dec, node_id="laptop"), self.op)
        self.assertEqual(status, 200)
        self.publish(node_id="oracle")
        rebound = self.current_feed()
        self.assertEqual(rebound["approval"]["receipt"], receipt)
        self.assertEqual(self.request("/api/decision", dict(self.dec, node_id="oracle"), self.op),
                         (200, {**receipt, "deduped": True}))
        # Receipt and current path are actual markup outside the hidden details.
        card = orbital.HTML.split('id="approvalCard"', 1)[1].split('id="approvalDetails"', 1)[0]
        for visible in ("approvalMachinePath", "decisionMachinePath", "decisionState"):
            self.assertIn(f'id="{visible}"', card)
        self.run_approval_ui([initial, rebound, receipt], """
(async()=>{
 const [initial,rebound,receipt]=inputs;
 show(initial);
 approvalUserToggled=true;setApprovalOpen(false);
 postResult={ok:true,json:async()=>receipt};
 await decide('approve');
 assert.match($('decisionState').textContent,/Approved \\(recorded\\)/);
 show(rebound);
 assert.equal($('approvalDetails').hidden,true);
 assert.match($('approvalMachinePath').innerHTML,/Binding approval saat ini.*Work machine<\\/dt><dd>Oracle/);
 assert.match($('decisionMachinePath').innerHTML,/Identitas saat keputusan dicatat.*Work machine<\\/dt><dd>Laptop/);
 assert.match($('decisionMachinePath').innerHTML,/Binding work machine berubah/);
 assert.match($('decisionState').textContent,new RegExp(receipt.id));
 assert.equal($('approveBtn').disabled,true);
 assert.equal($('rejectBtn').disabled,true);
})();""")

    def test_unreadable_projection_overrides_local_success_and_blocks_new_post(self):
        self.publish(node_id="laptop")
        initial = self.current_feed()
        status, receipt = self.request("/api/decision", dict(self.dec, node_id="laptop"), self.op)
        self.assertEqual(status, 200)
        Path(orbital.DECISIONS).write_text("broken")
        unavailable = self.current_feed()
        self.assertTrue(unavailable["approval"]["receipt_unavailable"])
        self.run_approval_ui([initial, unavailable, receipt], """
(async()=>{
 const [initial,unavailable,receipt]=inputs;
 show(initial);
 approvalUserToggled=true;setApprovalOpen(false);
 postResult={ok:true,json:async()=>receipt};
 await decide('approve');
 assert.match($('decisionState').textContent,/Approved \\(recorded\\)/);
 assert.match($('decisionList').innerHTML,/Approved/);
 const offline=()=>{
  assert.equal($('approveBtn').disabled,true);
  assert.equal($('rejectBtn').disabled,true);
  assert.equal($('decisionState').className,'st offline');
  assert.match($('decisionState').textContent,/arsip keputusan tidak dapat dibaca/);
  assert.equal($('decisionMachinePath').innerHTML,'');
  assert.doesNotMatch($('approvalWarn').textContent,/tercatat/);
  assert.match($('decisionList').innerHTML,/Arsip tidak terbaca/);
  assert.doesNotMatch($('decisionList').innerHTML,/Approved|Pending/);
 };
 show(unavailable);offline();
 show({...unavailable,state:'STALE'});offline();
 await decide('reject');assert.equal(postCount,1);
 // An in-flight response arriving after the unreadable projection must not
 // overwrite it or re-enable the buttons (success or failure).
 for(const ok of [true,false]){
  show(initial);
  let respond;
  postResult=new Promise(resolve=>{respond=resolve});
  const pending=decide('approve');
  show(unavailable);offline();
  respond({ok,status:ok?200:500,json:async()=>ok?receipt:{error:'store unavailable'}});
  await pending;offline();
 }
 // The decision endpoint itself can also report an unreadable store before refresh.
 show(initial);
 postResult={ok:false,status:500,json:async()=>({receipt_unavailable:true})};
 await decide('approve');offline();
 // A subsequent verified feed can show the original receipt again.
 show({...initial,approval:{...initial.approval,receipt}});
 assert.match($('decisionState').textContent,/Approved \\(recorded\\)/);
 assert.equal($('approveBtn').disabled,true);
})();""")

    def test_delayed_refresh_cannot_erase_decision_settlement(self):
        self.publish(node_id="laptop")
        initial = self.current_feed()
        approve = dict(self.dec, node_id="laptop")
        status, receipt = self.request("/api/decision", approve, self.op)
        self.assertEqual(status, 200)
        verified = self.current_feed()
        Path(orbital.DECISIONS).write_text("broken")
        status, error = self.request("/api/decision", approve, self.op)
        self.assertEqual(status, 500)
        self.assertTrue(error["receipt_unavailable"])
        self.run_approval_ui([initial, verified, receipt, error], """
(async()=>{
 const [initial,verified,receipt,error]=inputs;
 const response=body=>({ok:true,json:async()=>structuredClone(body)});
 const status=response({ts:initial.collected_at,executor:'OFF'});
 for(const ok of [true,false]){
  show(initial);
  let releaseStatus;
  const oldStatus=new Promise(resolve=>{releaseStatus=resolve});
  getResult=path=>path==='/api/status'?oldStatus:response(initial);
  const older=load(); // The feed is already available; status holds back its render.
  postResult={ok,status:ok?200:500,json:async()=>ok?receipt:error};
  await decide('approve');
  const settled=()=>{
   assert.match($('decisionState').textContent,ok?/Approved.*recorded/:/arsip keputusan tidak dapat dibaca/);
   assert.match($('decisionList').innerHTML,ok?/Approved/:/Arsip tidak terbaca/);
   assert.equal($('approveBtn').disabled,true);
   assert.equal($('rejectBtn').disabled,true);
  };
  settled();
  releaseStatus(status);
  await older;
  settled();
  // Refreshes started after settlement can still reconcile with the server.
  getResult=path=>path==='/api/status'?status:response(verified);
  await load();
  assert.match($('decisionState').textContent,/Approved.*recorded/);
  assert.match($('decisionList').innerHTML,/Approved/);
  assert.equal($('approveBtn').disabled,true);
 }
})();""")

    def test_session_permissions_and_acp_receipts_keep_separate_binding(self):
        permission = {"request_id": "r1", "tool": "tool", "summary": "Review",
                      "action_hash": "a" * 64, "expires_at": self.now + 100}
        base = {"label": "Work session", "adapter": "pi", "state": "running",
                "capabilities": {"permission": True}, "pending_permissions": [permission]}
        sessions = [dict(base, id="active", node_id="laptop", machine_path={"forged": True}),
                    dict(base, id="missing", node_id="not-in-registry"), dict(base, id="old")]
        self.publish(acp={"collected_at": self.now, "sessions": sessions})
        self.assertEqual(self.request("/api/acp")[0], 401)
        _, projection = self.request("/api/acp", headers=self.op)
        first, missing, old = projection["sessions"]
        path = first["machine_path"]
        self.assertEqual(path["work"]["node_id"], "laptop")
        self.assertEqual(first["pending_permissions"][0]["machine_path"], path)
        self.assertEqual(missing["machine_path"]["work"],
                         {"state": "unregistered", "node_id": "not-in-registry",
                          "label": None, "machine": None})
        self.assertEqual(old["machine_path"]["work"]["state"], "unbound")
        self.assertFalse(projection["backend_configured"])
        action = {"session_id": "active", "node_id": "laptop", "action": "approve",
                  **{k: permission[k] for k in ("request_id", "action_hash", "expires_at")}}
        self.assertEqual(self.request("/api/acp/action", action, self.op)[0], 503)
        self.assertIsNone(orbital.validate_acp_action(dict(action, node_id="oracle"), projection)[0])
        clean, error = orbital.validate_acp_action(action, projection)
        self.assertIsNone(error)

        posted = []

        def fake_post(payload):
            posted.append(payload)
            return 503, {}

        code, unknown = orbital.acp_dispatch(clean, "unknown-1", fake_post)
        self.assertEqual(code, 202)
        self.assertEqual([p["node_id"] for p in posted], ["laptop"])
        self.assertNotIn("machine_path", posted[0])
        self.assertEqual(unknown["machine_path"], path)
        self.env["ORBITAL_NODES"] = "not a registry"
        os.unlink(orbital.ACP)
        _, absent_projection = self.request("/api/acp", headers=self.op)
        self.assertEqual(absent_projection["sessions"], [])
        self.assertEqual(absent_projection["operations"][0]["machine_path"], path)
        code, terminal = orbital.acp_status_only("unknown-1", lambda _: "confirmed")
        self.assertEqual((code, terminal["session_id"], terminal["node_id"]),
                         (200, "active", "laptop"))
        self.assertEqual(terminal["machine_path"], path)

    def test_collector_work_mapping_is_exact_head_only(self):
        key = f"a/b#17@{self.sha}"
        with patch.dict(os.environ, ORBITAL_PR_WORK_NODES=json.dumps({key: "laptop"})):
            self.assertEqual(collector.pr_work_node(key), "laptop")
            self.assertIsNone(collector.pr_work_node("a/b#17@" + "b" * 40))
            self.assertIsNone(collector.pr_work_node(f"a/b#18@{self.sha}"))
        for malformed in ("[1]", "{", json.dumps({key: "Bad Node"})):
            with patch.dict(os.environ, ORBITAL_PR_WORK_NODES=malformed):
                self.assertIsNone(collector.pr_work_node(key))
