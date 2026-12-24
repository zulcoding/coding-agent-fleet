"""ACP node registry: strict config, private probes, session binding.

Registration is not activation; these tests pin that the registry can
never carry secrets, probe public hosts, or route an action cross-node.
"""
import json
import unittest
from unittest.mock import patch

import orbital


def node(**kw):
    base = {"node_id": "laptop", "label": "Laptop", "machine": "kiranitrore",
            "endpoint_type": "http-tailnet",
            "probe": {"kind": "tcp", "host": "100.64.1.2", "port": 12345},
            "context_cap": 272000}
    base.update(kw)
    return base


class ParseNodesTest(unittest.TestCase):
    def test_defaults_three_nodes(self):
        nodes, err = orbital.parse_nodes("")
        self.assertIsNone(err)
        self.assertEqual([n["node_id"] for n in nodes],
                         ["muse-vm", "oracle", "laptop"])
        self.assertTrue(all(n["context_cap"] <= 272000 for n in nodes))

    def test_valid_tailnet_tcp(self):
        nodes, err = orbital.parse_nodes(json.dumps([node()]))
        self.assertIsNone(err)
        self.assertEqual(nodes[0]["probe"]["port"], 12345)

    def test_rejects_public_probe_host(self):
        bad = node(probe={"kind": "tcp", "host": "8.8.8.8", "port": 443})
        nodes, err = orbital.parse_nodes(json.dumps([bad]))
        self.assertIsNone(nodes)
        self.assertIn("probe", err)

    def test_rejects_hostname_probe(self):
        bad = node(probe={"kind": "tcp", "host": "example.com", "port": 443})
        self.assertIsNone(orbital.parse_nodes(json.dumps([bad]))[0])

    def test_http_probe_loopback_only(self):
        bad = node(probe={"kind": "http", "host": "100.64.1.2",
                          "port": 12345, "path": "/health"})
        self.assertIsNone(orbital.parse_nodes(json.dumps([bad]))[0])
        ok = node(probe={"kind": "http", "host": "127.0.0.1", "port": 3020,
                         "path": "/healthz"})
        self.assertIsNotNone(orbital.parse_nodes(json.dumps([ok]))[0])

    def test_rejects_secret_keys(self):
        for key in ("bearer_token", "api_key", "password"):
            bad = node()
            bad[key] = "x"
            self.assertIsNone(orbital.parse_nodes(json.dumps([bad]))[0], key)
        bad = node(probe={"kind": "tcp", "host": "100.64.0.1", "port": 1,
                          "token": "x"})
        self.assertIsNone(orbital.parse_nodes(json.dumps([bad]))[0])

    def test_rejects_duplicate_and_bad_cap_and_endpoint(self):
        self.assertIsNone(orbital.parse_nodes(
            json.dumps([node(), node()]))[0])
        self.assertIsNone(orbital.parse_nodes(
            json.dumps([node(context_cap=272001)]))[0])
        self.assertIsNone(orbital.parse_nodes(
            json.dumps([node(endpoint_type="public-http")]))[0])
        self.assertIsNone(orbital.parse_nodes("not json")[0])
        self.assertIsNone(orbital.parse_nodes(json.dumps([]))[0])


class ProbeTest(unittest.TestCase):
    def test_none_is_unknown_not_healthy(self):
        status, latency = orbital._probe_node(
            {"probe": {"kind": "none"}})
        self.assertEqual((status, latency), ("unknown", None))

    def test_tcp_reachable_and_unreachable(self):
        n = {"probe": {"kind": "tcp", "host": "100.64.0.1", "port": 12345}}
        status, latency = orbital._probe_node(
            n, connect=lambda h, p, t: None)
        self.assertEqual(status, "reachable")
        self.assertIsNotNone(latency)

        def boom(h, p, t):
            raise OSError("refused")
        status, latency = orbital._probe_node(n, connect=boom)
        self.assertEqual((status, latency), ("unreachable", None))

    def test_http_non200_unreachable(self):
        n = {"probe": {"kind": "http", "host": "127.0.0.1", "port": 3020,
                       "path": "/healthz"}}
        self.assertEqual(orbital._probe_node(
            n, http_get=lambda h, p, path, t: 503)[0], "unreachable")
        self.assertEqual(orbital._probe_node(
            n, http_get=lambda h, p, path, t: 200)[0], "reachable")


class ProjectionTest(unittest.TestCase):
    def setUp(self):
        orbital._nodes_cache.update({"at": 0, "value": None, "last_seen": {}})

    def test_sessions_bound_unbound_and_no_topology_leak(self):
        sessions = [
            {"id": "s1", "label": "Sol", "state": "running",
             "adapter": "pi", "node_id": "laptop"},
            {"id": "s2", "label": "Loose", "state": "idle",
             "adapter": "pi", "node_id": None},
            {"id": "s3", "label": "Ghost", "state": "idle",
             "adapter": "pi", "node_id": "nope"},
        ]
        with patch.object(orbital, "_env", return_value=json.dumps([node()])):
            d = orbital.nodes_projection(
                now=10000, sessions=sessions,
                probe_fn=lambda n: ("reachable", 3.5))
        self.assertIsNone(d["error"])
        self.assertEqual(d["unbound_sessions"], 2)
        card = d["nodes"][0]
        self.assertEqual([s["id"] for s in card["sessions"]], ["s1"])
        self.assertEqual(card["status"], "reachable")
        self.assertEqual(card["last_seen"], 10000)
        self.assertFalse(card["stale"])
        blob = json.dumps(d)
        self.assertNotIn("100.64.1.2", blob)
        self.assertNotIn("12345", blob)

    def test_invalid_registry_fails_closed(self):
        with patch.object(orbital, "_env", return_value="[{bad"):
            d = orbital.nodes_projection(now=10000, sessions=[],
                                         probe_fn=lambda n: ("reachable", 1))
        self.assertEqual(d["nodes"], [])
        self.assertTrue(d["error"])


class SessionBindingTest(unittest.TestCase):
    def proj(self):
        return {"sessions": [{
            "id": "s1", "label": "Sol", "adapter": "pi",
            "node_id": "laptop", "state": "running",
            "capabilities": {"steer": True, "interrupt": True,
                             "cancel": True, "permission": False},
            "transcript": [], "pending_permissions": []}]}

    def test_cross_node_rejected(self):
        clean, err = orbital.validate_acp_action(
            {"action": "steer", "session_id": "s1", "text": "hi",
             "node_id": "oracle"}, self.proj(), now=10000)
        self.assertIsNone(clean)
        self.assertEqual(err, "session not bound to node")

    def test_owning_node_accepted_and_bound_in_fingerprint(self):
        clean, err = orbital.validate_acp_action(
            {"action": "steer", "session_id": "s1", "text": "hi",
             "node_id": "laptop"}, self.proj(), now=10000)
        self.assertIsNone(err)
        self.assertEqual(clean["node_id"], "laptop")
        other = dict(clean, node_id="oracle")
        self.assertNotEqual(orbital._acp_fingerprint(clean),
                            orbital._acp_fingerprint(other))

    def test_unbound_session_rejects_node_addressed(self):
        proj = self.proj()
        proj["sessions"][0]["node_id"] = None
        clean, err = orbital.validate_acp_action(
            {"action": "interrupt", "session_id": "s1",
             "node_id": "laptop"}, proj, now=10000)
        self.assertIsNone(clean)

    def test_snapshot_node_id_whitelist(self):
        snap = {"collected_at": 10000, "sessions": [{
            "id": "s1", "label": "Sol", "adapter": "pi",
            "node_id": "laptop", "state": "running",
            "capabilities": {}, "transcript": [],
            "pending_permissions": []}]}
        d = orbital.validate_acp(snap, now=10000)
        self.assertEqual(d["sessions"][0]["node_id"], "laptop")
        snap["sessions"][0]["node_id"] = "Bad Node!"
        self.assertIsNone(orbital.validate_acp(snap, now=10000))


if __name__ == "__main__":
    unittest.main()


class AstraRegressionTest(unittest.TestCase):
    """Round-1 review (66): identity, allowlist, freshness, config."""

    def test_link_local_and_unspecified_rejected(self):
        for host in ("169.254.1.1", "0.0.0.0", "192.0.2.1", "224.0.0.1",
                     "fe80::1", "::"):
            bad = node(probe={"kind": "tcp", "host": host, "port": 1})
            self.assertIsNone(orbital.parse_nodes(json.dumps([bad]))[0], host)
        for host in ("10.0.0.5", "172.16.0.5", "192.168.1.5",
                     "100.64.0.5", "127.0.0.1", "fd00::1"):
            ok = node(probe={"kind": "tcp", "host": host, "port": 1})
            self.assertIsNotNone(orbital.parse_nodes(json.dumps([ok]))[0], host)

    def test_unhashable_kind_and_endpoint_fail_closed(self):
        self.assertIsNone(orbital.parse_nodes(json.dumps(
            [node(probe={"kind": ["tcp"]})]))[0])
        self.assertIsNone(orbital.parse_nodes(json.dumps(
            [node(endpoint_type={"x": 1})]))[0])

    def test_quoted_env_json_accepted(self):
        raw = "'" + json.dumps([node()]) + "'"
        nodes, err = orbital.parse_nodes(raw)
        self.assertIsNone(err)
        self.assertEqual(nodes[0]["node_id"], "laptop")

    def test_dedupe_cross_node_distinct_unaddressed_inherits(self):
        clean = {"session_id": "s1", "action": "approve",
                 "request_id": "r1", "action_hash": "a" * 64,
                 "node_id": "laptop"}
        prior = {"dedupe": orbital._acp_dedupe(clean), "node_id": "laptop"}
        oracle = dict(clean, node_id="oracle")
        self.assertFalse(orbital._dedupe_matches(prior, oracle))
        self.assertTrue(orbital._dedupe_matches(prior, clean))
        unaddressed = {k: v for k, v in clean.items() if k != "node_id"}
        # new operation id: no binding inheritance
        self.assertFalse(orbital._dedupe_matches(prior, unaddressed))
        legacy = {"dedupe": orbital._acp_dedupe(clean, legacy=True)}
        self.assertTrue(orbital._dedupe_matches(legacy, unaddressed))
        self.assertFalse(orbital._dedupe_matches(legacy, clean))

    def test_fingerprint_legacy_and_retry_inheritance(self):
        clean = {"session_id": "s1", "action": "steer", "text": "hi",
                 "node_id": "laptop"}
        rec = {"fingerprint": orbital._acp_fingerprint(clean),
               "node_id": "laptop"}
        unaddressed = {k: v for k, v in clean.items() if k != "node_id"}
        self.assertTrue(orbital._fp_matches(rec, unaddressed))
        self.assertFalse(orbital._fp_matches(
            rec, dict(clean, node_id="oracle")))
        legacy_clean = dict(unaddressed)
        legacy_rec = {"fingerprint": orbital._acp_fingerprint(legacy_clean)}
        self.assertTrue(orbital._fp_matches(legacy_rec, legacy_clean))

    def test_probe_reconfigure_invalidates_cache(self):
        orbital._nodes_cache.update({"at": 0, "value": None,
                                     "last_seen": {}, "key": None})
        tcp = json.dumps([node()])
        none = json.dumps([node(probe={"kind": "none"})])
        with patch.object(orbital, "_env", return_value=tcp), \
                patch.object(orbital, "_probe_node",
                             return_value=("reachable", 1.0)):
            d = orbital.nodes_projection(now=20000, sessions=[])
        self.assertEqual(d["nodes"][0]["status"], "reachable")
        with patch.object(orbital, "_env", return_value=none):
            d = orbital.nodes_projection(now=20005, sessions=[])
        self.assertEqual(d["nodes"][0]["probe_kind"], "none")
        self.assertEqual(d["nodes"][0]["status"], "unknown")

    def test_stale_snapshot_marks_sessions_stale(self):
        orbital._nodes_cache.update({"at": 0, "value": None,
                                     "last_seen": {}, "key": None})
        sessions = [{"id": "s1", "label": "Sol", "state": "running",
                     "adapter": "pi", "node_id": "laptop"}]
        with patch.object(orbital, "_env",
                          return_value=json.dumps([node()])), \
                patch.object(orbital, "acp_projection", return_value={
                    "sessions": sessions, "as_of": 20000 - 3600}):
            d = orbital.nodes_projection(
                now=20000, probe_fn=lambda n: ("reachable", 1.0))
        self.assertTrue(d["nodes"][0]["sessions_stale"])
        self.assertEqual(d["nodes"][0]["sessions_as_of"], 20000 - 3600)


class AstraR2RegressionTest(unittest.TestCase):
    def test_redispatch_refused_when_binding_lost(self):
        import tempfile, os
        clean = {"session_id": "s1", "action": "steer", "text": "hi",
                 "node_id": "laptop"}
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "ops.json")
            with patch.object(orbital, "ACP_ACTIONS", path):
                code, _ = orbital.acp_dispatch(
                    clean, "op-redispatch-1",
                    post_fn=lambda payload: (_ for _ in ()).throw(
                        TimeoutError()))
                self.assertEqual(code, 202)
                unbound = {k: v for k, v in clean.items() if k != "node_id"}
                sent = []
                code, body = orbital.acp_dispatch(
                    unbound, "op-redispatch-1",
                    post_fn=lambda payload: sent.append(payload) or (200, {}),
                    status_fn=lambda op: "not_found")
                self.assertEqual(code, 409)
                self.assertEqual(sent, [])
                # Same binding redispatch still works.
                code, _ = orbital.acp_dispatch(
                    clean, "op-redispatch-1",
                    post_fn=lambda payload: (200, {}),
                    status_fn=lambda op: "not_found")
                self.assertEqual(code, 200)

    def test_http_path_change_invalidates_cache(self):
        orbital._nodes_cache.update({"at": 0, "value": None,
                                     "last_seen": {}, "key": None})
        def cfg(path):
            return json.dumps([node(
                endpoint_type="ssh",
                probe={"kind": "http", "host": "127.0.0.1", "port": 3020,
                       "path": path})])
        with patch.object(orbital, "_env", return_value=cfg("/healthz")), \
                patch.object(orbital, "_probe_node",
                             return_value=("reachable", 1.0)):
            d = orbital.nodes_projection(now=30000, sessions=[])
        self.assertEqual(d["nodes"][0]["status"], "reachable")
        with patch.object(orbital, "_env", return_value=cfg("/nope")), \
                patch.object(orbital, "_probe_node",
                             return_value=("unreachable", None)):
            d = orbital.nodes_projection(now=30005, sessions=[])
        self.assertEqual(d["nodes"][0]["status"], "unreachable")
        self.assertIsNone(d["nodes"][0]["last_seen"])


class AstraR3RegressionTest(unittest.TestCase):
    def _seed(self, td, prior):
        import os
        path = os.path.join(td, "ops.json")
        with open(path, "w") as f:
            json.dump([prior], f)
        return path

    def test_unbound_receipt_not_inherited_after_binding(self):
        import tempfile
        clean = {"session_id": "s1", "action": "approve",
                 "request_id": "r1", "action_hash": "a" * 64}
        prior = {"id": "x", "operation_id": "op-old-1234",
                 "fingerprint": orbital._acp_fingerprint(clean),
                 "dedupe": orbital._acp_dedupe(clean),
                 "state": "confirmed", "action": "approve",
                 "session_id": "s1", "node_id": None}
        with tempfile.TemporaryDirectory() as td:
            with patch.object(orbital, "ACP_ACTIONS", self._seed(td, prior)):
                # Session now bound to oracle: no inheritance.
                rec = orbital.acp_reconcile(
                    clean, "op-new-5678",
                    resolve_node=lambda sid: (True, "oracle"))
                self.assertIsNone(rec)
                # Still unbound: dedupe receipt stands.
                rec = orbital.acp_reconcile(
                    clean, "op-new-5678",
                    resolve_node=lambda sid: (True, None))
                self.assertEqual(rec[0], 200)
                # Unresolvable: skip dedupe, caller fails closed.
                rec = orbital.acp_reconcile(
                    clean, "op-new-5678",
                    resolve_node=lambda sid: (False, None))
                self.assertIsNone(rec)
                # Same-operation reconcile unchanged (no resolver use).
                rec = orbital.acp_reconcile(
                    clean, "op-old-1234",
                    resolve_node=lambda sid: (True, "oracle"))
                self.assertEqual(rec[0], 200)

    def test_legacy_receipt_not_inherited_after_binding(self):
        import tempfile
        clean = {"session_id": "s1", "action": "approve",
                 "request_id": "r1", "action_hash": "a" * 64}
        prior = {"id": "x", "operation_id": "op-old-1234",
                 "fingerprint": orbital._acp_fingerprint(clean),
                 "dedupe": orbital._acp_dedupe(clean, legacy=True),
                 "state": "confirmed", "action": "approve",
                 "session_id": "s1"}  # no node_id field: pre-registry
        with tempfile.TemporaryDirectory() as td:
            with patch.object(orbital, "ACP_ACTIONS", self._seed(td, prior)):
                rec = orbital.acp_reconcile(
                    clean, "op-new-5678",
                    resolve_node=lambda sid: (True, "oracle"))
                self.assertIsNone(rec)
