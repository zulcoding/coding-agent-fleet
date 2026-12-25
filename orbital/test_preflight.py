"""Executor-OFF preflight/mock verification.

Pins: mock-only (no network, no writes), secret values never in the
report, executor ON fails the rehearsal, env-file first-occurrence
and mode semantics mirror the server.
"""
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import preflight

SENTINEL = "bootstrap-sentinel-do-not-print"
TOKEN_SENTINEL = "operator-token-sentinel-do-not-print"


def make_base(d, env_text=None, mode=0o600):
    for name in preflight.RUNTIME_FILES:
        open(os.path.join(d, name), "w").close()
    env_path = os.path.join(d, "orbital.env")
    if env_text is not None:
        with open(env_path, "w") as f:
            f.write(env_text)
        os.chmod(env_path, mode)
    return env_path


def check(report, name):
    return next(c for c in report["checks"] if c["name"] == name)


class PreflightTest(unittest.TestCase):
    def run_pf(self, d, env=None, present=None, env_path=None):
        return preflight.run_preflight(
            env or {},
            present if present is not None else set(preflight.REQUIRED_KEYS),
            base=d, env_files=[env_path] if env_path else [])

    def test_happy_mock_passes_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            env_path = make_base(
                d, "ORBITAL_OPERATOR_TOKEN=%s\nORBITAL_HOOK_TOKEN=x\n"
                   % TOKEN_SENTINEL)
            before = sorted(os.listdir(d))
            report = self.run_pf(d, env_path=env_path)
            self.assertTrue(report["ok"], report)
            self.assertEqual(report["executor"], "OFF")
            self.assertEqual(sorted(os.listdir(d)), before)
            blob = json.dumps(report)
            self.assertNotIn(TOKEN_SENTINEL, blob)
            for name in ("executor_off", "required_keys", "env_file_mode",
                         "runtime_files", "node_registry_mock",
                         "approval_dry_run"):
                self.assertEqual(check(report, name)["status"], "pass", name)

    def test_executor_on_fails_rehearsal(self):
        with tempfile.TemporaryDirectory() as d:
            make_base(d)
            report = self.run_pf(d, env={"ORBITAL_EXECUTOR": "1"})
            self.assertFalse(report["ok"])
            self.assertEqual(report["executor"], "ON")
            self.assertEqual(check(report, "executor_off")["status"], "fail")

    def test_executor_non_one_warns_off(self):
        with tempfile.TemporaryDirectory() as d:
            make_base(d)
            report = self.run_pf(d, env={"ORBITAL_EXECUTOR": "true"})
            self.assertTrue(report["ok"], report)
            self.assertEqual(check(report, "executor_off")["status"], "warn")

    def test_missing_keys_fail_names_only(self):
        with tempfile.TemporaryDirectory() as d:
            make_base(d)
            report = self.run_pf(d, present={"ORBITAL_OPERATOR_TOKEN"})
            self.assertFalse(report["ok"])
            detail = check(report, "required_keys")["detail"]
            self.assertIn("ORBITAL_HOOK_TOKEN", detail)
            self.assertNotIn("ORBITAL_OPERATOR_TOKEN", detail)

    def test_bootstrap_key_warns_value_never_reported(self):
        with tempfile.TemporaryDirectory() as d:
            env_path = make_base(
                d, "ORBITAL_BOOTSTRAP_SECRET=%s\n"
                   "ORBITAL_OPERATOR_TOKEN=x\nORBITAL_HOOK_TOKEN=y\n"
                   % SENTINEL)
            present, values = preflight.scan_env_file(env_path)
            self.assertIn("ORBITAL_BOOTSTRAP_SECRET", present)
            self.assertNotIn("ORBITAL_BOOTSTRAP_SECRET", values)
            self.assertNotIn(SENTINEL, json.dumps(values))
            report = self.run_pf(d, present=present, env_path=env_path)
            self.assertTrue(report["ok"], report)  # warn, not fail
            self.assertEqual(check(report, "bootstrap_key")["status"], "warn")
            self.assertNotIn(SENTINEL, json.dumps(report))

    def test_env_file_loose_mode_fails(self):
        with tempfile.TemporaryDirectory() as d:
            env_path = make_base(d, "ORBITAL_OPERATOR_TOKEN=x\n", mode=0o644)
            report = self.run_pf(d, env_path=env_path)
            self.assertFalse(report["ok"])
            self.assertEqual(check(report, "env_file_mode")["status"], "fail")

    def test_scan_first_occurrence_and_empty_counts_absent(self):
        with tempfile.TemporaryDirectory() as d:
            env_path = make_base(
                d, "ORBITAL_EXECUTOR=1\nORBITAL_EXECUTOR=\n"
                   "ORBITAL_OPERATOR_TOKEN=\nORBITAL_OPERATOR_TOKEN=x\n"
                   "ORBITAL_HOOK_TOKEN=y\n")
            present, values = preflight.scan_env_file(env_path)
            self.assertEqual(values["ORBITAL_EXECUTOR"], "1")
            self.assertNotIn("ORBITAL_OPERATOR_TOKEN", present)
            self.assertIn("ORBITAL_HOOK_TOKEN", present)

    def test_bad_registry_and_bad_port_fail(self):
        with tempfile.TemporaryDirectory() as d:
            make_base(d)
            report = self.run_pf(d, env={"ORBITAL_NODES": "[{bad json",
                                         "ORBITAL_PORT": "99999"})
            self.assertFalse(report["ok"])
            self.assertEqual(check(report, "node_registry_mock")["status"],
                             "fail")
            self.assertEqual(check(report, "port_config")["status"], "fail")

    def test_mock_probe_never_reachable(self):
        nodes = json.dumps([{
            "node_id": "laptop", "label": "Laptop", "machine": "m",
            "endpoint_type": "http-tailnet",
            "probe": {"kind": "tcp", "host": "100.64.1.2", "port": 12345},
            "context_cap": 272000}])
        with tempfile.TemporaryDirectory() as d:
            make_base(d)
            report = self.run_pf(d, env={"ORBITAL_NODES": nodes})
            c = check(report, "node_registry_mock")
            self.assertEqual(c["status"], "pass", c)
            self.assertIn("unreachable", c["detail"])
            self.assertNotIn("100.64.1.2", json.dumps(report))

    def test_missing_runtime_file_fails(self):
        with tempfile.TemporaryDirectory() as d:
            report = self.run_pf(d)
            self.assertFalse(report["ok"])
            self.assertIn("hub.py",
                          check(report, "runtime_files")["detail"])

    def test_cli_json_exit_codes_and_no_secret_output(self):
        with tempfile.TemporaryDirectory() as d:
            make_base(d, "ORBITAL_BOOTSTRAP_SECRET=%s\n"
                         "ORBITAL_OPERATOR_TOKEN=%s\n"
                         "ORBITAL_HOOK_TOKEN=y\n"
                         % (SENTINEL, TOKEN_SENTINEL))
            # /etc/orbital.env must not leak into the CLI test.
            real_exists = os.path.exists
            with patch.dict(os.environ, {}, clear=True), \
                    patch.object(preflight.os.path, "exists",
                                 lambda p: p != "/etc/orbital.env"
                                 and real_exists(p)):
                out = io.StringIO()
                with redirect_stdout(out):
                    code = preflight.main(["--base", d, "--json"])
            self.assertEqual(code, 0, out.getvalue())
            self.assertTrue(json.loads(out.getvalue())["ok"])
            self.assertNotIn(SENTINEL, out.getvalue())
            self.assertNotIn(TOKEN_SENTINEL, out.getvalue())
            with patch.dict(os.environ, {"ORBITAL_EXECUTOR": "1"},
                            clear=True), \
                    patch.object(preflight.os.path, "exists",
                                 lambda p: p != "/etc/orbital.env"
                                 and real_exists(p)):
                out = io.StringIO()
                with redirect_stdout(out):
                    code = preflight.main(["--base", d])
            self.assertEqual(code, 1)
            self.assertIn("FAILED", out.getvalue())


if __name__ == "__main__":
    unittest.main()
