#!/usr/bin/env python3
"""ORBITAL executor-OFF preflight / mock verification. Stdlib only.

Read-only rehearsal an operator can run before install or after a
config change, while the executor stays OFF:

- no network (node probes are injected mocks that always refuse),
- no writes (approval dry-run is in-memory against the real feed
  validator; no decision/feed/state file is touched),
- no secret values captured or printed: config files are scanned for
  key *names* only, plus the values of three non-secret keys
  (ORBITAL_EXECUTOR, ORBITAL_NODES, ORBITAL_PORT). The bootstrap
  secret is never read into a variable, compared, or output; only
  the presence of its key name is reported so the operator remembers
  to remove it after installing the admin (the admin install itself
  stays a manual operator step).

Config resolution mirrors ``orbital._env`` exactly: a non-empty
process-env value wins; otherwise the first line starting exactly
with ``NAME=`` across base/orbital.env then /etc/orbital.env wins,
even when that first value is empty. Leading-whitespace and
``export`` forms are ignored, exactly as the server ignores them.
Secret keys are resolved to a presence boolean only.

``orbital`` is imported lazily, only for its pure validators, with
ORBITAL_PORT temporarily sanitized so a malformed port is reported
as a port_config failure instead of crashing the import.

A passing preflight is NOT activation, deploy, or live proof. The
executor remains OFF until an operator separately enables it.
"""
import argparse
import importlib.util
import json
import os
import re
import stat
import sys
import time

BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE)  # orbital.py lazily imports sibling hub.py


def _load_orbital():
    """Load sibling orbital.py by path: a plain ``import orbital``
    resolves to the orbital/ namespace package when run from the
    repo root. Distinct module name; only pure validators are used,
    so a second module instance shares no state that matters here.
    """
    spec = importlib.util.spec_from_file_location(
        "orbital_server", os.path.join(BASE, "orbital.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_orbital_cache = {}


def _get_orbital():
    """Lazy-load orbital validators; never let module init crash
    preflight. orbital.py parses ORBITAL_PORT at import, so a
    malformed/empty value is swapped for the default during import
    only (validators do not use PORT) and restored after; the real
    value is judged by the port_config check. Other import errors
    are cached and surfaced as check failures, not tracebacks.
    """
    if "module" not in _orbital_cache:
        saved = os.environ.get("ORBITAL_PORT")
        try:
            int(saved) if saved is not None else None
        except ValueError:
            os.environ["ORBITAL_PORT"] = "3020"
        try:
            _orbital_cache["module"] = _load_orbital()
        except Exception as exc:  # report, do not crash preflight
            _orbital_cache["module"] = None
            _orbital_cache["error"] = type(exc).__name__
        finally:
            if saved is None:
                os.environ.pop("ORBITAL_PORT", None)
            else:
                os.environ["ORBITAL_PORT"] = saved
    return _orbital_cache["module"]


NONSECRET_KEYS = ("ORBITAL_EXECUTOR", "ORBITAL_NODES", "ORBITAL_PORT")
REQUIRED_KEYS = ("ORBITAL_OPERATOR_TOKEN", "ORBITAL_HOOK_TOKEN")
BOOTSTRAP_KEY = "ORBITAL_BOOTSTRAP_SECRET"
RUNTIME_FILES = ("orbital.py", "hub.py", "pi_adapter.py")
_KEY_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=")


def scan_env_file(path):
    """Return (present_keys, nonsecret_values) for an env file.

    Runtime syntax only, mirroring orbital._env: a line counts only
    when it starts exactly with ``NAME=`` (leading whitespace and
    ``export`` forms are ignored, as the server ignores them).
    First exact occurrence wins; an empty first value counts as
    absent. Secret values are reduced to a presence boolean and
    never stored or returned.
    """
    present, values, seen = set(), {}, set()
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = _KEY_RE.match(line)
            if not m:
                continue
            key = m.group(1)
            if key in seen:
                continue
            seen.add(key)
            # Same value semantics as orbital._env: rest of line,
            # stripped, quotes preserved (parse_nodes unwraps its
            # own; a quoted "1" is not exactly 1, so OFF).
            value = line.strip().split("=", 1)[1]
            if key == BOOTSTRAP_KEY or value:
                present.add(key)
            if key in NONSECRET_KEYS:
                values[key] = value
    return present, values


def _first_exact_value(name, env_files):
    """First ``NAME=`` line across env_files in order, exactly as
    orbital._env scans them: returns its value (possibly empty), or
    None when no file has an exact line. An empty first value is a
    real result and stops the scan; later files are not consulted.
    """
    for path in env_files:
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                for line in f:
                    if line.startswith(name + "="):
                        return line.strip().split("=", 1)[1]
        except OSError:
            continue
    return None


def _resolve_nonsecret(name, environ, env_files):
    """orbital._env precedence for a non-secret key."""
    if environ.get(name):
        return environ[name]
    value = _first_exact_value(name, env_files)
    return value if value is not None else ""


def _resolve_present(name, environ, env_files):
    """Effective presence of a secret key, names-only: True iff
    orbital._env(name) would return a non-empty value. The value
    itself is never stored, returned, or printed.
    """
    if environ.get(name):
        return True
    value = _first_exact_value(name, env_files)
    return bool(value)


def _bootstrap_key_seen(environ, env_files):
    """Bootstrap hygiene warning only: the key name sitting in the
    process env or any env file in any form (exact, leading
    whitespace, or export) is worth removing after install, even
    when the runtime resolver would ignore that form. Name only;
    the value is never evaluated.
    """
    if BOOTSTRAP_KEY in environ:
        return True
    for path in env_files:
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                for line in f:
                    text = line.lstrip()
                    if text.startswith("export "):
                        text = text[len("export "):].lstrip()
                    if text.startswith(BOOTSTRAP_KEY + "="):
                        return True
        except OSError:
            continue
    return False


def _check(name, status, detail):
    return {"name": name, "status": status, "detail": detail}


def _mock_refuse(*_args, **_kwargs):
    raise OSError("preflight mock: network disabled")


def _approval_dry_run(now):
    """Mock approval through the real validator; nothing persisted."""
    orbital = _get_orbital()
    if orbital is None:
        return _check("approval_dry_run", "fail",
                      "orbital validators unavailable (import %s)"
                      % _orbital_cache.get("error", "error"))
    sha = "a" * 40
    feed = {
        "collected_at": now, "pr_total": 1,
        "projects": [{"name": "preflight-mock", "status": "pending",
                      "repo": "example/mock", "pr": 1, "sha": sha,
                      "url": "https://github.com/example/mock/pull/1",
                      "note": "mock"}],
        "gates": [], "transcript": [],
        "approval": {"repo": "example/mock", "pr": 1,
                     "branch": "preflight/mock", "sha": sha,
                     "additions": 1, "deletions": 0,
                     "action": "MERGE-GATE"},
    }
    clean = orbital.validate_feed(feed, now=now)
    if clean is None or orbital.feed_state(clean, now=now) != "FRESH":
        return _check("approval_dry_run", "fail",
                      "mock fresh approval rejected by validate_feed")
    ap = clean["approval"]
    if (ap["repo"], ap["pr"], ap["sha"], ap["action"]) != (
            "example/mock", 1, sha, "MERGE-GATE"):
        return _check("approval_dry_run", "fail",
                      "mock approval identity not preserved by validator")
    stale = dict(feed, collected_at=now - orbital.FEED_MAX_AGE - 60)
    clean_stale = orbital.validate_feed(stale, now=now)
    if clean_stale is None or orbital.feed_state(clean_stale, now=now) != "STALE":
        return _check("approval_dry_run", "fail",
                      "mock stale approval not labelled STALE")
    bad = json.loads(json.dumps(feed))
    bad["approval"]["sha"] = "abc123"
    if orbital.validate_feed(bad, now=now) is not None:
        return _check("approval_dry_run", "fail",
                      "mock short-SHA approval accepted by validator")
    return _check("approval_dry_run", "pass",
                  "mock approval fresh+bound, stale labelled STALE, "
                  "short SHA rejected; in-memory only, nothing persisted")


def run_preflight(env, present_keys, base=BASE, env_files=None, now=None):
    """env: effective non-secret config (process env over env file,
    as orbital._env resolves it). present_keys: config key names
    present with a non-empty value (bootstrap: name present at all).
    Returns {"ok", "executor", "mode", "checks"}; ok = no fail
    (warn allowed). No check detail ever contains a config value
    other than node ids / file names / key names.
    """
    now = int(now or time.time())
    checks = []

    if sys.version_info >= (3, 9):
        checks.append(_check("python", "pass",
                             "python %d.%d" % sys.version_info[:2]))
    else:
        checks.append(_check("python", "fail",
                             "python %d.%d < 3.9" % sys.version_info[:2]))

    executor_raw = env.get("ORBITAL_EXECUTOR", "")
    if executor_raw == "1":
        checks.append(_check(
            "executor_off", "fail",
            "ORBITAL_EXECUTOR=1: preflight is an OFF-only rehearsal; "
            "activation is a separate operator gate"))
    elif executor_raw:
        checks.append(_check(
            "executor_off", "warn",
            "ORBITAL_EXECUTOR set to a non-'1' value; server treats "
            "anything but exactly '1' as OFF"))
    else:
        checks.append(_check("executor_off", "pass",
                             "ORBITAL_EXECUTOR unset; executor OFF"))

    missing = [k for k in REQUIRED_KEYS if k not in present_keys]
    if missing:
        checks.append(_check("required_keys", "fail",
                             "missing config keys (names only): "
                             + ", ".join(missing)))
    else:
        checks.append(_check("required_keys", "pass",
                             "operator + hook token keys present "
                             "(values not read)"))
    if BOOTSTRAP_KEY in present_keys:
        checks.append(_check(
            "bootstrap_key", "warn",
            "bootstrap key present (value not read); remove it after "
            "the operator installs the admin"))
    else:
        checks.append(_check(
            "bootstrap_key", "pass",
            "no bootstrap key; /install disabled or already removed"))

    if env_files is None:
        env_files = [os.path.join(base, "orbital.env"), "/etc/orbital.env"]
    existing = [p for p in env_files if os.path.exists(p)]
    if not existing:
        checks.append(_check(
            "env_file_mode", "warn",
            "no orbital.env found; keys must come from the service "
            "environment"))
    else:
        loose = [os.path.basename(p) for p in existing
                 if stat.S_IMODE(os.stat(p).st_mode) & 0o077]
        if loose:
            checks.append(_check(
                "env_file_mode", "fail",
                "env file readable beyond owner (want mode 600): "
                + ", ".join(loose)))
        else:
            checks.append(_check("env_file_mode", "pass",
                                 "env file mode owner-only (600)"))

    absent = [n for n in RUNTIME_FILES
              if not os.path.isfile(os.path.join(base, n))]
    if absent:
        checks.append(_check("runtime_files", "fail",
                             "missing runtime files: " + ", ".join(absent)))
    else:
        checks.append(_check("runtime_files", "pass",
                             "orbital.py + hub.py + pi_adapter.py present"))

    # None = unset (server default); ""/malformed would crash the
    # server's int(ORBITAL_PORT) at import, so both fail here.
    port_raw = env.get("ORBITAL_PORT")
    if port_raw is None:
        checks.append(_check("port_config", "pass",
                             "ORBITAL_PORT unset; server default applies "
                             "(no bind attempted)"))
    else:
        try:
            port = int(port_raw)
            valid = 1 <= port <= 65535
        except ValueError:
            valid = False
        checks.append(_check(
            "port_config", "pass" if valid else "fail",
            "ORBITAL_PORT is a valid port number (no bind attempted)"
            if valid else "ORBITAL_PORT is not a valid port number"))

    orbital = _get_orbital()
    if orbital is None:
        checks.append(_check(
            "node_registry_mock", "fail",
            "orbital validators unavailable (import %s)"
            % _orbital_cache.get("error", "error")))
        checks.append(_approval_dry_run(now))
        return {"ok": False,
                "executor": "ON" if executor_raw == "1" else "OFF",
                "mode": "preflight-mock", "checks": checks}
    nodes, err = orbital.parse_nodes(env.get("ORBITAL_NODES", ""))
    if err:
        checks.append(_check("node_registry_mock", "fail",
                             "node registry rejected: " + err))
    else:
        statuses = [orbital._probe_node(n, connect=_mock_refuse,
                                        http_get=_mock_refuse)[0]
                    for n in nodes]
        if any(s not in ("unknown", "unreachable") for s in statuses):
            checks.append(_check(
                "node_registry_mock", "fail",
                "mock probe claimed a node reachable without network"))
        else:
            checks.append(_check(
                "node_registry_mock", "pass",
                "%d node(s) parsed (%s); mock probes only, statuses %s; "
                "registration is not activation"
                % (len(nodes), ", ".join(n["node_id"] for n in nodes),
                   "/".join(sorted(set(statuses))))))

    checks.append(_approval_dry_run(now))

    return {"ok": all(c["status"] != "fail" for c in checks),
            "executor": "ON" if executor_raw == "1" else "OFF",
            "mode": "preflight-mock", "checks": checks}


def collect_config(base, env_files=None, environ=None):
    """Effective config exactly as orbital._env resolves it.

    Non-empty process env wins; otherwise the first exact ``NAME=``
    line across base/orbital.env then /etc/orbital.env, empty first
    value included (later files/occurrences are not consulted, and
    leading-whitespace/export forms do not exist for the server).
    Required secret keys resolve to presence booleans only; the
    bootstrap key is a name-only hygiene warning. ORBITAL_PORT is
    process-env only, matching the server: None when unset, the raw
    string (possibly empty/malformed) when set.
    """
    if env_files is None:
        env_files = [os.path.join(base, "orbital.env"), "/etc/orbital.env"]
    if environ is None:
        environ = os.environ
    present = {k for k in REQUIRED_KEYS
               if _resolve_present(k, environ, env_files)}
    if _bootstrap_key_seen(environ, env_files):
        present.add(BOOTSTRAP_KEY)
    env = {
        "ORBITAL_EXECUTOR": _resolve_nonsecret(
            "ORBITAL_EXECUTOR", environ, env_files),
        "ORBITAL_NODES": _resolve_nonsecret(
            "ORBITAL_NODES", environ, env_files),
        "ORBITAL_PORT": environ.get("ORBITAL_PORT"),
    }
    return env, present, env_files

def main(argv=None):
    p = argparse.ArgumentParser(
        description="ORBITAL executor-OFF preflight (mock, read-only, "
                    "no network, no secret values)")
    p.add_argument("--base", default=BASE,
                   help="install dir holding orbital.py/orbital.env")
    p.add_argument("--json", action="store_true", help="JSON report")
    a = p.parse_args(argv)
    env, present, env_files = collect_config(a.base)
    report = run_preflight(env, present, base=a.base, env_files=env_files)
    if a.json:
        print(json.dumps(report, indent=2))
    else:
        for c in report["checks"]:
            print("%-4s %-20s %s" % (c["status"].upper(), c["name"],
                                     c["detail"]))
        print("preflight %s (executor %s, mock only; not activation "
              "or deploy proof)"
              % ("OK" if report["ok"] else "FAILED", report["executor"]))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
