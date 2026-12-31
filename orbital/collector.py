#!/usr/bin/env python3
"""ORBITAL feed collector (VM, scheduler fallback 15m).
Kumpulkan PR terbuka nyata via gh, POST ke Oracle /hook (Bearer dari hook.env 600).
Tidak realtime, tidak invent data: skor Dot/Gemini hanya dari scores.json lokal bila ada."""
import fcntl, json, os, re, subprocess, sys, time
from contextlib import contextmanager
BASE = os.path.dirname(os.path.abspath(__file__))
# Config via env only (no environment-specific defaults in repo):
# ORBITAL_REPOS='[["Name","owner/repo"],...]'  ORBITAL_SSH_TARGET=user@host
# ORBITAL_SSH_KEY / ORBITAL_SSH_KNOWN_HOSTS / ORBITAL_SSH_PROXY (optional)
def _receipt_ok(stdout):
    """Hook receipt is JSON; whitespace variants are still success.
    Parse, never substring-match."""
    try:
        d = json.loads((stdout or "").strip())
    except Exception:
        return False
    return isinstance(d, dict) and d.get("ok") is True

def _repos():
    try:
        r = json.loads(os.environ.get("ORBITAL_REPOS", "[]"))
        return [(str(a), str(b)) for a, b in r]
    except Exception:
        return []
REPOS = _repos()

def gh_prs(repo):
    try:
        r = subprocess.run(["gh", "pr", "list", "--repo", repo, "--state", "open", "--limit", "10",
                            "--json", "number,title,headRefName,headRefOid,additions,deletions,url,updatedAt,statusCheckRollup"],
                           capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            return None
        if not isinstance(r.stdout, str) or not r.stdout.strip():
            return None
        prs = json.loads(r.stdout)
    except Exception:
        return None
    if not isinstance(prs, list):
        return None
    required = ("number", "title", "headRefName", "headRefOid", "additions",
                "deletions", "url")
    for pr in prs:
        if not isinstance(pr, dict) or any(key not in pr for key in required):
            return None
        if (type(pr["number"]) is not int or
                any(not isinstance(pr[key], str) for key in
                    ("title", "headRefName", "headRefOid", "url")) or
                len(pr["headRefOid"]) != 40 or
                any(ch not in "0123456789abcdefABCDEF" for ch in pr["headRefOid"]) or
                any(type(pr[key]) is not int or pr[key] < 0 for key in ("additions", "deletions"))):
            return None
    return prs

def _producer_ts(raw, path, now):
    """Snapshot time is the PRODUCER's, never polling time: an old producer
    file must age to STALE, not look FRESH forever. Prefer an explicit
    producer timestamp in the payload; fall back to file mtime."""
    if isinstance(raw, dict):
        for k in ("collected_at", "snapshot_at", "generated_at"):
            v = raw.get(k)
            if type(v) is int and 0 < v <= now + 300:
                return min(v, now)
    try:
        return min(int(os.path.getmtime(path)), now)
    except Exception:
        return now

def _safe(fn):
    """Isolate one optional projection: malformed input returns None
    (previous snapshot ages honestly) instead of stopping the collector."""
    try:
        return fn()
    except Exception:
        return None

def _int(v, default=0):
    return v if type(v) is int else default

def ci_status(pr):
    """Missing/neutral/skipped checks are never a pass; pass needs >=1 SUCCESS."""
    checks = pr.get("statusCheckRollup")
    if checks is None or checks == []:
        return "offline", "CI observed checks: missing — tidak ada checks (bukan pass)"
    if not isinstance(checks, list) or any(not isinstance(c, dict) for c in checks):
        return "pending", "CI observed checks: malformed rollup — bukan pass"
    states = []
    conclusions = {"SUCCESS", "FAILURE", "CANCELLED", "TIMED_OUT", "ACTION_REQUIRED", "SKIPPED", "NEUTRAL", "STALE", "STARTUP_FAILURE"}
    statuses = {"COMPLETED", "IN_PROGRESS", "QUEUED", "WAITING", "PENDING", "REQUESTED"}
    active_statuses = {"IN_PROGRESS", "QUEUED", "WAITING", "PENDING", "REQUESTED"}
    context_states = {"SUCCESS", "FAILURE", "PENDING", "ERROR", "EXPECTED"}
    for check in checks:
        present = {}
        for field in ("conclusion", "state", "status"):
            if field in check:
                value = check[field]
                if not isinstance(value, str):
                    return "pending", "CI observed checks: malformed check row — bukan pass"
                if not value.isascii():
                    return "pending", "CI observed checks: malformed non-ASCII check value — bukan pass"
                value = value.strip(" \t\n\r\v\f")
                if value and re.fullmatch(r"[A-Za-z_]+", value, flags=re.ASCII) is None:
                    return "pending", "CI observed checks: malformed check value — bukan pass"
                present[field] = value.upper()
        c, state, status = (present.get(k) for k in ("conclusion", "state", "status"))
        if ((c is not None and c != "" and c not in conclusions) or
                (state is not None and (state == "" or state not in context_states)) or
                (status is not None and (status == "" or status not in statuses))):
            return "pending", "CI observed checks: unknown check value — bukan pass"
        # Empty conclusions are emitted for active CheckRuns, but never for completed runs.
        if c == "" and (status not in active_statuses or state not in (None, "PENDING")):
            return "pending", "CI observed checks: malformed empty conclusion — bukan pass"
        # Validate the entire row, rather than trusting its first populated field.
        if c not in (None, "") and status is not None and status != "COMPLETED":
            return "pending", "CI observed checks: contradictory check row — bukan pass"
        if c not in (None, "") and state is not None:
            agrees = ((c == "SUCCESS" and state == "SUCCESS") or
                      (c in ("FAILURE", "TIMED_OUT", "ACTION_REQUIRED", "STALE", "STARTUP_FAILURE") and state in ("FAILURE", "ERROR")) or
                      (c == "CANCELLED" and state in ("FAILURE", "ERROR")))
            if not agrees:
                return "pending", "CI observed checks: contradictory check row — bukan pass"
        if state is not None and status is not None:
            if (status == "COMPLETED" and state == "PENDING") or (status != "COMPLETED" and state != "PENDING"):
                return "pending", "CI observed checks: contradictory check row — bukan pass"
        if c == "":
            states.append(status)
        elif c is not None:
            states.append(c)
        elif state is not None:
            states.append(state)
        elif status is not None:
            states.append(status)
        else:
            states.append("MALFORMED_EMPTY")
    if "MALFORMED_EMPTY" in states:
        return "pending", "CI observed checks: malformed empty check row — bukan pass"
    if any(s in ("FAILURE", "ERROR", "CANCELLED", "TIMED_OUT", "ACTION_REQUIRED", "STALE", "STARTUP_FAILURE") for s in states):
        return "failed", "CI observed checks: gagal"
    if any(s in ("PENDING", "QUEUED", "IN_PROGRESS", "EXPECTED", "WAITING", "REQUESTED", "") for s in states):
        return "running", "CI observed checks: berjalan"
    if "SUCCESS" in states and all(s in ("SUCCESS", "NEUTRAL", "SKIPPED") for s in states):
        extra = " (+neutral/skipped)" if any(s in ("NEUTRAL", "SKIPPED") for s in states) else ""
        return "passed", "CI observed checks: SUCCESS exact-head (required checks belum terverifikasi)" + extra
    return "pending", "CI observed checks: neutral/skipped saja — bukan pass"

def reviewer_gates(name, repo, pr, sc):
    """Structured SHA-bound reviewer results from scores.json.
    scores.json key: "owner/repo#PR@full-sha", value {"Dot": 82} or
    {"Dot": {"score": 82}}. Anything else is ignored, never parsed
    from free text."""
    out = []
    if not isinstance(sc, dict):
        return out
    for reviewer, v in sc.items():
        score = v.get("score") if isinstance(v, dict) else v
        if not (isinstance(reviewer, str) and reviewer and len(reviewer) <= 40):
            continue
        if not (isinstance(score, int) and not isinstance(score, bool) and 0 <= score <= 100):
            continue
        out.append({"name": f"{name} #{pr['number']} {reviewer}",
                    "status": "passed" if score >= 95 else "pending",
                    "note": f"{reviewer} review terikat head {pr['headRefOid'][:7]} · gate ≥95",
                    "repo": repo, "pr": pr["number"], "sha": pr["headRefOid"],
                    "reviewer": reviewer, "score": score})
    return out

def queue_snapshot(now=None):
    """Real agent-queue projection from VM state.json (whitelist fields,
    never claim_token/brief). None when state unreadable -> hook keeps
    previous snapshot, which ages to STALE/OFFLINE honestly."""
    now = int(now or time.time())
    path = os.path.expanduser(os.environ.get(
        "ORBITAL_QUEUE_STATE", "~/workspace/agent-queue/state.json"))
    try:
        raw = json.load(open(path))
        jobs = raw["jobs"]
    except Exception:
        return None
    # Producer timestamp drives freshness (old state ages to STALE);
    # heartbeat age is sampled AT that timestamp and the projection
    # adds elapsed since collected_at, so age = now-last_heartbeat
    # exactly, never double-counted and never FRESH-forever.
    producer_ts = _producer_ts(raw, path, now)
    if not isinstance(jobs, list) or any(not isinstance(j, dict) for j in jobs):
        return None
    counts, out = {}, []
    native = external = 0
    for j in jobs:
        st = j.get("status")
        counts[st] = counts.get(st, 0) + 1
        if st == "external" or (st in ("running", "suspect")
                                 and j.get("external_lane")):
            external += 1
        elif st in ("running", "suspect"):
            native += 1
    order = {"running": 0, "external": 0, "suspect": 1, "queued": 2, "done": 3, "failed": 4, "cancelled": 5}
    for j in sorted(jobs, key=lambda x: (order.get(x.get("status"), 9),
                                         x.get("priority") if type(x.get("priority")) is int else 9,
                                         -_int(x.get("created"))))[:50]:
        o = {"id": str(j.get("id", ""))[:64], "dedupe": str(j.get("dedupe", ""))[:160],
             "owner_thread": str(j.get("owner_thread", ""))[:120],
             "priority": j.get("priority") if j.get("priority") in (0, 1, 2, 3) else 3,
             "category": j.get("category") if j.get("category") in ("worker", "watcher", "reserve") else "worker",
             "title": str(j.get("title", ""))[:200], "status": j.get("status"),
             "created": _int(j.get("created")), "attempts": _int(j.get("attempts")),
             "dispatcher": j.get("owner_dispatcher") if isinstance(j.get("owner_dispatcher"), str) else None,
             "lease_until": _int(j.get("lease_until"))}
        if j.get("status") in ("running", "external") and o["lease_until"]:
            # lease = last heartbeat + 1800s in queue.py
            o["heartbeat_age_s"] = max(0, producer_ts - (o["lease_until"] - 1800))
        if j.get("result"):
            o["result"] = str(j["result"])[:500]
        out.append(o)
    try:
        load1 = round(os.getloadavg()[0], 2)
        mem = {}
        for l in open("/proc/meminfo"):
            k, v = l.split(":"); mem[k] = int(v.split()[0])
        avail = round(mem.get("MemAvailable", 0) / 1048576, 2)
        st = os.statvfs("/tmp"); tmp = round(100 * (1 - st.f_bavail / st.f_blocks), 1) if st.f_blocks else 0
    except Exception:
        load1, avail, tmp = 0, 0, 0
    level = 2 if (load1 > 20 or avail < 1 or tmp > 95) else 1 if (load1 > 12 or avail < 1.5 or tmp > 85) else 0
    return {"collected_at": producer_ts,
            "counts": {k: counts.get(k, 0) for k in ("queued", "running", "external", "suspect", "done", "failed", "cancelled")},
            "capacity": {"native_used": native, "external_used": external, "slots_used": native,
                         "max_running": 6, "external_cap": 4, "worker_cap": 4,
                         "watcher_cap": 1, "reserve_cap": 1},
            "pressure": {"level": level, "load1": load1, "mem_avail_gib": avail, "tmp_pct": tmp},
            "jobs": out}


def mailbox_snapshot(now=None):
    """Mailbox metadata projection from ORBITAL_MAILBOX_SNAPSHOT JSON file
    (list of messages or {messages:[...]}); whitelist, body never sent.
    None when unreadable -> previous snapshot ages honestly."""
    now = int(now or time.time())
    path = os.path.expanduser(os.environ.get("ORBITAL_MAILBOX_SNAPSHOT", ""))
    if not path:
        return None
    try:
        raw = json.load(open(path))
        msgs = raw["messages"] if isinstance(raw, dict) else raw
    except Exception:
        return None
    if not isinstance(msgs, list):
        return None
    out = []
    for m in msgs[-200:]:
        if not isinstance(m, dict):
            continue
        ts = m.get("ts") if type(m.get("ts")) is int else m.get("created")
        if type(ts) is not int or not isinstance(m.get("sender"), str) \
           or not isinstance(m.get("recipient"), str):
            continue  # malformed entry skipped, never stops the collector
        out.append({"id": str(m.get("id", ""))[:64],
                    "sender": m.get("sender"), "recipient": m.get("recipient"),
                    "subject": str(m.get("subject", ""))[:200],
                    "ts": ts,
                    "thread_id": str(m.get("thread_id") or m.get("id", ""))[:64],
                    "done": bool(m.get("done"))})
    # Producer timestamp, not polling time: stale mailbox ages to STALE.
    return {"collected_at": _producer_ts(raw, path, now), "messages": out}

_ACP_LOCK_WAIT = 5.0  # seconds to wait for a same-session read lock

@contextmanager
def _acp_read_lock(name):
    """Serialize status reads of one session across collector processes.

    Neither read-start nor completion stamps order samples taken inside
    overlapping calls. Holding an flock for the whole call makes sample
    order and completion-stamp order agree; contention past the wait
    budget omits ACP instead of guessing an order.
    """
    path = os.path.join(BASE, f".acp-read-{name}.lock")
    try:
        handle = open(path, "a+")
    except OSError:
        yield False
        return
    deadline = time.monotonic() + _ACP_LOCK_WAIT
    try:
        while True:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    yield False
                    return
                time.sleep(0.05)
        yield True
    finally:
        handle.close()

def acp_snapshot():
    """Opt-in local VM status only; never invoke a mutation or send raw status."""
    manager = os.environ.get("ORBITAL_ACP_SESSION", "")
    names = os.environ.get("ORBITAL_ACP_MONITOR_SESSIONS", "").split()
    if not manager or not 1 <= len(names) <= 10 or len(set(names)) != len(names):
        return None
    if any(not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", n) or n in (".", "..") for n in names):
        return None
    from orbital import NODE_ID_RE, validate_acp
    node_id = os.environ.get("ORBITAL_ACP_MONITOR_NODE_ID")
    if node_id and not NODE_ID_RE.fullmatch(node_id):
        return None
    rows = []
    observed = []
    for name in names:
        with _acp_read_lock(name) as locked:
            if not locked:
                return None
            result = subprocess.run([sys.executable, os.path.abspath(os.path.expanduser(manager)),
                                     "status", "--", name],
                                    capture_output=True, text=True, timeout=3, check=True)
            # Stamp completion while still holding the read lock: the
            # next collector cannot sample this session until we
            # release, so stamp order matches sample order.
            observed.append(int(time.time()))
        status = json.loads(result.stdout)
        if not isinstance(status, dict) or status.get("name") != name:
            return None
        rows.append({"id": name, "label": name, "adapter": status.get("agent"),
                     "observed_at": observed[-1], "vm_status": status,
                     "node_id": node_id or None})
    return validate_acp({"schema_version": 1, "collected_at": min(observed), "sessions": rows})

def pr_work_node(head_key):
    """Opt-in exact-head metadata. GitHub and the collector host imply no binding."""
    from orbital import NODE_ID_RE
    try:
        mapping = json.loads(os.environ.get("ORBITAL_PR_WORK_NODES", "{}"))
    except (ValueError, RecursionError):
        return None
    node_id = mapping.get(head_key) if isinstance(mapping, dict) else None
    return node_id if isinstance(node_id, str) and NODE_ID_RE.fullmatch(node_id) else None


def main():
    scores = {}
    try:
        scores = json.load(open(os.path.join(BASE, "scores.json")))
    except Exception:
        pass
    projects, gates, transcript, approval, total = [], [], [], None, 0
    for name, repo in REPOS:
        prs = gh_prs(repo)
        if prs is None:
            projects.append({"name": name, "thread": repo, "status": "stale",
                             "note": "gh gagal dibaca saat collect"})
            continue
        total += len(prs)
        if not prs:
            projects.append({"name": name, "thread": repo, "status": "passed",
                             "note": "0 PR terbuka"})
        for pr in prs:
            st, ci = ci_status(pr)
            key = f"{repo}#{pr['number']}@{pr['headRefOid']}"  # skor terikat full SHA
            sc = scores.get(key, {})
            note = f"PR #{pr['number']} {pr['title']} · {ci}"
            projects.append({"name": name, "thread": pr["headRefName"], "status": st,
                             "note": note, "repo": repo, "pr": pr["number"],
                             "sha": pr["headRefOid"], "url": pr["url"]})
            gates.append({"name": f"{name} #{pr['number']} CI", "status": st,
                          "note": f"{ci} · head {pr['headRefOid'][:7]}", "repo": repo,
                          "pr": pr["number"], "sha": pr["headRefOid"]})
            gates.extend(reviewer_gates(name, repo, pr, sc))
            transcript.append(f"[{name}] PR #{pr['number']} {pr['title']} — {pr['headRefName']} @ {pr['headRefOid'][:7]} (+{pr['additions']}/-{pr['deletions']}) {ci} {pr['url']}")
            if approval is None:
                approval = {"repo": repo, "pr": pr["number"], "branch": pr["headRefName"], "sha": pr["headRefOid"],
                            "additions": pr["additions"], "deletions": pr["deletions"], "action": "MERGE-GATE",
                            "note": f"PR #{pr['number']} {pr['title']} · {ci} · record-only, gate Dot ≥95 + Rizky tetap berlaku"}
                node_id = pr_work_node(key)
                if node_id is not None:
                    approval["node_id"] = node_id
    if approval is None:
        approval = None  # tidak ada PR = tidak ada approval menunggu
        transcript.append("Tidak ada PR terbuka di repo terpantau saat collect terakhir.")
    feed = {"projects": projects, "gates": gates, "approval": approval,
            "transcript": transcript[:30], "pr_total": total, "collected_at": int(time.time())}
    q = _safe(queue_snapshot)
    if q is not None:
        feed["queue"] = q
    mb = _safe(mailbox_snapshot)
    if mb is not None:
        feed["mailbox"] = mb
    acp = _safe(acp_snapshot)
    payload = json.dumps(feed)
    if acp is not None:
        from orbital import MAX_POST_BYTES
        # ACP is optional; don't let it turn a deliverable feed into a 413.
        with_acp = json.dumps(dict(feed, acp=acp))
        if len(with_acp.encode("utf-8")) <= MAX_POST_BYTES:
            payload = with_acp
        else:
            print("ACP snapshot omitted: hook body limit", file=sys.stderr)
    token = ""
    for line in open(os.path.join(BASE, "hook.env")):
        if line.startswith("ORBITAL_HOOK_TOKEN="):
            token = line.strip().split("=", 1)[1]
    if not token:
        print("hook token missing", file=sys.stderr); return 1
    target = os.environ.get("ORBITAL_SSH_TARGET", "")
    if not target:
        print("ORBITAL_SSH_TARGET missing", file=sys.stderr); return 1
    # POST via SSH to localhost hook; token read on server from its own env.
    remote_dir = os.environ.get("ORBITAL_REMOTE_DIR", "~/orbital")
    ssh_cmd = ("TOKEN=$(grep ^ORBITAL_HOOK_TOKEN= " + remote_dir + "/orbital.env | cut -d= -f2-); "
               "curl -sS --max-time 20 -X POST http://127.0.0.1:3020/hook "
               "-H \"Authorization: Bearer $TOKEN\" -H 'Content-Type: application/json' --data-binary @-")
    cmd = ["ssh", "-o", "ConnectTimeout=15", "-o", "BatchMode=yes"]
    if os.environ.get("ORBITAL_SSH_KEY"):
        cmd += ["-i", os.path.expanduser(os.environ["ORBITAL_SSH_KEY"])]
    if os.environ.get("ORBITAL_SSH_KNOWN_HOSTS"):
        cmd += ["-o", "UserKnownHostsFile=" + os.path.expanduser(os.environ["ORBITAL_SSH_KNOWN_HOSTS"])]
    if os.environ.get("ORBITAL_SSH_PROXY"):
        cmd += ["-o", "ProxyCommand=" + os.environ["ORBITAL_SSH_PROXY"]]
    cmd += [target, ssh_cmd]
    r = subprocess.run(cmd, input=payload, capture_output=True, text=True, timeout=90)
    print(f"prs={total} projects={len(projects)} gates={len(gates)} hook={r.stdout.strip()} rc={r.returncode}")
    return 0 if r.returncode == 0 and _receipt_ok(r.stdout) else 1

if __name__ == "__main__":
    sys.exit(main())
