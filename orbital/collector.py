#!/usr/bin/env python3
"""ORBITAL feed collector (VM, scheduler fallback 15m).
Kumpulkan PR terbuka nyata via gh, POST ke Oracle /hook (Bearer dari hook.env 600).
Tidak realtime, tidak invent data: skor Dot/Gemini hanya dari scores.json lokal bila ada."""
import json, os, subprocess, sys, time
BASE = os.path.dirname(os.path.abspath(__file__))
# Config via env only (no environment-specific defaults in repo):
# ORBITAL_REPOS='[["Name","owner/repo"],...]'  ORBITAL_SSH_TARGET=user@host
# ORBITAL_SSH_KEY / ORBITAL_SSH_KNOWN_HOSTS / ORBITAL_SSH_PROXY (optional)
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
        prs = json.loads(r.stdout or "[]")
    except Exception:
        return None
    return prs if isinstance(prs, list) else None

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
    checks = pr.get("statusCheckRollup") or []
    if not checks:
        return "offline", "CI observed checks: missing — tidak ada checks (bukan pass)"
    states = [str(c.get("conclusion") or c.get("state") or c.get("status") or "").upper() for c in checks]
    if any(s in ("FAILURE", "ERROR", "CANCELLED", "TIMED_OUT", "ACTION_REQUIRED") for s in states):
        return "failed", "CI observed checks: gagal"
    if any(s in ("PENDING", "QUEUED", "IN_PROGRESS", "EXPECTED", "") for s in states):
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
                    "status": "passed" if score >= 90 else "pending",
                    "note": f"{reviewer} review terikat head {pr['headRefOid'][:7]} · gate ≥90",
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
    if not isinstance(jobs, list) or any(not isinstance(j, dict) for j in jobs):
        return None
    counts, out = {}, []
    native = external = 0
    for j in jobs:
        st = j.get("status")
        counts[st] = counts.get(st, 0) + 1
        if st in ("running", "suspect"):
            if j.get("external_lane"): external += 1
            else: native += 1
    order = {"running": 0, "suspect": 1, "queued": 2, "done": 3, "failed": 4, "cancelled": 5}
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
        if j.get("status") == "running" and o["lease_until"]:
            # lease = last heartbeat + 1800s in queue.py
            o["heartbeat_age_s"] = max(0, now - (o["lease_until"] - 1800))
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
    return {"collected_at": _producer_ts(raw, path, now),
            "counts": {k: counts.get(k, 0) for k in ("queued", "running", "suspect", "done", "failed", "cancelled")},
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
                            "note": f"PR #{pr['number']} {pr['title']} · {ci} · record-only, gate Dot ≥90 + Rizky tetap berlaku"}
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
    r = subprocess.run(cmd, input=json.dumps(feed), capture_output=True, text=True, timeout=90)
    print(f"prs={total} projects={len(projects)} gates={len(gates)} hook={r.stdout.strip()} rc={r.returncode}")
    return 0 if r.returncode == 0 and '"ok":true' in r.stdout else 1

if __name__ == "__main__":
    sys.exit(main())
