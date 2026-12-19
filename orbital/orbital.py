#!/usr/bin/env python3
"""ORBITAL Console — monitor cockpit + executor hub (OFF unless ORBITAL_EXECUTOR=1). Stdlib only.
Auth: /api/status, /api/feed, /api/queue, /api/mailbox, /api/decision require operator token
(X-Orbital-Operator header, env ORBITAL_OPERATOR_TOKEN). /hook requires
separate Bearer ORBITAL_HOOK_TOKEN. Decisions record-only, bound to the
server-held fresh approval (full SHA+diff), deduped, atomically persisted."""
import collections, hashlib, hmac, json, os, re, threading, time, subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
PORT = int(os.environ.get("ORBITAL_PORT", "3020"))
START = time.time()
EVENTS = collections.deque(maxlen=50)
BASE = os.path.dirname(os.path.abspath(__file__))
FEED = os.path.join(BASE, "feed.json")
QUEUE = os.path.join(BASE, "queue.json")
MAILBOX = os.path.join(BASE, "mailbox.json")
DECISIONS = os.path.join(BASE, "decisions.json")
LOCK = threading.Lock()
MAX_CONN = 16
CONN_SEM = threading.BoundedSemaphore(MAX_CONN)  # active connections, acquired pre-thread
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
STATUSES = {"running", "passed", "pending", "failed", "stale", "offline"}
ACTIONS = {"PUSH", "MERGE-GATE", "MERGE", "DEPLOY"}
FEED_MAX_AGE = 1800  # 30m freshness for decisions/fresh label

def _env(name):
    if os.environ.get(name):
        return os.environ[name]
    for pth in (os.path.join(BASE, "orbital.env"), "/etc/orbital.env"):
        try:
            for line in open(pth):
                if line.startswith(name + "="):
                    return line.strip().split("=", 1)[1]
        except Exception:
            pass
    return ""
HOOK_TOKEN = _env("ORBITAL_HOOK_TOKEN")
OPERATOR_TOKEN = _env("ORBITAL_OPERATOR_TOKEN")
OPERATOR_ID = _env("ORBITAL_OPERATOR_ID") or "operator"
EXECUTOR_ON = _env("ORBITAL_EXECUTOR") == "1"
EXECUTOR_STATE = "ON" if EXECUTOR_ON else "OFF"
_hub = None
_hub_lock = threading.Lock()

def pi_adapter(action, node, sid, text, epoch, op_id=None, base=None):
    """Pi node via ACP session manager (proven ACP-over-SSH route).
    Command template from env, argv list, no shell. The hub's op_id is
    passed through (ORBITAL_OP_ID) so hub and adapter share ONE
    operation identity / drain row. Terminal state comes from the
    adapter-owned disposition sentinel, never from child exit codes:
    a manager exiting 2/9 after submission is outcome-unknown."""
    from hub import AdapterUnknown, AdapterRejected, parse_disposition
    tmpl = _env("ORBITAL_PI_ADAPTER_CMD")
    if not tmpl:
        # Known no-effect: nothing was submitted anywhere.
        raise AdapterRejected("adapter not configured")
    try:
        argv = json.loads(tmpl) + [action, sid, text or "", str(epoch)]
    except Exception:
        raise AdapterRejected("adapter command template invalid")
    env = dict(os.environ, ORBITAL_NODE=node,
               ORBITAL_HUB_DB=os.path.join(base or BASE, "hub.db"))
    if op_id:
        env["ORBITAL_OP_ID"] = op_id
    else:
        # Never leak a stale inherited identity into the adapter.
        env.pop("ORBITAL_OP_ID", None)
    try:
        r = subprocess.run(argv, capture_output=True, text=True,
                           timeout=340, env=env)
    except subprocess.TimeoutExpired:
        raise AdapterUnknown("adapter timeout")
    disp = parse_disposition(r.stderr, r.returncode)
    if disp == "rejected":
        # Explicit adapter pre-submission rejection: known no-effect,
        # marker releases. Child exit codes alone never reach here.
        raise AdapterRejected("adapter rejected before effect")
    if disp != "completed":
        # Outcome-unknown (incl. missing sentinel from an old adapter):
        # remote effect unconfirmed, retain for reconciliation.
        raise AdapterUnknown("adapter outcome unknown exit %d"
                             % r.returncode)
    return {"stdout": r.stdout.strip()[-2000:]}

def hub():
    # ThreadingHTTPServer: concurrent first requests must not build two
    # Hub instances (two SQLite connections / split lease state).
    global _hub
    if _hub is not None:
        return _hub
    with _hub_lock:
        if _hub is None:
            from hub import Hub
            _hub = Hub(os.path.join(BASE, "hub.db"), pi_adapter)
        return _hub

def _authed(given, expected):
    return bool(expected) and bool(given) and hmac.compare_digest(str(given), expected)

def sh(argv):
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=5)
        return r.stdout.strip()[:4096]
    except Exception:
        return ""

def status():
    mem = {}
    try:
        for l in open("/proc/meminfo"):
            k, v = l.split(":"); mem[k] = int(v.split()[0]) // 1024
    except Exception:
        pass
    disk = ""
    try:
        st = os.statvfs("/"); disk = f"{st.f_bavail * st.f_frsize // (1024**3)}G"
    except Exception:
        pass
    out = {"service": "orbital", "mode": "monitor-only", "executor": EXECUTOR_STATE,
           "ts": int(time.time()), "uptime_s": int(time.time() - START),
           "load": [round(x, 2) for x in os.getloadavg()],
           "mem_available_mb": mem.get("MemAvailable"), "mem_total_mb": mem.get("MemTotal"),
           "cpu_count": os.cpu_count() or 1, "swap_free_mb": mem.get("SwapFree"),
           "disk_free": disk, "events": list(EVENTS)[-10:],
           "update": "scheduler fallback + POST /hook"}
    svc = os.environ.get("ORBITAL_WATCH_SERVICE", "")
    if svc:
        out["watch_service"] = svc
        out["watch_state"] = sh(["systemctl", "is-active", svc])[:64]
    url = os.environ.get("ORBITAL_WATCH_URL", "")
    if url.startswith("http://127.0.0.1:"):
        out["watch_http"] = sh(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                                 "--max-time", "3", url])[:8]
    if os.environ.get("ORBITAL_CONTAINERS") == "1":
        out["containers"] = sh(["podman", "ps", "--format", "{{.Names}} {{.Status}}"]).splitlines()[:20]
    else:
        out["containers"] = []
    return out

def _s(v, n=200):
    return isinstance(v, str) and len(v) <= n

def _item(d):
    if not isinstance(d, dict) or not _s(d.get("name"), 80) or d.get("status") not in STATUSES:
        return None
    o = {"name": d["name"], "status": d["status"]}
    for k, n in (("thread", 120), ("note", 500)):
        if k in d:
            if not _s(d[k], n): return None
            o[k] = d[k]
    if "repo" in d:
        if not (isinstance(d["repo"], str) and REPO_RE.match(d["repo"])): return None
        o["repo"] = d["repo"]
    if "pr" in d:
        if type(d["pr"]) is not int or not (0 < d["pr"] < 10**7): return None
        o["pr"] = d["pr"]
    if "sha" in d:
        if not (isinstance(d["sha"], str) and SHA_RE.match(d["sha"])): return None
        o["sha"] = d["sha"]
    if "score" in d or "reviewer" in d:
        # Structured SHA-bound reviewer result only; free-text notes never
        # carry a score meter.
        if not (isinstance(d.get("score"), int) and not isinstance(d.get("score"), bool)
                and 0 <= d["score"] <= 100): return None
        if not _s(d.get("reviewer"), 40) or not d["reviewer"]: return None
        if not (isinstance(d.get("sha"), str) and SHA_RE.match(d["sha"])): return None
        o["score"] = d["score"]; o["reviewer"] = d["reviewer"]
    if "url" in d:
        u = d["url"]
        if not (isinstance(u, str) and re.match(r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/pull/\d+$", u)):
            return None
        o["url"] = u
    return o

def validate_feed(d, now=None):
    """Return cleaned feed or None. Strict schema; collected_at required."""
    now = int(now or time.time())
    if not isinstance(d, dict): return None
    ca = d.get("collected_at")
    if not isinstance(ca, int) or ca > now + 300 or ca < now - 7 * 86400: return None
    projects, gates = d.get("projects"), d.get("gates")
    if not isinstance(projects, list) or len(projects) > 50: return None
    if not isinstance(gates, list) or len(gates) > 50: return None
    cp = [_item(x) for x in projects]; cg = [_item(x) for x in gates]
    if any(x is None for x in cp + cg): return None
    tr = d.get("transcript", [])
    if not isinstance(tr, list) or len(tr) > 30 or any(not _s(x, 1000) for x in tr): return None
    ap = d.get("approval")
    if ap is not None:
        if not isinstance(ap, dict): return None
        if not (isinstance(ap.get("repo"), str) and REPO_RE.match(ap["repo"])): return None
        if not _s(ap.get("branch"), 120) or not ap["branch"]: return None
        if not (isinstance(ap.get("sha"), str) and SHA_RE.match(ap["sha"])): return None
        if ap.get("action") not in ACTIONS: return None
        if not (isinstance(ap.get("additions"), int) and isinstance(ap.get("deletions"), int)
                and 0 <= ap["additions"] < 10**7 and 0 <= ap["deletions"] < 10**7): return None
        if "note" in ap and not _s(ap["note"], 500): return None
        # PR identity is mandatory: a feed without a verified positive PR
        # number carries no decidable approval (decisions disabled).
        if not (type(ap.get("pr")) is int and 0 < ap["pr"] < 10**7): return None
        ap = {"repo": ap["repo"], "pr": ap["pr"], "branch": ap["branch"], "sha": ap["sha"],
              "additions": ap["additions"], "deletions": ap["deletions"],
              "diff": f"+{ap['additions']} / -{ap['deletions']}",
              "action": ap["action"], "note": ap.get("note", "")}
    total = d.get("pr_total", 0)
    if not isinstance(total, int) or not (0 <= total < 10000): return None
    return {"source": "REAL-FEED", "collected_at": ca, "ts": ca,
            "projects": cp, "gates": cg, "approval": ap,
            "transcript": tr, "pr_total": total}

def feed_state(d, now=None):
    now = int(now or time.time())
    if not d or d.get("source") in ("MISSING", "INVALID"): return "OFFLINE"
    age = now - int(d.get("collected_at", 0))
    return "FRESH" if age <= FEED_MAX_AGE else "STALE"

def atomic_write(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f); f.flush(); os.fsync(f.fileno())
    os.replace(tmp, path)

def feed():
    try:
        raw = json.load(open(FEED))
    except FileNotFoundError:
        return {"source": "MISSING", "collected_at": None, "ts": None, "projects": [], "gates": [], "approval": None, "transcript": [], "pr_total": 0, "state": "OFFLINE"}
    except Exception:
        return {"source": "INVALID", "collected_at": None, "ts": None, "projects": [], "gates": [], "approval": None, "transcript": [], "pr_total": 0, "state": "OFFLINE"}
    d = validate_feed(raw)
    if d is None:
        return {"source": "INVALID", "collected_at": None, "ts": None, "projects": [], "gates": [], "approval": None, "transcript": [], "pr_total": 0, "state": "OFFLINE"}
    d["state"] = feed_state(d)
    return d

QSTATUSES = {"queued", "running", "suspect", "done", "failed", "cancelled"}
QCATEGORIES = {"worker", "watcher", "reserve"}
def _qi(v, lo=0, hi=10**12):
    return type(v) is int and lo <= v <= hi
def _qjob(d):
    if not isinstance(d, dict): return None
    if not _s(d.get("id"), 64) or not d["id"]: return None
    if not _s(d.get("title"), 200): return None
    if d.get("status") not in QSTATUSES: return None
    if not _qi(d.get("priority"), 0, 3): return None
    if d.get("category") not in QCATEGORIES: return None
    o = {"id": d["id"], "title": d["title"], "status": d["status"],
         "priority": d["priority"], "category": d["category"]}
    for k, n in (("dedupe", 160), ("owner_thread", 120), ("dispatcher", 80)):
        v = d.get(k)
        if v is not None:
            if not _s(v, n): return None
            o[k] = v
    for k in ("created", "attempts", "lease_until", "heartbeat_age_s"):
        v = d.get(k)
        if v is not None:
            if not _qi(v): return None
            o[k] = v
    if d.get("result") is not None:
        if not _s(d["result"], 500): return None
        o["result"] = d["result"]
    return o  # whitelist only: claim_token/brief never projected
def validate_queue(d, now=None):
    """Strict queue snapshot from collector hook; cleaned or None."""
    now = int(now or time.time())
    if not isinstance(d, dict): return None
    ca = d.get("collected_at")
    if not _qi(ca) or ca > now + 300 or ca < now - 7 * 86400: return None
    jobs = d.get("jobs")
    if not isinstance(jobs, list) or len(jobs) > 200: return None
    cj = [_qjob(x) for x in jobs]
    if any(x is None for x in cj): return None
    counts = d.get("counts")
    if not isinstance(counts, dict): return None
    cc = {}
    for k in QSTATUSES:
        v = counts.get(k, 0)
        if not _qi(v, 0, 100000): return None
        cc[k] = v
    cap = d.get("capacity")
    if not isinstance(cap, dict): return None
    ccap = {}
    for k in ("native_used", "external_used", "max_running", "external_cap",
              "worker_cap", "watcher_cap", "reserve_cap", "slots_used"):
        v = cap.get(k)
        if not _qi(v, 0, 1000): return None
        ccap[k] = v
    pr = d.get("pressure")
    if not isinstance(pr, dict) or not _qi(pr.get("level"), 0, 2): return None
    cpr = {"level": pr["level"]}
    for k in ("load1", "mem_avail_gib", "tmp_pct"):
        v = pr.get(k)
        if v is not None:
            if not isinstance(v, (int, float)) or isinstance(v, bool) or v!=v or v in (float("inf"),float("-inf")) or not (0<=v<=100000): return None
            cpr[k] = round(float(v), 2)
    return {"source": "REAL-QUEUE", "collected_at": ca, "as_of": ca,
            "counts": cc, "capacity": ccap, "pressure": cpr, "jobs": cj}
def queue_projection(now=None):
    now = int(now or time.time())
    try:
        raw = json.load(open(QUEUE))
    except FileNotFoundError:
        return {"source": "MISSING", "state": "OFFLINE", "as_of": None,
                "counts": {}, "capacity": {}, "pressure": {}, "jobs": []}
    except Exception:
        return {"source": "INVALID", "state": "OFFLINE", "as_of": None,
                "counts": {}, "capacity": {}, "pressure": {}, "jobs": []}
    d = validate_queue(raw, now=now)
    if d is None:
        return {"source": "INVALID", "state": "OFFLINE", "as_of": None,
                "counts": {}, "capacity": {}, "pressure": {}, "jobs": []}
    d["state"] = "FRESH" if now - d["collected_at"] <= FEED_MAX_AGE else "STALE"
    for j in d.get("jobs", []):
        if isinstance(j.get("heartbeat_age_s"), (int, float)):
            j["heartbeat_age_s"] += max(0, now - d["collected_at"])
    return d

PERSONAS = {"muse", "muse-anak", "mia-mia", "mui", "dot", "gemini"}
def _compose_configured():
    """Compose is only advertised when the full send path exists: backend
    URL + separate send permission token + backend credential. Otherwise
    the panel is honestly read-only instead of writable-but-always-403."""
    return bool(_env("ORBITAL_MAILBOX_COMPOSE_URL")
                and _env("ORBITAL_MAILBOX_SEND_TOKEN")
                and _env("ORBITAL_MAILBOX_TOKEN"))
def _mmsg(d):
    if not isinstance(d, dict): return None
    if not _s(d.get("id"), 64) or not d["id"]: return None
    if d.get("sender") not in PERSONAS or d.get("recipient") not in PERSONAS: return None
    if not _s(d.get("subject"), 200): return None
    if not _qi(d.get("ts")): return None
    o = {"id": d["id"], "sender": d["sender"], "recipient": d["recipient"],
         "subject": d["subject"], "ts": d["ts"]}
    if d.get("thread_id") is not None:
        if not _s(d["thread_id"], 64): return None
        o["thread_id"] = d["thread_id"]
    if d.get("done") is not None:
        if type(d["done"]) is not bool: return None
        o["done"] = d["done"]
    return o  # whitelist: body/token never projected
def validate_mailbox(d, now=None):
    now = int(now or time.time())
    if not isinstance(d, dict): return None
    ca = d.get("collected_at")
    if not _qi(ca) or ca > now + 300 or ca < now - 7 * 86400: return None
    msgs = d.get("messages")
    if not isinstance(msgs, list) or len(msgs) > 200: return None
    cm = [_mmsg(x) for x in msgs]
    if any(x is None for x in cm): return None
    inbox = [m for m in cm if m["recipient"] == "muse"]
    sent = [m for m in cm if m["sender"] == "muse"]
    audit = {}
    for m in cm:
        audit[m["sender"]] = audit.get(m["sender"], 0) + 1
    return {"source": "REAL-MAILBOX", "collected_at": ca, "as_of": ca,
            "counts": {"total": len(cm), "inbox": len(inbox), "sent": len(sent),
                       "unread": sum(1 for m in inbox if not m.get("done"))},
            "audit_by_sender": audit, "messages": cm,
            "compose": {"personas": sorted(PERSONAS - {"muse"}),
                        "backend_configured": _compose_configured()}}
def mailbox_projection(now=None):
    now = int(now or time.time())
    empty = {"counts": {}, "audit_by_sender": {}, "messages": [],
             "compose": {"personas": sorted(PERSONAS - {"muse"}),
                         "backend_configured": _compose_configured()}}
    try:
        raw = json.load(open(MAILBOX))
    except FileNotFoundError:
        return {"source": "MISSING", "state": "OFFLINE", "as_of": None, **empty}
    except Exception:
        return {"source": "INVALID", "state": "OFFLINE", "as_of": None, **empty}
    d = validate_mailbox(raw, now=now)
    if d is None:
        return {"source": "INVALID", "state": "OFFLINE", "as_of": None, **empty}
    d["state"] = "FRESH" if now - d["collected_at"] <= FEED_MAX_AGE else "STALE"
    for j in d.get("jobs", []):
        if isinstance(j.get("heartbeat_age_s"), (int, float)):
            j["heartbeat_age_s"] += max(0, now - d["collected_at"])
    return d

HTML = r"""<!doctype html><html lang="id" data-theme="dark"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>ORBITAL Console — Oracle</title>
<style>
:root{--bg:#0C0C0E;--surface:#141416;--elev:#1C1C20;--hover:#26262B;--border:#303036;--text:#F2F2F4;--sec:#B4B4BE;--mut:#9999A5;--accent:#FFB36B;--onacc:#171310;--run:#8CBFFF;--pass:#C4CDDC;--pend:#FFB36B;--fail:#FF858D;--stale:#C1A9E8;--off:#9999A5;--shadow:0 12px 32px rgba(0,0,0,.45)}
[data-theme=light]{--bg:#F3F5F8;--surface:#FFFFFF;--elev:#F8F9FC;--hover:#E9EDF3;--border:#DCE1E9;--text:#182230;--sec:#475569;--mut:#59677B;--accent:#365A91;--onacc:#FFFFFF;--run:#275BA5;--pass:#334155;--pend:#92510B;--fail:#B42338;--stale:#70449B;--off:#59677B;--shadow:0 12px 32px rgba(24,34,48,.14)}
*{box-sizing:border-box}html{scrollbar-color:var(--border) transparent}body{margin:0;background:var(--bg);color:var(--text);font:14px/20px Inter,system-ui,-apple-system,sans-serif;-webkit-font-smoothing:antialiased}
::-webkit-scrollbar{width:8px;height:8px}::-webkit-scrollbar-thumb{background:var(--border);border-radius:8px}
header{position:sticky;top:0;z-index:30;display:flex;gap:8px;align-items:center;padding:10px 16px;border-bottom:1px solid var(--border);background:color-mix(in srgb,var(--surface) 92%,transparent);backdrop-filter:blur(10px);flex-wrap:wrap}
.logo{display:flex;align-items:center;gap:10px;margin-right:4px}.orbit{width:30px;height:30px;border:2px solid var(--accent);border-radius:50%;position:relative;flex:none}
.orbit:after{content:"";position:absolute;inset:8px;background:var(--accent);border-radius:50%}.orbit i{position:absolute;top:-4px;right:1px;width:7px;height:7px;background:var(--run);border-radius:50%}
h1{font-size:17px;letter-spacing:.14em;margin:0}h1 small{display:block;font-size:10px;letter-spacing:.18em;color:var(--mut);font-weight:500}
.badge{padding:3px 9px;border:1px solid var(--border);border-radius:999px;font-size:11px;color:var(--sec);background:var(--elev);white-space:nowrap}.badge b{color:var(--accent)}
button{min-height:44px;padding:8px 14px;border-radius:6px;border:1px solid var(--border);background:var(--elev);color:var(--text);cursor:pointer;font:inherit;transition:background .15s,border-color .15s}
button:hover:not(:disabled){background:var(--hover);border-color:var(--mut)}button.primary{background:var(--accent);color:var(--onacc);border-color:var(--accent);font-weight:700}
button.danger:hover:not(:disabled){border-color:var(--fail);color:var(--fail)}button:disabled{opacity:.45;cursor:default}
button:focus-visible,input:focus-visible,[tabindex]:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
input{font:inherit;color:var(--text);background:var(--elev);border:1px solid var(--border);border-radius:6px;min-height:44px;padding:8px 12px}
input::placeholder{color:var(--mut)}#filter{width:100%}#opToken{width:170px}.spacer{flex:1}
.grid{display:grid;grid-template-columns:clamp(232px,19vw,292px) minmax(0,1fr) clamp(292px,23vw,368px);gap:12px;padding:12px;align-items:start;max-width:1920px;margin:auto}
.panel{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:14px;min-width:0}
.panel h2{font-size:11px;letter-spacing:.16em;text-transform:uppercase;color:var(--mut);margin:2px 0 12px;display:flex;justify-content:space-between;align-items:center}
.count{background:var(--hover);color:var(--sec);border-radius:999px;padding:1px 8px;font-size:11px;letter-spacing:0}
.proj{padding:10px 11px;border:1px solid transparent;border-radius:10px;margin-bottom:4px;cursor:pointer;overflow-wrap:anywhere;transition:background .15s}
.proj:hover{background:var(--hover)}.proj.sel{background:var(--elev);border-color:var(--accent);box-shadow:inset 3px 0 0 var(--accent)}
.proj .row{display:flex;gap:8px;align-items:center}.proj b{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.dot{width:9px;height:9px;border-radius:50%;flex:none}.dot.running{background:var(--run);box-shadow:0 0 0 4px color-mix(in srgb,var(--run) 18%,transparent)}
.dot.passed{background:var(--pass)}.dot.pending{background:var(--pend)}.dot.failed{background:var(--fail)}.dot.stale{background:var(--stale)}.dot.offline{background:var(--off)}
.proj small,.mut{color:var(--mut);display:block;font-size:12px}.st{font-weight:600;font-size:12px;white-space:nowrap}
.running{color:var(--run)}.passed{color:var(--pass)}.pending{color:var(--pend)}.failed{color:var(--fail)}.stale{color:var(--stale)}.offline{color:var(--off)}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
.threadHead{border-bottom:1px solid var(--border);padding-bottom:12px;margin-bottom:14px}
.threadHead h2{font-size:18px;letter-spacing:0;text-transform:none;color:var(--text);margin:0 0 4px;overflow-wrap:anywhere}
.meta{display:flex;gap:6px;flex-wrap:wrap;margin-top:8px}.chip{font:12px "JetBrains Mono",ui-monospace,monospace;background:var(--elev);border:1px solid var(--border);border-radius:6px;padding:3px 8px;color:var(--sec);overflow-wrap:anywhere}
.msg{display:flex;gap:10px;margin:0 0 12px}.avatar{width:30px;height:30px;border-radius:50%;background:var(--hover);border:1px solid var(--border);display:grid;place-items:center;font-size:11px;font-weight:700;color:var(--accent);flex:none}
.bubble{background:var(--elev);border:1px solid var(--border);border-radius:4px 14px 14px 14px;padding:10px 13px;min-width:0;flex:1;overflow-wrap:anywhere}
.bubble .who{font-size:11px;letter-spacing:.1em;text-transform:uppercase;color:var(--mut);margin-bottom:3px}
.tool{border:1px solid var(--border);border-left:3px solid var(--run);border-radius:6px;background:var(--surface);padding:9px 12px;margin:0 0 12px 40px;overflow-wrap:anywhere}
.tool .who{font:11px "JetBrains Mono",monospace;color:var(--run);letter-spacing:.06em}
pre{white-space:pre-wrap;overflow-wrap:anywhere;font:13px/20px "JetBrains Mono",ui-monospace,monospace;color:var(--sec);margin:0}
.diff{border:1px solid var(--border);border-radius:6px;overflow:hidden;margin:0 0 12px 40px;font:13px/20px "JetBrains Mono",monospace}
.diff div{padding:2px 12px;white-space:pre-wrap;overflow-wrap:anywhere}.diff .add{background:color-mix(in srgb,var(--run) 12%,transparent);color:var(--run)}
.diff .del{background:color-mix(in srgb,var(--fail) 12%,transparent);color:var(--fail)}.diff .ctx{color:var(--sec)}
.approval{border:1px solid var(--accent);border-radius:14px;padding:16px;background:linear-gradient(180deg,color-mix(in srgb,var(--accent) 9%,var(--elev)),var(--elev));box-shadow:var(--shadow);margin-top:16px}
.approval h3{margin:0 0 4px;font-size:15px}.approval .warn{color:var(--pend);font-size:12px;font-weight:700;letter-spacing:.08em;text-transform:uppercase}
.kv{display:flex;justify-content:space-between;gap:12px;padding:6px 0;border-bottom:1px solid var(--border)}.kv span{color:var(--mut)}.kv b{text-align:right;overflow-wrap:anywhere;font-family:"JetBrains Mono",monospace;font-size:12px}
.actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:14px}.actions button{flex:1;min-width:140px}
.card{background:var(--elev);border:1px solid var(--border);border-radius:10px;padding:12px;margin-bottom:10px}
.card.hl{border-color:var(--accent);box-shadow:inset 3px 0 0 var(--accent)}.card .row{display:flex;justify-content:space-between;gap:8px;align-items:center}
.meter{height:6px;background:var(--hover);border-radius:99px;overflow:hidden;margin:6px 0 2px}.meter i{display:block;height:100%;background:var(--accent);border-radius:99px}
.score{font:700 20px "JetBrains Mono",monospace}.gateNote{color:var(--mut);font-size:12px;display:block;margin-top:3px;overflow-wrap:anywhere}
.empty{color:var(--mut);padding:22px 16px;border:1px dashed var(--border);border-radius:10px;text-align:center}.empty b{color:var(--sec);display:block;margin-bottom:4px}
.skel{height:54px;border-radius:10px;margin-bottom:8px;background:linear-gradient(90deg,var(--elev),var(--hover),var(--elev));background-size:200% 100%;animation:sh 1.4s infinite}
@keyframes sh{to{background-position:-200% 0}}@media(prefers-reduced-motion:reduce){.skel{animation:none}*{transition:none!important}}
#menuBtn{display:none}.scrim{display:none}#refreshErr{color:var(--fail);border-color:var(--fail)}
.board{max-width:1920px;margin:12px auto 0;padding:0 12px}.board .panel{padding:14px}
.qcounts{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px}
.qgrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:10px}
.job{background:var(--elev);border:1px solid var(--border);border-radius:10px;padding:11px 12px;min-width:0}
.job.stalejob{opacity:.62;border-style:dashed}.job .row{display:flex;gap:8px;align-items:center}
.job b{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.prio{font:700 11px "JetBrains Mono",monospace;border:1px solid var(--border);border-radius:6px;padding:2px 7px;color:var(--sec);flex:none}
.prio.p0{color:var(--fail);border-color:var(--fail)}.prio.p1{color:var(--pend);border-color:var(--pend)}
.job small{color:var(--mut);display:block;font-size:12px;overflow-wrap:anywhere;margin-top:3px}
.qcols{display:grid;grid-template-columns:minmax(0,2fr) minmax(260px,1fr);gap:12px;align-items:start}
@media(max-width:900px){.qcols{grid-template-columns:minmax(0,1fr)}.board{padding:0 8px;margin-top:8px}}
@media(max-width:1200px){.grid{grid-template-columns:clamp(232px,26vw,292px) minmax(0,1fr)}#right{grid-column:1/-1;display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px}#right h2{grid-column:1/-1}}
@media(max-width:900px){.grid{grid-template-columns:minmax(0,1fr);padding:8px}#menuBtn{display:block}#opToken{width:130px}
#left{position:fixed;inset:0 auto 0 0;width:min(300px,86vw);z-index:40;transform:translateX(-105%);transition:transform .2s;border-radius:0;overflow:auto;box-shadow:var(--shadow)}
#left.open{transform:none}.scrim.open{display:block;position:fixed;inset:0;background:rgba(0,0,0,.55);z-index:39}
.tool,.diff{margin-left:0}.approval{position:sticky;bottom:8px;z-index:10}header{padding:8px}}
</style></head><body>
<header><button id="menuBtn" aria-label="Menu project" aria-expanded="false" aria-controls="left">☰</button>
<div class="logo"><div class="orbit" aria-hidden="true"><i></i></div><h1>ORBITAL<small>CONSOLE · ORACLE</small></h1></div>
<span class="badge">Oracle · <b>REAL</b></span><span class="badge" id="feedBadge">Feed: …</span>
<span class="badge">MONITOR-ONLY</span><span class="badge">EXECUTOR <b>OFF</b></span>
<span class="badge" id="fresh">freshness: …</span><span class="spacer"></span>
<input type="password" id="opToken" placeholder="Operator token" aria-label="Operator token">
<button id="refresh">↻ Refresh</button><span class="badge" id="refreshErr" role="alert" style="display:none"></span>
<button id="theme" aria-label="Ganti tema">Light</button></header>
<div class="scrim" id="scrim"></div>
<section class="board" aria-label="Agent queue board dan decision list"><div class="qcols">
<div class="panel"><h2>Agent Queue Board <span class="count" id="queueState">…</span></h2>
<div class="qcounts" id="queueCounts"><span class="badge">Memuat queue…</span></div>
<div class="qgrid" id="queueJobs"><div class="skel"></div><div class="skel"></div></div>
<p><small class="mut" id="queueNote">Read-only. Grey/STALE = heartbeat &gt;10 menit, hanya tampilan — bukan lease kedaluwarsa, bukan izin release.</small></p></div>
<div class="panel"><h2>Decision List <span class="count">READ-ONLY</span></h2>
<div id="decisionList"><div class="skel"></div></div>
<p><small class="mut">Keputusan hanya tercatat lewat kartu approval di bawah (record-only). Daftar ini tidak mengeksekusi apa pun.</small></p></div>
</div></section>
<section class="board" aria-label="Mailbox panel"><div class="panel">
<h2>Mailbox <span class="count" id="mailboxState">…</span></h2>
<div class="qcounts" id="mailboxCounts"><span class="badge">Memuat mailbox…</span></div>
<div class="actions" role="tablist" aria-label="Mailbox tabs">
<button data-mtab="inbox" class="primary">Inbox</button><button data-mtab="sent">Sent</button><button data-mtab="audit">Audit</button></div>
<div id="mailboxList"><div class="skel"></div></div>
<h2 style="margin-top:16px">Compose persona</h2>
<div class="actions"><select id="mbTo" aria-label="Recipient persona"></select>
<input id="mbSubject" placeholder="Subject" aria-label="Subject" style="flex:2">
<input type="password" id="mbSendToken" placeholder="Send permission token (terpisah)" aria-label="Send permission token"></div>
<textarea id="mbBody" rows="3" placeholder="Body — terkirim via backend mailbox yang sama, audit di backend" aria-label="Body" style="width:100%;font:inherit;color:var(--text);background:var(--elev);border:1px solid var(--border);border-radius:6px;padding:8px 12px"></textarea>
<div class="actions"><button class="primary" id="mbSend">Kirim via mailbox backend</button></div>
<p><small class="mut" id="mbNote">Standalone mailbox-ui tetap ada (mobile/passkey). Panel ini tidak menduplikasi auth/kill-switch/audit.</small></p>
</div></section>
<main class="grid">
<aside class="panel" id="left" aria-label="Projects dan threads"><h2>Projects / Threads <span class="count" id="projCount">–</span></h2>
<input type="search" id="filter" placeholder="Filter project / PR…" aria-label="Filter project"><div style="height:10px"></div>
<div id="projects"><div class="skel"></div><div class="skel"></div><div class="skel"></div></div>
<p><small id="feedNote" class="mut"></small></p></aside>
<section class="panel" aria-label="Thread aktif"><div class="threadHead"><h2 id="threadTitle">Thread</h2>
<div class="mut" id="threadSub">Memuat feed…</div><div class="meta" id="threadMeta"></div></div>
<div id="transcript"><div class="skel"></div><div class="skel"></div></div>
<div class="approval" id="approvalCard"><div class="warn">⚠ Approval required — record-only</div>
<h3>Keputusan operator</h3><div id="approvalBody"></div>
<p><small class="mut">Approve push ≠ merge ≠ deploy. Keputusan hanya tercatat di sini, tidak menjalankan apa pun. Executor tetap OFF.</small></p>
<div class="actions"><button class="primary" id="approveBtn">✓ Approve (record)</button>
<button class="danger" id="rejectBtn">× Reject (record)</button></div>
<p id="decisionState" class="st pending" role="status">◷ Pending</p></div></section>
<aside class="panel" id="right" aria-label="Fleet dan gates"><h2>Fleet / Resource <span class="count">REAL</span></h2>
<div id="fleet"><div class="skel"></div><div class="skel"></div></div>
<h2>Review Gates <span class="count" id="gateCount">–</span></h2><div id="gates"></div>
<h2>Containers</h2><div id="containers"></div></aside>
</main>
<script>
const $=id=>document.getElementById(id),icon={running:'● Running',passed:'✓ Passed',pending:'◷ Pending',failed:'× Failed',stale:'◴ Stale',offline:'○ Offline'};
let approval=null,decisions={},feedCache=null,selected=0;
const approvalKey=a=>a?[a.repo,a.pr,a.branch,a.sha,a.action,a.additions,a.deletions].join('|'):'';
const opTok=()=>sessionStorage.getItem('orbitalOp')||'';
const authFetch=(u,o={})=>fetch(u,{...o,headers:{...(o.headers||{}),'X-Orbital-Operator':opTok()}});
const esc=t=>String(t??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const stHtml=s=>`<span class="st ${esc(s)}">${icon[s]||esc(s)}</span>`;
function selProject(){return (feedCache&&feedCache.projects||[])[selected]||null}
function renderProjects(){const q=($('filter').value||'').toLowerCase(),all=feedCache.projects||[];
$('projCount').textContent=all.length;
const ps=all.map((p,i)=>[p,i]).filter(([p])=>JSON.stringify(p).toLowerCase().includes(q));
$('projects').innerHTML=ps.length?ps.map(([p,i])=>`<div class="proj ${i===selected?'sel':''}" tabindex="0" role="button" aria-pressed="${i===selected}" data-i="${i}">
<div class="row"><span class="dot ${esc(p.status)}" aria-hidden="true"></span><b>${esc(p.name)}${p.pr?' #'+esc(p.pr):''}</b>${stHtml(p.status)}</div>
<small>${esc(p.thread||p.repo||'')}</small><small>${esc(p.note||'')}</small>
${p.url?`<small><a href="${esc(p.url)}" target="_blank" rel="noopener">Buka PR ↗</a></small>`:''}</div>`).join('')
:'<div class="empty"><b>Tidak ada project</b>Tidak ada yang cocok dengan filter.</div>';
document.querySelectorAll('#projects .proj').forEach(el=>{const pick=()=>{selected=+el.dataset.i;renderProjects();renderThread();renderGates();renderApproval();close()};
el.onclick=e=>{if(e.target.tagName!=='A')pick()};el.onkeydown=e=>{if(e.key==='Enter')pick()}})}
function renderThread(){const p=selProject(),f=feedCache;
$('threadTitle').textContent=p?`${p.name}${p.pr?' #'+p.pr:''}`:'Thread';
$('threadSub').textContent=p?(p.thread||p.note||''):'Pilih project di kiri.';
$('threadMeta').innerHTML=p?[p.repo,p.sha?p.sha.slice(0,12):'',p.status].filter(Boolean).map(x=>`<span class="chip">${esc(x)}</span>`).join('')+stHtml(p.status):'';
const tr=f.transcript||[];
$('transcript').innerHTML=tr.length?tr.map(t=>{const s=String(t);
 if(/^\[sample\]/i.test(s))return `<div class="msg"><div class="avatar">S</div><div class="bubble"><div class="who">Sample · bukan data nyata</div>${esc(s.replace(/^\[sample\]\s*/i,''))}</div></div>`;
 if(/^(\+|-{1,2} |@@)/.test(s))return `<div class="diff">${s.split('\n').map(l=>`<div class="${l.startsWith('+')?'add':l.startsWith('-')?'del':'ctx'}">${esc(l)}</div>`).join('')}</div>`;
 if(/tool|bash|exec|test|ci\b/i.test(s.slice(0,40)))return `<div class="tool"><div class="who">⚙ TOOL</div><pre>${esc(s)}</pre></div>`;
 return `<div class="msg"><div class="avatar">◉</div><div class="bubble"><div class="who">Thread</div>${esc(s).replace(/\(\+(\d+)\/(-\d+)\)/g,'( <span style="color:var(--run)">+$1</span> / <span style="color:var(--fail)">$2</span> )')}</div></div>`}).join('')
:'<div class="empty"><b>Transcript kosong</b>Belum ada transcript dari feed hook. Panel ini tidak mengarang isi — data tampil saat collector mengirimnya.</div>'}
function renderGates(){const f=feedCache,p=selProject(),gs=f.gates||[];$('gateCount').textContent=gs.length;
$('gates').innerHTML=gs.length?gs.map(g=>{
const scored=Number.isInteger(g.score)&&g.score>=0&&g.score<=100&&typeof g.sha==='string'&&/^[0-9a-f]{40}$/.test(g.sha)&&g.reviewer;
return `<div class="card ${p&&g.repo===p.repo&&g.pr===p.pr?'hl':''}"><div class="row"><b>${esc(g.name)}</b>${scored?`<span class="score">${g.score}<small class="mut">/100</small></span>`:stHtml(g.status)}</div>
${scored?`<div class="meter" role="img" aria-label="Skor ${esc(g.reviewer)} ${g.score} dari 100"><i style="width:${g.score}%"></i></div>${stHtml(g.status)}<span class="gateNote">${esc(g.reviewer)} · terikat SHA ${esc(g.sha.slice(0,12))}</span>`:''}
<span class="gateNote">${esc(g.note||'')}</span>
${g.sha&&!scored?`<span class="gateNote" style="font-family:monospace">${esc(g.sha.slice(0,12))}</span>`:''}</div>`}).join('')
:'<div class="empty"><b>Tidak ada gate aktif</b>Gate Gemini / Dot / CI tampil di sini dari feed nyata.</div>'}
function meter(label,val,max,unit,scale){const pct=max&&isFinite(val)?Math.max(0,Math.min(100,Math.round(val/max*100))):0;
return `<div class="card"><div class="row"><span class="mut">${esc(label)}</span><b>${esc(val)} ${esc(unit)}</b></div><div class="meter"><i style="width:${pct}%"></i></div><span class="gateNote">${esc(scale||'')}</span></div>`}
function approvalMatches(ap,p){return !!ap&&!!p&&Number.isInteger(ap.pr)&&ap.pr>0&&Number.isInteger(p.pr)&&p.pr>0&&ap.repo===p.repo&&ap.pr===p.pr&&ap.sha===p.sha}
function receiptView(drec,can,reason){ // pure: class+text always derived from THIS approval key's saved state
if(drec&&drec.state==='done')return{cls:'st '+(drec.v==='approve'?'passed':'failed'),text:(drec.v==='approve'?'✓ Approved (recorded)':'× Rejected (recorded)')+' · '+drec.id};
if(drec)return{cls:'st pending',text:'◷ Mencatat…'};
if(!can)return{cls:'st offline',text:'○ Keputusan nonaktif: '+reason};
return{cls:'st pending',text:'◷ Pending — cocok dengan thread terpilih'}}
function renderApproval(){const f=feedCache;if(!f)return;const ap=approval,p=selProject();
const match=approvalMatches(ap,p),fresh=f.state==='FRESH',can=!!ap&&fresh&&match;
const dk=approvalKey(ap),drec=decisions[dk];
$('approveBtn').disabled=$('rejectBtn').disabled=!can||!!drec;
const warn=document.querySelector('#approvalCard .warn');
if(warn)warn.textContent=ap&&!match?'◷ Approval queue — project lain (nonaktif di thread ini)':'⚠ Approval required — record-only';
const reason=f.source==='MISSING'?'feed belum ada (MISSING)':f.source==='INVALID'?'feed rusak (INVALID)':!fresh?'feed '+(f.state||'stale'):!ap?'tidak ada approval menunggu':'approval ini milik '+(ap.repo||'')+(ap.pr?' #'+ap.pr:'')+' @ '+(ap.sha||'').slice(0,12)+' — pilih thread itu untuk memutuskan';
const rv=receiptView(drec,can,reason); // no saved state for new key -> receipt cleared to pending/offline
$('decisionState').className=rv.cls;$('decisionState').textContent=rv.text;
const jump=ap&&!match?(f.projects||[]).findIndex(x=>approvalMatches(ap,x)):-1;
$('approvalBody').innerHTML=ap?[['Repo',ap.repo],['PR',ap.pr?'#'+ap.pr:'-'],['Branch',ap.branch],['SHA',ap.sha],['Diff',ap.diff],['Action',ap.action]]
.map(([k,v])=>`<div class="kv"><span>${k}</span><b>${esc(v)}</b></div>`).join('')+`<small class="mut">${esc(ap.note||'')}</small>`
+(jump>=0?`<div class="actions"><button id="jumpApproval">Buka thread approval ini</button></div>`:'')
:'<div class="empty"><b>Tidak ada approval menunggu</b>Approval nyata tampil terikat repo, branch, full SHA, dan diff.</div>';
const jb=$('jumpApproval');if(jb)jb.onclick=()=>{selected=jump;renderProjects();renderThread();renderGates();renderApproval()}}
const qIcon={running:'● Running',queued:'◷ Queued',suspect:'◴ Suspect',done:'✓ Done',failed:'× Failed',cancelled:'○ Cancelled'};
function jobStale(j){const hb=j.heartbeat_age_s??j.heartbeatAgeS;return j.status==='running'&&typeof hb==='number'&&hb>600}
function renderQueue(q){const jobs=Array.isArray(q.jobs)?q.jobs:[],c=q.counts||{};
$('queueState').textContent=(q.state||'FRESH')+(q.as_of?' · '+new Date(q.as_of*1000).toLocaleTimeString('id-ID',{timeZone:'Asia/Jakarta'})+' WIB':'');
const cap=q.capacity||{},pr=q.pressure||{};
$('queueCounts').innerHTML=[['Running',c.running],['Queued',c.queued],['Suspect',c.suspect],['Done',c.done],
['Native',(cap.native_used??q.native_used??'-')+'/'+(cap.max_running??q.max_running??6)],
['External',(cap.external_used??q.external_used??'-')+'/'+(cap.external_cap??q.external_cap??4)],
['Pressure','L'+(pr.level??q.pressure_level??'-')]]
.map(([k,v])=>`<span class="badge">${esc(k)} <b>${esc(v??'-')}</b></span>`).join('');
const order={running:0,suspect:1,queued:2,done:3,failed:4,cancelled:5};
const sorted=[...jobs].sort((a,b)=>(order[a.status]??9)-(order[b.status]??9)||(a.priority??9)-(b.priority??9));
$('queueJobs').innerHTML=sorted.length?sorted.map(j=>{const stale=jobStale(j),hb=j.heartbeat_age_s;
return `<div class="job ${stale?'stalejob':''}"><div class="row"><span class="prio p${esc(j.priority??'')}">P${esc(j.priority??'-')}</span><b title="${esc(j.title||'')}">${esc(j.title||j.id||'job')}</b><span class="st ${stale?'stale':esc(j.status)}">${stale?'◴ STALE':esc(qIcon[j.status]||j.status||'')}</span></div>
<small>${esc(j.id||'')} · ${esc(j.category||'')} · owner ${esc(j.owner_thread||j.owner||'-')}</small>
<small>dispatcher ${esc(j.dispatcher||j.owner_dispatcher||'-')}${typeof hb==='number'?' · heartbeat '+Math.round(hb/60)+'m lalu':''}${j.lease_until?' · lease s/d '+new Date(j.lease_until*1000).toLocaleTimeString('id-ID',{timeZone:'Asia/Jakarta'}):''}</small></div>`}).join('')
:'<div class="empty"><b>Tidak ada job</b>Queue kosong menurut sumber data.</div>'}
function renderDecisionList(){const f=feedCache,ap=approval,el=$('decisionList');if(!el)return;
if(!f){el.innerHTML='<div class="empty"><b>Menunggu feed</b>Decision list tampil setelah feed termuat.</div>';return}
const fresh=f.state==='FRESH';
el.innerHTML=(ap&&fresh)?`<div class="card hl"><div class="row"><b>${esc(ap.repo||'')} ${ap.pr?'#'+esc(ap.pr):''}</b><span class="st pending">◷ Pending</span></div>
<span class="gateNote">${esc(ap.action||'')} · ${esc(ap.branch||'')} · SHA ${esc((ap.sha||'').slice(0,12))} · diff ${esc(ap.diff||'')}</span>
<span class="gateNote"><a href="#approvalCard">Buka kartu approval (record-only) ↓</a></span></div>`
:`<div class="empty"><b>Tidak ada decision valid menunggu</b>${ap?'Approval ada tapi feed tidak FRESH ('+esc(f.state||'?')+') — tidak ditampilkan sebagai bisa diputuskan.':'Approval nyata tampil terikat repo, PR, branch, full SHA, dan diff.'}</div>`}
async function loadQueue(){try{const r=await authFetch('/api/queue');
if(!r.ok)throw new Error('HTTP '+r.status);renderQueue(await r.json())}
catch(e){$('queueState').textContent='OFFLINE';
$('queueCounts').innerHTML='<span class="badge">Queue projection <b>OFFLINE</b></span>';
$('queueJobs').innerHTML='<div class="empty"><b>Queue board offline</b>Endpoint /api/queue belum tersedia ('+esc(e.message)+'). Panel ini tidak mengarang job — tampil saat backend projection ORBITAL owner live.</div>'}}

let mailboxCache=null,mailboxTab='inbox';
function renderMailbox(){const m=mailboxCache;if(!m)return;
$('mailboxState').textContent=(m.state||'OFFLINE')+(m.as_of?' · '+new Date(m.as_of*1000).toLocaleTimeString('id-ID',{timeZone:'Asia/Jakarta'})+' WIB':'');
const c=m.counts||{};
$('mailboxCounts').innerHTML=[['Inbox',c.inbox],['Sent',c.sent],['Unread',c.unread],['Total',c.total]].map(([k,v])=>`<span class="badge">${esc(k)} <b>${esc(v??'-')}</b></span>`).join('');
const sel=$('mbTo');if(sel&&!sel.options.length)(m.compose?.personas||[]).forEach(p=>{const o=document.createElement('option');o.value=o.textContent=p;sel.appendChild(o)});
const composeOk=!!(m.compose&&m.compose.backend_configured);
$('mbSend').disabled=!composeOk;$('mbTo').disabled=!composeOk;$('mbSubject').disabled=!composeOk;$('mbBody').disabled=!composeOk;$('mbSendToken').disabled=!composeOk;
if(!composeOk)$('mbNote').textContent='Compose belum terkonfigurasi penuh (backend URL + send token + credential) — panel read-only jujur, pakai mailbox-ui standalone. Tidak ada kiriman palsu.';
const msgs=m.messages||[];
if(mailboxTab==='audit'){$('mailboxList').innerHTML=Object.entries(m.audit_by_sender||{}).map(([k,v])=>`<div class="kv"><span>${esc(k)}</span><b>${esc(v)} pesan</b></div>`).join('')||'<div class="empty"><b>Audit kosong</b></div>';return}
const list=msgs.filter(x=>mailboxTab==='inbox'?x.recipient==='muse':x.sender==='muse');
$('mailboxList').innerHTML=list.length?list.map(x=>`<div class="job"><div class="row"><b title="${esc(x.subject)}">${esc(x.subject)}</b><span class="st ${x.done?'passed':'pending'}">${x.done?'✓ Done':'◷ Open'}</span></div><small>${esc(x.id)} · ${esc(x.sender)} → ${esc(x.recipient)} · ${new Date(x.ts*1000).toLocaleString('id-ID',{timeZone:'Asia/Jakarta'})} WIB</small></div>`).join('')
:'<div class="empty"><b>Kosong</b>Tidak ada pesan di tab ini menurut snapshot mailbox.</div>'}
async function loadMailbox(){try{const r=await authFetch('/api/mailbox');if(!r.ok)throw new Error('HTTP '+r.status);mailboxCache=await r.json();renderMailbox()}
catch(e){mailboxCache=null;$('mbSend').disabled=true;$('mailboxState').textContent='OFFLINE';$('mailboxList').innerHTML='<div class="empty"><b>Mailbox offline</b>Endpoint belum tersedia ('+esc(e.message)+').</div>'}}
document.querySelectorAll('[data-mtab]').forEach(b=>b.onclick=()=>{mailboxTab=b.dataset.mtab;document.querySelectorAll('[data-mtab]').forEach(x=>x.classList.toggle('primary',x===b));renderMailbox()});
$('mbSendToken').value=sessionStorage.getItem('orbitalSend')||'';
$('mbSendToken').onchange=e=>sessionStorage.setItem('orbitalSend',e.target.value);
$('mbSend').onclick=async()=>{const body={recipient:$('mbTo').value,subject:$('mbSubject').value,body:$('mbBody').value};
const sendTok=$('mbSendToken').value.trim();
if(!sendTok){$('mbNote').textContent='× Send permission token terpisah wajib diisi — operator token saja tidak cukup.';return}
if(!confirm('Kirim mailbox ke '+body.recipient+'?\nSubject: '+body.subject))return;
try{const r=await authFetch('/api/mailbox/compose',{method:'POST',headers:{'Content-Type':'application/json','X-Orbital-Send':sendTok},body:JSON.stringify(body)});
const d=await r.json();if(!r.ok)throw new Error(d.error||('HTTP '+r.status));
$('mbNote').textContent='Terkirim via backend mailbox: '+(d.id||'ok');$('mbBody').value='';loadMailbox()}
catch(e){$('mbNote').textContent='× Gagal kirim: '+e.message}};
async function load(){let s,f;loadQueue();loadMailbox();
try{const rs=await Promise.all([authFetch('/api/status'),authFetch('/api/feed')]);
if(rs.some(r=>!r.ok))throw new Error(rs.map(r=>r.status).join('/'));
[s,f]=await Promise.all(rs.map(r=>r.json()));$('refreshErr').style.display='none'}
catch(e){const b=$('refreshErr');b.style.display='';b.textContent='× Refresh gagal ('+e.message+') — masukkan operator token / data lama mungkin stale';return}
$('fresh').textContent='freshness: '+new Date(s.ts*1000).toLocaleTimeString('id-ID',{timeZone:'Asia/Jakarta'})+' WIB';
const age=f.collected_at?Math.round((Date.now()/1000-f.collected_at)/60):null,stale=f.state==='STALE'||(age!==null&&age>30);
$('feedBadge').innerHTML='Feed: <b>'+esc(f.source)+(stale?' · STALE '+age+'m':'')+'</b>';
$('feedNote').textContent=f.source==='MISSING'?'Feed belum pernah masuk (MISSING) — bukan sample. Feed nyata masuk via POST /hook (scheduler fallback 15m). Fleet/resource REAL dari Oracle.'
:f.source==='INVALID'?'Feed di disk rusak/tidak valid (INVALID) — ditampilkan kosong, bukan sample.'
:'Feed nyata dari hook'+(f.pr_total!==undefined?' · '+f.pr_total+' PR terbuka':'')+' · '+(f.ts?new Date(f.ts*1000).toLocaleString('id-ID')+' WIB':'-')+(stale?' · STALE >30m':'');
feedCache=f;if(!feedCache._sel){const i=(f.projects||[]).findIndex(x=>x.pr);selected=i>=0?i:0;feedCache._sel=1}if(selected>=(f.projects||[]).length)selected=0;
renderProjects();renderThread();renderGates();
approval=f.approval;renderApproval();renderDecisionList();
const mem=s.mem_available_mb||0;
$('fleet').innerHTML=meter('RAM available',mem,s.mem_total_mb||0,'MB',s.mem_total_mb?'skala: total host '+s.mem_total_mb+' MB':'skala tidak tersedia dari host')+meter('Load 1m',(s.load||[])[0]??'-',s.cpu_count||0,'',s.cpu_count?'skala: '+s.cpu_count+' CPU host':'skala CPU tidak tersedia')
+[['Load 1/5/15',(s.load||[]).join(' / ')],['Swap free',(s.swap_free_mb??'-')+' MB'],['Disk free',s.disk_free],
['Watch service',(s.watch_service||'-')+' · '+(s.watch_state||'-')],['Watch HTTP',s.watch_http||'-'],
['Executor',s.executor],['Uptime',Math.floor((s.uptime_s||0)/60)+' mnt']]
.map(([k,v])=>`<div class="kv"><span>${esc(k)}</span><b>${esc(v??'-')}</b></div>`).join('');
$('containers').innerHTML=(s.containers&&s.containers.length)?s.containers.map(c=>{
const name=String(c).split(' ')[0],rest=String(c).slice(name.length);
return `<div class="card"><div class="row"><b>${esc(name)}</b><span class="st running">● Up</span></div><span class="gateNote">${esc(rest.trim())}</span></div>`}).join('')
:'<div class="empty"><b>Tidak ada container</b>atau sumber container nonaktif.</div>'}
async function decide(v){const ap=approval,k=approvalKey(ap);if(!ap||decisions[k]||!approvalMatches(ap,selProject()))return;decisions[k]={state:'pending',v};
$('approveBtn').disabled=$('rejectBtn').disabled=true;$('decisionState').className='st pending';$('decisionState').textContent='◷ Mencatat…';
try{const r=await authFetch('/api/decision',{method:'POST',headers:{'Content-Type':'application/json'},
body:JSON.stringify({decision:v,repo:ap.repo,pr:ap.pr,branch:ap.branch,sha:ap.sha,action:ap.action,additions:ap.additions,deletions:ap.deletions})});
if(!r.ok)throw new Error('HTTP '+r.status);const d=await r.json();
decisions[k]={state:'done',v,id:d.id};
if(approvalKey(approval)===k){$('decisionState').className='st '+(v==='approve'?'passed':'failed');
$('decisionState').textContent=(v==='approve'?'✓ Approved (recorded)':'× Rejected (recorded)')+' · '+d.id}}
catch(e){delete decisions[k];if(approvalKey(approval)===k){$('approveBtn').disabled=$('rejectBtn').disabled=false;
$('decisionState').className='st failed';$('decisionState').textContent='× Gagal mencatat ('+e.message+'), coba lagi'}}}
$('approveBtn').onclick=()=>decide('approve');$('rejectBtn').onclick=()=>decide('reject');
$('opToken').value=opTok();$('opToken').onchange=e=>{sessionStorage.setItem('orbitalOp',e.target.value);load()};
$('refresh').onclick=load;$('filter').oninput=()=>feedCache&&renderProjects();
$('theme').onclick=()=>{const h=document.documentElement,n=h.dataset.theme==='dark'?'light':'dark';h.dataset.theme=n;$('theme').textContent=n==='dark'?'Light':'Dark'};
const close=()=>{if(!$('left').classList.contains('open'))return;$('left').classList.remove('open');$('scrim').classList.remove('open');$('menuBtn').setAttribute('aria-expanded','false');$('menuBtn').focus()};
$('menuBtn').onclick=()=>{$('left').classList.add('open');$('scrim').classList.add('open');$('menuBtn').setAttribute('aria-expanded','true');$('filter').focus()};
$('scrim').onclick=close;document.addEventListener('keydown',e=>{if(e.key==='Escape')close()});
load();setInterval(load,45000);
</script></body></html>"""


class H(BaseHTTPRequestHandler):
    timeout = 10  # socket deadline: slow/unauth bodies cannot hold workers
    def setup(self):
        super().setup(); self.connection.settimeout(10)
    def log_message(self, *a): pass
    def sendb(self, code, body, ct="application/json"):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code); self.send_header("Content-Type", ct)
        self.send_header("Content-Length", len(b))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers(); self.wfile.write(b)
    def _operator(self):
        return _authed(self.headers.get("X-Orbital-Operator"), OPERATOR_TOKEN)
    def do_GET(self):
        if self.path == "/healthz":
            self.sendb(200, json.dumps({"ok": True, "executor": EXECUTOR_STATE}))
        elif self.path == "/":
            self.sendb(200, HTML, "text/html; charset=utf-8")
        elif self.path.startswith("/api/hub/node/"):
            if not self._operator():
                return self.sendb(401, '{"error":"operator auth required"}')
            if not EXECUTOR_ON:
                return self.sendb(503, '{"error":"executor OFF"}')
            from hub import HubError
            try:
                self.sendb(200, json.dumps(hub().node_state(self.path.rsplit("/",1)[1])))
            except HubError as e:
                self.sendb(e.code, json.dumps({"error": e.msg}))
        elif self.path in ("/api/status", "/api/feed", "/api/queue", "/api/mailbox"):
            if not self._operator():
                return self.sendb(401, '{"error":"operator auth required"}')
            self.sendb(200, json.dumps(status() if self.path.endswith("status") else feed() if self.path.endswith("feed") else queue_projection() if self.path.endswith("queue") else mailbox_projection()))
        else:
            self.sendb(404, '{"error":"not found"}')
    def do_POST(self):
        self._post()
    def _post(self):
        # Authenticate BEFORE reading any body (unauth slow-body DoS guard).
        if self.path == "/hook":
            if not _authed((self.headers.get("Authorization") or "").removeprefix("Bearer "), HOOK_TOKEN):
                return self.sendb(401, '{"error":"unauthorized"}')
        elif self.path in ("/api/decision", "/api/mailbox/compose", "/api/hub/lease", "/api/hub/heartbeat", "/api/hub/command"):
            if not self._operator():
                return self.sendb(401, '{"error":"operator auth required"}')
        else:
            return self.sendb(404, '{"error":"not found"}')
        try:
            n = int(self.headers.get("Content-Length", ""))
        except Exception:
            return self.sendb(411, '{"error":"content-length required"}')
        if n < 0 or n > 65536:
            return self.sendb(413, '{"error":"too large"}')
        try:
            raw = self.rfile.read(n)
        except Exception:
            return self.sendb(408, '{"error":"body read deadline"}')
        if len(raw) != n:
            return self.sendb(400, '{"error":"truncated body"}')
        if self.path == "/hook":
            payload = None
            try:
                payload = json.loads(raw)
                d = validate_feed(payload)
            except Exception:
                d = None
            # Each optional projection is validated in isolation: a
            # malformed queue/mailbox snapshot keeps its last valid copy
            # and never blocks the core feed or the other projection.
            q = mb = None
            if isinstance(payload, dict) and "queue" in payload:
                try: q = validate_queue(payload["queue"])
                except Exception: q = None
            if isinstance(payload, dict) and "mailbox" in payload:
                try: mb = validate_mailbox(payload["mailbox"])
                except Exception: mb = None
            if d is None:
                EVENTS.append({"ts": int(time.time()), "event": "feed rejected: invalid schema"})
                return self.sendb(400, '{"error":"invalid feed schema"}')
            with LOCK:
                atomic_write(FEED, d)
                if q is not None:
                    atomic_write(QUEUE, q)
                if mb is not None:
                    atomic_write(MAILBOX, mb)
            EVENTS.append({"ts": int(time.time()), "event": "feed updated"})
            return self.sendb(200, '{"ok":true,"feed":true}')

        if self.path.startswith("/api/hub/"):
            if not EXECUTOR_ON:
                return self.sendb(503, '{"error":"executor OFF"}')
            from hub import HubError
            try:
                d = json.loads(raw)
                h = hub()
                if self.path == "/api/hub/lease":
                    out = h.lease(d.get("node_id"), d.get("holder") or OPERATOR_ID)
                elif self.path == "/api/hub/heartbeat":
                    out = h.heartbeat(d.get("node_id"), d.get("holder") or OPERATOR_ID, d.get("lease_epoch"))
                else:
                    out = h.command(OPERATOR_ID, d.get("action"), d.get("node_id"),
                                    d.get("lease_epoch"), d.get("session_id"), d.get("text"))
                return self.sendb(200, json.dumps(out))
            except HubError as e:
                return self.sendb(e.code, json.dumps({"error": e.msg}))
            except Exception:
                return self.sendb(400, '{"error":"bad hub request"}')
        if self.path == "/api/mailbox/compose":
            # Proxy to the SAME mailbox backend (owns auth/audit/kill-switch);
            # ORBITAL never stores mailbox credentials or duplicates audit.
            url = _env("ORBITAL_MAILBOX_COMPOSE_URL")
            send_tok = _env("ORBITAL_MAILBOX_SEND_TOKEN")
            if not send_tok or not _authed(self.headers.get("X-Orbital-Send", ""), send_tok):
                return self.sendb(403, '{"error":"separate send permission required"}')
            if not url:
                return self.sendb(503, '{"error":"mailbox compose backend not configured"}')
            try:
                d = json.loads(raw)
            except Exception:
                return self.sendb(400, '{"error":"bad json"}')
            if not isinstance(d, dict) or not isinstance(d.get("recipient"), str) or d.get("recipient") not in (PERSONAS - {"muse"}) \
               or not _s(d.get("subject"), 200) or not d["subject"] \
               or not _s(d.get("body"), 8000) or not d["body"]:
                return self.sendb(400, '{"error":"bad compose"}')
            import urllib.request
            req = urllib.request.Request(url, method="POST",
                data=json.dumps({"sender": "muse", "recipient": d["recipient"],
                                 "subject": d["subject"], "body": d["body"]}).encode(),
                headers={"Content-Type": "application/json",
                         "Authorization": "Bearer " + _env("ORBITAL_MAILBOX_TOKEN")})
            class _NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, *a, **k): return None
            try:
                with urllib.request.build_opener(_NoRedirect).open(req, timeout=15) as resp:
                    return self.sendb(resp.status, resp.read(65536))
            except Exception:
                return self.sendb(502, '{"error":"mailbox backend unreachable"}')
        if self.path == "/api/decision":  # record-only, never executes
            try:
                d = json.loads(raw)
            except Exception:
                return self.sendb(400, '{"error":"bad json"}')
            if not isinstance(d, dict) or d.get("decision") not in ("approve", "reject"):
                return self.sendb(400, '{"error":"bad decision"}')
            # Re-read/revalidate approval AND persist under the same LOCK the
            # hook writer holds: a feed refresh cannot slip between check
            # and persist. One decision per approval identity.
            with LOCK:
                f = feed()
                ap = f.get("approval")
                if f.get("source") != "REAL-FEED" or f.get("state") != "FRESH" or not ap:
                    return self.sendb(409, '{"error":"no fresh server-held approval"}')
                # Strict PR type: True == 1 and 1.0 == 1 in Python, so
                # equality alone would accept malformed identities.
                if type(d.get("pr")) is not int or not (0 < d["pr"] < 10**7):
                    return self.sendb(409, '{"error":"approval mismatch (pr type)"}')
                want = {"repo": ap["repo"], "pr": ap["pr"], "branch": ap["branch"], "sha": ap["sha"],
                        "action": ap["action"], "additions": ap["additions"],
                        "deletions": ap["deletions"]}
                if any(d.get(k) != v for k, v in want.items()):
                    return self.sendb(409, '{"error":"approval mismatch (stale head/diff)"}')
                key = hashlib.sha256(json.dumps(want, sort_keys=True).encode()).hexdigest()
                try:
                    all_ = json.load(open(DECISIONS))
                    if not isinstance(all_, list): all_ = []
                except Exception:
                    all_ = []
                for rec in all_:
                    if rec.get("dedupe") == key:
                        if rec.get("decision") == d["decision"]:
                            return self.sendb(200, json.dumps(
                                {"ok": True, "id": rec["id"], "executed": False, "deduped": True}))
                        return self.sendb(409, '{"error":"approval already decided differently"}')
                rec = {"id": key[:16], "dedupe": key, "ts": int(time.time()),
                       "operator": OPERATOR_ID, "decision": d["decision"], **want,
                       "executed": False}
                all_.append(rec)
                try:
                    atomic_write(DECISIONS, all_[-200:])
                except Exception:
                    return self.sendb(500, '{"error":"persist failed"}')
            return self.sendb(200, json.dumps({"ok": True, "id": rec["id"], "executed": False}))
        self.sendb(404, '{"error":"not found"}')

class Server(ThreadingHTTPServer):
    """Bound ACTIVE connections before any handler thread is spawned.

    request_queue_size only caps the listen backlog; the semaphore is
    acquired in process_request (accept loop) and released when the
    handler thread finishes, so at most MAX_CONN handler threads exist.
    Excess connections are closed immediately, never queued into threads.
    Tailnet-only bind (127.0.0.1) is unchanged."""
    daemon_threads = True
    request_queue_size = 32
    def process_request(self, request, client_address):
        if not CONN_SEM.acquire(blocking=False):
            try: request.close()
            except Exception: pass
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            CONN_SEM.release(); raise
    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            CONN_SEM.release()

def make_server(port=PORT):
    return Server(("127.0.0.1", port), H)

if __name__ == "__main__":
    make_server().serve_forever()
