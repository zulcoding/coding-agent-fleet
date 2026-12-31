#!/usr/bin/env python3
"""ORBITAL Console — monitor cockpit + executor hub (OFF unless ORBITAL_EXECUTOR=1). Stdlib only.
Auth: operator header token or cookie session for read projections;
decision, MCP ping, mailbox/ACP and hub writes require the operator header token.
/hook requires separate Bearer ORBITAL_HOOK_TOKEN. Decisions record-only, bound to the
server-held fresh approval (full SHA+diff), deduped, atomically persisted."""
import collections, hashlib, hmac, ipaddress, json, os, re, socket, threading, time, subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs, quote
from lazy_mcp import LazyMcpError, LazyMcpManager, UnknownMcpServer
PORT = int(os.environ.get("ORBITAL_PORT", "3020"))
START = time.time()
EVENTS = collections.deque(maxlen=50)
BASE = os.path.dirname(os.path.abspath(__file__))
FEED = os.path.join(BASE, "feed.json")
QUEUE = os.path.join(BASE, "queue.json")
MAILBOX = os.path.join(BASE, "mailbox.json")
ACP = os.path.join(BASE, "acp.json")
ACP_ACTIONS = os.path.join(BASE, "acp_actions.json")
DECISIONS = os.path.join(BASE, "decisions.json")
LOCK = threading.Lock()
MAX_CONN = 16
CONN_SEM = threading.BoundedSemaphore(MAX_CONN)  # active connections, acquired pre-thread
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
STATUSES = {"running", "passed", "pending", "failed", "stale", "offline"}
ACTIONS = {"PUSH", "MERGE-GATE", "MERGE", "DEPLOY"}
FEED_MAX_AGE = 1800  # 30m freshness for decisions/fresh label
MAX_POST_BYTES = 65536
_AUTH_FORMS = ("/api/auth/setup", "/api/auth/login")
_AUTH_LOGOUTS = ("/api/auth/logout", "/api/operator/logout")
_AUTH_PATHS = (*_AUTH_FORMS, *_AUTH_LOGOUTS, "/api/operator/session",
               "/api/auth/state", "/install", "/setup", "/login")
_LOGIN_FAILED = '{"error":"invalid credentials"}'


class _AuthRateLimit:
    def __init__(self, limit, window=600, capacity=4096, now=time.monotonic):
        self.limit, self.window, self.capacity, self.now = limit, window, capacity, now
        self.lock = threading.Lock()
        self.entries = {}

    def reserve(self, key):
        # Reserve a slot before credential work, so parallel failures cannot
        # all pass the same check. Do not evict live keys to admit new ones.
        with self.lock:
            now = self.now()
            entry = self.entries.get(key)
            if entry is None or entry[0] <= now:
                if entry is None and len(self.entries) >= self.capacity:
                    self.entries = {k: v for k, v in self.entries.items() if v[0] > now}
                    if len(self.entries) >= self.capacity:
                        return None
                entry = self.entries[key] = [now + self.window, 0]
            if entry[1] >= self.limit:
                return None
            entry[1] += 1
            return entry

    def release(self, key, entry):
        with self.lock:
            if self.entries.get(key) is entry:
                entry[1] -= 1
                if entry[1] == 0:
                    del self.entries[key]


_setup_limit = _AuthRateLimit(5)
_login_limit = _AuthRateLimit(10)
# scrypt uses ~16 MiB per call; keep room for the other request handlers.
_auth_kdf_slots = threading.BoundedSemaphore(4)

def _env(name):
    if os.environ.get(name):
        return os.environ[name]
    for pth in (os.path.join(BASE, "orbital.env"), "/etc/orbital.env"):
        try:
            with open(pth) as f:
                for line in f:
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
    # Node binding: this adapter serves exactly the configured node.
    # An arbitrary leased node name must never route to the same Pi
    # target; unconfigured binding fails closed pre-effect.
    if not _env("ORBITAL_NODE_ID") or node != _env("ORBITAL_NODE_ID"):
        raise AdapterRejected("node not bound to configured adapter target")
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

def _valid_decision_tuple(ap, *, with_pr=True):
    return (isinstance(ap, dict)
            and isinstance(ap.get("repo"), str) and REPO_RE.fullmatch(ap["repo"])
            and _s(ap.get("branch"), 120) and bool(ap["branch"])
            and isinstance(ap.get("sha"), str) and SHA_RE.fullmatch(ap["sha"])
            and isinstance(ap.get("action"), str) and ap["action"] in ACTIONS
            and all(type(ap.get(k)) is int and 0 <= ap[k] < 10**7
                    for k in ("additions", "deletions"))
            and (not with_pr or (type(ap.get("pr")) is int and 0 < ap["pr"] < 10**7)))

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
        # New approvals require a verified PR number and the same tuple
        # schema the persisted receipts are held to.
        if not _valid_decision_tuple(ap): return None
        if "note" in ap and not _s(ap["note"], 500): return None
        node_id = _session_node(ap)
        if ap.get("node_id") is not None and node_id is None: return None
        ap = {"repo": ap["repo"], "pr": ap["pr"], "branch": ap["branch"], "sha": ap["sha"],
              "additions": ap["additions"], "deletions": ap["deletions"],
              "diff": f"+{ap['additions']} / -{ap['deletions']}",
              "action": ap["action"], "note": ap.get("note", "")}
        if node_id is not None:
            ap["node_id"] = node_id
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
    try:  # durability of the rename itself, not just the file bytes
        dfd = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY)
        try: os.fsync(dfd)
        finally: os.close(dfd)
    except Exception:
        pass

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

QSTATUSES = {"queued", "running", "external", "suspect", "done", "failed", "cancelled"}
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
    return bool(EXECUTOR_ON and _env("ORBITAL_MAILBOX_COMPOSE_URL")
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

ACP_STATES = {"running", "idle", "waiting", "done", "failed", "closed", "offline"}
ACP_CAPS = ("steer", "interrupt", "cancel", "permission")
ACP_STATUS_VERSION = 1
ACP_LIFECYCLE_STATES = {
    "starting": "waiting", "ready": "idle", "idle": "idle", "busy": "running",
    "error": "failed", "closing": "waiting", "closed": "closed", "stale": "offline",
}
ACP_ERROR_CLASSES = {
    "none", "rate_limit_429", "upstream_503", "timeout", "adapter_error",
    "context_blocked", "lane_blocked",
}
ACP_VERIFIED_LANES = {
    "sol": ("ccs/gpt-6.2-sol", "high"), "astra": ("ccs/gpt-6.3-astra", "max"),
}
ACP_CLOCK_FIELDS = ("last_activity_at", "silence_seconds", "turn_started_at", "turn_elapsed_seconds")


def _acp_vm_status(d, *, session_id, adapter):
    """Allow-list the VM status, not raw daemon state, errors or credentials."""
    if (not isinstance(d, dict) or type(d.get("schema_version")) is not int
            or d["schema_version"] != ACP_STATUS_VERSION):
        return None
    # Sanitized snapshots omit these fields; raw declarations, if present,
    # must identify the same session and adapter as the enclosing row.
    if ("name" in d and d["name"] != session_id) or ("agent" in d and d["agent"] != adapter):
        return None
    phase, error = d.get("lifecycle"), d.get("error_class")
    if not isinstance(phase, str) or phase not in ACP_LIFECYCLE_STATES:
        return None
    if not isinstance(error, str) or error not in ACP_ERROR_CLASSES:
        return None
    for key in ACP_CLOCK_FIELDS:
        if key not in d:
            return None
        value = d[key]
        if value is not None and (type(value) not in (int, float) or not 0 <= value <= 10**12):
            return None
    started, elapsed, silence = (d[k] for k in ("turn_started_at", "turn_elapsed_seconds", "silence_seconds"))
    if (started is None) != (elapsed is None) or (phase != "busy" and elapsed is not None):
        return None
    if phase == "busy" and silence is not None and (elapsed is None or silence > elapsed):
        return None
    # Durations come from the daemon's monotonic clock at observation time.
    # Never extrapolate from wall timestamps or age a snapshot into a hang.
    severity = "ok"
    if phase == "busy" and silence is not None:
        severity = "hang" if silence >= 600 else "warn" if silence >= 120 else "ok"
    if d.get("silence_state") != severity:
        return None
    # Checkpoint fallback can have lifecycle busy with timing unknown.
    live = d.get("controllable") is True and phase in ("ready", "idle", "busy")
    if not live:
        # Preserve lifecycle and error, but do not portray checkpoint timing
        # or lane verification as a fresh observation from the daemon socket.
        severity = "ok"
    lane = d.get("lane")
    clean_lane = None
    if isinstance(lane, dict) and isinstance(lane.get("role"), str):
        role = lane["role"]
        if role in ACP_VERIFIED_LANES:
            model, thought = ACP_VERIFIED_LANES[role]
            verified = (live and adapter == "pi" and ("role" not in d or d["role"] == role)
                        and lane.get("verified") is True
                        and (lane.get("model"), lane.get("thought")) == (model, thought))
            clean_lane = {"role": role, "verified": verified,
                          "model": model if verified else None, "thought": thought if verified else None}
    # Keep last measured occupancy (never billing or live dispatch evidence).
    usage = d.get("last_usage")
    sample = usage.get("after") if isinstance(usage, dict) and usage.get("fresh_this_turn") is True else None
    clean_usage = None
    if isinstance(sample, dict):
        used, size = sample.get("used"), sample.get("size")
        ts = sample.get("observed_ts")
        if (_qi(used) and _qi(size, lo=1) and type(ts) in (int, float) and 0 < ts <= 10**12):
            clean_usage = {"fresh_this_turn": True, "after": {"used": used, "size": size, "observed_ts": ts}}
    return {"schema_version": ACP_STATUS_VERSION, "lifecycle": phase, "error_class": error,
            **{k: d[k] if live else None for k in ACP_CLOCK_FIELDS}, "silence_state": severity,
            "controllable": live, "lane": clean_lane, "last_usage": clean_usage}

HASH_RE = re.compile(r"^[0-9a-f]{64}$")
def _safe_backend_url(url):
    if url.startswith("https://") or re.match(r"^http://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?(/|$)", url):
        return url
    return ""
def _acp_backend_url():
    return _safe_backend_url(_env("ORBITAL_ACP_BACKEND_URL"))
def _acp_configured():
    """Intercept controls only advertised when the full path exists:
    safe backend URL + separate send-permission token + backend credential.
    Otherwise UI is honestly read-only (no fake live claim)."""
    return bool(EXECUTOR_ON and _acp_backend_url() and _env("ORBITAL_ACP_SEND_TOKEN")
                and _env("ORBITAL_ACP_TOKEN"))
def _acp_perm(d):
    if not isinstance(d, dict): return None
    if not _s(d.get("request_id"), 128) or not d["request_id"]: return None
    if not _s(d.get("tool"), 120) or not d["tool"]: return None
    if not _s(d.get("summary"), 500): return None
    if not (isinstance(d.get("action_hash"), str) and HASH_RE.match(d["action_hash"])): return None
    if not _qi(d.get("expires_at")): return None
    return {"request_id": d["request_id"], "tool": d["tool"], "summary": d["summary"],
            "action_hash": d["action_hash"], "expires_at": d["expires_at"]}
def _session_node(d):
    nid = d.get("node_id")
    return nid if isinstance(nid, str) and NODE_ID_RE.fullmatch(nid) else None
def _acp_session(d, versioned=False):
    # A version marker belongs on the envelope or in vm_status, never
    # on the session row (where ignoring it could grant legacy controls).
    if not isinstance(d, dict) or "schema_version" in d: return None
    if not _s(d.get("id"), 128) or not d["id"]: return None
    if not _s(d.get("label"), 160) or not d["label"]: return None
    if not _s(d.get("adapter"), 80): return None
    if d.get("node_id") is not None and not (
            isinstance(d["node_id"], str)
            and NODE_ID_RE.fullmatch(d["node_id"])):
        return None
    if versioned:
        status = _acp_vm_status(d.get("vm_status"), session_id=d["id"], adapter=d["adapter"])
        if status is None: return None
        # v1 is a monitoring contract, not a control handshake. No v1
        # record may inherit actionable legacy flags, transcript or tokens.
        return {"id": d["id"], "label": d["label"], "adapter": d["adapter"],
                "node_id": _session_node(d),
                "observed_at": d.get("observed_at"),
                "state": ACP_LIFECYCLE_STATES[status["lifecycle"]], "vm_status": status,
                "capabilities": dict.fromkeys(ACP_CAPS, False), "transcript": [], "pending_permissions": []}
    if "vm_status" in d or not isinstance(d.get("state"), str) or d["state"] not in ACP_STATES:
        return None
    caps = d.get("capabilities", {})
    if not isinstance(caps, dict): return None
    ccaps = {}
    for k in ACP_CAPS:
        v = caps.get(k, False)
        if type(v) is not bool: return None
        ccaps[k] = v
    tr = d.get("transcript", [])
    if not isinstance(tr, list) or len(tr) > 50 or any(not _s(x, 2000) for x in tr): return None
    perms = d.get("pending_permissions", [])
    if not isinstance(perms, list) or len(perms) > 10: return None
    cperms = [_acp_perm(x) for x in perms]
    if any(x is None for x in cperms): return None
    if len({p["request_id"] for p in cperms}) != len(cperms): return None
    return {"id": d["id"], "label": d["label"], "adapter": d["adapter"],
            "node_id": _session_node(d),
            "observed_at": d.get("observed_at"),
            "state": d["state"], "capabilities": ccaps, "transcript": tr,
            "pending_permissions": cperms}  # whitelist: env/token/cwd never projected
def validate_acp(d, now=None):
    """Strict ACP session snapshot from collector hook; cleaned or None."""
    now = int(now or time.time())
    if not isinstance(d, dict): return None
    versioned = "schema_version" in d
    if versioned and (type(d["schema_version"]) is not int or d["schema_version"] != ACP_STATUS_VERSION):
        return None
    ca = d.get("collected_at")
    if not _qi(ca) or ca > now + 300 or ca < now - 7 * 86400: return None
    sessions = d.get("sessions")
    if not isinstance(sessions, list) or len(sessions) > 50: return None
    cs = [_acp_session(x, versioned=versioned) for x in sessions]
    if any(x is None for x in cs): return None
    if len({s["id"] for s in cs}) != len(cs): return None
    for row in cs:
        # Per-session observation time is the ordering identity; rows
        # without one (legacy/direct) order at the envelope time.
        obs = row["observed_at"]
        if obs is None:
            row["observed_at"] = ca
        elif not _qi(obs) or obs > now + 300 or obs < now - 7 * 86400 or obs < ca:
            return None
    if cs:
        ca = min(row["observed_at"] for row in cs)
    return {"source": "REAL-ACP", "collected_at": ca, "as_of": ca, "sessions": cs,
            **({"schema_version": ACP_STATUS_VERSION} if versioned else {}),
            "backend_configured": _acp_configured(),
            "steer_semantics": "queued-next-turn"}


def _acp_trim_tombstones(tomb, priority=()):
    """Cap tombstones at newest 1000; priority IDs win timestamp ties
    so a replacement never evicts the IDs it just removed."""
    if len(tomb) <= 1000:
        return tomb
    prio = set(priority)
    ranked = sorted(tomb.items(),
                    key=lambda item: (item[1], item[0] in prio), reverse=True)
    return dict(ranked[:1000])

def _acp_merge(incoming):
    """Merge per session by observed_at while the hook holds LOCK.

    Returns the snapshot to persist, or None if no incoming row is
    provably newer. A delayed batch whose rows cross a newer batch
    updates only rows it actually observed later; it can never revert
    a session to an older observation. Equal-time rows keep the stored
    row, except a versioned row upgrading a legacy row; a stale
    versioned row matching a legacy row is skipped, never emitted
    alongside it under a v1 envelope. Versioned sessions absent from
    a batch are retained only within the freshness window and the
    50-row cap. Rows that leave the snapshot (pruned, evicted, legacy
    dropped) leave an observed_at tombstone (newest 1000 kept) so a
    delayed replay cannot restore them as new. Legacy input replaces
    whole only when newer than every stored row and tombstone.
    Legacy whole replacement raises every known ID's mark to its
    envelope boundary; ordinary v1 departure tombstones at the
    session's own last observation. Never-seen IDs order purely
    per session.
    """
    try:
        with open(ACP) as f:
            current = json.load(f)
    except (FileNotFoundError, ValueError, RecursionError):
        # No usable snapshot to protect; still record a legacy
        # replacement boundary so later legacy writes order after it.
        if "schema_version" not in incoming:
            return dict(incoming, _legacy_boundary=incoming["collected_at"],
                        _observed_tombstones={})
        return incoming
    except OSError:
        return None  # can't establish order if the file can't be read
    if not isinstance(current, dict) or not _qi(current.get("collected_at")) \
            or not isinstance(current.get("sessions"), list):
        if "schema_version" not in incoming:
            return dict(incoming, _legacy_boundary=incoming["collected_at"],
                        _observed_tombstones={})
        return incoming
    stored = {}
    for row in current["sessions"]:
        if isinstance(row, dict) and isinstance(row.get("id"), str):
            obs = row.get("observed_at")
            stored[row["id"]] = (row, obs if _qi(obs) else current["collected_at"])
    raw_tomb = current.get("_observed_tombstones")
    tomb = {k: v for k, v in raw_tomb.items()
            if isinstance(k, str) and _qi(v)} if isinstance(raw_tomb, dict) else {}
    boundary = current.get("_legacy_boundary")
    if not _qi(boundary):
        # Upgrade path: a legacy snapshot persisted before the boundary
        # field existed carries its envelope as the boundary.
        boundary = current["collected_at"] \
            if "schema_version" not in current else -1
    if "schema_version" not in incoming:
        # Guard legacy writes by the last accepted legacy replacement
        # boundary too: a never-seen v1 row admitted below it must not
        # reopen the door to a legacy payload from before it.
        newest = max([current["collected_at"], boundary]
                     + [obs for _, obs in stored.values()] + list(tomb.values()))
        if incoming["collected_at"] <= newest:
            return None
        # Preserve ordering high-water marks across the replacement:
        # omitted stored rows tombstone at their observation, existing
        # tombstones survive, so a delayed replay older than either
        # cannot reappear as new after the schema flips back.
        incoming_ids = {row["id"] for row in incoming["sessions"]}
        # Whole-snapshot boundary for every known ID: omitted rows and
        # existing tombstones alike rise to the replacing envelope, so
        # a second empty replacement still rejects delayed rows from
        # before it. Never-seen IDs are unaffected.
        for row_id in list(tomb):
            if row_id not in incoming_ids:
                tomb[row_id] = max(tomb[row_id], incoming["collected_at"])
        for row_id, (_, obs) in stored.items():
            if row_id not in incoming_ids:
                tomb[row_id] = max(tomb.get(row_id, -1), obs,
                                   incoming["collected_at"])
        departed = [row_id for row_id in stored if row_id not in incoming_ids]
        for row_id in incoming_ids:
            tomb.pop(row_id, None)
        tomb = _acp_trim_tombstones(tomb, priority=departed)
        return dict(incoming, _observed_tombstones=tomb,
                    _legacy_boundary=incoming["collected_at"])
    merged, accepted = [], False
    for row in incoming["sessions"]:
        prior = stored.pop(row["id"], None)
        if prior is None:
            if row["observed_at"] > tomb.get(row["id"], -1):
                merged.append(row); accepted = True
            continue
        old_row, old_obs = prior
        upgrade = "vm_status" not in old_row  # legacy row -> versioned row
        if row["observed_at"] > old_obs or (row["observed_at"] == old_obs and upgrade):
            merged.append(row); accepted = True
        elif not upgrade:
            merged.append(old_row if _qi(old_row.get("observed_at"))
                          else dict(old_row, observed_at=old_obs))
        # Stale versioned row matching a legacy row: skip both rather
        # than persist a legacy row under a v1 envelope; the legacy
        # observation survives as a tombstone below.
        else:
            stored[row["id"]] = prior
    if not accepted:
        return None
    horizon = max(r["observed_at"] for r in incoming["sessions"]) - FEED_MAX_AGE
    retained = [(row, obs) for row, obs in stored.values()
                if isinstance(row.get("vm_status"), dict) and obs >= horizon]
    retained.sort(key=lambda item: item[1], reverse=True)
    kept = retained[:max(0, 50 - len(merged))]
    for old_row, old_obs in kept:
        merged.append(old_row if _qi(old_row.get("observed_at"))
                      else dict(old_row, observed_at=old_obs))
    merged_ids = {r["id"] for r in merged}
    for row_id, (old_row, old_obs) in stored.items():
        if row_id not in merged_ids:
            # Ordinary v1 departure (prune/evict/drop) tombstones at
            # the session's own last observation, so a recovery sample
            # newer than that still lands; only an authoritative
            # legacy whole replacement raises marks to its boundary.
            tomb[row_id] = max(tomb.get(row_id, -1), old_obs)
    departed = [row_id for row_id in stored if row_id not in merged_ids]
    for row_id in merged_ids:
        tomb.pop(row_id, None)
    tomb = _acp_trim_tombstones(tomb, priority=departed)
    out = dict(incoming, sessions=merged, _observed_tombstones=tomb,
               _legacy_boundary=boundary)
    if merged:
        out["collected_at"] = out["as_of"] = min(r["observed_at"] for r in merged)
    return out

def acp_projection(now=None):
    now = int(now or time.time())
    empty = {"sessions": [], "backend_configured": _acp_configured(),
             "steer_semantics": "queued-next-turn",
             "operations": acp_operations()}
    try:
        with open(ACP) as f:
            raw = json.load(f)
    except FileNotFoundError:
        return {"source": "MISSING", "state": "OFFLINE", "as_of": None, **empty}
    except Exception:
        return {"source": "INVALID", "state": "OFFLINE", "as_of": None, **empty}
    d = validate_acp(raw, now=now)
    if d is None:
        return {"source": "INVALID", "state": "OFFLINE", "as_of": None, **empty}
    d["backend_configured"] = _acp_configured()  # env truth, not snapshot claim
    d["state"] = "FRESH" if now - d["collected_at"] <= FEED_MAX_AGE else "STALE"
    registry = machine_registry()
    for session in d["sessions"]:
        path = machine_path(session["node_id"], registry)
        session["machine_path"] = path
        for permission in session["pending_permissions"]:
            permission["machine_path"] = path
    # Durable pending/unknown operations stay visible after refresh even
    # when the permission card is gone (accepted-then-timeout): the user
    # entry must not vanish leaving only an ID in sessionStorage.
    d["operations"] = acp_operations()
    return d

# --- ACP node registry (VM + Oracle + laptop) ---------------------------
# Registration is NOT activation: nodes are read-only health cards until
# the executor gate opens separately. Config lives in server env
# (orbital.env mode 600); probe targets must be loopback/private/tailnet
# so the registry can never become a public-SSRF or exposure surface,
# and secret-shaped keys are rejected outright (bearer tokens stay in
# their own env vars, never in the registry JSON).
NODE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
NODE_ENDPOINTS = {"local", "ssh", "http-tailnet"}
NODE_PROBE_KINDS = {"none", "tcp", "http"}
NODE_CONTEXT_CAP_MAX = 272000
_NODE_KEYS = {"node_id", "label", "machine", "endpoint_type", "probe",
              "context_cap"}
_PROBE_KEYS = {"kind", "host", "port", "path"}
_SECRET_KEY_RE = re.compile(r"token|secret|password|passwd|api[_-]?key|bearer|credential", re.I)
DEFAULT_NODES = [
    {"node_id": "muse-vm", "label": "Muse VM", "machine": "htch-runtime",
     "endpoint_type": "local", "probe": {"kind": "none"},
     "context_cap": NODE_CONTEXT_CAP_MAX},
    {"node_id": "oracle", "label": "Oracle", "machine": "ther12k",
     "endpoint_type": "ssh",
     "probe": {"kind": "http", "host": "127.0.0.1", "port": PORT,
               "path": "/healthz"},
     "context_cap": NODE_CONTEXT_CAP_MAX},
    {"node_id": "laptop", "label": "Laptop", "machine": "kiranitrore",
     "endpoint_type": "http-tailnet", "probe": {"kind": "none"},
     "context_cap": NODE_CONTEXT_CAP_MAX},
]

def _private_host(host):
    """Loopback / RFC1918 / CGNAT-tailnet (100.64/10) literal IPs only.
    Hostnames are rejected: DNS answers are not a trust boundary."""
    try:
        ip = ipaddress.ip_address(host)
    except Exception:
        return False
    # Explicit allowlist only: ip.is_private also admits link-local,
    # unspecified and documentation ranges, which are not node targets.
    return any(ip in ipaddress.ip_network(net) for net in (
        "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
        "100.64.0.0/10", "::1/128", "fc00::/7"))

def _clean_probe(p):
    if not isinstance(p, dict) or set(p) - _PROBE_KEYS:
        return None
    if any(_SECRET_KEY_RE.search(k) for k in p):
        return None
    kind = p.get("kind", "none")
    if not isinstance(kind, str) or kind not in NODE_PROBE_KINDS:
        return None
    if kind == "none":
        return {"kind": "none"} if set(p) <= {"kind"} else None
    host, port = p.get("host"), p.get("port")
    if not _s(host, 64) or not _private_host(host):
        return None
    if type(port) is not int or not 1 <= port <= 65535:
        return None
    out = {"kind": kind, "host": host, "port": port}
    if kind == "http":
        # HTTP probes are loopback-only (self health); remote nodes get
        # a bare TCP connect, never an HTTP request with our identity.
        if not ipaddress.ip_address(host).is_loopback:
            return None
        path = p.get("path", "/healthz")
        if not _s(path, 128) or not re.fullmatch(r"/[A-Za-z0-9_./-]*", path):
            return None
        out["path"] = path
    elif "path" in p:
        return None
    return out

def parse_nodes(raw):
    """Strict ORBITAL_NODES JSON -> (nodes, error). Empty raw = defaults.
    Any invalid entry fails the whole registry closed (error surfaced,
    no partial trust) rather than silently dropping a bound node."""
    if not raw:
        return [dict(n, probe=dict(n["probe"])) for n in DEFAULT_NODES], None
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "'\"":
        raw = raw[1:-1]  # orbital.env reader preserves shell-style quotes
    try:
        data = json.loads(raw)
    except Exception:
        return None, "ORBITAL_NODES is not valid JSON"
    if not isinstance(data, list) or not 1 <= len(data) <= 16:
        return None, "ORBITAL_NODES must be a list of 1..16 nodes"
    out, seen = [], set()
    for n in data:
        if not isinstance(n, dict) or set(n) - _NODE_KEYS:
            return None, "node entry has unknown keys"
        if any(_SECRET_KEY_RE.search(k) for k in n):
            return None, "node entry must not carry secrets"
        nid = n.get("node_id")
        if not _s(nid, 64) or not NODE_ID_RE.fullmatch(nid) or nid in seen:
            return None, "bad or duplicate node_id"
        seen.add(nid)
        if not _s(n.get("label"), 80) or not n["label"]:
            return None, "bad node label"
        if not _s(n.get("machine"), 80) or not n["machine"]:
            return None, "bad node machine"
        if not isinstance(n.get("endpoint_type"), str) \
                or n["endpoint_type"] not in NODE_ENDPOINTS:
            return None, "bad endpoint_type"
        cap = n.get("context_cap", NODE_CONTEXT_CAP_MAX)
        if type(cap) is not int or not 1000 <= cap <= NODE_CONTEXT_CAP_MAX:
            return None, "context_cap must be <= 272000"
        probe = _clean_probe(n.get("probe", {"kind": "none"}))
        if probe is None:
            return None, "bad probe (private/tailnet host, http loopback only)"
        out.append({"node_id": nid, "label": n["label"],
                    "machine": n["machine"],
                    "endpoint_type": n["endpoint_type"], "probe": probe,
                    "context_cap": cap})
    return out, None

def machine_registry():
    nodes, _ = parse_nodes(_env("ORBITAL_NODES"))
    return {n["node_id"]: n for n in nodes or []}

def _machine_role(state, node_id=None, node=None):
    return {"state": state, "node_id": node_id,
            "label": node["label"] if node else None,
            "machine": node["machine"] if node else None}

def machine_path(node_id, registry=None):
    """Describe roles and registered identity, never device detection or health."""
    registry = machine_registry() if registry is None else registry
    service_id = _session_node({"node_id": _env("ORBITAL_SERVICE_NODE_ID") or "oracle"})
    service, work = registry.get(service_id), registry.get(node_id)
    return {"client": {"kind": "operator-client"},
            "service": _machine_role("registered" if service else "unregistered",
                                     service_id, service),
            "work": _machine_role("registered" if work else
                                  "unregistered" if node_id else "unbound",
                                  node_id, work)}

def _recorded_machine_path(rec):
    # Captured server-side, never replaced by current registry values.
    path = rec.get("machine_path") or {}
    result = {"client": {"kind": "operator-client"}}
    for key, fallback_id in (("service", None), ("work", _session_node(rec))):
        role = path.get(key) if isinstance(path, dict) else None
        state = role.get("state") if isinstance(role, dict) else None
        if state == "registered" and _s(role.get("label"), 80) and _s(role.get("machine"), 80):
            result[key] = _machine_role(state, _session_node(role), role)
        elif state in ("unregistered", "unbound"):
            result[key] = _machine_role(state, _session_node(role))
        else:
            result[key] = _machine_role("not_recorded", fallback_id)
    return result

def _decision_digest(fields):
    return hashlib.sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest()

def _decision_identity(ap, *, with_pr=True):
    fields = ("repo", "branch", "sha", "action", "additions", "deletions")
    want = {k: ap[k] for k in fields}
    if with_pr:
        want["pr"] = ap["pr"]
    return want, _decision_digest(want)

def _valid_recorded_role(role, *, service=False):
    if not isinstance(role, dict) or set(role) != {"state", "node_id", "label", "machine"}:
        return False
    state, node_id = role["state"], role["node_id"]
    if node_id is not None and _session_node(role) is None:
        return False
    if state == "registered":
        return node_id is not None and all(_s(role[k], 80) and role[k] for k in ("label", "machine"))
    if state == "unregistered" and (node_id is not None or service):
        # The writer can record an unknown service ID if its configuration is invalid.
        return role == _machine_role("unregistered", node_id)
    return not service and role == _machine_role("unbound")

def _valid_decision_path(rec):
    if "machine_path" not in rec and "node_id" not in rec:
        return True  # pre-machine-identity receipt; never infer a binding
    path = rec.get("machine_path")
    if ("node_id" not in rec or not isinstance(path, dict)
            or set(path) != {"client", "service", "work"}
            or path["client"] != {"kind": "operator-client"}):
        return False
    service, work = path["service"], path["work"]
    if not _valid_recorded_role(service, service=True) or not _valid_recorded_role(work):
        return False
    # Both roles came from one registry snapshot. Check internal consistency,
    # not the live registry or feed, which may have changed since recording.
    node_id = rec["node_id"]
    return (work["node_id"] == node_id
            and (node_id is None or service["node_id"] != node_id or service == work))

def _decision_json_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate decision store field")
    return obj

def _decision_records():
    try:
        with open(DECISIONS) as f:
            records = json.load(f, object_pairs_hook=_decision_json_object)
    except FileNotFoundError:
        return []
    if not isinstance(records, list):
        raise ValueError("corrupt decision store")
    verdicts, seen_ids = {}, set()
    for rec in records:
        with_pr = isinstance(rec, dict) and "pr" in rec
        if (not _valid_decision_tuple(rec, with_pr=with_pr)
                or rec.get("decision") not in ("approve", "reject")
                or rec.get("executed") is not False or not _valid_decision_path(rec)
                or (not with_pr and ("node_id" in rec or "machine_path" in rec))):
            raise ValueError("corrupt decision record")
        want, key = _decision_identity(rec, with_pr=with_pr)
        digest = rec.get("dedupe")
        # Older receipts predate mandatory PR identity. Verify their original
        # digest without re-keying or attributing them to today's approval.
        legacy_key = _decision_digest({**want, "decision": rec["decision"]}) if not with_pr else None
        if not isinstance(digest, str) or (digest != key and digest != legacy_key):
            raise ValueError("corrupt decision digest")
        if rec.get("id") != digest[:16]:
            raise ValueError("corrupt decision receipt id")
        if rec["id"] in seen_ids:
            raise ValueError("duplicate decision receipt id")
        if key in verdicts and verdicts[key] != rec["decision"]:
            raise ValueError("contradictory decision receipts")
        # Pre-PR writers used two digest formats in succession; both could
        # legitimately have recorded the same verdict for one tuple.
        verdicts[key] = rec["decision"]
        seen_ids.add(rec["id"])
    return records

def _find_decision(records, key):
    for rec in records:
        if rec["dedupe"] == key:
            return rec
        if rec["id"] == key[:16]:
            raise ValueError("decision receipt id conflict")
    return None

def _decision_receipt(rec):
    return {"ok": True, "id": rec["id"], "decision": rec["decision"],
            "executed": False, "machine_path": _recorded_machine_path(rec)}

def feed_projection():
    result = feed()
    approval = result["approval"]
    if approval is not None:
        approval["machine_path"] = machine_path(approval.get("node_id"))
        _, key = _decision_identity(approval)
        try:
            rec = _find_decision(_decision_records(), key)
            if rec is not None:
                approval["receipt"] = _decision_receipt(rec)
        except (OSError, ValueError, RecursionError):
            approval["receipt_unavailable"] = True
    return result

def _probe_node(node, connect=None, http_get=None, timeout=2.0):
    """Read-only reachability. Returns (status, latency_ms|None).
    status: reachable | unreachable | unknown (no probe configured —
    never dressed up as healthy)."""
    probe = node["probe"]
    if probe["kind"] == "none":
        return "unknown", None
    t0 = time.monotonic()
    try:
        if probe["kind"] == "tcp":
            if connect is not None:
                connect(probe["host"], probe["port"], timeout)
            else:
                with socket.create_connection(
                        (probe["host"], probe["port"]), timeout=timeout):
                    pass
        else:
            if http_get is not None:
                code = http_get(probe["host"], probe["port"], probe["path"],
                                timeout)
            else:
                with socket.create_connection(
                        (probe["host"], probe["port"]), timeout=timeout) as s:
                    s.sendall(("GET %s HTTP/1.0\r\nHost: localhost\r\n\r\n"
                               % probe["path"]).encode())
                    code = int(s.recv(64).split()[1])
            if code != 200:
                return "unreachable", None
    except Exception:
        return "unreachable", None
    return "reachable", round((time.monotonic() - t0) * 1000, 1)

_nodes_cache = {"at": 0, "value": None, "last_seen": {}}
_nodes_lock = threading.Lock()

def mcp_registry(raw):
    """Server-local, all-or-nothing registration. No child processes here."""
    mgr = LazyMcpManager()
    try:
        entries = json.loads(raw or "[]")
        if not isinstance(entries, list):
            raise ValueError
        for entry in entries:
            if not isinstance(entry, dict):
                raise ValueError
            mgr.register(entry["name"], entry["argv"], entry.get("idle_timeout", 300))
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
        return LazyMcpManager(), "ORBITAL_MCP_SERVERS invalid"
    return mgr, None

def mcp_projection(mgr, err):
    out = mgr.status()
    out["executor"] = EXECUTOR_STATE
    if err:
        out["error"] = err
    return out

def nodes_projection(now=None, probe_fn=None, sessions=None):
    """Node cards: registry + cached probe (30s) + bound ACP sessions.
    Sessions without a node_id are reported as unbound, never guessed
    onto a node. Probe host/port are NOT projected (tailnet topology
    stays server-side); only kind + status + latency + last-seen."""
    now = int(now or time.time())
    nodes, err = parse_nodes(_env("ORBITAL_NODES"))
    if err:
        return {"nodes": [], "error": err, "executor": EXECUTOR_STATE,
                "unbound_sessions": 0, "as_of": now}
    sessions_as_of = None
    if sessions is None:
        proj = acp_projection(now=now)
        sessions = proj.get("sessions", [])
        sessions_as_of = proj.get("as_of")
    with _nodes_lock:
        cache = _nodes_cache
        # Cache identity includes the probe target: reconfiguring a
        # node (e.g. tcp -> none) must not serve the old status.
        cache_key = [(n["node_id"], n["probe"]["kind"],
                      n["probe"].get("host"), n["probe"].get("port"),
                      n["probe"].get("path")) for n in nodes]
        fresh = (probe_fn is None and cache["value"] is not None
                 and now - cache["at"] < 30
                 and cache.get("key") == cache_key)
        probed = cache["value"] if fresh else None
        if probed is None:
            probed = []
            for n in nodes:
                status, latency = (probe_fn(n) if probe_fn
                                   else _probe_node(n))
                if status == "reachable":
                    cache["last_seen"][repr(cache_key[len(probed)])] = now
                probed.append({"node_id": n["node_id"], "status": status,
                               "latency_ms": latency, "checked_at": now})
            if probe_fn is None:
                cache["at"], cache["value"], cache["key"] = now, probed, cache_key
        last_seen = dict(cache["last_seen"])
    by_id = {p["node_id"]: p for p in probed}
    bound = {}
    unbound = 0
    for s in sessions:
        nid = s.get("node_id")
        if nid in by_id:
            bound.setdefault(nid, []).append(
                {"id": s["id"], "label": s["label"], "state": s["state"],
                 "adapter": s["adapter"]})
        else:
            unbound += 1
    out = []
    for i, n in enumerate(nodes):
        p = by_id[n["node_id"]]
        seen = last_seen.get(repr(cache_key[i]))
        out.append({
            "node_id": n["node_id"], "label": n["label"],
            "machine": n["machine"], "endpoint_type": n["endpoint_type"],
            "context_cap": n["context_cap"],
            "probe_kind": n["probe"]["kind"], "status": p["status"],
            "latency_ms": p["latency_ms"], "checked_at": p["checked_at"],
            "last_seen": seen,
            "stale": seen is None or now - seen > 300,
            "sessions": bound.get(n["node_id"], []),
            # Session rows inherit snapshot age; a reachable probe must
            # not dress an hour-old snapshot up as live sessions.
            "sessions_as_of": sessions_as_of,
            "sessions_stale": bool(bound.get(n["node_id"])) and (
                sessions_as_of is None
                or now - sessions_as_of > FEED_MAX_AGE),
        })
    return {"nodes": out, "error": None, "executor": EXECUTOR_STATE,
            "unbound_sessions": unbound, "as_of": now}


def validate_acp_action(d, proj, now=None):
    """Return (cleaned, None) or (None, error). Approval is bound to the
    server-held pending permission: request_id + action_hash + expiry must
    match exactly; capability flags gate every action."""
    now = int(now or time.time())
    if not isinstance(d, dict): return None, "bad action"
    action = d.get("action")
    if action not in ("steer", "interrupt", "cancel", "approve", "deny"):
        return None, "bad action"
    if not _s(d.get("session_id"), 128) or not d["session_id"]:
        return None, "bad session"
    sess = next((s for s in proj.get("sessions", []) if s["id"] == d["session_id"]), None)
    if sess is None: return None, "unknown session"
    # Node binding: an action addressed to a node may only reach a
    # session bound to that exact node; unbound sessions accept no
    # node-addressed action (never routed by guess).
    if "node_id" in d and d["node_id"] is not None:
        if not (isinstance(d["node_id"], str)
                and NODE_ID_RE.fullmatch(d["node_id"])):
            return None, "bad node_id"
        if sess.get("node_id") != d["node_id"]:
            return None, "session not bound to node"
    cap = {"steer": "steer", "interrupt": "interrupt", "cancel": "cancel",
           "approve": "permission", "deny": "permission"}[action]
    if not sess["capabilities"].get(cap):
        return None, "capability not supported by adapter"
    out = {"session_id": sess["id"], "action": action,
           "node_id": sess.get("node_id")}
    if action == "steer":
        if not _s(d.get("text"), 8000) or not d["text"].strip():
            return None, "steer text required"
        out["text"] = d["text"]
    if action in ("approve", "deny"):
        perm = next((p for p in sess["pending_permissions"]
                     if p["request_id"] == d.get("request_id")), None)
        if perm is None: return None, "no such pending permission"
        if d.get("action_hash") != perm["action_hash"]:
            return None, "action hash mismatch"
        if d.get("expires_at") != perm["expires_at"] or type(d.get("expires_at")) is not int:
            return None, "expiry mismatch"
        if not (now < perm["expires_at"] <= now + 600):
            return None, "permission expired or expiry too far"
        out.update({"request_id": perm["request_id"],
                    "action_hash": perm["action_hash"],
                    "expires_at": perm["expires_at"]})
    return out, None

OP_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
def _acp_ops_load():
    """Durable operation/audit records. Missing file = empty; a present
    but unreadable/corrupt store raises so dispatch fails closed BEFORE
    sending (silently resetting it would lose dedupe identity)."""
    try:
        with open(ACP_ACTIONS) as f:
            ops = json.load(f)
    except FileNotFoundError:
        return []
    if not isinstance(ops, list) or any(not isinstance(r, dict) for r in ops):
        raise ValueError("corrupt acp action store")
    return ops
def _acp_ops_save(ops):
    # Retention must never evict a pending/unknown operation: losing its
    # identity would let a retry re-send an action that may have applied.
    keep = ops[-200:]
    keep_ids = {id(r) for r in keep}
    keep = [r for r in ops if r.get("state") in ("pending", "unknown")
            and id(r) not in keep_ids] + keep
    atomic_write(ACP_ACTIONS, keep)
def _acp_fingerprint(clean):
    # node_id omitted when unbound so pre-registry stored fingerprints
    # still match; a bound node is part of the operation identity.
    ident = {"session_id": clean["session_id"], "action": clean["action"]}
    if clean.get("node_id"):
        ident["node_id"] = clean["node_id"]
    return hashlib.sha256(json.dumps(
        {**ident,
         "request_id": clean.get("request_id"),
         "action_hash": clean.get("action_hash"),
         "text_hash": hashlib.sha256(clean["text"].encode()).hexdigest()
                      if clean.get("text") else None},
        sort_keys=True).encode()).hexdigest()
def _fp_matches(rec, clean):
    """Stored fingerprint vs retry. A retry that omits node_id (old UI)
    inherits the stored record's bound node; an explicit different
    node never matches (cross-node identity stays distinct)."""
    if rec.get("fingerprint") == _acp_fingerprint(clean):
        return True
    if not clean.get("node_id") and rec.get("node_id"):
        return rec.get("fingerprint") == _acp_fingerprint(
            {**clean, "node_id": rec["node_id"]})
    return False
def _acp_resp(rec, deduped=False, requested=None):
    # requested_operation_id correlates a dedupe-alias receipt (stored
    # op A) back to the caller's requested op B so the UI can clear B's
    # pending entry on a terminal alias result instead of retaining it.
    return {"ok": rec["state"] == "confirmed", "id": rec["id"],
            "operation_id": rec["operation_id"],
            "requested_operation_id": requested or rec["operation_id"],
            "action": rec["action"], "session_id": rec["session_id"],
            "node_id": _session_node(rec),
            "machine_path": _recorded_machine_path(rec),
            "state": rec["state"], "deduped": deduped}
def acp_operations():
    """Whitelisted durable pending/unknown operations for the UI.
    No steer text, token, fingerprint or action hash is projected."""
    try:
        ops = _acp_ops_load()
    except Exception:
        return []
    out = []
    for r in ops:
        if r.get("state") not in ("pending", "unknown"):
            continue
        if not (isinstance(r.get("operation_id"), str)
                and OP_ID_RE.match(r["operation_id"])):
            continue
        if r.get("action") not in ("steer", "interrupt", "cancel",
                                   "approve", "deny"):
            continue
        if not _s(r.get("session_id"), 128) or not r["session_id"]:
            continue
        out.append({"operation_id": r["operation_id"],
                    "session_id": r["session_id"], "action": r["action"],
                    "node_id": _session_node(r),
                    "machine_path": _recorded_machine_path(r),
                    "request_id": r.get("request_id")
                    if _s(r.get("request_id"), 128) else None,
                    "state": r["state"],
                    "updated_at": r.get("updated_at")
                    if _qi(r.get("updated_at")) else None})
    return out[-50:]
def acp_status_only(operation_id, status_fn=None, now=None):
    """Authenticated status-only reconcile by stored identity alone:
    the client supplies ONLY operation_id; session/action/request/hash
    come from the stored record, never from the request, and nothing
    is ever dispatched (not_found stays unknown here, re-dispatch is a
    separate explicitly revalidated action). Caller authenticates."""
    now = int(now or time.time())
    if not (isinstance(operation_id, str) and OP_ID_RE.match(operation_id)):
        return 400, {"error": "operation_id required"}
    try:
        ops = _acp_ops_load()
    except Exception:
        return 500, {"error": "audit store unreadable; action not sent"}
    rec = next((r for r in ops if r.get("operation_id") == operation_id), None)
    if rec is None:
        return 404, {"error": "unknown operation"}
    if rec.get("state") == "confirmed":
        return 200, _acp_resp(rec, deduped=True)
    if rec.get("state") == "rejected":
        return 502, _acp_resp(rec, deduped=True)
    state = None
    if status_fn is not None:
        try: state = status_fn(operation_id)
        except Exception: state = None
    if state in ("confirmed", "rejected"):
        rec["state"] = state; rec["updated_at"] = now
        try: _acp_ops_save(ops)
        except Exception: pass  # retry reconciles again; backend is truth
        return (200 if state == "confirmed" else 502), _acp_resp(rec, deduped=True)
    rec["state"] = "unknown"
    return 202, _acp_resp(rec, deduped=True)
def validate_acp_action_shape(d):
    """Shape-only validation (no current projection): enough to bind a
    retry to its stored operation identity/fingerprint for read-only
    reconciliation. Current session/capability/permission/expiry are
    revalidated separately before any NEW dispatch or re-dispatch."""
    if not isinstance(d, dict): return None, "bad action"
    action = d.get("action")
    if action not in ("steer", "interrupt", "cancel", "approve", "deny"):
        return None, "bad action"
    if not _s(d.get("session_id"), 128) or not d["session_id"]:
        return None, "bad session"
    out = {"session_id": d["session_id"], "action": action}
    if "node_id" in d and d["node_id"] is not None:
        if not (isinstance(d["node_id"], str)
                and NODE_ID_RE.fullmatch(d["node_id"])):
            return None, "bad node_id"
        out["node_id"] = d["node_id"]
    if action == "steer":
        if not _s(d.get("text"), 8000) or not d["text"].strip():
            return None, "steer text required"
        out["text"] = d["text"]
    if action in ("approve", "deny"):
        if not _s(d.get("request_id"), 128) or not d["request_id"]:
            return None, "bad request"
        if not (isinstance(d.get("action_hash"), str)
                and HASH_RE.match(d["action_hash"])):
            return None, "bad action hash"
        if type(d.get("expires_at")) is not int:
            return None, "bad expiry"
        out.update({"request_id": d["request_id"],
                    "action_hash": d["action_hash"],
                    "expires_at": d["expires_at"]})
    return out, None
def _acp_dedupe(clean, legacy=False):
    ident = {k: clean[k] for k in ("session_id", "request_id", "action_hash")}
    if not legacy and clean.get("node_id"):
        ident["node_id"] = clean["node_id"]
    return hashlib.sha256(json.dumps(
        ident, sort_keys=True).encode()).hexdigest()
def _dedupe_matches(prior, clean):
    if prior.get("dedupe") == _acp_dedupe(clean):
        # New-format records: node is inside the hash. A stored record
        # that explicitly carries a different node never matches.
        return prior.get("node_id") in (None, clean.get("node_id")) \
            or "node_id" not in prior
    # No inheritance here: dedupe is only consulted for a NEW operation
    # id, so an unaddressed request must resolve against the live
    # session binding, never borrow a prior node's confirmed receipt.
    # (Same-operation retries inherit via _fp_matches instead.)
    # Pre-registry record (no node field): only an unaddressed retry
    # may reconcile it; a node-addressed action is a distinct identity
    # and must revalidate against the live permission instead.
    return ("node_id" not in prior and not clean.get("node_id")
            and prior.get("dedupe") == _acp_dedupe(clean, legacy=True))
def acp_reconcile(clean, operation_id, status_fn=None, now=None,
                  resolve_node=None):
    """Read-only status/reconciliation for a STORED operation, split from
    new dispatch: never consults the current projection, so an accepted
    approval whose pending permission has since been removed still
    resolves via authoritative backend status. Caller must authenticate
    first. Returns None when no stored operation matches (caller may
    validate current projection and dispatch new), (0, {...}) when the
    backend authoritatively reports not_found (caller must revalidate
    current permission/expiry before any re-dispatch mutation), else
    (http_code, body)."""
    now = int(now or time.time())
    if not (isinstance(operation_id, str) and OP_ID_RE.match(operation_id)):
        return 400, {"error": "operation_id required"}
    try:
        ops = _acp_ops_load()
    except Exception:
        return 500, {"error": "audit store unreadable; action not sent"}
    rec = next((r for r in ops if r.get("operation_id") == operation_id), None)
    if rec is not None and not _fp_matches(rec, clean):
        return 409, {"error": "operation_id already used for a different action"}
    if rec is None and clean["action"] in ("approve", "deny"):
        if not clean.get("node_id") and resolve_node is not None:
            # New unaddressed operation: resolve the CURRENT binding
            # before permission dedupe, so an unbound/legacy receipt
            # is never inherited by a now-bound session (and a bound
            # receipt only matches its own node). Unresolvable (stale
            # snapshot / unknown session) skips dedupe entirely; the
            # caller then fails closed on fresh-projection validation.
            ok, node_id = resolve_node(clean["session_id"])
            if not ok:
                return None
            if node_id:
                clean = {**clean, "node_id": node_id}
        for prior in ops:
            if _dedupe_matches(prior, clean) and \
               prior.get("state") in ("pending", "unknown", "confirmed"):
                if prior.get("action") != clean["action"]:
                    return 409, {"error": "permission already decided differently"}
                rec = prior  # reconcile the stored decision, never re-send
                break
    if rec is None:
        return None
    if rec["state"] == "confirmed":
        return 200, _acp_resp(rec, deduped=True, requested=operation_id)
    if rec["state"] == "rejected":
        return 502, _acp_resp(rec, deduped=True, requested=operation_id)
    state = None
    if status_fn is not None:
        try: state = status_fn(rec["operation_id"])
        except Exception: state = None
    if state in ("confirmed", "rejected"):
        rec["state"] = state; rec["updated_at"] = now
        try: _acp_ops_save(ops)
        except Exception: pass  # retry reconciles again; backend is truth
        return (200 if state == "confirmed" else 502), _acp_resp(rec, deduped=True, requested=operation_id)
    if state == "not_found":
        return 0, {"redispatch": True, "operation_id": rec["operation_id"]}
    rec["state"] = "unknown"
    return 202, _acp_resp(rec, deduped=True, requested=operation_id)
def acp_dispatch(clean, operation_id, post_fn, status_fn=None, now=None,
                 requested_id=None):
    """One durable operation identity across attempts for every mutating
    ACP action (steer/interrupt/cancel/approve/deny).

    The pending record is persisted BEFORE the backend is called; if that
    write fails nothing is sent. A timeout/network error or backend 5xx
    after the request left is UNKNOWN, never a definite failure, and a
    retry with the same operation_id reconciles via the authoritative
    backend status (status_fn) instead of re-sending; only an explicit
    backend 'not_found' permits a re-send, still under the same identity.
    Backend 4xx is a definite rejection. Returns (http_code, body)."""
    now = int(now or time.time())
    if not (isinstance(operation_id, str) and OP_ID_RE.match(operation_id)):
        return 400, {"error": "operation_id required"}
    try:
        ops = _acp_ops_load()
    except Exception:
        return 500, {"error": "audit store unreadable; action not sent"}
    fp = _acp_fingerprint(clean)
    rec = next((r for r in ops if r.get("operation_id") == operation_id), None)
    if rec is not None and not _fp_matches(rec, clean):
        return 409, {"error": "operation_id already used for a different action"}
    if rec is None and clean["action"] in ("approve", "deny"):
        dedupe = _acp_dedupe(clean)
        for prior in ops:
            if _dedupe_matches(prior, clean) and \
               prior.get("state") in ("pending", "unknown", "confirmed"):
                if prior.get("action") != clean["action"]:
                    return 409, {"error": "permission already decided differently"}
                code = 200 if prior["state"] == "confirmed" else 202
                return code, _acp_resp(prior, deduped=True, requested=requested_id or operation_id)
    else:
        dedupe = rec.get("dedupe") if rec else None
    if rec is not None:
        if rec["state"] == "confirmed":
            return 200, _acp_resp(rec, deduped=True, requested=requested_id or operation_id)
        if rec["state"] == "rejected":
            return 502, _acp_resp(rec, deduped=True, requested=requested_id or operation_id)
        # pending/unknown: reconcile, never blindly re-send.
        state = None
        if status_fn is not None:
            try: state = status_fn(operation_id)
            except Exception: state = None
        if state in ("confirmed", "rejected"):
            rec["state"] = state; rec["updated_at"] = now
            try: _acp_ops_save(ops)
            except Exception: pass  # retry reconciles again; state is backend truth
            return (200 if state == "confirmed" else 502), _acp_resp(rec, deduped=True, requested=requested_id or operation_id)
        if state != "not_found":
            rec["state"] = "unknown"
            return 202, _acp_resp(rec, deduped=True, requested=requested_id or operation_id)
        # Backend authoritatively has no such operation: safe to send
        # under the SAME durable identity below.
    else:
        rec = {"id": hashlib.sha256(operation_id.encode()).hexdigest()[:16],
               "operation_id": operation_id, "fingerprint": fp,
               "dedupe": dedupe, "state": "pending", "attempts": 0,
               "ts": now, "updated_at": now, "operator": OPERATOR_ID,
               "session_id": clean["session_id"], "action": clean["action"],
               "node_id": clean.get("node_id"),
               "machine_path": machine_path(clean.get("node_id")),
               "request_id": clean.get("request_id"),
               "action_hash": clean.get("action_hash"),
               "expires_at": clean.get("expires_at")}  # no steer text stored
        ops.append(rec)
    if rec.get("node_id") != clean.get("node_id"):
        # Binding changed since the stored operation (session unbound
        # or moved nodes): never redispatch under a different binding.
        return 409, {"error": "node binding changed; redispatch refused"}
    rec["attempts"] = int(rec.get("attempts") or 0) + 1
    rec["state"] = "pending"; rec["updated_at"] = now
    try:
        _acp_ops_save(ops)  # durable identity BEFORE the remote action
    except Exception:
        return 500, {"error": "audit persist failed; action not sent"}
    payload = {**clean, "operation_id": operation_id,
               "operator": OPERATOR_ID, "ts": now}
    try:
        code, _body = post_fn(payload)
    except Exception:
        # Request may have been accepted before the timeout/error.
        rec["state"] = "unknown"; rec["updated_at"] = int(time.time())
        try: _acp_ops_save(ops)
        except Exception: pass
        return 202, _acp_resp(rec, requested=requested_id or operation_id)
    if 200 <= code < 300:
        rec["state"] = "confirmed"; rec["updated_at"] = int(time.time())
        try:
            _acp_ops_save(ops)
        except Exception:
            # Backend applied it; local record stays pending on disk, so
            # report unknown and let a same-identity retry reconcile.
            rec["state"] = "unknown"
            return 202, _acp_resp(rec, requested=requested_id or operation_id)
        return 200, _acp_resp(rec, requested=requested_id or operation_id)
    if code >= 500:
        rec["state"] = "unknown"; rec["updated_at"] = int(time.time())
        try: _acp_ops_save(ops)
        except Exception: pass
        return 202, _acp_resp(rec, requested=requested_id or operation_id)
    rec["state"] = "rejected"; rec["updated_at"] = int(time.time())
    try: _acp_ops_save(ops)
    except Exception: pass
    return 502, _acp_resp(rec, requested=requested_id or operation_id)

HTML = r"""<!doctype html><html lang="id" data-theme="dark"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>ORBITAL Console</title>
<style>
:root{--bg:#0A0A0B;--surface:#121214;--elev:#1A1A1E;--hover:#232329;--border:#2E2E35;--text:#F2F2F4;--sec:#B8B8C2;--mut:#9A9AA6;--accent:#FFB36B;--onacc:#171310;--run:#FFB36B;--pass:#D8D8E0;--pend:#FFB36B;--fail:#FF858D;--stale:#C9C9D4;--off:#8A8A96;--shadow:0 12px 32px rgba(0,0,0,.5);--composer-h:176px;--tabbar-h:0px;--r:10px}
[data-theme=light]{--bg:#F4F4F5;--surface:#FFFFFF;--elev:#FAFAFA;--hover:#ECECF0;--border:#DEDEE4;--text:#17171A;--sec:#3F3F46;--mut:#5C5C66;--accent:#9A5B13;--onacc:#FFFFFF;--run:#9A5B13;--pass:#27272A;--pend:#9A5B13;--fail:#B42338;--stale:#52525B;--off:#71717A;--shadow:0 12px 32px rgba(20,20,25,.14)}
*{box-sizing:border-box}html{scrollbar-color:var(--border) transparent}
body{margin:0;background:var(--bg);color:var(--text);font:14px/20px Inter,system-ui,-apple-system,sans-serif;-webkit-font-smoothing:antialiased;overflow-x:hidden;display:flex;flex-direction:column;height:100dvh}
::-webkit-scrollbar{width:8px;height:8px}::-webkit-scrollbar-thumb{background:var(--border);border-radius:8px}
button{min-height:44px;padding:8px 14px;border-radius:8px;border:1px solid var(--border);background:var(--elev);color:var(--text);cursor:pointer;font:inherit}
button:hover:not(:disabled){background:var(--hover)}button.primary{background:var(--accent);color:var(--onacc);border-color:var(--accent);font-weight:700}
button.danger:hover:not(:disabled){border-color:var(--fail);color:var(--fail)}button:disabled{opacity:.45;cursor:default}
button:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible,[tabindex]:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
input,select{font:inherit;color:var(--text);background:var(--elev);border:1px solid var(--border);border-radius:8px;min-height:44px;padding:8px 12px;min-width:0}
textarea{width:100%;font:inherit;color:var(--text);background:var(--elev);border:1px solid var(--border);border-radius:8px;padding:8px 12px;resize:vertical}
input::placeholder,textarea::placeholder{color:var(--mut)}a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
/* --- top status bar --- */
header{position:sticky;top:0;z-index:50;display:flex;gap:8px;align-items:center;padding:8px 12px;border-bottom:1px solid var(--border);background:color-mix(in srgb,var(--surface) 94%,transparent);backdrop-filter:blur(10px);flex-wrap:wrap}
.logo{display:flex;align-items:center;gap:10px}.orbit{width:28px;height:28px;border:2px solid var(--accent);border-radius:50%;position:relative;flex:none}
.orbit:after{content:"";position:absolute;inset:8px;background:var(--accent);border-radius:50%}.orbit i{position:absolute;top:-4px;right:1px;width:7px;height:7px;background:var(--text);border-radius:50%}
h1{font-size:16px;letter-spacing:.14em;margin:0;line-height:1.15}h1 small{display:block;font-size:10px;letter-spacing:.18em;color:var(--mut);font-weight:500}
.badge{display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border:1px solid var(--border);border-radius:999px;font-size:12px;color:var(--sec);background:var(--elev);white-space:nowrap;min-height:28px}
.badge b{color:var(--accent)}.badge.exec b{letter-spacing:.08em}
#nodeHealth{display:inline-flex;gap:6px;flex-wrap:wrap}.nodechip{display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border:1px solid var(--border);border-radius:999px;font-size:12px;color:var(--sec);background:var(--elev);white-space:nowrap;min-height:28px}
.viewnav{display:flex;gap:4px;background:var(--elev);border:1px solid var(--border);border-radius:10px;padding:3px}
.viewnav button{min-height:38px;border-color:transparent;background:transparent;padding:6px 12px}
.viewnav button.primary{background:var(--accent);color:var(--onacc)}
.spacer{flex:1}#opToken{width:150px}#refreshErr{color:var(--fail);border-color:var(--fail);flex:1 1 100%;order:99;white-space:normal;overflow-wrap:anywhere;text-align:left;border-radius:8px;padding:8px 12px;line-height:1.45}
#theme{white-space:nowrap;min-width:104px;line-height:1}
/* --- cockpit grid --- */
.cockpit{display:grid;grid-template-columns:clamp(240px,20vw,300px) minmax(0,1fr) clamp(300px,24vw,380px);gap:12px;padding:12px;align-items:stretch;max-width:1920px;margin:0 auto;width:100%;flex:1;min-height:0}
.panel{background:var(--surface);border:1px solid var(--border);border-radius:var(--r);padding:14px;min-width:0}
.rail,.inspector,.center{height:100%;min-height:0;overflow-y:auto;overscroll-behavior:contain}
.panel h2{font-size:11px;letter-spacing:.16em;text-transform:uppercase;color:var(--mut);margin:2px 0 12px;display:flex;justify-content:space-between;align-items:center;gap:8px}
.panel h2:not(:first-child){margin-top:20px}
.count{background:var(--hover);color:var(--sec);border-radius:999px;padding:1px 8px;font-size:11px;letter-spacing:0;text-transform:none;white-space:nowrap}
.viewpanel{display:none;max-width:1400px;margin:0 auto;padding:12px;width:100%;flex:1;min-height:0;overflow-y:auto}
body[data-view=queue] .cockpit,body[data-view=mailbox] .cockpit{display:none}
body[data-view=queue] #queuePanel,body[data-view=mailbox] #mailboxPanel{display:block}
body[data-view=nodes] .cockpit{grid-template-columns:clamp(240px,20vw,300px) minmax(0,1fr) clamp(360px,32vw,520px)}
/* rail */
#filter{width:100%;margin-bottom:10px}
.proj{padding:10px 11px;border:1px solid transparent;border-radius:var(--r);margin-bottom:4px;cursor:pointer;overflow-wrap:anywhere;min-height:44px}
.proj:hover{background:var(--hover)}.proj.sel{background:var(--elev);border-color:var(--accent);box-shadow:inset 3px 0 0 var(--accent)}
.proj .row{display:flex;gap:8px;align-items:center}.proj b{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.dot{width:9px;height:9px;border-radius:50%;flex:none;background:var(--off)}
.dot.running{background:var(--accent);box-shadow:0 0 0 4px color-mix(in srgb,var(--accent) 18%,transparent)}
.dot.passed{background:var(--pass)}.dot.pending{background:transparent;border:2px solid var(--pend)}.dot.failed{background:var(--fail)}.dot.stale{background:var(--stale)}.dot.offline{background:var(--off)}
.proj small,.mut{color:var(--mut);display:block;font-size:12px}.st{font-weight:600;font-size:12px;white-space:nowrap}
.running{color:var(--run)}.passed{color:var(--pass)}.pending{color:var(--pend)}.failed{color:var(--fail)}.stale{color:var(--stale)}.offline{color:var(--off)}
.acprail{display:flex;flex-direction:column;gap:6px;margin-bottom:4px}
.acpsess{text-align:left;width:100%;min-height:56px}.acpsess.sel{border-color:var(--accent);box-shadow:inset 3px 0 0 var(--accent)}
.acpsess small{display:block;color:var(--mut);font-size:12px;overflow-wrap:anywhere}
/* center transcript + composer */
.threadHead{border-bottom:1px solid var(--border);padding-bottom:12px;margin-bottom:14px}
.threadHead h2{font-size:18px;letter-spacing:0;text-transform:none;color:var(--text);margin:0 0 4px;overflow-wrap:anywhere}
.machinePath{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin:8px 0 2px;border-block:1px solid var(--border);padding:6px 0;font-size:12px;line-height:1.4;overflow-wrap:anywhere}
.machinePath dt{color:var(--mut)}.machinePath dd{margin:2px 0 0;color:var(--text);font-weight:600}
.machinePath dd small{display:block;color:var(--sec);font:inherit;font-weight:400}
#acpNote{white-space:pre-line;overflow-wrap:anywhere}
#acpSub,#decisionState{white-space:normal;overflow-wrap:anywhere}
.meta{display:flex;gap:6px;flex-wrap:wrap;margin-top:8px}.chip{font:12px ui-monospace,monospace;background:var(--elev);border:1px solid var(--border);border-radius:6px;padding:3px 8px;color:var(--sec);overflow-wrap:anywhere}
.msg{display:flex;gap:10px;margin:0 0 12px}.avatar{width:30px;height:30px;border-radius:50%;background:var(--hover);border:1px solid var(--border);display:grid;place-items:center;font-size:11px;font-weight:700;color:var(--accent);flex:none}
.bubble{background:var(--elev);border:1px solid var(--border);border-radius:4px 14px 14px 14px;padding:10px 13px;min-width:0;flex:1;overflow-wrap:anywhere}
.bubble .who{font-size:11px;letter-spacing:.1em;text-transform:uppercase;color:var(--mut);margin-bottom:3px}
.tool{border:1px solid var(--border);border-left:3px solid var(--accent);border-radius:8px;background:var(--surface);padding:9px 12px;margin:0 0 12px 40px;overflow-wrap:anywhere}
.tool .who{font:11px ui-monospace,monospace;color:var(--accent);letter-spacing:.06em}
pre{white-space:pre-wrap;overflow-wrap:anywhere;font:13px/20px ui-monospace,monospace;color:var(--sec);margin:0}
.diff{border:1px solid var(--border);border-radius:8px;overflow:hidden;margin:0 0 12px 40px;font:13px/20px ui-monospace,monospace}
.diff div{padding:2px 12px;white-space:pre-wrap;overflow-wrap:anywhere}.diff .add{background:color-mix(in srgb,var(--accent) 12%,transparent)}.diff .del{background:color-mix(in srgb,var(--fail) 12%,transparent);color:var(--fail)}.diff .ctx{color:var(--sec)}
#acpTranscript{margin-bottom:10px}
.composer{position:static;background:var(--surface);border-top:1px solid var(--border);padding:10px 0 2px;display:flex;flex-direction:column;gap:8px}
.composer textarea{min-height:64px}
.actions{display:flex;gap:8px;flex-wrap:wrap}.actions button{flex:1;min-width:120px}.actions input{flex:1}
#mailboxPanel .composeRow>*{min-width:0}
@media(max-width:900px){#mailboxPanel .composeRow{display:grid;grid-template-columns:minmax(0,1fr)}#mailboxPanel .composeRow>*{width:100%;min-height:44px}}
.approval{position:static;border:1px solid var(--accent);border-radius:14px;padding:10px 14px;background:linear-gradient(180deg,color-mix(in srgb,var(--accent) 9%,var(--elev)),var(--elev));margin:16px 0 10px}
.approval.idle{border-color:var(--border);background:var(--elev)}
.approval.idle .warn{color:var(--mut)}
.approvalHead{display:flex;gap:8px;align-items:flex-start;justify-content:space-between}
#approvalToggle{flex:none;min-height:44px;padding:6px 12px;white-space:nowrap}
#approvalDetails[hidden]{display:none}
.approval .kv{padding:2px 0}.approval p{margin:6px 0}.approval .actions{margin-top:8px}
.approval h3{margin:0 0 4px;font-size:15px}.approval .warn{color:var(--pend);font-size:12px;font-weight:700;letter-spacing:.08em;text-transform:uppercase}
#acpPerms .approval{position:static;max-height:none}
.kv{display:flex;justify-content:space-between;gap:12px;padding:6px 0;border-bottom:1px solid var(--border)}.kv span{color:var(--mut)}.kv b{text-align:right;overflow-wrap:anywhere;font-family:ui-monospace,monospace;font-size:12px}
/* inspector + boards */
.card{background:var(--elev);border:1px solid var(--border);border-radius:var(--r);padding:12px;margin-bottom:10px}
.card.hl{border-color:var(--accent);box-shadow:inset 3px 0 0 var(--accent)}.card .row{display:flex;justify-content:space-between;gap:8px;align-items:center}
#decisionList .row>*{min-width:0;white-space:normal;overflow-wrap:anywhere}
.meter{height:6px;background:var(--hover);border-radius:99px;overflow:hidden;margin:6px 0 2px}.meter i{display:block;height:100%;background:var(--accent);border-radius:99px}
.score{font:700 20px ui-monospace,monospace}.gateNote{color:var(--mut);font-size:12px;display:block;margin-top:3px;overflow-wrap:anywhere}
.nodegrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(240px,100%),1fr));gap:10px}
.nodecard{border:1px solid var(--border);border-radius:12px;padding:12px;min-width:0;background:var(--elev)}
.nodecard h3{margin:0 0 4px;font-size:15px;overflow-wrap:anywhere}.nodecard div{overflow-wrap:anywhere}
.qcounts{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px}
.qgrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(280px,100%),1fr));gap:10px}
.job{background:var(--elev);border:1px solid var(--border);border-radius:var(--r);padding:11px 12px;min-width:0}
.job.stalejob{opacity:.62;border-style:dashed}.job .row{display:flex;gap:8px;align-items:center}
.job b{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.prio{font:700 11px ui-monospace,monospace;border:1px solid var(--border);border-radius:6px;padding:2px 7px;color:var(--sec);flex:none}
.prio.p0{color:var(--fail);border-color:var(--fail)}.prio.p1{color:var(--pend);border-color:var(--pend)}
.job small{color:var(--mut);display:block;font-size:12px;overflow-wrap:anywhere;margin-top:3px}
.empty{color:var(--mut);padding:22px 16px;border:1px dashed var(--border);border-radius:var(--r);text-align:center}.empty b{color:var(--sec);display:block;margin-bottom:4px}
.skel{height:54px;border-radius:var(--r);margin-bottom:8px;background:linear-gradient(90deg,var(--elev),var(--hover),var(--elev));background-size:200% 100%;animation:sh 1.4s infinite}
@keyframes sh{to{background-position:-200% 0}}@media(prefers-reduced-motion:reduce){.skel{animation:none}*{transition:none!important}}
#menuBtn{display:none}.scrim{display:none}
.tabbar{display:none}
/* tablet: inspector below center */
@media(max-width:1200px){body{height:auto;min-height:100dvh}.cockpit,body[data-view=nodes] .cockpit{grid-template-columns:clamp(232px,28vw,292px) minmax(0,1fr)}
.rail,.center{height:calc(100dvh - 120px)}.inspector{grid-column:1/-1;height:auto;overflow:visible}.viewpanel{overflow:visible}}
/* mobile: bottom tabs, one column, no floating mailbox */
@media(max-width:900px){:root{--composer-h:232px;--tabbar-h:calc(60px + env(safe-area-inset-bottom))}
body{padding-bottom:var(--tabbar-h);height:auto;min-height:100dvh}header{padding:8px;gap:6px}#opToken{width:118px}.viewnav{display:none}#fresh{display:none}h1 small{display:none}.composer .actions input{flex:1 1 100%}.composer .actions button{min-width:0;flex:1}
.cockpit,body[data-view=nodes] .cockpit{grid-template-columns:minmax(0,1fr);padding:8px;height:auto}
.center{height:auto;overflow:visible}.inspector{display:none}.approval{padding:10px 12px}#approvalCard .kv{font-size:12px;padding:2px 0}.approval h3{font-size:14px}#opToken{flex:1 1 110px;width:auto}header button{padding:8px 10px}
body[data-view=nodes] .center{display:none}body[data-view=nodes] .inspector{display:block;grid-column:auto}
#menuBtn{display:block}
.rail{position:fixed;inset:0 auto 0 0;width:min(320px,88vw);z-index:60;height:100dvh;transform:translateX(-105%);transition:transform .2s;border-radius:0;box-shadow:var(--shadow)}
.rail.open{transform:none}.scrim.open{display:block;position:fixed;inset:0;background:rgba(0,0,0,.55);z-index:59}
.tool,.diff{margin-left:0}
.viewpanel{padding:8px}
.tabbar{display:grid;grid-template-columns:repeat(4,1fr);position:fixed;left:0;right:0;bottom:0;z-index:70;background:color-mix(in srgb,var(--surface) 96%,transparent);backdrop-filter:blur(10px);border-top:1px solid var(--border);padding:6px 8px calc(6px + env(safe-area-inset-bottom))}
.tabbar button{min-height:48px;border-color:transparent;background:transparent;font-size:13px}
.tabbar button.primary{background:var(--accent);color:var(--onacc);font-weight:700}}
@media(max-width:1550px){#fresh{display:none}#opToken{width:120px}}
@media(max-width:430px){.badge{font-size:11px;padding:3px 8px}.nodechip{font-size:11px;padding:3px 8px}h1{font-size:14px}}
</style></head>
<body data-view="sessions">
<header><button id="menuBtn" aria-label="Menu sessions dan project" aria-expanded="false" aria-controls="left">☰</button>
<div class="logo"><div class="orbit" aria-hidden="true"><i></i></div><h1>ORBITAL<small>CONSOLE</small></h1></div>
<span class="badge exec">EXECUTOR <b>OFF</b></span><span id="nodeHealth" aria-label="Node health"><span class="nodechip">nodes: …</span></span>
<span class="badge" id="authState">Admin: …</span><span class="badge" id="feedBadge">Feed: …</span>
<span class="badge" id="fresh">freshness: …</span><span class="spacer"></span>
<nav class="viewnav" aria-label="Cockpit views"><button data-view-btn="sessions" class="primary" aria-pressed="true">Sessions</button><button data-view-btn="queue" aria-pressed="false">Queue</button><button data-view-btn="nodes" aria-pressed="false">Nodes</button><button id="floatMailbox" data-view-btn="mailbox" aria-pressed="false" aria-label="Buka panel mailbox">✉ Mailbox</button></nav>
<input type="password" id="opToken" placeholder="Operator token" aria-label="Operator token">
<a href="/login">Login</a><button id="logout">Logout</button>
<button id="refresh">↻ Refresh</button><span class="badge" id="refreshErr" role="alert" style="display:none"></span>
<button id="theme" aria-label="Ganti tema terang/gelap" title="Tema terang/gelap">Tema: Gelap</button></header>
<div class="scrim" id="scrim"></div>
<main class="cockpit" id="cockpit">
<aside class="panel rail" id="left" aria-label="Sessions dan projects">
<h2>ACP Sessions — Intercept <span class="count" id="acpState">…</span></h2>
<div class="acprail" id="acpRail" role="listbox" aria-label="ACP sessions"><div class="skel"></div></div>
<h2>Projects / Threads <span class="count" id="projCount">–</span></h2>
<input type="search" id="filter" placeholder="Filter project / PR…" aria-label="Filter project">
<div id="projects"><div class="skel"></div><div class="skel"></div><div class="skel"></div></div>
<p><small id="feedNote" class="mut"></small></p></aside>
<section class="panel center" id="center" aria-label="Transcript dan composer">
<div class="threadHead"><h2 id="threadTitle">Thread</h2>
<div class="mut" id="threadSub">Memuat feed…</div><div class="meta" id="threadMeta"></div></div>
<div id="transcript"><div class="skel"></div><div class="skel"></div></div>
<div class="threadHead"><h2 id="acpTitle">Session</h2><div class="mut" id="acpSub">Memuat session ACP…</div>
<div id="acpMachinePath"></div>
<div class="meta" id="acpCaps"></div></div>
<div id="acpTranscript"><div class="skel"></div></div>
<div id="acpPerms"></div>
<p><small class="mut" id="acpHealth">Memuat status backend ACP…</small></p>
<small class="mut" id="acpNote" role="status"></small>
<div class="approval idle" id="approvalCard"><div class="approvalHead"><div><div class="warn" id="approvalWarn">○ Approval — menunggu feed</div>
<h3>Keputusan operator</h3><small class="mut" id="approvalSummary">Status approval belum termuat.</small></div>
<button id="approvalToggle" aria-expanded="true" aria-controls="approvalDetails">Tutup</button></div>
<div id="approvalMachinePath"></div>
<p id="decisionState" class="st offline" role="status">○ Memuat status approval…</p>
<div id="decisionMachinePath"></div>
<div id="approvalDetails"><div id="approvalBody"><div class="empty"><b>Menunggu feed</b>Approval nyata tampil terikat repo, branch, full SHA, dan diff.</div></div>
<p><small class="mut">Approve push ≠ merge ≠ deploy. Keputusan hanya tercatat di sini, tidak menjalankan apa pun. Executor tetap OFF.</small></p>
<div class="actions"><button class="primary" id="approveBtn" disabled>✓ Approve (record)</button>
<button class="danger" id="rejectBtn" disabled>× Reject (record)</button></div></div></div>
<div class="composer"><label class="mut" for="acpText">Steer — antre turn berikutnya (bukan injeksi tengah turn)</label>
<textarea id="acpText" rows="2" placeholder="Pesan follow-up untuk session terpilih…" disabled></textarea>
<div class="actions"><input type="password" id="acpSendToken" placeholder="ACP send token (terpisah)" aria-label="ACP send token" disabled>
<button class="primary" id="acpSteer" disabled>Steer (antre)</button>
<button id="acpInterrupt" disabled>Interrupt turn</button>
<button class="danger" id="acpCancel" disabled>Cancel / close</button></div></div>
</section>
<aside class="panel inspector" id="right" aria-label="Inspector nodes fleet gates">
<h2>ACP Nodes <span class="count" id="nodesState">…</span></h2>
<div class="nodegrid" id="nodeGrid"><div class="skel"></div></div>
<p><small class="mut">Registry read-only: VM + Oracle + laptop. Terdaftar ≠ aktif — executor tetap OFF sampai gate terpisah. Status unknown = probe belum dikonfigurasi, bukan sehat.</small></p>
<h2>Decision List <span class="count">READ-ONLY</span></h2>
<div id="decisionList"><div class="skel"></div></div>
<p><small class="mut">Keputusan hanya tercatat lewat kartu approval (record-only). Daftar ini tidak mengeksekusi apa pun.</small></p>
<h2>Fleet / Resource <span class="count">REAL</span></h2>
<div id="fleet"><div class="skel"></div><div class="skel"></div></div>
<h2>Review Gates <span class="count" id="gateCount">–</span></h2><div id="gates"></div>
<h2>Containers</h2><div id="containers"></div></aside>
</main>
<section class="viewpanel" id="queuePanel" aria-label="Agent queue board"><div class="panel">
<h2>Agent Queue Board <span class="count" id="queueState">…</span></h2>
<div class="qcounts" id="queueCounts"><span class="badge">Memuat queue…</span></div>
<div class="qgrid" id="queueJobs"><div class="skel"></div><div class="skel"></div></div>
<p><small class="mut" id="queueNote">Read-only. Grey/STALE = heartbeat &gt;10 menit, hanya tampilan — bukan lease kedaluwarsa, bukan izin release.</small></p>
</div></section>
<section class="viewpanel" id="mailboxPanel" aria-label="Mailbox panel"><div class="panel">
<h2>Mailbox <span class="count" id="mailboxState">…</span></h2>
<div class="qcounts" id="mailboxCounts"><span class="badge">Memuat mailbox…</span></div>
<div class="actions" role="tablist" aria-label="Mailbox tabs">
<button data-mtab="inbox" class="primary">Inbox</button><button data-mtab="sent">Sent</button><button data-mtab="audit">Audit</button></div>
<div id="mailboxList" style="margin-top:12px"><div class="skel"></div></div>
<h2 style="margin-top:16px">Compose persona</h2>
<div class="actions composeRow"><select id="mbTo" aria-label="Recipient persona"></select>
<input id="mbSubject" placeholder="Subject" aria-label="Subject" style="flex:2">
<input type="password" id="mbSendToken" placeholder="Send permission token (terpisah)" aria-label="Send permission token"></div>
<textarea id="mbBody" rows="3" placeholder="Body — terkirim via backend mailbox yang sama, audit di backend" aria-label="Body" style="margin-top:8px"></textarea>
<div class="actions" style="margin-top:8px"><button class="primary" id="mbSend">Kirim via mailbox backend</button></div>
<p><small class="mut" id="mbNote">Standalone mailbox-ui tetap ada (mobile/passkey). Panel ini tidak menduplikasi auth/kill-switch/audit.</small></p>
</div></section>
<nav class="tabbar" aria-label="Cockpit tabs"><button data-view-btn="sessions" class="primary" aria-pressed="true">Sessions</button><button data-view-btn="queue" aria-pressed="false">Queue</button><button data-view-btn="nodes" aria-pressed="false">Nodes</button><button data-view-btn="mailbox" aria-pressed="false">Mailbox</button></nav>
<script>
const $=id=>document.getElementById(id),icon={running:'● Running',passed:'✓ Passed',pending:'◷ Pending',failed:'× Failed',stale:'◴ Stale',offline:'○ Offline'};
let approval=null,decisions={},feedCache=null,selected=0,approvalUserToggled=false;
function setApprovalOpen(open){$('approvalDetails').hidden=!open;const t=$('approvalToggle');t.setAttribute('aria-expanded',open?'true':'false');t.textContent=open?'Tutup':'Buka'}
const approvalKey=a=>a?[a.repo,a.pr,a.branch,a.sha,a.action,a.additions,a.deletions].join('|'):'';
const opTok=()=>sessionStorage.getItem('orbitalOp')||'';
const authFetch=(u,o={})=>{
const headers=new Headers(o.headers);headers.set('X-Orbital-Operator',opTok());
const csrf=document.cookie.match(/(?:^|;\s*)orbital_csrf=([^;]+)/)?.[1]||sessionStorage.getItem('orbitalCsrf');
if(csrf)headers.set('X-Orbital-CSRF',csrf);
return fetch(u,{...o,headers})};
const esc=t=>String(t??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function machineRole(role){
if(role?.state==='registered')return [role.label,role.machine];
const state=role?.state==='unregistered'?'Tidak terdaftar':role?.state==='unbound'?'Belum terikat':'Tidak tercatat';
return [state,role?.node_id]}
function machineRows(path){return [['Operator client',['Phone / browser']],['Console host',machineRole(path?.service)],['Work machine',machineRole(path?.work)]]}
function machinePathHtml(path,label){
return `<dl class="machinePath" aria-label="${label}">${machineRows(path).map(([role,[name,detail]])=>
`<div><dt>${role}</dt><dd>${esc(name)}${detail?`<small>${esc(detail)}</small>`:''}</dd></div>`).join('')}</dl>`}
const machinePathText=path=>machineRows(path).map(([role,values])=>role+': '+values.filter(Boolean).join(' / ')).join(' → ');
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
function approvalRecord(ap){
// An unreadable store takes precedence over even a local POST receipt.
if(!ap||ap.receipt_unavailable)return null;
const r=ap.receipt;
return r?{state:'done',v:r.decision,id:r.id,machine_path:r.machine_path}:decisions[approvalKey(ap)]}
function receiptView(drec,can,reason){ // pure: class+text always derived from THIS approval key's saved state
if(drec&&drec.state==='done')return{cls:'st '+(drec.v==='approve'?'passed':'failed'),text:(drec.v==='approve'?'✓ Approved (recorded)':'× Rejected (recorded)')+' · '+drec.id};
if(drec)return{cls:'st pending',text:'◷ Mencatat…'};
if(!can)return{cls:'st offline',text:'○ Keputusan nonaktif: '+reason};
return{cls:'st pending',text:'◷ Pending — cocok dengan thread terpilih'}}
function renderApproval(){const f=feedCache;if(!f)return;const ap=approval,p=selProject();
const match=approvalMatches(ap,p),fresh=f.state==='FRESH',unavailable=ap?.receipt_unavailable;
const can=!!ap&&fresh&&match&&!unavailable,drec=approvalRecord(ap),recorded=drec?.state==='done';
$('approveBtn').disabled=$('rejectBtn').disabled=!can||!!drec;
const warn=$('approvalWarn'),card=$('approvalCard');
card.classList.toggle('idle',!can||recorded);
warn.textContent=unavailable?'○ Approval nonaktif — record-only':recorded?'Keputusan tercatat — record-only':can?'⚠ Approval required — record-only':ap&&!match?'◷ Approval queue — project lain (nonaktif di thread ini)':ap?'○ Approval tidak bisa diputuskan saat ini':'○ Tidak ada approval menunggu';
$('approvalSummary').textContent=ap?((ap.repo||'')+(ap.pr?' #'+ap.pr:'')+' · '+(ap.branch||'')+' · SHA '+((ap.sha||'').slice(0,12))+' · diff '+(ap.diff||'-')+' · '+(ap.action||'')):'Tidak ada approval terikat repo/PR/SHA saat ini.';
if(can&&!recorded&&!approvalUserToggled)setApprovalOpen(true);
const reason=unavailable?'arsip keputusan tidak dapat dibaca':f.source==='MISSING'?'feed belum ada (MISSING)':f.source==='INVALID'?'feed rusak (INVALID)':!fresh?'feed '+(f.state||'stale'):!ap?'tidak ada approval menunggu':'approval ini milik '+(ap.repo||'')+(ap.pr?' #'+ap.pr:'')+' @ '+(ap.sha||'').slice(0,12)+' — pilih thread itu untuk memutuskan';
const rv=receiptView(drec,can,reason); // no saved state for new key -> receipt cleared to pending/offline
$('decisionState').className=rv.cls;$('decisionState').textContent=rv.text;
$('approvalMachinePath').innerHTML=ap?'<small class="mut">Binding approval saat ini</small>'+machinePathHtml(ap.machine_path,'Current approval machine path'):'';
const work=drec?.machine_path?.work;
const bindingNote=work?.state==='not_recorded'?'Binding lama tidak tercatat.':(work?.node_id??null)!==(ap?.node_id??null)?'Binding work machine berubah sejak keputusan ini dicatat.':'';
$('decisionMachinePath').innerHTML=recorded?'<small class="mut">Identitas saat keputusan dicatat</small>'+machinePathHtml(drec.machine_path,'Decision receipt machine path')+(bindingNote?`<small class="mut">${bindingNote}</small>`:''):'';
const jump=ap&&!match?(f.projects||[]).findIndex(x=>approvalMatches(ap,x)):-1;
$('approvalBody').innerHTML=ap?[['Repo',ap.repo],['PR',ap.pr?'#'+ap.pr:'-'],['Branch',ap.branch],['SHA',ap.sha],['Diff',ap.diff],['Action',ap.action]]
.map(([k,v])=>`<div class="kv"><span>${k}</span><b>${esc(v)}</b></div>`).join('')+`<small class="mut">${esc(ap.note||'')}</small>`
+(jump>=0?`<div class="actions"><button id="jumpApproval">Buka thread approval ini</button></div>`:'')
:'<div class="empty"><b>Tidak ada approval menunggu</b>Approval nyata tampil terikat repo, branch, full SHA, dan diff.</div>';
const jb=$('jumpApproval');if(jb)jb.onclick=()=>{selected=jump;renderProjects();renderThread();renderGates();renderApproval()}}
const qIcon={running:'● Running',external:'● External',queued:'◷ Queued',suspect:'◴ Suspect',done:'✓ Done',failed:'× Failed',cancelled:'○ Cancelled'};
function jobStale(j){const hb=j.heartbeat_age_s??j.heartbeatAgeS;return (j.status==='running'||j.status==='external')&&typeof hb==='number'&&hb>600}
function renderQueue(q){const jobs=Array.isArray(q.jobs)?q.jobs:[],c=q.counts||{};
$('queueState').textContent=(q.state||'FRESH')+(q.as_of?' · '+new Date(q.as_of*1000).toLocaleTimeString('id-ID',{timeZone:'Asia/Jakarta'})+' WIB':'');
const cap=q.capacity||{},pr=q.pressure||{};
$('queueCounts').innerHTML=[['Running',c.running],['External jobs',c.external],['Queued',c.queued],['Suspect',c.suspect],['Done',c.done],
['Native',(cap.native_used??q.native_used??'-')+'/'+(cap.max_running??q.max_running??6)],
['External',(cap.external_used??q.external_used??'-')+'/'+(cap.external_cap??q.external_cap??4)],
['Pressure','L'+(pr.level??q.pressure_level??'-')]]
.map(([k,v])=>`<span class="badge">${esc(k)} <b>${esc(v??'-')}</b></span>`).join('');
const order={running:0,external:0,suspect:1,queued:2,done:3,failed:4,cancelled:5};
const sorted=[...jobs].sort((a,b)=>(order[a.status]??9)-(order[b.status]??9)||(a.priority??9)-(b.priority??9));
$('queueJobs').innerHTML=sorted.length?sorted.map(j=>{const stale=jobStale(j),hb=j.heartbeat_age_s;
return `<div class="job ${stale?'stalejob':''}"><div class="row"><span class="prio p${esc(j.priority??'')}">P${esc(j.priority??'-')}</span><b title="${esc(j.title||'')}">${esc(j.title||j.id||'job')}</b><span class="st ${stale?'stale':esc(j.status)}">${stale?'◴ STALE':esc(qIcon[j.status]||j.status||'')}</span></div>
<small>${esc(j.id||'')} · ${esc(j.category||'')} · owner ${esc(j.owner_thread||j.owner||'-')}</small>
<small>dispatcher ${esc(j.dispatcher||j.owner_dispatcher||'-')}${typeof hb==='number'?' · heartbeat '+Math.round(hb/60)+'m lalu':''}${j.lease_until?' · lease s/d '+new Date(j.lease_until*1000).toLocaleTimeString('id-ID',{timeZone:'Asia/Jakarta'}):''}</small></div>`}).join('')
:'<div class="empty"><b>Tidak ada job</b>Queue kosong menurut sumber data.</div>'}
function renderDecisionList(){const f=feedCache,ap=approval,el=$('decisionList');if(!el)return;
if(!f){el.innerHTML='<div class="empty"><b>Menunggu feed</b>Decision list tampil setelah feed termuat.</div>';return}
const fresh=f.state==='FRESH',unavailable=ap?.receipt_unavailable,rec=approvalRecord(ap);
const indicator=unavailable?{cls:'st offline',text:'○ Arsip tidak terbaca'}:rec?.state==='done'?(rec.v==='approve'?{cls:'st passed',text:'✓ Approved'}:{cls:'st failed',text:'× Rejected'}):{cls:'st pending',text:'◷ Pending'};
el.innerHTML=(ap&&(fresh||unavailable||rec?.state==='done'))?`<div class="card hl"><div class="row"><b>${esc(ap.repo||'')} ${ap.pr?'#'+esc(ap.pr):''}</b><span class="${indicator.cls}">${esc(indicator.text)}</span></div>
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
let acpCache=null;
const hashSession=()=>{if(typeof location==='undefined')return null;const m=location.hash.match(/^#session=([A-Za-z0-9_.%-]{1,128})$/);try{return m?decodeURIComponent(m[1]):null}catch(e){return null}};
let acpHashWanted=hashSession(),acpSel=acpHashWanted;
const acpSelect=(ss,wanted,current)=>{if(wanted)return ss.some(s=>s.id===wanted)?wanted:null;if(ss.length&&!ss.some(s=>s.id===current))return ss[0].id;return current};
if(typeof addEventListener!=='undefined')addEventListener('hashchange',()=>{acpHashWanted=hashSession();if(acpHashWanted)acpSel=acpHashWanted;renderAcp()});
const acpSess=()=>((acpCache&&acpCache.sessions)||[]).find(s=>s.id===acpSel)||null;
function renderAcp(){const a=acpCache;if(!a)return;
$('acpState').textContent=(a.state||'OFFLINE')+(a.as_of?' · '+new Date(a.as_of*1000).toLocaleTimeString('id-ID',{timeZone:'Asia/Jakarta'})+' WIB':'');
const ss=a.sessions||[];
acpSel=acpSelect(ss,acpHashWanted,acpSel);
$('acpRail').innerHTML=((acpHashWanted&&acpSel===null)?'<div class="empty"><b>Session deep-link tidak ditemukan</b>Target link tidak ada di projection saat ini — tidak dialihkan ke session lain.</div>':'')+(ss.length?ss.map(s=>`<button class="acpsess ${s.id===acpSel?'sel':''}" role="option" aria-selected="${s.id===acpSel}" data-acp="${esc(s.id)}"><b>${esc(s.label)}</b><small>${esc(s.adapter||'acp')} · ${esc(s.state)}${s.pending_permissions.length?' · ⚠ '+s.pending_permissions.length+' permission':''}</small></button>`).join('')
:((acpHashWanted&&acpSel===null)?'':'<div class="empty"><b>Tidak ada session ACP</b>Session daemon tampil saat collector mengirim snapshot.</div>'));
document.querySelectorAll('[data-acp]').forEach(b=>b.onclick=()=>{acpHashWanted=b.dataset.acp;acpSel=b.dataset.acp;if(typeof history!=='undefined')history.replaceState(null,'','#session='+encodeURIComponent(b.dataset.acp));renderAcp()});
const s=acpSess(),live=!!a.backend_configured&&a.state==='FRESH',caps=s?s.capabilities:{};
acpRenderDraft(s?s.id:null);
$('acpTitle').textContent=s?s.label:'Session';
$('acpSub').textContent=s?`${s.id} · ${s.adapter||'acp'} · ${s.state}`:((acpHashWanted&&acpSel===null)?'Deep-link target tidak ditemukan — pilih session manual di rail.':'Pilih session di rail.');
$('acpMachinePath').innerHTML=s?machinePathHtml(s.machine_path,'Session machine path'):'';
$('acpCaps').innerHTML=s?['steer','interrupt','cancel','permission'].map(k=>`<span class="chip">${k}: ${caps[k]?'ya':'tidak'}</span>`).join(''):'';
const tr=s?s.transcript||[]:[];
$('acpTranscript').innerHTML=tr.length?tr.map(t=>`<div class="msg"><div class="avatar">◉</div><div class="bubble">${esc(t)}</div></div>`).join('')
:'<div class="empty"><b>Transcript kosong</b>Belum ada transcript session ini dari snapshot.</div>';
$('acpSteer').disabled=!(live&&caps.steer);$('acpText').disabled=!(live&&caps.steer);
$('acpInterrupt').disabled=!(live&&caps.interrupt);$('acpCancel').disabled=!(live&&caps.cancel);
$('acpSendToken').disabled=!a.backend_configured; // status-only reconcile needs auth+backend, not FRESH projection
$('acpHealth').textContent=a.state==='OFFLINE'&&!a.backend_configured?'ACP offline — aksi dinonaktifkan.':!a.backend_configured?'Backend intercept belum terkonfigurasi penuh (URL aman + send token + credential) — panel read-only jujur.':a.state!=='FRESH'?'Snapshot ACP '+a.state+' — aksi baru dinonaktifkan sampai data FRESH; cek status operasi unknown tetap bisa (status-only).':'Approve/deny terikat request + action hash + expiry, deny-by-default. Hanya session daemon ACP yang bisa di-intercept; run one-turn tidak bisa.';
acpRenderFeedback();
const perms=s?s.pending_permissions||[]:[];
const permHtml=perms.map((p,i)=>`<div class="approval"><div class="warn">⚠ Permission request — deny-by-default</div>
<h3>${esc(p.tool)}</h3><p>${esc(p.summary)}</p>
<div class="kv"><span>Request</span><b>${esc(p.request_id)}</b></div>
<div class="kv"><span>Action hash</span><b>${esc(p.action_hash.slice(0,16))}…</b></div>
<div class="kv"><span>Expiry</span><b>${new Date(p.expires_at*1000).toLocaleTimeString('id-ID',{timeZone:'Asia/Jakarta'})} WIB</b></div>
${machinePathHtml(p.machine_path,'Permission machine path')}
<div class="actions"><button class="primary" data-perm="${i}" data-dec="approve" ${live&&caps.permission?'':'disabled'}>Approve</button>
<button class="danger" data-perm="${i}" data-dec="deny" ${live&&caps.permission?'':'disabled'}>Deny</button></div></div>`).join('');
const ops=a.operations||[]; // durable unknown independent of session list/selection
$('acpPerms').innerHTML=permHtml+ops.map(o=>`<div class="approval"><div class="warn">◷ Operasi ${esc(o.state)} — hasil belum pasti</div>
<h3>${esc(o.action)}${o.request_id?' · '+esc(o.request_id):''}</h3><p>Session ${esc(o.session_id||'-')}</p>
<p>Aksi mungkin sudah jalan di backend. Cek status saja — tidak mengirim aksi baru.</p>
<div class="kv"><span>Operation</span><b>${esc(o.operation_id.slice(0,8))}…</b></div>
${machinePathHtml(o.machine_path,'Operation receipt machine path')}
<div class="actions"><button data-reconcile="${esc(o.operation_id)}" ${a.backend_configured?'':'disabled'}>Cek status (reconcile)</button></div></div>`).join('');
document.querySelectorAll('[data-perm]').forEach(b=>b.onclick=()=>{const p=perms[+b.dataset.perm];
acpAction({action:b.dataset.dec,request_id:p.request_id,action_hash:p.action_hash,expires_at:p.expires_at})});
document.querySelectorAll('[data-reconcile]').forEach(b=>b.onclick=()=>{
const op=ops.find(o=>o.operation_id===b.dataset.reconcile);
if(op)acpReconcile(op.operation_id,op.session_id)})}
let acpDraftView=null;const acpFeedbacks=new Map();
const acpInFlight=new Set(),acpDrafts=new Map();
function acpRenderDraft(session_id){if(session_id===acpDraftView)return;
acpDraftView=session_id;$('acpText').value=acpDrafts.get(session_id)?.text??''}
function acpRenderFeedback(){
// Receipts are keyed per operation: overlapping status checks across
// sessions must not discard each other's terminal outcome. The
// status-only operation list spans sessions, so its receipts do too;
// view-only notes stay with their session.
$('acpNote').textContent=[...acpFeedbacks.values()]
.filter(f=>f.message&&(f.operation_id||f.view===acpSel))
.map(f=>f.message+(f.machine_path?'\n'+machinePathText(f.machine_path):'')).join('\n')}
function acpTrimFeedbacks(keep){while(acpFeedbacks.size>8){
const oldest=[...acpFeedbacks.keys()].find(k=>acpFeedbacks.get(k)!==keep);
if(oldest===undefined)break;acpFeedbacks.delete(oldest)}}
function acpBeginFeedback(operation_id=null){const key=operation_id||('view:'+acpSel);
const f={view:acpSel,operation_id,message:''};acpFeedbacks.delete(key);acpFeedbacks.set(key,f);
acpTrimFeedbacks(f);acpRenderFeedback();return f}
function acpSetFeedback(f,message){f.message=message;
// An in-flight entry may have been evicted by newer checks while its
// request was pending; settling re-inserts it so the terminal receipt
// is never silently dropped, then the cap trims older receipts.
const key=f.operation_id||('view:'+f.view);
if(acpFeedbacks.get(key)!==f){acpFeedbacks.delete(key);acpFeedbacks.set(key,f);acpTrimFeedbacks(f)}
acpRenderFeedback()}
function acpClearPending(operation_id,confirmed=false){let pend={};try{pend=JSON.parse(sessionStorage.getItem('orbitalAcpPending')||'{}')}catch(e){pend={}}
// Each edit replaces its session's draft and drops the submitted operation binding.
for(const [session_id,draft] of acpDrafts)if(draft.operation_id===operation_id){
if(!confirmed){delete draft.operation_id;continue}
acpDrafts.delete(session_id);
if(acpDraftView===session_id&&$('acpText').value===draft.text)$('acpText').value=''}
let changed=false;for(const k of Object.keys(pend))if(pend[k]===operation_id){delete pend[k];changed=true}
if(changed)sessionStorage.setItem('orbitalAcpPending',JSON.stringify(pend))}
function acpTerminalFor(d,req){return d&&(d.operation_id===req||d.requested_operation_id===req)}
async function acpReconcile(operation_id,session_id){if(acpInFlight.has(operation_id))return;
const tok=$('acpSendToken').value.trim();
const feedback=acpBeginFeedback(operation_id);
const show=message=>acpSetFeedback(feedback,'Cek status · session '+(session_id||'—')+' · op '+operation_id.slice(0,8)+' — '+message);
if(!tok){show('× ACP send token terpisah wajib diisi — operator token saja tidak cukup.');return}
acpInFlight.add(operation_id);
try{const r=await authFetch('/api/acp/reconcile',{method:'POST',headers:{'Content-Type':'application/json','X-Orbital-Acp-Send':tok},body:JSON.stringify({operation_id})});
const d=await r.json();
if(acpTerminalFor(d,operation_id))feedback.machine_path=d.machine_path;
if(d.state==='confirmed'&&acpTerminalFor(d,operation_id)){acpClearPending(operation_id,true);show('✓ Terkonfirmasi backend (terminal) — tidak ada aksi baru dikirim.');loadAcp();return}
if(d.state==='rejected'&&acpTerminalFor(d,operation_id)){acpClearPending(operation_id);show('× Ditolak backend (rejected, terminal) — aksi tidak diterapkan, tidak ada aksi baru dikirim.');loadAcp();return}
if(r.status===202||d.state==='unknown'||d.state==='pending'){show('◷ Masih pending/unknown — cek status lagi nanti, jangan kirim aksi baru.');return}
throw new Error(d.error||('HTTP '+r.status))}
catch(e){show('◷ Cek status belum pasti ('+e.message+') — operasi tetap tersimpan, coba lagi.')}
finally{acpInFlight.delete(operation_id)}}
let acpRefreshGeneration=0;
async function loadAcp(){const generation=++acpRefreshGeneration;
try{const r=await authFetch('/api/acp');if(!r.ok)throw new Error('HTTP '+r.status);
const projection=await r.json();if(generation!==acpRefreshGeneration)return;
acpCache=projection;renderAcp()}
catch(e){if(generation!==acpRefreshGeneration)return;
acpCache={state:'OFFLINE',backend_configured:false,sessions:[]};renderAcp();$('acpRail').innerHTML='<div class="empty"><b>ACP offline</b>Endpoint belum tersedia ('+esc(e.message)+').</div>'}}
async function acpAction(extra){const s=acpSess();if(!s||(extra.action==='steer'&&!extra.text.trim()))return;
const tok=$('acpSendToken').value.trim();
if(!tok){acpSetFeedback(acpBeginFeedback(),'× ACP send token terpisah wajib diisi — operator token saja tidak cukup.');return}
const body={session_id:s.id,...(s.node_id?{node_id:s.node_id}:{}),...extra};
// One durable operation_id per intent: a retry after pending/unknown
// reuses the SAME identity so the server reconciles instead of re-sending.
const pendKey=JSON.stringify(body);
let pend={};try{pend=JSON.parse(sessionStorage.getItem('orbitalAcpPending')||'{}')}catch(e){pend={}}
if(!pend[pendKey])pend[pendKey]=(crypto.randomUUID?crypto.randomUUID():'op-'+Date.now()+'-'+Math.random().toString(36).slice(2));
body.operation_id=pend[pendKey];
// Serialize requests for the same identity before they can replace its feedback.
if(acpInFlight.has(body.operation_id))return;
sessionStorage.setItem('orbitalAcpPending',JSON.stringify(pend));
if(!confirm('Aksi '+body.action+' ke session '+s.label+'?'+(s.machine_path?'\n'+machinePathText(s.machine_path):'')+(body.action==='steer'?'\nSteer antre turn berikutnya.':'')))return;
if(body.action==='steer')acpDrafts.set(s.id,{text:body.text,operation_id:body.operation_id});
const feedback=acpBeginFeedback(body.operation_id);
acpInFlight.add(body.operation_id);
const show=message=>acpSetFeedback(feedback,(body.request_id?body.request_id+' · ':'')+'session '+body.session_id+' · op '+body.operation_id.slice(0,8)+' · '+body.action+' — '+message);
try{const r=await authFetch('/api/acp/action',{method:'POST',headers:{'Content-Type':'application/json','X-Orbital-Acp-Send':tok},body:JSON.stringify(body)});
const d=await r.json();
if(acpTerminalFor(d,body.operation_id))feedback.machine_path=d.machine_path;
if(r.status===202||d.state==='unknown'||d.state==='pending'){
show('◷ pending/unknown: '+body.action+' mungkin sudah jalan di backend — jangan kirim aksi baru; klik aksi yang sama untuk reconcile dengan operation_id yang sama ('+body.operation_id.slice(0,8)+'…).');return}
if(d.state==='rejected'&&acpTerminalFor(d,body.operation_id)){acpClearPending(body.operation_id);
show('× Ditolak backend (rejected, terminal): '+body.action+' tidak diterapkan — klik lagi adalah operasi baru.');loadAcp();return}
if(d.state==='confirmed'&&acpTerminalFor(d,body.operation_id)){acpClearPending(body.operation_id,true);
show(d.deduped?'✓ Sudah terkonfirmasi sebelumnya (deduped, terminal) — tidak ada aksi baru dikirim.':'Terkirim ke backend ACP: '+body.action+' · audit '+(d.id||'ok'));
loadAcp();return}
throw new Error(d.error||('HTTP '+r.status+' state '+(d.state||'?')))}
catch(e){show('◷ pending/unknown: hasil '+body.action+' belum pasti ('+e.message+') — klik aksi yang sama untuk reconcile, operation_id sama dipakai ulang.')}
finally{acpInFlight.delete(body.operation_id)}}
$('acpSendToken').value=sessionStorage.getItem('orbitalAcpSend')||'';
$('acpSendToken').onchange=e=>sessionStorage.setItem('orbitalAcpSend',e.target.value);
$('acpText').oninput=e=>{if(acpDraftView!==null)acpDrafts.set(acpDraftView,{text:e.target.value})};
$('acpSteer').onclick=()=>acpAction({action:'steer',text:$('acpText').value});
$('acpInterrupt').onclick=()=>acpAction({action:'interrupt'});
$('acpCancel').onclick=()=>acpAction({action:'cancel'});
async function loadNodes(){try{const r=await authFetch('/api/nodes');if(!r.ok)throw new Error('HTTP '+r.status);const d=await r.json();
$('nodesState').textContent='executor '+d.executor+(d.unbound_sessions?' · '+d.unbound_sessions+' sesi unbound':'');const nh=$('nodeHealth');if(nh)nh.innerHTML=(d.nodes||[]).map(n=>{const st=n.stale?'STALE':n.sessions_stale?'sesi STALE':n.status;return '<span class="nodechip" title="'+esc(n.machine)+' · '+esc(st)+'"><i class="dot '+(n.stale||n.sessions_stale?'stale':n.status==='reachable'?'passed':n.status==='unknown'?'offline':'failed')+'"></i>'+esc(n.label)+' · '+esc(st)+'</span>'}).join('')||'<span class="nodechip">nodes: …</span>';
$('nodeGrid').innerHTML=d.error?'<div class="empty"><b>Registry invalid</b>'+esc(d.error)+'</div>':d.nodes.map(n=>'<article class="nodecard"><h3>'+esc(n.label)+' <span class="badge">'+esc(n.status)+'</span></h3><div class="mut">'+esc(n.machine)+' · '+esc(n.endpoint_type)+' · probe '+esc(n.probe_kind)+'</div><div class="mut">context cap '+n.context_cap+(n.latency_ms!=null?' · '+n.latency_ms+' ms':'')+(n.stale?' · STALE':'')+(n.sessions_stale?' · sesi STALE':'')+'</div><div class="mut">'+(n.sessions.length?n.sessions.map(x=>esc(x.label)+' ('+esc(x.state)+')').join(', '):'tidak ada sesi terikat')+'</div></article>').join('')}
catch(e){$('nodesState').textContent='offline';const nh=$('nodeHealth');if(nh)nh.innerHTML='<span class="nodechip"><i class="dot failed"></i>nodes OFFLINE · '+new Date().toLocaleTimeString('id-ID',{timeZone:'Asia/Jakarta'})+' WIB</span>';$('nodeGrid').innerHTML='<div class="empty"><b>Nodes offline</b>'+esc(e.message)+'</div>'}}
let feedRefreshGeneration=0;
async function load(){const generation=++feedRefreshGeneration;let s,f;loadQueue();loadMailbox();loadAcp();loadNodes();
try{const rs=await Promise.all([authFetch('/api/status'),authFetch('/api/feed')]);
if(rs.some(r=>!r.ok))throw new Error(rs.map(r=>r.status).join('/'));
[s,f]=await Promise.all(rs.map(r=>r.json()));if(generation!==feedRefreshGeneration)return;
$('refreshErr').style.display='none'}
catch(e){if(generation!==feedRefreshGeneration)return;const b=$('refreshErr');b.style.display='';b.textContent='× Refresh gagal ('+e.message+') — login atau masukkan operator token / data lama mungkin stale';return}
$('fresh').textContent='freshness: '+new Date(s.ts*1000).toLocaleTimeString('id-ID',{timeZone:'Asia/Jakarta'})+' WIB';
const age=f.collected_at?Math.round((Date.now()/1000-f.collected_at)/60):null,stale=f.state==='STALE'||(age!==null&&age>30);
$('feedBadge').innerHTML='Feed: <b>'+esc(f.source)+(stale?' · STALE '+age+'m':'')+'</b>'+(s.ts?' · '+new Date(s.ts*1000).toLocaleTimeString('id-ID',{timeZone:'Asia/Jakarta'})+' WIB':'');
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
async function decide(v){const ap=approval,k=approvalKey(ap);if(!ap||ap.receipt||ap.receipt_unavailable||feedCache.state!=='FRESH'||decisions[k]||!approvalMatches(ap,selProject()))return;decisions[k]={state:'pending',v};
$('approveBtn').disabled=$('rejectBtn').disabled=true;$('decisionState').className='st pending';$('decisionState').textContent='◷ Mencatat…';
try{const r=await authFetch('/api/decision',{method:'POST',headers:{'Content-Type':'application/json'},
body:JSON.stringify({decision:v,repo:ap.repo,pr:ap.pr,branch:ap.branch,sha:ap.sha,action:ap.action,additions:ap.additions,deletions:ap.deletions,node_id:ap.node_id})});
if(!r.ok){const error=await r.json().catch(()=>null);
if(error?.receipt_unavailable&&approvalKey(approval)===k)approval={...approval,receipt_unavailable:true};
throw new Error('HTTP '+r.status)}
const d=await r.json();delete decisions[k];
if(approvalKey(approval)===k){
// Use the POST receipt only until the next feed projection. A late POST
// cannot override a store-unavailable warning or a feed receipt.
if(!approval.receipt_unavailable&&!approval.receipt)approval={...approval,receipt:d};
renderApproval();renderDecisionList()}}
catch(e){delete decisions[k];if(approvalKey(approval)===k){renderApproval();renderDecisionList();
if(!$('approveBtn').disabled){$('decisionState').className='st failed';$('decisionState').textContent='× Gagal mencatat ('+e.message+'), coba lagi'}}}
finally{
// A refresh started before settlement may have read the pre-decision store.
++feedRefreshGeneration;
}}
$('approveBtn').onclick=()=>decide('approve');$('rejectBtn').onclick=()=>decide('reject');
$('opToken').value=opTok();$('opToken').onchange=e=>{sessionStorage.setItem('orbitalOp',e.target.value);load()};
$('refresh').onclick=load;$('filter').oninput=()=>feedCache&&renderProjects();
$('theme').onclick=()=>{const h=document.documentElement,n=h.dataset.theme==='dark'?'light':'dark';h.dataset.theme=n;$('theme').textContent=n==='dark'?'Tema: Gelap':'Tema: Terang'};
$('approvalToggle').onclick=()=>{approvalUserToggled=true;setApprovalOpen($('approvalDetails').hidden)};
if(matchMedia('(max-width:900px)').matches)setApprovalOpen(false);
const close=()=>{if(!$('left').classList.contains('open'))return;$('left').classList.remove('open');$('scrim').classList.remove('open');$('menuBtn').setAttribute('aria-expanded','false');$('menuBtn').focus()};
$('menuBtn').onclick=()=>{$('left').classList.add('open');$('scrim').classList.add('open');$('menuBtn').setAttribute('aria-expanded','true');$('filter').focus()};
$('scrim').onclick=close;document.addEventListener('keydown',e=>{if(e.key==='Escape')close()});
$('logout').onclick=async()=>{
const b=$('logout');b.disabled=true;
try{const r=await authFetch('/api/auth/logout',{method:'POST',body:'{}'});
if(!r.ok)throw new Error('HTTP '+r.status);
for(const key of ['orbitalCsrf','orbitalOp','orbitalAcpSend','orbitalSend'])sessionStorage.removeItem(key);
location.assign('/login')}
catch(e){const note=$('refreshErr');note.style.display='';note.textContent='× Logout gagal ('+e.message+')';b.disabled=false}};
async function initAuth(){
try{const r=await fetch('/api/auth/state');
// Preserve token-only access, including existing session deep links, before install.
const breakGlass=new URLSearchParams(location.search).get('breakglass')==='1'||opTok()||location.hash.startsWith('#session=');
if(r.ok){const inst=(await r.json()).installed;const ae=$('authState');if(ae)ae.textContent=inst?'Admin terpasang':'Admin belum install';if(inst===false&&!breakGlass){location.replace('/install');return}}}
catch(e){} // An unavailable auth-state endpoint must not disable token access.
load();setInterval(load,45000)}
// Cockpit views: sessions (rail+transcript+inspector) / queue / nodes / mailbox.
// View switching is presentation only; every API/auth/receipt path above is unchanged.
function setView(v){document.body.dataset.view=v;
document.querySelectorAll('[data-view-btn]').forEach(b=>{const on=b.dataset.viewBtn===v;
b.classList.toggle('primary',on);b.setAttribute('aria-pressed',on?'true':'false');
if(on)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current')});
if(v==='sessions')close()}
document.querySelectorAll('[data-view-btn]').forEach(b=>b.onclick=()=>setView(b.dataset.viewBtn));
document.addEventListener('click',e=>{const a=e.target.closest&&e.target.closest('a[href="#approvalCard"]');
if(a){setView('sessions');approvalUserToggled=true;setApprovalOpen(true);setTimeout(()=>$('approvalCard').scrollIntoView({behavior:'smooth',block:'center'}),30)}});
initAuth();
</script></body></html>"""


_AUTH_PAGE = """<!doctype html><html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%s · ORBITAL</title><style>
*{box-sizing:border-box}html{color-scheme:dark}body{margin:0;padding:16px;background:#0c111b;color:#e9eefb;font:16px/1.5 system-ui,sans-serif}
main{max-width:26rem;margin:clamp(16px,7vh,72px) auto 0;padding:20px;background:#151e2e;border:1px solid #3b4964;border-radius:14px}
h1{font-size:1.5rem;margin:0}p{margin:.55rem 0 1rem;color:#b9c7de}label{display:block;margin-top:12px}
input,button{width:100%%;font:inherit;padding:10px 12px;border:1px solid #526383;border-radius:8px}input{background:#0c111b;color:inherit}
button{margin-top:16px;background:#96baff;color:#101a30;font-weight:bold;cursor:pointer}button:disabled{opacity:.6}
a{color:#a8c7ff}#error{color:#ffb6b6;margin-bottom:0}#error:empty{display:none}
</style></head><body><main><h1>%s</h1>%s</main></body></html>"""

_AUTH_FORM = """<noscript><p>Aktifkan JavaScript untuk melanjutkan.</p></noscript>
<form method="post" action="%s">
%s<label for="username">Nama pengguna</label>
<input id="username" name="username" autocomplete="username" maxlength="64" autocapitalize="none" spellcheck="false" required>
<label for="password">Kata sandi</label>
<input id="password" name="password" type="password" autocomplete="%s" %s required>
%s<button id="submit" disabled>%s</button>
<p id="error" role="alert"></p></form>
<script>
const form=document.querySelector('form'),submit=document.getElementById('submit');
const read=id=>document.getElementById(id).value;
form.addEventListener('submit',async e=>{
  e.preventDefault();if(submit.disabled)return;
  const note=document.getElementById('error');note.textContent='';
  const body={username:read('username'),password:read('password')};
  if(document.getElementById('confirm')){
    if(body.password!==read('confirm')){note.textContent='Konfirmasi kata sandi tidak cocok.';return}
    body.bootstrap_secret=read('bootstrap');
  }
  submit.disabled=true;
  try{
    const r=await fetch(form.action,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    if(!r.ok){note.textContent=({400:'Periksa nama pengguna dan kata sandi.',401:'Kredensial tidak valid.',409:'Admin sudah dibuat. Buka halaman login.',429:'Terlalu banyak percobaan. Coba lagi nanti.',503:'Layanan belum tersedia.'})[r.status]||'Permintaan gagal.';return}
    sessionStorage.setItem('orbitalCsrf',(await r.json()).csrf);location.replace('/');
  }catch(e){note.textContent='Tidak dapat melanjutkan. Coba lagi.'}
  finally{submit.disabled=false}
});
submit.disabled=false;
</script>"""


def _auth_page(setup, enabled):
    title = "Buat admin ORBITAL" if setup else "Login ORBITAL"
    if setup and not enabled:
        content = "<p>Setup dinonaktifkan. Minta operator server mengatur rahasia bootstrap.</p>"
    else:
        content = ("<p>Gunakan rahasia bootstrap dari operator server. Nama pengguna 3–64 karakter (huruf, angka, titik, garis bawah atau tanda hubung). Kata sandi minimal 12 karakter.</p>"
                   if setup else "<p>Decision, compose, dan aksi ACP tetap memerlukan operator token dan, bila berlaku, send token terpisah.</p>")
        content += _AUTH_FORM % (
            _AUTH_FORMS[0] if setup else _AUTH_FORMS[1],
            '<label for="bootstrap">Rahasia bootstrap</label><input id="bootstrap" type="password" autocomplete="off" required>' if setup else "",
            "new-password" if setup else "current-password",
            'minlength="12"' if setup else "",
            '<label for="confirm">Konfirmasi kata sandi</label><input id="confirm" type="password" autocomplete="new-password" minlength="12" required>' if setup else "",
            "Buat admin" if setup else "Masuk")
    content += '<p><a href="/?breakglass=1">Buka konsol dengan operator token</a></p>'
    return _AUTH_PAGE % (title, title, content)


class H(BaseHTTPRequestHandler):
    timeout = 10  # socket deadline: slow/unauth bodies cannot hold workers
    def setup(self):
        super().setup(); self.connection.settimeout(10)
    def log_message(self, *a): pass
    def sendb(self, code, body, ct="application/json", headers=()):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code); self.send_header("Content-Type", ct)
        self.send_header("Content-Length", len(b))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        try:
            path = urlsplit(self.path).path
        except ValueError:
            path = ""
        if path in _AUTH_PATHS:
            self.send_header("Cache-Control", "no-store")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers(); self.wfile.write(b)
    def _operator(self):
        return _authed(self.headers.get("X-Orbital-Operator"), OPERATOR_TOKEN)
    def _cookie_token(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "orbital_operator":
                return v
        return ""
    def _operator_read(self):
        # GET projections: header token or cookie session (SameSite=
        # Strict, read-only). Writes keep header token / CSRF rules.
        return self._operator() or self._steer_auth()
    def _steer_auth(self, write=False):
        """Operator auth for steer/deep-link routes: header token, or
        cookie session (ambient, so writes also need X-Orbital-CSRF).
        Returns True/False; never accepts a token from the URL."""
        if self._operator():
            return True
        token = self._cookie_token()
        if not token:
            return False
        try:
            h = hub()
        except Exception:
            return False
        if write:
            return h.verify_operator_csrf(
                token, self.headers.get("X-Orbital-CSRF") or "")
        return h.validate_operator_session(token) is not None
    def _session_cookies(self, token="", csrf="", max_age=0):
        attrs = f"SameSite=Strict; Path=/; Max-Age={max_age}"
        if _env("ORBITAL_COOKIE_SECURE") == "1" or (
                self.headers.get("X-Forwarded-Proto", "").strip().lower() == "https"):
            attrs += "; Secure"
        # Tabs can read the CSRF value, but the server still verifies the
        # explicit header against the session's stored hash, not this cookie.
        return (("Set-Cookie", f"orbital_operator={token}; HttpOnly; {attrs}"),
                ("Set-Cookie", f"orbital_csrf={csrf}; {attrs}"))
    def _session_response(self, code, sess, username=None):
        body = {"csrf": sess["csrf"], "expires_at": sess["expires_at"]}
        if username is not None:
            body["username"] = username
        return self.sendb(code, json.dumps(body), headers=self._session_cookies(
            sess["token"], sess["csrf"], sess["max_age"]))
    def _auth_origin_ok(self):
        origins = self.headers.get_all("Origin", [])
        if not origins:
            return True
        hosts = self.headers.get_all("Host", [])
        if len(origins) != 1 or len(hosts) != 1:
            return False
        origin, host = origins[0], hosts[0]
        try:
            parsed = urlsplit(origin)
            return (parsed.scheme in ("http", "https") and parsed.netloc
                    and parsed.username is None and not any((parsed.path, parsed.query, parsed.fragment))
                    and origin == origin.strip() and not any(c.isspace() for c in origin)
                    and parsed.netloc.lower() == host.lower())
        except ValueError:
            return False
    def _read_auth_body(self, n):
        # An absolute deadline, even if the client trickles bytes within
        # the socket's per-read timeout. read1 performs at most one read.
        remaining, chunks = n, []
        deadline = time.monotonic() + self.timeout
        try:
            while remaining:
                wait = deadline - time.monotonic()
                if wait <= 0:
                    raise TimeoutError
                self.connection.settimeout(wait)
                chunk = self.rfile.read1(remaining)
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            return b"".join(chunks)
        finally:
            self.connection.settimeout(self.timeout)
    def _auth_submit(self, raw, bootstrap):
        from hub import HubError
        try:
            d = json.loads(raw)
        except (ValueError, RecursionError):
            d = None
        if not isinstance(d, dict):
            return self.sendb(400, '{"error":"expected JSON object"}')
        ip = self.client_address[0]  # Socket peer, not a client-supplied IP header.
        username, password = d.get("username"), d.get("password")
        setup = self.path == "/api/auth/setup"
        # All credential attempts from a peer share the login budget so
        # the rate-limit response cannot distinguish known usernames.
        limit = _setup_limit if setup else _login_limit
        if not _auth_kdf_slots.acquire(blocking=False):
            return self.sendb(429, '{"error":"too many attempts"}')
        slot = None
        failed = False
        try:
            slot = limit.reserve(ip)
            if slot is None:
                return self.sendb(429, '{"error":"too many attempts"}')
            h = hub()
            if setup:
                given = d.get("bootstrap_secret")
                try:
                    secret_ok = isinstance(given, str) and hmac.compare_digest(
                        given.encode("utf-8"), bootstrap.encode("utf-8"))
                except UnicodeEncodeError:
                    secret_ok = False
                if not secret_ok:
                    if h.has_operator_user():
                        return self.sendb(409, '{"error":"operator already installed"}')
                    failed = True
                    return self.sendb(401, _LOGIN_FAILED)
                try:
                    h.create_first_operator_user(username, password)
                except HubError as e:
                    failed = e.code == 400
                    return self.sendb(e.code, json.dumps({"error": e.msg}))
            elif not h.verify_operator_password(username, password):
                failed = True
                return self.sendb(401, _LOGIN_FAILED)
            sess = h.create_operator_session(username=username)
            return self._session_response(201 if setup else 200, sess, username)
        finally:
            if slot is not None and not failed:
                limit.release(ip, slot)
            _auth_kdf_slots.release()
    def do_GET(self):
        try:
            parsed = urlsplit(self.path)
        except ValueError:
            return self.sendb(400, '{"error":"bad request target"}')
        path = parsed.path
        if path == "/healthz":
            self.sendb(200, json.dumps({"ok": True, "executor": EXECUTOR_STATE}))
        elif path == "/":
            self.sendb(200, HTML, "text/html; charset=utf-8")
        elif path == "/api/auth/state":
            self.sendb(200, json.dumps({"installed": hub().has_operator_user()}))
        elif path in ("/install", "/setup", "/login"):
            setup = path != "/login"
            installed = hub().has_operator_user()
            if setup == installed:
                return self.sendb(302, b"", headers=(
                    ("Location", "/login" if setup else "/install"),))
            enabled = not setup or bool(_env("ORBITAL_BOOTSTRAP_SECRET"))
            self.sendb(200, _auth_page(setup, enabled), "text/html; charset=utf-8")
        elif path == "/api/hub/reconciliations":
            if not self._operator_read():
                return self.sendb(401, '{"error":"operator auth required"}')
            if not EXECUTOR_ON:
                return self.sendb(503, '{"error":"executor OFF"}')
            from hub import HubError
            try:
                self.sendb(200, json.dumps(
                    {"reconciliations": hub().reconciliations()}))
            except HubError as e:
                self.sendb(e.code, json.dumps({"error": e.msg}))
        elif path.startswith("/api/hub/node/"):
            if not self._operator_read():
                return self.sendb(401, '{"error":"operator auth required"}')
            if not EXECUTOR_ON:
                return self.sendb(503, '{"error":"executor OFF"}')
            from hub import HubError
            try:
                self.sendb(200, json.dumps(hub().node_state(path.rsplit("/", 1)[1])))
            except HubError as e:
                self.sendb(e.code, json.dumps({"error": e.msg}))
        elif path == "/api/nodes":
            if not self._operator_read():
                return self.sendb(401, '{"error":"operator auth required"}')
            self.sendb(200, json.dumps(nodes_projection()))
        elif path == "/api/mcp":
            if not self._operator_read():
                return self.sendb(401, '{"error":"operator auth required"}')
            self.sendb(200, json.dumps(mcp_projection(self.server.mcp, self.server.mcp_error)))
        elif path in ("/api/status", "/api/feed", "/api/queue", "/api/mailbox", "/api/acp"):
            if not self._operator_read():
                return self.sendb(401, '{"error":"operator auth required"}')
            project = {"/api/status": status, "/api/feed": feed_projection,
                       "/api/queue": queue_projection, "/api/acp": acp_projection,
                       "/api/mailbox": mailbox_projection}[path]
            self.sendb(200, json.dumps(project()))
        elif path == "/api/steer" or path.startswith(("/api/steer/", "/s/")):
            # Durable inbox reads + opaque deep link: operator auth
            # (header or cookie), id in URL is a locator, never auth.
            if not self._steer_auth():
                return self.sendb(401, '{"error":"operator auth required"}',
                                  headers=(("Cache-Control", "no-store"),))
            from hub import HubError
            try:
                if path.startswith("/s/"):
                    sid = hub().resolve_deep_link(path[3:])
                    if sid is None:
                        return self.sendb(
                            404, '{"error":"unknown deep link"}',
                            headers=(("Cache-Control", "no-store"),))
                    return self.sendb(
                        302, b"", headers=(
                            ("Location", "/#session=" + quote(sid)),
                            ("Cache-Control", "no-store")))
                if path == "/api/steer":
                    q = parse_qs(parsed.query)
                    return self.sendb(200, json.dumps({"steers": hub().list_steers(
                        session_id=(q.get("session_id") or [None])[0],
                        node_id=(q.get("node_id") or [None])[0])}))
                return self.sendb(200, json.dumps(
                    hub().get_steer(path.rsplit("/", 1)[1])))
            except HubError as e:
                return self.sendb(e.code, json.dumps({"error": e.msg}))
        else:
            self.sendb(404, '{"error":"not found"}')
    def do_POST(self):
        self._post()
    def _post(self):
        # Authenticate BEFORE reading any body, except the bounded pre-auth forms.
        auth_form = self.path in _AUTH_FORMS
        bootstrap = ""
        if auth_form:
            if not self._auth_origin_ok():
                return self.sendb(403, '{"error":"origin not allowed"}')
            if self.path == "/api/auth/setup":
                if hub().has_operator_user():
                    return self.sendb(409, '{"error":"operator already installed"}')
                bootstrap = _env("ORBITAL_BOOTSTRAP_SECRET")
                if not bootstrap:
                    return self.sendb(503, '{"error":"setup disabled"}')
            if len(self.headers.get_all("Content-Type", [])) != 1 or \
                    self.headers.get_content_type() != "application/json":
                return self.sendb(415, '{"error":"application/json required"}')
            if self.headers.get_all("Transfer-Encoding") or \
                    len(self.headers.get_all("Content-Length", [])) > 1:
                return self.sendb(400, '{"error":"ambiguous request framing"}')
        elif self.path == "/hook":
            if not _authed((self.headers.get("Authorization") or "").removeprefix("Bearer "), HOOK_TOKEN):
                return self.sendb(401, '{"error":"unauthorized"}')
        elif self.path in ("/api/mcp/ping", "/api/decision", "/api/mailbox/compose", "/api/hub/lease", "/api/hub/heartbeat", "/api/hub/command", "/api/hub/reconcile", "/api/acp/action", "/api/acp/reconcile", "/api/operator/session"):
            if not self._operator():
                return self.sendb(401, '{"error":"operator auth required"}')
        elif self.path == "/api/steer" or self.path.startswith("/api/steer/") \
                or self.path == "/api/deep-link" or self.path in _AUTH_LOGOUTS:
            if not self._steer_auth(write=True):
                return self.sendb(401, '{"error":"operator auth required"}')
        else:
            return self.sendb(404, '{"error":"not found"}')
        try:
            n = int(self.headers.get("Content-Length", ""))
        except Exception:
            return self.sendb(411, '{"error":"content-length required"}')
        if n < 0 or n > MAX_POST_BYTES:
            return self.sendb(413, '{"error":"too large"}')
        try:
            raw = self._read_auth_body(n) if auth_form else self.rfile.read(n)
        except Exception:
            return self.sendb(408, '{"error":"body read deadline"}')
        if len(raw) != n:
            return self.sendb(400, '{"error":"truncated body"}')
        if auth_form:
            return self._auth_submit(raw, bootstrap)
        if self.path == "/api/mcp/ping":
            try:
                body = json.loads(raw)
                if (not isinstance(body, dict) or set(body) != {"name"}
                        or not isinstance(body["name"], str) or not body["name"].strip()):
                    raise ValueError
            except (ValueError, RecursionError):
                return self.sendb(400, '{"error":"expected MCP server name only"}')
            if self.server.mcp_error:
                return self.sendb(503, '{"error":"MCP configuration invalid"}')
            try:
                self.server.mcp.ping(body["name"])
            except UnknownMcpServer:
                return self.sendb(404, '{"error":"unknown MCP server"}')
            except LazyMcpError as exc:
                return self.sendb(503, json.dumps({"error": "MCP ping unavailable",
                                                   "retry_after": exc.retry_after}))
            return self.sendb(200, json.dumps({"ok": True, "executor": EXECUTOR_STATE}))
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
            q = mb = acp = None
            if isinstance(payload, dict) and "queue" in payload:
                try: q = validate_queue(payload["queue"])
                except Exception: q = None
            if isinstance(payload, dict) and "mailbox" in payload:
                try: mb = validate_mailbox(payload["mailbox"])
                except Exception: mb = None
            if isinstance(payload, dict) and "acp" in payload:
                try: acp = validate_acp(payload["acp"])
                except Exception: acp = None
            if d is None:
                EVENTS.append({"ts": int(time.time()), "event": "feed rejected: invalid schema"})
                return self.sendb(400, '{"error":"invalid feed schema"}')
            with LOCK:
                atomic_write(FEED, d)
                if q is not None:
                    atomic_write(QUEUE, q)
                if mb is not None:
                    atomic_write(MAILBOX, mb)
                if acp is not None:
                    acp = _acp_merge(acp)
                    if acp is not None:
                        atomic_write(ACP, acp)
            # Report ignored projections so the caller knows they weren't
            # applied (invalid, or ACP could not replace a newer copy).
            ignored = [n for n, present, val in
                       (("queue", "queue" in payload, q),
                        ("mailbox", "mailbox" in payload, mb),
                        ("acp", "acp" in payload, acp))
                       if present and val is None]
            if ignored:
                EVENTS.append({"ts": int(time.time()),
                               "event": "projection ignored: " + ",".join(ignored)})
            EVENTS.append({"ts": int(time.time()), "event": "feed updated"})
            return self.sendb(200, json.dumps(
                {"ok": True, "feed": True,
                 "queue": q is not None, "mailbox": mb is not None,
                 "acp": acp is not None, "ignored": ignored}))

        if self.path == "/api/operator/session" or self.path in _AUTH_LOGOUTS \
                or self.path == "/api/deep-link" \
                or self.path == "/api/steer" \
                or self.path.startswith("/api/steer/"):
            # Steer inbox is durable intent only: enqueue/receipt/
            # cancel/kill/deep-link work with executor OFF and make
            # zero outbound calls. Claim/deliver/ack (node delivery
            # state) stay 503 while executor is OFF.
            from hub import HubError
            try:
                d = json.loads(raw) if raw else {}
                if not isinstance(d, dict):
                    return self.sendb(400, '{"error":"bad steer request"}')
                h = hub()
                if self.path == "/api/operator/session":
                    return self._session_response(200, h.create_operator_session(
                        d.get("ttl_s", 43200)))
                if self.path in _AUTH_LOGOUTS:
                    h.revoke_operator_session(self._cookie_token())
                    return self.sendb(200, '{"ok":true}', headers=self._session_cookies())
                if self.path == "/api/deep-link":
                    return self.sendb(201, json.dumps(h.create_deep_link(
                        OPERATOR_ID, d.get("session_id"),
                        d.get("ttl_s", 604800))))
                if self.path == "/api/steer":
                    key = self.headers.get("Idempotency-Key") or ""
                    out = h.enqueue_steer(
                        OPERATOR_ID, d.get("session_id"),
                        d.get("node_id"), d.get("text"), key,
                        d.get("ttl_s", 900))
                    return self.sendb(200 if out["deduped"] else 201,
                                      json.dumps(out))
                if self.path == "/api/steer/kill-switch":
                    return self.sendb(200, json.dumps(
                        h.bump_kill_switch(OPERATOR_ID)))
                parts = self.path.split("/")  # ['',api,steer,id?,action]
                action = parts[-1]
                if action == "cancel" and len(parts) == 5:
                    return self.sendb(200, json.dumps(
                        h.cancel_steer(OPERATOR_ID, parts[3])))
                if action in ("claim", "delivered", "ack"):
                    if not EXECUTOR_ON:
                        return self.sendb(503, '{"error":"executor OFF"}')
                    if not _env("ORBITAL_NODE_ID") \
                            or d.get("node_id") != _env("ORBITAL_NODE_ID"):
                        return self.sendb(403, '{"error":"node not bound '
                                          'to configured adapter target"}')
                    holder = d.get("holder") or OPERATOR_ID
                    if action == "claim":
                        out = h.claim_steer(OPERATOR_ID, d.get("node_id"),
                                            holder, d.get("lease_epoch"))
                        return self.sendb(200, json.dumps(
                            {"steer": out}))
                    fn = h.mark_steer_delivered if action == "delivered" \
                        else h.ack_steer
                    return self.sendb(200, json.dumps(fn(
                        OPERATOR_ID, parts[3], d.get("node_id"), holder,
                        d.get("lease_epoch"))))
                return self.sendb(404, '{"error":"not found"}')
            except HubError as e:
                return self.sendb(e.code, json.dumps({"error": e.msg}))
            except Exception:
                return self.sendb(400, '{"error":"bad steer request"}')
        if self.path.startswith("/api/hub/"):
            if not EXECUTOR_ON:
                return self.sendb(503, '{"error":"executor OFF"}')
            from hub import HubError
            try:
                d = json.loads(raw)
                if self.path in ("/api/hub/lease", "/api/hub/heartbeat",
                                 "/api/hub/command") and (
                        not _env("ORBITAL_NODE_ID")
                        or not isinstance(d, dict)
                        or d.get("node_id") != _env("ORBITAL_NODE_ID")):
                    # Audit the refusal (contract: every reject audited);
                    # no lease created, adapter never invoked.
                    try:
                        hub().record_rejection(
                            OPERATOR_ID,
                            {"lease": "lease", "heartbeat": "heartbeat"}.get(
                                self.path.rsplit("/", 1)[1],
                                d.get("action") if isinstance(d, dict)
                                and d.get("action") in (
                                    "start", "send", "status", "stop",
                                    "resume") else "command"),
                            d.get("node_id") if isinstance(d, dict) else None,
                            d.get("session_id") if isinstance(d, dict) else None,
                            d.get("lease_epoch") if isinstance(d, dict) else None,
                            "node not bound to configured adapter target")
                    except Exception:
                        return self.sendb(500, '{"error":"audit failed"}')
                    return self.sendb(403, '{"error":"node not bound to configured adapter target"}')
                h = hub()
                if self.path == "/api/hub/lease":
                    out = h.lease(d.get("node_id"), d.get("holder") or OPERATOR_ID)
                elif self.path == "/api/hub/reconcile":
                    # Same hub singleton as lease/command: never a second
                    # Hub on the live store. Strict body: identity and
                    # resolution only; confirm_terminated must be a
                    # literal JSON bool (Hub counts only True).
                    if not isinstance(d, dict) or not set(d) <= {
                            "op_id", "resolution", "confirm_terminated"} \
                       or not isinstance(d.get("op_id"), str) \
                       or not 1 <= len(d["op_id"]) <= 128 \
                       or d.get("resolution") not in ("applied", "discarded") \
                       or ("confirm_terminated" in d and
                           type(d["confirm_terminated"]) is not bool):
                        return self.sendb(400, '{"error":"bad reconcile"}')
                    out = h.reconcile(OPERATOR_ID, d["op_id"],
                                      d["resolution"],
                                      d.get("confirm_terminated", False))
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
            if not EXECUTOR_ON:
                return self.sendb(503, '{"error":"executor OFF: monitor-only"}')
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
        if self.path == "/api/acp/reconcile":
            if not EXECUTOR_ON:
                return self.sendb(503, '{"error":"executor OFF: monitor-only"}')
            # Status-only control for a durable pending/unknown entry:
            # operator + separate ACP send permission, body is ONLY
            # operation_id, identity comes from the stored record and
            # nothing is dispatched.
            send_tok = _env("ORBITAL_ACP_SEND_TOKEN")
            if not send_tok or not _authed(self.headers.get("X-Orbital-Acp-Send", ""), send_tok):
                return self.sendb(403, '{"error":"separate ACP send permission required"}')
            if not _acp_configured():
                return self.sendb(503, '{"error":"ACP intercept backend not configured"}')
            try:
                d = json.loads(raw)
            except Exception:
                return self.sendb(400, '{"error":"bad json"}')
            if not isinstance(d, dict) or set(d) != {"operation_id"}:
                return self.sendb(400, '{"error":"operation_id only"}')
            with LOCK:
                import urllib.request, urllib.parse
                status_url = _safe_backend_url(_env("ORBITAL_ACP_STATUS_URL"))
                def _status(operation_id):
                    if not status_url:
                        return None
                    sep = "&" if "?" in status_url else "?"
                    req = urllib.request.Request(
                        status_url + sep + "operation_id=" +
                        urllib.parse.quote(operation_id), method="GET",
                        headers={"Authorization": "Bearer " + _env("ORBITAL_ACP_TOKEN")})
                    class _NoRedirect(urllib.request.HTTPRedirectHandler):
                        def redirect_request(self, *a, **k): return None
                    with urllib.request.build_opener(_NoRedirect).open(req, timeout=5) as resp:
                        d2 = json.loads(resp.read(65536))
                    return d2.get("state") if isinstance(d2, dict) else None
                code, body = acp_status_only(d.get("operation_id"), _status)
                return self.sendb(code, json.dumps(body))
        if self.path == "/api/acp/action":
            if not EXECUTOR_ON:
                return self.sendb(503, '{"error":"executor OFF: monitor-only"}')
            # Intercept proxy to the ACP backend (owns session control).
            # Separate send permission; approval bound to the server-held
            # pending permission (hash+expiry). One durable operation
            # identity persisted BEFORE forwarding (acp_dispatch), all
            # under LOCK across validate+dispatch.
            send_tok = _env("ORBITAL_ACP_SEND_TOKEN")
            if not send_tok or not _authed(self.headers.get("X-Orbital-Acp-Send", ""), send_tok):
                return self.sendb(403, '{"error":"separate ACP send permission required"}')
            if not _acp_configured():
                return self.sendb(503, '{"error":"ACP intercept backend not configured"}')
            try:
                d = json.loads(raw)
            except Exception:
                return self.sendb(400, '{"error":"bad json"}')
            with LOCK:
                # Split paths: a retry of a STORED operation reconciles
                # read-only via authoritative status (auth above), never
                # through current-projection pending-permission validation
                # -- the permission may already be gone because the action
                # was accepted. Current projection is revalidated only
                # before a new dispatch or a not_found re-dispatch.
                shape, err = validate_acp_action_shape(d)
                if err:
                    return self.sendb(409, json.dumps({"error": err}))
                import urllib.request, urllib.error, urllib.parse
                class _NoRedirect(urllib.request.HTTPRedirectHandler):
                    def redirect_request(self, *a, **k): return None
                opener = urllib.request.build_opener(_NoRedirect)
                def _post(payload):
                    req = urllib.request.Request(_acp_backend_url(), method="POST",
                        data=json.dumps(payload).encode(),
                        headers={"Content-Type": "application/json",
                                 "Authorization": "Bearer " + _env("ORBITAL_ACP_TOKEN")})
                    try:
                        with opener.open(req, timeout=10) as resp:
                            return resp.status, resp.read(65536)
                    except urllib.error.HTTPError as e:
                        return e.code, e.read(65536)
                    # URLError/timeout propagate: outcome unknown, not failure.
                status_url = _safe_backend_url(_env("ORBITAL_ACP_STATUS_URL"))
                def _status(operation_id):
                    if not status_url:
                        return None  # no authoritative status: stay unknown
                    sep = "&" if "?" in status_url else "?"
                    req = urllib.request.Request(
                        status_url + sep + "operation_id=" +
                        urllib.parse.quote(operation_id), method="GET",
                        headers={"Authorization": "Bearer " + _env("ORBITAL_ACP_TOKEN")})
                    with opener.open(req, timeout=5) as resp:
                        d = json.loads(resp.read(65536))
                    return d.get("state") if isinstance(d, dict) else None
                def _resolve_node(session_id):
                    proj = acp_projection()
                    if proj.get("source") != "REAL-ACP" \
                            or proj.get("state") != "FRESH":
                        return False, None
                    sess = next((x for x in proj.get("sessions", [])
                                 if x["id"] == session_id), None)
                    if sess is None:
                        return False, None
                    return True, sess.get("node_id")
                rec = acp_reconcile(shape, d.get("operation_id"), _status,
                                    resolve_node=_resolve_node)
                if rec is not None and rec[0] != 0:
                    return self.sendb(rec[0], json.dumps(rec[1]))
                # New dispatch, or authoritative not_found re-dispatch:
                # both are mutations, so revalidate the CURRENT
                # projection (session, capability, pending permission,
                # hash, expiry) immediately before sending.
                proj = acp_projection()
                if proj.get("source") != "REAL-ACP" or proj.get("state") != "FRESH":
                    return self.sendb(409, '{"error":"no fresh ACP snapshot"}')
                clean, err = validate_acp_action(d, proj)
                if err:
                    return self.sendb(409, json.dumps({"error": err}))
                # Re-dispatch keeps the STORED identity (may differ from
                # the retry's id when deduped by permission identity).
                op_id = rec[1]["operation_id"] if rec is not None \
                    else d.get("operation_id")
                code, body = acp_dispatch(clean, op_id, _post, _status,
                                          requested_id=d.get("operation_id"))
                return self.sendb(code, json.dumps(body))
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
                want, key = _decision_identity(ap)
                if any(type(d.get(k)) is not type(v) or d[k] != v for k, v in want.items()):
                    return self.sendb(409, '{"error":"approval mismatch (stale head/diff)"}')
                node_id = ap.get("node_id")
                if d.get("node_id") != node_id:
                    return self.sendb(409, '{"error":"approval mismatch (work node)"}')
                try:
                    all_ = _decision_records()
                    prior = _find_decision(all_, key)
                except (OSError, ValueError, RecursionError):
                    return self.sendb(500, '{"error":"decision store unreadable; decision not recorded",'
                                           '"receipt_unavailable":true}')
                if prior is not None:
                    if prior["decision"] == d["decision"]:
                        return self.sendb(200, json.dumps(
                            {**_decision_receipt(prior), "deduped": True}))
                    return self.sendb(409, '{"error":"approval already decided differently"}')
                rec = {"id": key[:16], "dedupe": key, "ts": int(time.time()),
                       "operator": OPERATOR_ID, "decision": d["decision"], **want,
                       "node_id": node_id, "machine_path": machine_path(node_id),
                       "executed": False}
                all_.append(rec)
                try:
                    atomic_write(DECISIONS, all_[-200:])
                except Exception:
                    return self.sendb(500, '{"error":"persist failed"}')
            return self.sendb(200, json.dumps(_decision_receipt(rec)))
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
    mcp_tick_interval = 1.0

    def __init__(self, *args, **kwargs):
        self.mcp, self.mcp_error = mcp_registry(_env("ORBITAL_MCP_SERVERS"))
        super().__init__(*args, **kwargs)

    def serve_forever(self, poll_interval=0.5):
        stop = threading.Event()

        def housekeeping():
            while not stop.wait(self.mcp_tick_interval):
                self.mcp.tick()

        worker = None
        if self.mcp.status()["servers"]:
            worker = threading.Thread(target=housekeeping, name="orbital-mcp", daemon=True)
            worker.start()
        try:
            super().serve_forever(poll_interval)
        finally:
            stop.set()
            try:
                # Let McpCleanupError reach the service owner (nonzero exit)
                # even when shutdown began with SIGTERM.
                self.mcp.close()
            finally:
                if worker:
                    worker.join()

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
    import signal

    def terminate(signum, frame):
        raise SystemExit

    with make_server() as server:
        signal.signal(signal.SIGTERM, terminate)
        server.serve_forever()
