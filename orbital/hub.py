#!/usr/bin/env python3
"""ORBITAL executor hub (Slice1): one-node lease/heartbeat/fencing.

Contract (Slice0, see EXECUTOR-CONTRACT.md):
- SQLite WAL store; lease_epoch is monotonic per node and never reused.
- A node is STALLED when its last heartbeat is >30s old (derived, not stored
  as truth); commands to a stalled node fail closed.
- Every mutating command carries the lease_epoch the caller observed;
  a mismatch (stale holder after re-lease) is fenced: rejected, audited.
- start/send/status/stop/resume go through a node adapter; the hub itself
  never shells out. Adapter errors surface, never fake success.
- Every accepted/rejected command appends an audit row (no secrets).
Stdlib only. Executor stays OFF unless ORBITAL_EXECUTOR=1 (orbital.py).
"""
import base64, hashlib, hmac, inspect, json, os, re, secrets, sqlite3, threading, time, uuid

STALL_AFTER = 30  # seconds without heartbeat -> STALLED
NODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
SESSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
ACTIONS = {"start", "send", "status", "stop", "resume"}
IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{7,127}$")
STEER_ID_RE = re.compile(r"^[0-9A-HJKMNP-TV-Z]{26}$")
DEEP_LINK_RE = re.compile(r"^[A-Za-z0-9_-]{22,64}$")
STEER_TERMINAL = {"ACKED", "CANCELLED", "EXPIRED"}
_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
OPERATOR_USERNAME_RE = re.compile(r"[A-Za-z0-9_.-]{3,64}")
_COMMON_PASSWORDS = {"123456789012", "1234567890123456", "password1234",
                     "password123!", "password123456", "passwordpassword",
                     "qwerty123456", "admin12345678", "letmeinletmein", "changeme1234"}
_SCRYPT_PARAMS = (16384, 8, 1)
_OPERATOR_MAX_FAILURES = 10
_OPERATOR_LOCK_SECONDS = 300


def _ulid(now_s):
    """Time-ordered opaque id (ULID shape): 48-bit ms + 80-bit random."""
    ms = int(now_s * 1000) & ((1 << 48) - 1)
    out = []
    for shift in range(45, -1, -5):
        out.append(_CROCKFORD[(ms >> shift) & 31])
    rand = secrets.randbits(80)
    for shift in range(75, -1, -5):
        out.append(_CROCKFORD[(rand >> shift) & 31])
    return "".join(out)


def _sha256(s):
    return hashlib.sha256(s.encode()).hexdigest()


def _password_bytes(password):
    if isinstance(password, str):
        try:
            return password.encode("utf-8")
        except UnicodeEncodeError:
            pass
    return None


def _operator_scrypt(password, salt):
    n, r, p = _SCRYPT_PARAMS
    return hashlib.scrypt(password, salt=salt, n=n, r=r, p=p, dklen=32)


def _operator_password_hash(password):
    salt = secrets.token_bytes(16)
    digest = _operator_scrypt(password, salt)
    fields = ("scrypt", *map(str, _SCRYPT_PARAMS),
              base64.b64encode(salt).decode("ascii"),
              base64.b64encode(digest).decode("ascii"))
    return "$".join(fields)


def _operator_password_matches(password, encoded):
    # Unknown users (and malformed stored hashes) still do one full KDF.
    salt, digest = bytes(16), bytes(32)
    valid = False
    if encoded is not None:
        try:
            algo, n, r, p, salt64, hash64 = encoded.split("$")
            if algo == "scrypt" and (n, r, p) == tuple(map(str, _SCRYPT_PARAMS)):
                stored_salt = base64.b64decode(salt64, validate=True)
                stored_digest = base64.b64decode(hash64, validate=True)
                if len(stored_salt) == 16 and len(stored_digest) == 32:
                    salt, digest, valid = stored_salt, stored_digest, True
        except (AttributeError, ValueError):
            pass
    matches = hmac.compare_digest(_operator_scrypt(password or b"", salt), digest)
    return valid and password is not None and matches


class AdapterUnknown(Exception):
    """Adapter outcome unknown (e.g. timeout, or generic failure after
    submission): executor work may still be running / may have taken
    effect, so the drain marker is retained until reconciled."""


class AdapterRejected(Exception):
    """Known rejection BEFORE any executor effect (fenced, bad config,
    validation at the adapter boundary): safe to release the drain
    marker. This is the ONLY adapter-failure class that releases it;
    every other failure is treated as outcome-unknown."""


DISPOSITION_RE = re.compile(
    r"^ORBITAL_DISPOSITION=(rejected|completed|unknown)\s*$", re.M)


def parse_disposition(stderr, returncode):
    """Adapter-owned terminal disposition, separate from child exit
    codes. The adapter writes its sentinel AFTER forwarding child
    output, so the LAST sentinel wins and a child printing the same
    line (or exiting 2/9 after submission) cannot forge a rejection.
    Missing/inconsistent sentinel fails closed as outcome-unknown:
    only an explicit adapter rejection (exit 2/9, pre-submission)
    clears, only confirmed completion (exit 0) succeeds."""
    found = DISPOSITION_RE.findall(stderr or "")
    if not found:
        return "unknown"
    disp = found[-1]
    if disp == "rejected" and returncode in (2, 9):
        return "rejected"
    if disp == "completed" and returncode == 0:
        return "completed"
    return "unknown"


class HubError(Exception):
    def __init__(self, code, msg):
        super().__init__(msg); self.code = code; self.msg = msg


class Hub:
    def __init__(self, db_path, adapter, now=time.time):
        # Shared operation identity is mandatory: an adapter that does
        # not accept op_id could register a second drain row under its
        # own identity (reconcile would clear only the hub row and the
        # adapter row would block takeover forever). Reject such
        # adapters fail-fast instead of a silent 5-arg fallback.
        try:
            params = inspect.signature(adapter).parameters
        except (TypeError, ValueError):
            params = {}
        op_param = params.get("op_id")
        if not ((op_param is not None and op_param.kind in (
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                    inspect.Parameter.KEYWORD_ONLY))
                or any(q.kind is inspect.Parameter.VAR_KEYWORD
                       for q in params.values())):
            # Positional-only op_id also fails: hub calls by keyword.
            raise ValueError(
                "adapter must accept op_id= (shared operation identity)")
        try:
            inspect.signature(adapter).bind(
                "send", "node", "sid", "text", 1, op_id="0" * 32)
        except (TypeError, ValueError) as e:
            raise ValueError(
                "adapter must bind (action,node,sid,text,epoch,"
                f"op_id=): {e}") from e
        self.adapter = adapter
        self.db_path = db_path
        self.instance_id = uuid.uuid4().hex
        self._active_ops = set()  # op_ids with adapter call in flight
        self.now = now
        self.lock = threading.Lock()
        self._session_locks = {}  # sid -> [lock, refcount]
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        with self.lock:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("BEGIN IMMEDIATE")  # schema+migration atomic
            try:
                self._schema()
                self.db.commit()
            except Exception:
                self.db.rollback(); raise

    def _schema(self):
            # executescript would implicitly commit the BEGIN IMMEDIATE
            for stmt in """
            CREATE TABLE IF NOT EXISTS nodes(
              node_id TEXT PRIMARY KEY, lease_epoch INTEGER NOT NULL,
              holder TEXT NOT NULL, leased_at REAL NOT NULL,
              heartbeat_at REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS sessions(
              session_id TEXT PRIMARY KEY, node_id TEXT NOT NULL,
              lease_epoch INTEGER NOT NULL, state TEXT NOT NULL,
              updated_at REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS in_flight(
              node_id TEXT, session_id TEXT NOT NULL,
              lease_epoch INTEGER NOT NULL, admitted_at REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS reconciliations(
              op_id TEXT PRIMARY KEY, node_id TEXT NOT NULL,
              session_id TEXT NOT NULL, lease_epoch INTEGER NOT NULL,
              action TEXT NOT NULL, disposition TEXT NOT NULL,
              created_at REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS audit(
              id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL,
              actor TEXT NOT NULL, action TEXT NOT NULL, node_id TEXT,
              session_id TEXT, lease_epoch INTEGER, ok INTEGER NOT NULL,
              detail TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS steer_inbox(
              id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE,
              payload_hash TEXT NOT NULL, session_id TEXT NOT NULL,
              node_id TEXT NOT NULL, text TEXT NOT NULL,
              status TEXT NOT NULL, kill_switch_gen INTEGER NOT NULL,
              created_at REAL NOT NULL, expires_at REAL NOT NULL,
              claimed_by TEXT, claimed_epoch INTEGER,
              delivered_at REAL, acked_at REAL, updated_at REAL NOT NULL);
            CREATE INDEX IF NOT EXISTS steer_inbox_node_status
              ON steer_inbox(node_id, status, id);
            CREATE TABLE IF NOT EXISTS kill_switch(
              id INTEGER PRIMARY KEY CHECK(id=1), gen INTEGER NOT NULL);
            INSERT OR IGNORE INTO kill_switch(id, gen) VALUES(1, 1);
            CREATE TABLE IF NOT EXISTS deep_links(
              id TEXT PRIMARY KEY, session_id TEXT NOT NULL,
              created_at REAL NOT NULL, expires_at REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS operator_users(
              id INTEGER PRIMARY KEY CHECK(id=1), username TEXT NOT NULL UNIQUE,
              pw_hash TEXT NOT NULL, created_at REAL NOT NULL,
              failed_count INTEGER NOT NULL DEFAULT 0,
              locked_until REAL NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS operator_sessions(
              token_hash TEXT PRIMARY KEY, csrf_hash TEXT NOT NULL,
              created_at REAL NOT NULL, expires_at REAL NOT NULL,
              username TEXT);
            """.split(";"):
                if stmt.strip():
                    self.db.execute(stmt)
            cols = [r[1] for r in
                    self.db.execute("PRAGMA table_info(in_flight)")]
            if "node_id" not in cols:  # pre-drain schema migration
                self.db.execute(
                    "ALTER TABLE in_flight ADD COLUMN node_id TEXT")
            if "op_id" not in cols:  # durable cleanup identity, not rowid
                self.db.execute(
                    "ALTER TABLE in_flight ADD COLUMN op_id TEXT")
            if "owner_id" not in cols:  # admitting Hub instance
                self.db.execute(
                    "ALTER TABLE in_flight ADD COLUMN owner_id TEXT")
            if "active_at" not in cols:  # owner liveness heartbeat
                self.db.execute(
                    "ALTER TABLE in_flight ADD COLUMN active_at REAL")
            if "claimed_at" not in cols:  # adapter claimed admission once
                self.db.execute(
                    "ALTER TABLE in_flight ADD COLUMN claimed_at REAL")
            session_cols = [r[1] for r in
                            self.db.execute("PRAGMA table_info(operator_sessions)")]
            if "username" not in session_cols:
                self.db.execute("ALTER TABLE operator_sessions ADD COLUMN username TEXT")

    def _audit(self, actor, action, node_id, session_id, epoch, ok, detail):
        self.db.execute(
            "INSERT INTO audit(ts,actor,action,node_id,session_id,lease_epoch,ok,detail)"
            " VALUES(?,?,?,?,?,?,?,?)",
            (self.now(), actor, action, node_id, session_id, epoch, int(ok),
             str(detail)[:500]))

    def _node(self, node_id):
        if not NODE_RE.match(node_id or ""):
            raise HubError(400, "bad node_id")
        row = self.db.execute("SELECT * FROM nodes WHERE node_id=?",
                              (node_id,)).fetchone()
        return row

    def lease(self, node_id, holder):
        """Acquire/renew lease. Epoch increments on holder change or after
        stall; same holder renewing a live lease keeps its epoch.
        Takeover/re-lease is refused (409 draining) while a command
        admitted under the old epoch is in flight: a new epoch is never
        issued between epoch check and executor effect. Drain check +
        epoch bump run in BEGIN IMMEDIATE, atomic vs admission on any
        Hub instance sharing the store. Age is not proof of drain: a
        stale in-flight row blocks until removed by commit/cleanup or
        manually cleared after confirmed executor termination."""
        if not isinstance(node_id, str) or not NODE_RE.fullmatch(node_id) \
                or not holder:
            with self.lock, self.db:
                self._audit(str(holder)[:64], "lease",
                            node_id if isinstance(node_id, str)
                            and NODE_RE.fullmatch(node_id) else None,
                            None, None, False, "bad lease request")
            raise HubError(400, "bad lease request")
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self._node(node_id); t = self.now()
                if row is None:
                    epoch = 1
                    self.db.execute("INSERT INTO nodes VALUES(?,?,?,?,?)",
                                    (node_id, epoch, holder, t, t))
                elif row["holder"] == holder and \
                        t - row["heartbeat_at"] <= STALL_AFTER:
                    epoch = row["lease_epoch"]
                    self.db.execute(
                        "UPDATE nodes SET heartbeat_at=? WHERE node_id=?",
                        (t, node_id))
                else:
                    busy = self.db.execute(
                        "SELECT COUNT(*) FROM in_flight WHERE"
                        " (node_id=? OR node_id IS NULL)",
                        (node_id,)).fetchone()[0]
                    if busy:
                        self._audit(holder, "lease", node_id, None,
                                    row["lease_epoch"], False,
                                    "draining: in-flight command")
                        self.db.commit()
                        raise HubError(
                            409, "lease draining: in-flight command under "
                            f"epoch {row['lease_epoch']}; retry after drain")
                    epoch = row["lease_epoch"] + 1
                    self.db.execute(
                        "UPDATE nodes SET lease_epoch=?,holder=?,leased_at=?,"
                        "heartbeat_at=? WHERE node_id=?",
                        (epoch, holder, t, t, node_id))
                self._audit(holder, "lease", node_id, None, epoch, True,
                            "leased")
                self.db.commit()
                return {"node_id": node_id, "lease_epoch": epoch,
                        "holder": holder}
            except Exception:
                self.db.rollback(); raise

    def heartbeat(self, node_id, holder, epoch):
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                return self._heartbeat_txn(node_id, holder, epoch)
            except Exception:
                self.db.rollback(); raise

    def _heartbeat_txn(self, node_id, holder, epoch):
            try:
                row = self._node(node_id)
            except HubError:
                row = None
            if row is None:
                # Contract: unknown-node rejections are audited too.
                safe_node = node_id if isinstance(node_id, str) \
                    and NODE_RE.fullmatch(node_id) else None
                safe_epoch = epoch if type(epoch) is int \
                    and 1 <= epoch < 2**63 else None
                self._audit(str(holder)[:64], "heartbeat", safe_node,
                            None, safe_epoch, False, "unknown node")
                self.db.commit()
                raise HubError(404, "unknown node")
            if row["holder"] != holder or row["lease_epoch"] != epoch:
                self._audit(holder, "heartbeat", node_id, None, epoch,
                            False, "fenced")
                self.db.commit()
                raise HubError(409, "fenced: stale lease_epoch")
            t = self.now()
            if t - row["heartbeat_at"] > STALL_AFTER:
                # Late heartbeat must not revive STALLED under same epoch.
                self._audit(holder, "heartbeat", node_id, None, epoch,
                            False, "stalled: re-lease required")
                self.db.commit()
                raise HubError(409, "stalled: re-lease required")
            # Guarded update inside the write txn; never move backwards.
            cur = self.db.execute(
                "UPDATE nodes SET heartbeat_at=MAX(heartbeat_at,?)"
                " WHERE node_id=? AND holder=? AND lease_epoch=?",
                (t, node_id, holder, epoch))
            if cur.rowcount != 1:
                self.db.rollback()
                raise HubError(409, "fenced: stale lease_epoch")
            self.db.commit()
            return {"node_id": node_id, "lease_epoch": epoch, "state": "live"}

    def node_state(self, node_id):
        with self.lock:
            row = self._node(node_id)
            if row is None:
                raise HubError(404, "unknown node")
            age = self.now() - row["heartbeat_at"]
            return {"node_id": node_id, "holder": row["holder"],
                    "lease_epoch": row["lease_epoch"],
                    "heartbeat_age_s": round(age, 3),
                    "state": "STALLED" if age > STALL_AFTER else "live"}

    def _session_lock(self, sid):
        with self.lock:
            ent = self._session_locks.get(sid)
            if ent is None:
                ent = self._session_locks[sid] = [threading.Lock(), 0]
            ent[1] += 1
            return ent[0]

    def _session_unlock(self, sid):
        with self.lock:
            ent = self._session_locks[sid]
            ent[1] -= 1
            if ent[1] == 0:
                del self._session_locks[sid]

    def _reject(self, actor, action, node_id, sid, epoch, code, msg):
        """Audit a validation rejection, sanitized metadata only."""
        safe_action = action if isinstance(action, str) \
            and action in ACTIONS else "command"
        safe_node = node_id if isinstance(node_id, str) \
            and NODE_RE.fullmatch(node_id) else None
        safe_sid = sid if isinstance(sid, str) \
            and SESSION_RE.fullmatch(sid) else None
        safe_epoch = epoch if type(epoch) is int and 1 <= epoch < 2**63 else None
        with self.lock, self.db:
            self._audit(actor, safe_action, safe_node, safe_sid,
                        safe_epoch, False, msg)
        raise HubError(code, msg)

    def record_rejection(self, actor, action, node_id, sid, epoch, detail):
        """Audit a pre-Hub refusal (e.g. node-binding 403 at the HTTP
        layer) with sanitized metadata only; no lease, no adapter."""
        safe_action = action if isinstance(action, str) \
            and action in ACTIONS | {"lease", "heartbeat"} else "command"
        safe_node = node_id if isinstance(node_id, str) \
            and NODE_RE.fullmatch(node_id) else None
        safe_sid = sid if isinstance(sid, str) \
            and SESSION_RE.fullmatch(sid) else None
        safe_epoch = epoch if type(epoch) is int and 1 <= epoch < 2**63 else None
        with self.lock, self.db:
            self._audit(str(actor)[:64], safe_action, safe_node, safe_sid,
                        safe_epoch, False, str(detail)[:200])

    def command(self, actor, action, node_id, epoch, session_id=None,
                text=None):
        if not isinstance(actor, str) or not actor.strip():
            self._reject("invalid-actor", action, node_id, session_id,
                         epoch, 400, "bad actor")
        if not isinstance(action, str) or action not in ACTIONS:
            self._reject(actor, action, node_id, session_id, epoch,
                         400, "bad action")
        if not isinstance(node_id, str) or not NODE_RE.fullmatch(node_id):
            self._reject(actor, action, node_id, session_id, epoch,
                         400, "bad node_id")
        if session_id is not None and not (
                isinstance(session_id, str)
                and SESSION_RE.fullmatch(session_id)):
            self._reject(actor, action, node_id, session_id, epoch,
                         400, "bad session_id")
        if type(epoch) is not int or not (1 <= epoch < 2**63):
            self._reject(actor, action, node_id, session_id, epoch,
                         400, "bad lease_epoch")
        if action != "start" and session_id is None:
            self._reject(actor, action, node_id, session_id, epoch,
                         400, "session_id required for non-start action")
        if action == "send" and not (text and isinstance(text, str)):
            self._reject(actor, action, node_id, session_id, epoch,
                         400, "send requires text")
        sid = session_id or ("s-" + uuid.uuid4().hex[:16])
        # Per-session admission is fail-fast for EVERY command: a busy
        # session is honest 409, never queued behind the in-flight op
        # (a queued duplicate would mint a new op_id and submit the
        # same remote work twice). Shared in-flight admission covers
        # other Hub instances. Stop wording stays close-after-
        # completion, NOT an interrupt.
        slock = self._session_lock(sid)
        try:
            if not slock.acquire(blocking=False):
                self._reject(actor, action, node_id, sid, epoch, 409,
                             "session busy: stop is close-after-completion,"
                             " not interrupt; retry after in-flight op"
                             if action == "stop" else
                             "session busy: in-flight op;"
                             " retry after it completes")
            try:
                return self._command_locked(actor, action, node_id, epoch,
                                            sid, text)
            finally:
                slock.release()
        finally:
            self._session_unlock(sid)

    def _admit(self, actor, action, node_id, epoch, sid):
        """Caller holds BEGIN IMMEDIATE. Epoch+expiry+session-busy
        checks and in-flight registration are one atomic admission;
        rejection audit commits before raising."""
        row = self._node(node_id)
        def fail(code, msg, detail=None):
            self._audit(actor, action, node_id, sid, epoch, False,
                        detail or msg)
            self.db.commit()
            raise HubError(code, msg)
        if row is None:
            fail(404, "unknown node")
        if row["lease_epoch"] != epoch:
            fail(409, "fenced: stale lease_epoch")
        if self.now() - row["heartbeat_at"] > STALL_AFTER:
            fail(503, "node STALLED: heartbeat older than 30s",
                 "node STALLED")
        owner = self.db.execute(
            "SELECT node_id FROM sessions WHERE session_id=?",
            (sid,)).fetchone()
        if owner is not None and owner[0] != node_id:
            fail(409, "session belongs to another node")
        recon = self.db.execute(
            "SELECT COUNT(*) FROM reconciliations WHERE session_id=?"
            " AND disposition != 'in_progress'", (sid,)).fetchone()[0]
        if recon:
            fail(409, "session has unresolved reconciliation: "
                      "resolve before retry")
        busy = self.db.execute(
            "SELECT COUNT(*) FROM in_flight WHERE session_id=?",
            (sid,)).fetchone()[0]
        if busy:
            fail(409, "session busy: stop is close-after-completion,"
                      " not interrupt; retry after in-flight op"
                 if action == "stop" else
                 "session busy: in-flight op on another hub instance")
        op_id = uuid.uuid4().hex
        # Owner + active_at (real time; admitted_at also real time so
        # age guards never mix injected clock with wall clock) let
        # other Hub instances distinguish a live op from a
        # terminal-but-unrelabeled one. Caller registers the op in
        # _active_ops after _admit returns, before commit, under the
        # same lock: no visibility gap, no leak if admission fails.
        self.db.execute(
            "INSERT INTO in_flight(node_id,session_id,lease_epoch,"
            "admitted_at,op_id,owner_id,active_at) VALUES(?,?,?,?,?,?,?)",
            (node_id, sid, epoch, time.time(), op_id, self.instance_id,
             time.time()))
        # Durable operation identity from admission, in the SAME txn:
        # if the post-adapter ledger commit fails (begin/write/commit),
        # the op stays recoverable under this exact op_id instead of
        # vanishing with the drain marker. Cleared only by a durable
        # success commit, an explicit pre-effect rejection, or
        # reconcile(applied|discarded).
        self._record_recon(op_id, node_id, sid, epoch, action,
                           "in_progress", create=True)
        return op_id

    def _record_recon(self, op_id, node_id, sid, epoch, action, disp,
                      create=False):
        """Caller holds lock; durable op identity + disposition.
        Finalization is update-only: a missing/already-resolved op
        must never be resurrected by a stale finalizer (Astra P1)."""
        if create:
            self.db.execute(
                "INSERT INTO reconciliations VALUES(?,?,?,?,?,?,?)",
                (op_id, node_id, sid, epoch, action, disp, self.now()))
            return True
        cur = self.db.execute(
            "UPDATE reconciliations SET disposition=?, created_at=?"
            " WHERE op_id=? AND disposition='in_progress'",
            (disp, self.now(), op_id))
        return cur.rowcount == 1

    def reconciliations(self):
        with self.lock:
            return [dict(r) for r in self.db.execute(
                "SELECT * FROM reconciliations ORDER BY created_at")]

    def reconcile(self, actor, op_id, resolution,
                  confirm_terminated=False):
        """Resolve a retained op after confirming the remote outcome.
        'applied': downstream effect confirmed, persist session state.
        'discarded': confirmed no effect / superseded, drop it.
        Either way the drain marker + reconciliation entry clear and
        retry/takeover unblock. Audited; unknown op_id is 404."""
        if not isinstance(actor, str) or not actor.strip():
            raise HubError(400, "bad actor")
        if resolution not in ("applied", "discarded"):
            raise HubError(400, "resolution must be applied|discarded")
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute(
                    "SELECT * FROM reconciliations WHERE op_id=?",
                    (op_id,)).fetchone()
                if row is None:
                    self.db.rollback()
                    raise HubError(404, "unknown reconciliation op_id")
                flight = self.db.execute(
                    "SELECT owner_id, active_at, admitted_at"
                    " FROM in_flight WHERE op_id=?",
                    (op_id,)).fetchone()
                confirmed = confirm_terminated is True
                if row["disposition"] == "in_progress":
                    # Live-op proof: active on this hub, or foreign
                    # owner with fresh liveness heartbeat. Those block
                    # even with attestation. Otherwise foreign/legacy
                    # recovery needs literal confirm_terminated=True
                    # (operator attests old adapter cannot submit);
                    # age/legacy timestamps alone neither authorize
                    # nor block a truthful attestation.
                    fresh_foreign = flight is not None and \
                        flight[0] not in (None, self.instance_id) and \
                        flight[1] is not None and \
                        time.time() - flight[1] <= STALL_AFTER
                    if op_id in self._active_ops or fresh_foreign:
                        self.db.rollback()
                        raise HubError(
                            409, "operation still in progress: "
                            "no terminal disposition to reconcile")
                    if not confirmed:
                        # Even same-Hub terminal in_progress needs
                        # quiescence attestation: a failed unknown
                        # relabel leaves in_progress while an executor
                        # child may still act.
                        self.db.rollback()
                        raise HubError(
                            409, "in-progress op: reconcile requires "
                            "confirm_terminated=True (old adapter can "
                            "no longer submit)")
                if row["disposition"] == "unknown" and not confirmed:
                    # Unknown outcome: executor child may still be
                    # pending (outer timeout kills adapter, not
                    # necessarily its child). Clearing the marker
                    # needs quiescence attestation, not just an
                    # absent observed effect.
                    self.db.rollback()
                    raise HubError(
                        409, "unknown outcome: reconcile requires "
                        "confirm_terminated=True (executor quiescent)")
                if resolution == "applied":
                    state = {"start": "idle", "send": "idle",
                             "status": None, "stop": "closed",
                             "resume": "idle"}[row["action"]]
                    if state is not None:
                        self.db.execute(
                            "INSERT INTO sessions VALUES(?,?,?,?,?)"
                            " ON CONFLICT(session_id) DO UPDATE SET"
                            " state=excluded.state,"
                            " lease_epoch=excluded.lease_epoch,"
                            " updated_at=excluded.updated_at",
                            (row["session_id"], row["node_id"],
                             row["lease_epoch"], state, self.now()))
                self.db.execute(
                    "DELETE FROM in_flight WHERE op_id=?", (op_id,))
                self.db.execute(
                    "DELETE FROM reconciliations WHERE op_id=?", (op_id,))
                self._audit(actor, row["action"], row["node_id"],
                            row["session_id"], row["lease_epoch"], True,
                            f"reconciled {resolution} op {op_id}"
                            + (" confirm_terminated"
                               if confirmed else ""))
                self.db.commit()
                return {"op_id": op_id, "resolution": resolution}
            except Exception:
                self.db.rollback(); raise

    def _active_heartbeat(self, flight_id, stop):
        # Own connection: refresh owner liveness while the adapter
        # call runs, so other Hub instances see this op as live.
        try:
            con = sqlite3.connect(self.db_path, timeout=5)
        except Exception:
            return
        try:
            while not stop.wait(5):
                try:
                    con.execute(
                        "UPDATE in_flight SET active_at=?"
                        " WHERE op_id=? AND owner_id=?",
                        (time.time(), flight_id, self.instance_id))
                    con.commit()
                except Exception:
                    pass
        finally:
            con.close()

    def _command_locked(self, actor, action, node_id, epoch, sid, text):
        flight_id = None
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                flight_id = self._admit(actor, action, node_id, epoch, sid)
                self._active_ops.add(flight_id)
                self.db.commit()
            except Exception:
                self.db.rollback()
                if flight_id is not None:
                    self._active_ops.discard(flight_id)
                raise
        # Adapter outside the lock (may wait 300s); in-flight row ends
        # the drain window when removed at commit/finally.
        retain = False
        hb_stop = threading.Event()
        hb = threading.Thread(target=self._active_heartbeat,
                              args=(flight_id, hb_stop), daemon=True)
        try:
            hb.start()
        except Exception:
            pass  # active set + admission-age guard still protect;
            # a heartbeat thread failure must not strand admission
        try:
            try:
                # Shared operation identity (enforced at Hub init):
                # the adapter registers under the hub's exact
                # flight_id, so hub and adapter never leave two drain
                # rows for one operation.
                result = self.adapter(action, node_id, sid, text,
                                      epoch, op_id=flight_id)
            except AdapterRejected as e:
                # Known rejection before any effect: marker releases.
                # Drain marker + reconciliation entry + audit clear in
                # ONE transaction: a crash between separate deletes
                # would strand a marker with no entry (takeover
                # blocked, reconcile 404). retain stays True until
                # that transaction is durable.
                retain = True
                try:
                    with self.lock, self.db:
                        self.db.execute(
                            "DELETE FROM in_flight WHERE op_id=?",
                            (flight_id,))
                        self.db.execute(
                            "DELETE FROM reconciliations WHERE op_id=?",
                            (flight_id,))
                        self._audit(actor, action, node_id, sid, epoch,
                                    False,
                                    "adapter rejected before effect")
                except Exception as cleanup_e:
                    # Marker + entry both retained (atomic rollback);
                    # operator reconciles once the store recovers.
                    raise HubError(
                        502, "adapter rejected before effect but "
                        f"cleanup failed, reconcile op {flight_id}"
                    ) from cleanup_e
                retain = False
                raise HubError(502, "adapter rejected before effect")
            except Exception as e:
                # AdapterUnknown AND every generic failure after
                # submission: remote outcome unconfirmed, NOT proof the
                # action stopped. Retain drain + reconciliation entry.
                retain = True
                try:
                    with self.lock, self.db:
                        self._record_recon(flight_id, node_id, sid, epoch,
                                           action, "unknown")
                        self._audit(actor, action, node_id, sid, epoch,
                                    False,
                                    "adapter outcome unknown: drain "
                                    f"retained op {flight_id}")
                except Exception:
                    pass  # in_progress entry + marker retained, and
                    # reconcile recovers terminal in_progress ops
                raise HubError(502, "adapter outcome unknown: drain "
                               f"retained, reconcile op {flight_id}")
            # Adapter confirmed downstream success. From here the op is
            # recoverable-or-committed, never silently dropped: retain
            # the drain marker + durable op entry until the ledger
            # commit below is durable. Any begin/write/commit failure
            # leaves both in place for reconcile, so a retry cannot
            # repeat work missing from the ledger.
            retain = True
            with self.lock:
                # Commit eligibility inside the write txn, re-read after
                # acquiring it: epoch match AND lease not expired during
                # the wait (expiry alone discards the result).
                try:
                    self.db.execute("BEGIN IMMEDIATE")
                    owned = self.db.execute(
                        "SELECT COUNT(*) FROM reconciliations"
                        " WHERE op_id=? AND disposition='in_progress'",
                        (flight_id,)).fetchone()[0]
                    if not owned:
                        # Already reconciled by another hub: stale
                        # finalizer must not recreate records or
                        # overwrite newer session state.
                        self.db.rollback()
                        retain = False
                        raise HubError(
                            409, "operation already reconciled; "
                            "stale finalizer fenced")
                    row = self._node(node_id)
                    if row is None or row["lease_epoch"] != epoch:
                        # Adapter confirmed success downstream but the
                        # hub cannot commit it: keep exact op identity
                        # as completed-but-uncommitted, block retry.
                        retain = True
                        self._record_recon(flight_id, node_id, sid, epoch,
                                           action,
                                           "completed_uncommitted")
                        self._audit(actor, action, node_id, sid, epoch,
                                    False, "fenced during adapter call: "
                                    f"completed uncommitted op {flight_id}")
                        self.db.commit()
                        raise HubError(
                            409, "fenced: lease changed during adapter "
                            f"call; reconcile op {flight_id}")
                    if self.now() - row["heartbeat_at"] > STALL_AFTER:
                        retain = True
                        self._record_recon(flight_id, node_id, sid, epoch,
                                           action,
                                           "completed_uncommitted")
                        self._audit(actor, action, node_id, sid, epoch,
                                    False,
                                    "lease expired during adapter call: "
                                    f"completed uncommitted op {flight_id}")
                        self.db.commit()
                        raise HubError(
                            503, "lease expired during adapter call: "
                            "completed but uncommitted, reconcile op "
                            f"{flight_id} before retry")
                    state = {"start": "idle", "send": "idle", "status": None,
                             "stop": "closed", "resume": "idle"}[action]
                    if state is not None:
                        self.db.execute(
                            "INSERT INTO sessions VALUES(?,?,?,?,?)"
                            " ON CONFLICT(session_id) DO UPDATE SET"
                            " state=excluded.state,"
                            " lease_epoch=excluded.lease_epoch,"
                            " updated_at=excluded.updated_at",
                            (sid, node_id, epoch, state, self.now()))
                    self._audit(actor, action, node_id, sid, epoch, True,
                                "ok")
                    # Marker + op entry clear inside the same durable
                    # commit as the session state: no window where the
                    # ledger committed but the op still blocks, and no
                    # window where it cleared but the ledger did not.
                    self.db.execute(
                        "DELETE FROM in_flight WHERE op_id=?",
                        (flight_id,))
                    self.db.execute(
                        "DELETE FROM reconciliations WHERE op_id=?",
                        (flight_id,))
                    self.db.commit()
                    retain = False
                except HubError:
                    self.db.rollback(); raise
                except Exception as e:
                    # Begin/write/commit failure after confirmed
                    # downstream success: roll back the partial ledger
                    # write, keep marker + op entry (retain stays True),
                    # best-effort relabel the durable entry, and surface
                    # completed-but-uncommitted instead of dropping it.
                    self.db.rollback()
                    try:
                        with self.db:
                            self._record_recon(
                                flight_id, node_id, sid, epoch, action,
                                "completed_uncommitted")
                            self._audit(
                                actor, action, node_id, sid, epoch, False,
                                "ledger commit failed after adapter "
                                f"success: completed uncommitted op "
                                f"{flight_id}")
                    except Exception:
                        pass  # in_progress entry + marker still retained
                    raise HubError(
                        502, "completed but uncommitted: ledger commit "
                        f"failed, reconcile op {flight_id} before retry"
                    ) from e
            return {"session_id": sid, "action": action, "result": result}
        finally:
            hb_stop.set()
            with self.lock:
                self._active_ops.discard(flight_id)
            # No finally delete: retain=False only after the success
            # commit or rejection cleanup already deleted the marker
            # atomically; a redundant write could mask the 502.

    # --- Durable steer inbox (slice1, executor OFF, zero outbound) ---
    # Steer rows are durable intent only: enqueue/claim/deliver/ack
    # NEVER call the adapter. Delivery to a live executor is a later
    # slice; claim/deliver/ack here only move the receipt state under
    # the same lease fencing as commands.

    def _kill_gen(self):
        return self.db.execute(
            "SELECT gen FROM kill_switch WHERE id=1").fetchone()[0]

    def _steer_receipt(self, row, deduped=False, with_text=True):
        out = {"id": row["id"], "session_id": row["session_id"],
               "node_id": row["node_id"], "status": row["status"],
               "kill_switch_gen": row["kill_switch_gen"],
               "created_at": row["created_at"],
               "expires_at": row["expires_at"],
               "claimed_epoch": row["claimed_epoch"],
               "delivered_at": row["delivered_at"],
               "acked_at": row["acked_at"], "deduped": deduped}
        if with_text:
            out["text"] = row["text"]
        return out

    def _session_owner(self, session_id):
        row = self.db.execute(
            "SELECT node_id FROM sessions WHERE session_id=?",
            (session_id,)).fetchone()
        return row[0] if row else None

    def _steer_sweep(self, row, t):
        """Caller holds BEGIN IMMEDIATE. Lazily fence a live row whose
        TTL passed, whose kill-switch generation is stale, or whose
        session is now bound to another node; returns the (possibly
        updated) row. Terminal rows never move. Unknown session =
        parked intent (allowed at enqueue), ownership rechecked at
        every step so a later binding to another node fences it
        before any DELIVERED/ACKED receipt can be minted."""
        if row["status"] in STEER_TERMINAL or row["status"] == "DELIVERED":
            return row
        owner = self._session_owner(row["session_id"])
        if t >= row["expires_at"]:
            status, detail = "EXPIRED", "steer expired (TTL)"
        elif row["kill_switch_gen"] != self._kill_gen():
            status, detail = "CANCELLED", "steer fenced by kill-switch gen"
        elif owner is not None and owner != row["node_id"]:
            status, detail = "CANCELLED", \
                "steer fenced: session bound to another node"
        else:
            return row
        self.db.execute(
            "UPDATE steer_inbox SET status=?, updated_at=? WHERE id=?"
            " AND status IN ('QUEUED','CLAIMED')", (status, t, row["id"]))
        self._audit("system", "steer_sweep", row["node_id"],
                    row["session_id"], row["claimed_epoch"], False,
                    f"{detail} {row['id']}")
        return self.db.execute("SELECT * FROM steer_inbox WHERE id=?",
                               (row["id"],)).fetchone()

    def _steer_validate(self, actor, session_id, node_id, text,
                        idempotency_key, ttl_s):
        if not isinstance(actor, str) or not actor.strip():
            raise HubError(400, "bad actor")
        if not isinstance(session_id, str) \
                or not SESSION_RE.fullmatch(session_id):
            raise HubError(400, "bad session_id")
        if not isinstance(node_id, str) or not NODE_RE.fullmatch(node_id):
            raise HubError(400, "bad node_id")
        if not isinstance(text, str) or not text.strip() \
                or len(text) > 4000:
            raise HubError(400, "bad steer text")
        if not isinstance(idempotency_key, str) \
                or not IDEMPOTENCY_RE.fullmatch(idempotency_key):
            raise HubError(400, "bad idempotency key")
        if type(ttl_s) not in (int, float) or not (30 <= ttl_s <= 86400):
            raise HubError(400, "bad ttl_s")

    def enqueue_steer(self, actor, session_id, node_id, text,
                      idempotency_key, ttl_s=900):
        self._steer_validate(actor, session_id, node_id, text,
                              idempotency_key, ttl_s)
        payload_hash = _sha256(json.dumps(
            [session_id, node_id, text, ttl_s], separators=(",", ":")))
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                t = self.now()
                row = self.db.execute(
                    "SELECT * FROM steer_inbox WHERE idempotency_key=?",
                    (idempotency_key,)).fetchone()
                if row is not None:
                    if row["payload_hash"] != payload_hash:
                        self._audit(actor, "steer_enqueue", node_id,
                                    session_id, None, False,
                                    "idempotency key payload conflict")
                        self.db.commit()
                        raise HubError(
                            409, "idempotency key reused with "
                            "different payload")
                    row = self._steer_sweep(row, t)
                    self.db.commit()
                    return self._steer_receipt(row, deduped=True)
                owner = self._session_owner(session_id)
                if owner is not None and owner != node_id:
                    self._audit(actor, "steer_enqueue", node_id,
                                session_id, None, False,
                                "session bound to another node")
                    self.db.commit()
                    raise HubError(409, "session belongs to another node")
                sid = _ulid(t)
                self.db.execute(
                    "INSERT INTO steer_inbox VALUES"
                    "(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (sid, idempotency_key, payload_hash, session_id,
                     node_id, text, "QUEUED", self._kill_gen(), t,
                     t + ttl_s, None, None, None, None, t))
                self._audit(actor, "steer_enqueue", node_id, session_id,
                            None, True, f"queued {sid}")
                row = self.db.execute(
                    "SELECT * FROM steer_inbox WHERE id=?",
                    (sid,)).fetchone()
                self.db.commit()
                return self._steer_receipt(row)
            except Exception:
                self.db.rollback(); raise

    def _lease_fence(self, actor, action, node_id, holder, epoch):
        """Caller holds BEGIN IMMEDIATE; same fencing as _admit.
        Returns node row or audits+commits+raises."""
        def fail(code, msg):
            self._audit(actor, action, node_id, None,
                        epoch if type(epoch) is int else None, False, msg)
            self.db.commit()
            raise HubError(code, msg)
        if not isinstance(node_id, str) or not NODE_RE.fullmatch(node_id):
            fail(400, "bad node_id")
        if not isinstance(holder, str) or not holder:
            fail(400, "bad holder")
        if type(epoch) is not int or not (1 <= epoch < 2**63):
            fail(400, "bad lease_epoch")
        row = self._node(node_id)
        if row is None:
            fail(404, "unknown node")
        if row["holder"] != holder or row["lease_epoch"] != epoch:
            fail(409, "fenced: stale lease_epoch")
        if self.now() - row["heartbeat_at"] > STALL_AFTER:
            fail(503, "node STALLED: heartbeat older than 30s")
        return row

    def claim_steer(self, actor, node_id, holder, epoch):
        """Oldest QUEUED steer for the node under current lease, or
        None. Expired/stale-gen rows are fenced, never delivered."""
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self._lease_fence(actor, "steer_claim", node_id, holder,
                                  epoch)
                t = self.now()
                # Parked (unknown-session) rows stay QUEUED until the
                # session is bound to this node: claim skips them
                # without starving later eligible steers, TTL/kill/
                # wrong-owner sweep still applies. No DELIVERED/ACKED
                # receipt is ever minted for an unbound session.
                for cand in self.db.execute(
                        "SELECT * FROM steer_inbox WHERE node_id=?"
                        " AND status='QUEUED'"
                        " ORDER BY created_at, rowid",
                        (node_id,)).fetchall():
                    row = self._steer_sweep(cand, t)
                    if row["status"] != "QUEUED":
                        continue
                    if self._session_owner(row["session_id"]) != node_id:
                        continue
                    self.db.execute(
                        "UPDATE steer_inbox SET status='CLAIMED',"
                        " claimed_by=?, claimed_epoch=?, updated_at=?"
                        " WHERE id=? AND status='QUEUED'",
                        (holder, epoch, t, row["id"]))
                    self._audit(actor, "steer_claim", node_id,
                                row["session_id"], epoch, True,
                                f"claimed {row['id']}")
                    row = self.db.execute(
                        "SELECT * FROM steer_inbox WHERE id=?",
                        (row["id"],)).fetchone()
                    self.db.commit()
                    return self._steer_receipt(row)
                self.db.commit()
                return None
            except Exception:
                self.db.rollback(); raise

    def _steer_transition(self, actor, steer_id, node_id, holder, epoch,
                          from_status, to_status, action):
        if not isinstance(steer_id, str) \
                or not STEER_ID_RE.fullmatch(steer_id):
            raise HubError(400, "bad steer id")
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self._lease_fence(actor, action, node_id, holder, epoch)
                row = self.db.execute(
                    "SELECT * FROM steer_inbox WHERE id=?",
                    (steer_id,)).fetchone()
                if row is None:
                    self._audit(actor, action, node_id, None, epoch,
                                False, "unknown steer")
                    self.db.commit()
                    raise HubError(404, "unknown steer")
                t = self.now()
                row = self._steer_sweep(row, t)
                def fail(code, msg):
                    self._audit(actor, action, row["node_id"],
                                row["session_id"], epoch, False, msg)
                    self.db.commit()
                    raise HubError(code, msg)
                if row["node_id"] != node_id:
                    fail(409, "steer belongs to another node")
                owner = self._session_owner(row["session_id"])
                if owner != node_id:
                    fail(409, "session not bound to this node")
                if row["status"] != from_status:
                    fail(409, f"steer is {row['status']}, "
                              f"expected {from_status}")
                if row["claimed_by"] != holder \
                        or row["claimed_epoch"] != epoch:
                    fail(409, "fenced: not the claiming lease")
                stamp = {"DELIVERED": "delivered_at",
                         "ACKED": "acked_at"}[to_status]
                self.db.execute(
                    f"UPDATE steer_inbox SET status=?, {stamp}=?,"
                    " updated_at=? WHERE id=? AND status=?",
                    (to_status, t, t, steer_id, from_status))
                self._audit(actor, action, node_id, row["session_id"],
                            epoch, True, f"{to_status.lower()} {steer_id}")
                row = self.db.execute(
                    "SELECT * FROM steer_inbox WHERE id=?",
                    (steer_id,)).fetchone()
                self.db.commit()
                return self._steer_receipt(row)
            except Exception:
                self.db.rollback(); raise

    def mark_steer_delivered(self, actor, steer_id, node_id, holder,
                             epoch):
        return self._steer_transition(actor, steer_id, node_id, holder,
                                      epoch, "CLAIMED", "DELIVERED",
                                      "steer_deliver")

    def ack_steer(self, actor, steer_id, node_id, holder, epoch):
        return self._steer_transition(actor, steer_id, node_id, holder,
                                      epoch, "DELIVERED", "ACKED",
                                      "steer_ack")

    def cancel_steer(self, actor, steer_id):
        if not isinstance(actor, str) or not actor.strip():
            raise HubError(400, "bad actor")
        if not isinstance(steer_id, str) \
                or not STEER_ID_RE.fullmatch(steer_id):
            raise HubError(400, "bad steer id")
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute(
                    "SELECT * FROM steer_inbox WHERE id=?",
                    (steer_id,)).fetchone()
                if row is None:
                    self.db.rollback()
                    raise HubError(404, "unknown steer")
                t = self.now()
                row = self._steer_sweep(row, t)
                if row["status"] not in ("QUEUED", "CLAIMED"):
                    self._audit(actor, "steer_cancel", row["node_id"],
                                row["session_id"], row["claimed_epoch"],
                                False, f"steer is {row['status']}")
                    self.db.commit()
                    raise HubError(409, f"steer is {row['status']}, "
                                        "cannot cancel")
                self.db.execute(
                    "UPDATE steer_inbox SET status='CANCELLED',"
                    " updated_at=? WHERE id=?", (t, steer_id))
                self._audit(actor, "steer_cancel", row["node_id"],
                            row["session_id"], row["claimed_epoch"], True,
                            f"cancelled {steer_id}")
                row = self.db.execute(
                    "SELECT * FROM steer_inbox WHERE id=?",
                    (steer_id,)).fetchone()
                self.db.commit()
                return self._steer_receipt(row)
            except Exception:
                self.db.rollback(); raise

    def bump_kill_switch(self, actor):
        """Fence every not-yet-delivered steer: gen increments and
        QUEUED/CLAIMED rows from older gens are CANCELLED atomically,
        so a stale steer can never be claimed after the bump."""
        if not isinstance(actor, str) or not actor.strip():
            raise HubError(400, "bad actor")
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                t = self.now()
                self.db.execute(
                    "UPDATE kill_switch SET gen=gen+1 WHERE id=1")
                gen = self._kill_gen()
                cur = self.db.execute(
                    "UPDATE steer_inbox SET status='CANCELLED',"
                    " updated_at=? WHERE status IN ('QUEUED','CLAIMED')"
                    " AND kill_switch_gen<?", (t, gen))
                self._audit(actor, "steer_kill", None, None, None, True,
                            f"kill_switch_gen={gen} "
                            f"cancelled={cur.rowcount}")
                self.db.commit()
                return {"kill_switch_gen": gen,
                        "cancelled": cur.rowcount}
            except Exception:
                self.db.rollback(); raise

    def get_steer(self, steer_id):
        if not isinstance(steer_id, str) \
                or not STEER_ID_RE.fullmatch(steer_id):
            raise HubError(400, "bad steer id")
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute(
                    "SELECT * FROM steer_inbox WHERE id=?",
                    (steer_id,)).fetchone()
                if row is None:
                    self.db.rollback()
                    raise HubError(404, "unknown steer")
                row = self._steer_sweep(row, self.now())
                self.db.commit()
                return self._steer_receipt(row)
            except Exception:
                self.db.rollback(); raise

    def list_steers(self, session_id=None, node_id=None, limit=50):
        limit = max(1, min(int(limit), 200))
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                t = self.now()
                for row in self.db.execute(
                        "SELECT * FROM steer_inbox WHERE status IN"
                        " ('QUEUED','CLAIMED')").fetchall():
                    self._steer_sweep(row, t)
                q = "SELECT * FROM steer_inbox WHERE 1=1"
                args = []
                if session_id is not None:
                    q += " AND session_id=?"; args.append(session_id)
                if node_id is not None:
                    q += " AND node_id=?"; args.append(node_id)
                rows = self.db.execute(
                    q + " ORDER BY created_at DESC, rowid DESC LIMIT ?",
                    args + [limit]).fetchall()
                self.db.commit()
                return [self._steer_receipt(r, with_text=False)
                        for r in rows]
            except Exception:
                self.db.rollback(); raise

    # --- Opaque deep links (id is a locator, never auth) ---
    def create_deep_link(self, actor, session_id, ttl_s=604800):
        if not isinstance(actor, str) or not actor.strip():
            raise HubError(400, "bad actor")
        if not isinstance(session_id, str) \
                or not SESSION_RE.fullmatch(session_id):
            raise HubError(400, "bad session_id")
        if type(ttl_s) not in (int, float) \
                or not (60 <= ttl_s <= 2592000):
            raise HubError(400, "bad ttl_s")
        link_id = secrets.token_urlsafe(24)
        with self.lock, self.db:
            t = self.now()
            self.db.execute("INSERT INTO deep_links VALUES(?,?,?,?)",
                            (link_id, session_id, t, t + ttl_s))
            self._audit(actor, "deep_link_create", None, session_id,
                        None, True, "deep link created")
        return {"id": link_id, "url": f"/s/{link_id}",
                "session_id": session_id, "expires_at": t + ttl_s}

    def resolve_deep_link(self, link_id):
        if not isinstance(link_id, str) \
                or not DEEP_LINK_RE.fullmatch(link_id):
            return None
        with self.lock, self.db:
            row = self.db.execute(
                "SELECT * FROM deep_links WHERE id=?",
                (link_id,)).fetchone()
            if row is None:
                return None
            if self.now() >= row["expires_at"]:
                self.db.execute("DELETE FROM deep_links WHERE id=?",
                                (link_id,))
                return None
            return row["session_id"]

    # --- Initial operator credentials (one account, no replacement route) ---
    def has_operator_user(self):
        with self.lock:
            return self.db.execute(
                "SELECT 1 FROM operator_users WHERE id=1").fetchone() is not None

    def operator_username(self):
        """Return the installed username (or None), without reading its hash."""
        with self.lock:
            row = self.db.execute(
                "SELECT username FROM operator_users WHERE id=1").fetchone()
            return row["username"] if row is not None else None

    def create_first_operator_user(self, username, password):
        with self.lock, self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if self.db.execute("SELECT 1 FROM operator_users WHERE id=1").fetchone():
                raise HubError(409, "operator already installed")
            if not isinstance(username, str) or not OPERATOR_USERNAME_RE.fullmatch(username):
                raise HubError(400, "bad username")
            pw = _password_bytes(password)
            if pw is None or len(password) < 12:
                raise HubError(400, "weak password")
            folded = password.casefold()
            if folded == username.casefold() or folded in _COMMON_PASSWORDS:
                raise HubError(400, "weak password")
            self.db.execute(
                "INSERT INTO operator_users(id,username,pw_hash,created_at) VALUES(1,?,?,?)",
                (username, _operator_password_hash(pw), self.now()))
            self._audit("operator", "operator_user_create", None, None, None,
                        True, "initial operator installed")

    def verify_operator_password(self, username, password):
        row = None
        if isinstance(username, str) and OPERATOR_USERNAME_RE.fullmatch(username):
            with self.lock:
                row = self.db.execute(
                    "SELECT pw_hash FROM operator_users WHERE username=?",
                    (username,)).fetchone()
        encoded = row["pw_hash"] if row is not None else None
        # Keep the expensive KDF outside both the SQLite write transaction
        # and Hub lock. Re-read credential/lock state before applying a result.
        matches = _operator_password_matches(_password_bytes(password), encoded)
        if row is None:
            return False
        with self.lock, self.db:
            self.db.execute("BEGIN IMMEDIATE")
            row = self.db.execute(
                "SELECT pw_hash,failed_count,locked_until FROM operator_users WHERE username=?",
                (username,)).fetchone()
            now = self.now()
            if row is None or row["pw_hash"] != encoded or now < row["locked_until"]:
                return False
            if matches:
                failures, until = 0, 0
            else:
                # An expired lock starts a fresh set of consecutive failures.
                failures = (0 if row["locked_until"] else row["failed_count"]) + 1
                until = now + _OPERATOR_LOCK_SECONDS if failures >= _OPERATOR_MAX_FAILURES else 0
            self.db.execute(
                "UPDATE operator_users SET failed_count=?,locked_until=? WHERE id=1",
                (failures, until))
            return matches

    # --- Operator cookie sessions (hashes only at rest) ---
    def create_operator_session(self, ttl_s=43200, username=None):
        if type(ttl_s) not in (int, float) \
                or not (60 <= ttl_s <= 604800):
            raise HubError(400, "bad ttl_s")
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        with self.lock, self.db:
            t = self.now()
            self.db.execute(
                "INSERT INTO operator_sessions(token_hash,csrf_hash,created_at,expires_at,username)"
                " VALUES(?,?,?,?,?)",
                (_sha256(token), _sha256(csrf), t, t + ttl_s, username))
        return {"token": token, "csrf": csrf, "expires_at": t + ttl_s,
                "max_age": int(ttl_s)}

    def validate_operator_session(self, token):
        if not isinstance(token, str) or not token:
            return None
        with self.lock, self.db:
            row = self.db.execute(
                "SELECT * FROM operator_sessions WHERE token_hash=?",
                (_sha256(token),)).fetchone()
            if row is None:
                return None
            if self.now() >= row["expires_at"]:
                self.db.execute(
                    "DELETE FROM operator_sessions WHERE token_hash=?",
                    (_sha256(token),))
                return None
            return {"csrf_hash": row["csrf_hash"],
                    "expires_at": row["expires_at"], "username": row["username"]}

    def verify_operator_csrf(self, token, csrf):
        sess = self.validate_operator_session(token)
        return bool(sess and isinstance(csrf, str) and csrf
                    and hmac.compare_digest(_sha256(csrf),
                                            sess["csrf_hash"]))

    def revoke_operator_session(self, token):
        if not isinstance(token, str) or not token:
            return False
        with self.lock, self.db:
            cur = self.db.execute(
                "DELETE FROM operator_sessions WHERE token_hash=?",
                (_sha256(token),))
            return cur.rowcount == 1

    def audit_tail(self, limit=50):
        with self.lock:
            rows = self.db.execute(
                "SELECT ts,actor,action,node_id,session_id,lease_epoch,ok,detail"
                " FROM audit ORDER BY id DESC LIMIT ?", (max(1, min(limit, 500)),))
            return [dict(r) for r in rows]
