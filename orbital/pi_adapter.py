#!/usr/bin/env python3
"""Pi node adapter: hub action -> ACP session manager (ACP-over-SSH route).
Usage: pi_adapter.py <start|send|status|stop|resume> <session> [text] [epoch]
Env: ORBITAL_ACP_SESSION (path to acp_session.py), ORBITAL_ACP_REGISTRY,
ORBITAL_PI_AGENT (default pi-laptop), ORBITAL_PI_CWD, ORBITAL_PI_MODEL,
ORBITAL_NODE + ORBITAL_HUB_DB (executor-side fencing: epoch is checked
against the hub store at the point of mutation; mismatch/unreadable
fails closed before any ACP call).
Permission deny always. No shell; argv list only."""
import os, re, sqlite3, subprocess, sys, threading, time

def _disposition(disp):
    """Adapter-owned terminal disposition sentinel, written to stderr
    AFTER any forwarded child output so it is the last word: child
    exit codes (incl. 2/9 after submission) never speak for the
    adapter. Only 'rejected' (explicit pre-submission, no effect)
    clears the drain marker hub-side."""
    # Leading newline: forwarded child stderr may not end with one
    # ("warning" + sentinel would glue into "warningORBITAL_...",
    # which the line-anchored parser cannot see and would misread a
    # confirmed completion as outcome-unknown).
    print(f"\nORBITAL_DISPOSITION={disp}", file=sys.stderr)

def _admit(sid, epoch, action):
    """Shared fencing authority: epoch check + in-flight registration in
    one BEGIN IMMEDIATE transaction, serialized against lease takeover
    (same SQLite store). Either admission commits before takeover (the
    command was dispatched under the then-current epoch) or it sees the
    new epoch and is fenced before any ACP effect. Returns a cleanup
    (cleanup, None), or (None, disposition) when fenced/unreadable:
    'rejected' only for known pre-effect refusal; claim conflict /
    non-in_progress disposition is 'unknown' (a duplicate claimant
    loser must not clear the winner's drain marker)."""
    db, node = os.environ.get("ORBITAL_HUB_DB"), os.environ.get("ORBITAL_NODE")
    if not db or not node:
        return None, "rejected"
    try:
        con = sqlite3.connect(db, timeout=5)
        con.execute("BEGIN IMMEDIATE")
        row = con.execute(
            "SELECT lease_epoch, heartbeat_at FROM nodes WHERE node_id=?",
            (node,)).fetchone()
        # Existing claim / non-in_progress disposition is unknown
        # BEFORE any lease-based rejection: an expired-lease duplicate
        # must not emit rejected and clear the winner's marker.
        shared0 = os.environ.get("ORBITAL_OP_ID", "")
        if re.fullmatch(r"[0-9a-f]{32}", shared0):
            try:
                cols0 = [r[1] for r in
                         con.execute("PRAGMA table_info(in_flight)")]
                if "claimed_at" in cols0:
                    adm0 = con.execute(
                        "SELECT claimed_at FROM in_flight WHERE op_id=?",
                        (shared0,)).fetchone()
                    if adm0 is not None and adm0[0] is not None:
                        con.rollback(); con.close()
                        return None, "unknown"
                    recon0 = con.execute(
                        "SELECT disposition FROM reconciliations"
                        " WHERE op_id=?", (shared0,)).fetchone()
                    if recon0 is not None \
                            and recon0[0] != "in_progress":
                        con.rollback(); con.close()
                        return None, "unknown"
            except Exception:
                # Lookup failure must not fall through to a lease
                # rejection that clears a possible winner's marker.
                try:
                    con.rollback(); con.close()
                except Exception:
                    pass
                return None, "unknown"
        # Admission requires the exact epoch AND a live lease: expiry
        # (heartbeat >30s, hub STALL_AFTER) fences even with no takeover.
        if row is None or row[0] != epoch or time.time() - row[1] > 30:
            con.rollback(); con.close(); return None, "rejected"
        con.execute("CREATE TABLE IF NOT EXISTS in_flight("
                    "node_id TEXT, session_id TEXT NOT NULL,"
                    " lease_epoch INTEGER NOT NULL, admitted_at REAL NOT NULL)")
        cols = [r[1] for r in con.execute("PRAGMA table_info(in_flight)")]
        if "node_id" not in cols:
            con.execute("ALTER TABLE in_flight ADD COLUMN node_id TEXT")
        if "op_id" not in cols:
            con.execute("ALTER TABLE in_flight ADD COLUMN op_id TEXT")
        # Shared operation identity is mandatory, and a well-formed
        # ID alone is not proof of admission: the hub's admission row
        # must already exist matching op_id+node+session+epoch. A
        # delayed adapter arriving after reconciliation removed the
        # rows must not recreate a marker with no reconciliation
        # entry. Without a valid ORBITAL_OP_ID, fail closed
        # pre-effect instead of minting a second drain row.
        shared = os.environ.get("ORBITAL_OP_ID", "")
        if not re.fullmatch(r"[0-9a-f]{32}", shared):
            con.rollback(); con.close(); return None, "rejected"
        op_id = shared
        adm = con.execute(
            "SELECT node_id, session_id, lease_epoch FROM in_flight"
            " WHERE op_id=?", (op_id,)).fetchone()
        if adm is None or adm[0] != node or adm[1] != sid \
                or adm[2] != epoch:
            con.rollback(); con.close(); return None, "rejected"
        # Admission is single-use and action-bound: a retained marker
        # (unknown/completed_uncommitted) must not authorize a second
        # submission of the same op.
        cols = [r[1] for r in con.execute("PRAGMA table_info(in_flight)")]
        if "claimed_at" not in cols:
            con.execute(
                "ALTER TABLE in_flight ADD COLUMN claimed_at REAL")
        recon = con.execute(
            "SELECT action, disposition FROM reconciliations"
            " WHERE op_id=?", (op_id,)).fetchone()
        if recon is None or recon[0] != action \
                or recon[1] != "in_progress":
            con.rollback(); con.close(); return None, "unknown"
        cur = con.execute(
            "UPDATE in_flight SET claimed_at=strftime('%s','now')"
            " WHERE op_id=? AND claimed_at IS NULL", (op_id,))
        if cur.rowcount != 1:
            con.rollback(); con.close(); return None, "unknown"
        con.commit()
    except Exception:
        return None, "unknown"
    def cleanup():
        # Admission row is hub-owned; it clears at hub ledger commit
        # or reconcile, never adapter-side.
        try:
            con.close()
        except Exception:
            pass
    return cleanup, None

def _revalidate(sid, epoch, action):
    # Re-check fencing at the submission boundary: epoch still
    # current+live, admission row still present and claimed by us,
    # disposition still in_progress. A takeover/reconcile that landed
    # while this adapter was paused fences submission here.
    db, node = os.environ.get("ORBITAL_HUB_DB"), os.environ.get("ORBITAL_NODE")
    shared = os.environ.get("ORBITAL_OP_ID", "")
    if not db or not node or not re.fullmatch(r"[0-9a-f]{32}", shared):
        return False
    try:
        con = sqlite3.connect(db, timeout=5)
        row = con.execute(
            "SELECT lease_epoch, heartbeat_at FROM nodes WHERE node_id=?",
            (node,)).fetchone()
        adm = con.execute(
            "SELECT node_id, session_id, lease_epoch, claimed_at"
            " FROM in_flight WHERE op_id=?", (shared,)).fetchone()
        recon = con.execute(
            "SELECT action, disposition FROM reconciliations"
            " WHERE op_id=?", (shared,)).fetchone()
        con.close()
    except Exception:
        return False
    return row is not None and row[0] == epoch \
        and time.time() - row[1] <= 30 \
        and adm is not None and adm[0] == node and adm[1] == sid \
        and adm[2] == epoch and adm[3] is not None \
        and recon is not None and recon[0] == action \
        and recon[1] == "in_progress"

def main():
    action, sid = sys.argv[1], sys.argv[2]
    text = sys.argv[3] if len(sys.argv) > 3 and sys.argv[3] else None
    if len(sys.argv) <= 4:
        print("epoch required", file=sys.stderr)
        _disposition("rejected"); return 9
    try:
        epoch = int(sys.argv[4])
    except ValueError:
        print("bad epoch", file=sys.stderr)
        _disposition("rejected"); return 9
    if action not in ("start", "send", "status", "stop", "resume"):
        print("bad action", file=sys.stderr)
        _disposition("rejected"); return 2
    mgr = os.environ.get("ORBITAL_ACP_SESSION")
    if not mgr:  # validate config BEFORE admission strands a marker
        print("ORBITAL_ACP_SESSION not configured", file=sys.stderr)
        _disposition("rejected"); return 2
    cleanup, fail_disp = _admit(sid, epoch, action)
    if cleanup is None:
        print("fenced: stale lease_epoch or lease expired", file=sys.stderr)
        _disposition(fail_disp or "unknown")
        return 9 if fail_disp == "rejected" else 10
    env = dict(os.environ)
    if os.environ.get("ORBITAL_ACP_REGISTRY"):
        env["ACP_AGENTS_JSON"] = os.environ["ORBITAL_ACP_REGISTRY"]
    agent = os.environ.get("ORBITAL_PI_AGENT", "pi-laptop")
    cwd = os.environ.get("ORBITAL_PI_CWD", "/tmp")
    model = os.environ.get("ORBITAL_PI_MODEL", "9router/nara/glm-5.3-flash-free")
    if action == "start":
        argv = [sys.executable, mgr, "start", "--name", sid, "--cwd", cwd,
                "--model", model, "--permission", "deny", "--timeout", "300", agent]
    elif action == "send":
        argv = [sys.executable, mgr, "send", "--prompt", text, "--wait",
                "--timeout", "300", sid]
    elif action == "status":
        argv = [sys.executable, mgr, "status", sid]
    elif action == "stop":
        argv = [sys.executable, mgr, "close", sid]
    elif action == "resume":
        argv = [sys.executable, mgr, "resume", sid]
    else:
        print("bad action", file=sys.stderr)
        _disposition("rejected"); return 2
    if not _revalidate(sid, epoch, action):
        print("fenced at submission boundary", file=sys.stderr)
        _disposition("rejected"); return 9
    # Private launch-status pipe: preexec veto (manager never ran)
    # is distinguishable from a manager that ran and exited 9.
    launch_r, launch_w = os.pipe()
    def _fence_preexec():
        # Last check in the child immediately before exec.
        if not _revalidate(sid, epoch, action):
            os.write(launch_w, b"V")
            os._exit(9)
        os.write(launch_w, b"K")
    # Lease refresh while the admitted command runs: the adapter is
    # the holder's agent, so a paused child / long send does not
    # expire the lease under a legitimately admitted op. Refresh is
    # epoch-guarded; a takeover epoch never gets refreshed by us.
    hb_stop = threading.Event()
    def _lease_refresh():
        db = os.environ.get("ORBITAL_HUB_DB")
        node = os.environ.get("ORBITAL_NODE")
        while not hb_stop.wait(10):
            try:
                con = sqlite3.connect(db, timeout=5)
                con.execute(
                    "UPDATE nodes SET heartbeat_at=?"
                    " WHERE node_id=? AND lease_epoch=?",
                    (time.time(), node, epoch))
                con.commit(); con.close()
            except Exception:
                pass
    hb = threading.Thread(target=_lease_refresh, daemon=True)
    try:
        hb.start()
    except Exception:
        pass
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=320,
                           env=env, preexec_fn=_fence_preexec,
                           pass_fds=(launch_w,))
    except OSError:
        # Exec itself failed (missing/not executable manager): known
        # no-effect, manager never started.
        hb_stop.set(); os.close(launch_r); os.close(launch_w)
        print("manager exec failed, never started", file=sys.stderr)
        _disposition("rejected"); return 9
    except subprocess.TimeoutExpired:
        hb_stop.set(); os.close(launch_r); os.close(launch_w)
        # Outcome unknown: retain drain marker for reconciliation.
        print("adapter outcome unknown: timeout, drain retained",
              file=sys.stderr)
        _disposition("unknown")
        return 10
    hb_stop.set()
    os.close(launch_w)
    os.set_blocking(launch_r, False)
    try:
        launch = os.read(launch_r, 1)
    except Exception:
        launch = b""
    os.close(launch_r)
    if launch == b"V":
        print("fenced at exec boundary, manager never ran",
              file=sys.stderr)
        _disposition("rejected"); return 9
    sys.stdout.write(r.stdout[-2000:]); sys.stderr.write(r.stderr[-500:])
    if r.returncode == 0:
        # Confirmed completion: release our marker (hub row, when
        # shared, clears at hub ledger commit).
        cleanup()
        _disposition("completed")
        return 0
    # Any child nonzero after submission — including 2/9, which the
    # manager may return for its own failures — is outcome-unknown,
    # never an adapter rejection. Remap to adapter-owned exit 10 and
    # retain the marker; the child code is noted, not forwarded.
    print(f"adapter outcome unknown: manager exit {r.returncode}, "
          "drain retained", file=sys.stderr)
    _disposition("unknown")
    return 10

if __name__ == "__main__":
    sys.exit(main())
