# ORBITAL Executor Setup — Pi ACP node

Operator setup for the executor hub (`hub.py`) + Pi adapter
(`pi_adapter.py`). Contract/semantics live in
[`EXECUTOR-CONTRACT.md`](EXECUTOR-CONTRACT.md); this file is only
configuration and proof procedure.

**Executor is OFF by default and stays OFF unless an operator
explicitly activates it.** Nothing here deploys or activates
anything; merging this documentation changes no runtime state.

## Configuration

Config sources differ by side — this matters:

- **Hub variables** are read per key from the process environment
  or from `orbital.env` (mode 600, never in the repo/chat/log).
- **Adapter variables must be in the service process environment.**
  `orbital.py` does not export `orbital.env` entries; it spawns the
  adapter from its own `os.environ`, and `pi_adapter.py` reads its
  variables only from its environment. Putting adapter variables
  only in `orbital.env` lets the hub report ON while the first
  `start` is rejected as unconfigured. Use the service manager's
  environment (e.g. systemd `EnvironmentFile=`/`Environment=`) so
  both sides see them.

No secret values belong in this file or in git. Hub commands also
require the operator token (`ORBITAL_OPERATOR_TOKEN`, header
`X-Orbital-Operator`) — without it lease/heartbeat/command are
unauthorized regardless of executor config.

### Hub side (`orbital.py`)

| Variable | Required | Meaning |
|---|---|---|
| `ORBITAL_EXECUTOR` | activation only | Executor runs only when exactly `1`; `/healthz` reports ON/OFF. Unset/anything else = OFF. |
| `ORBITAL_NODE_ID` | yes, if ON | The single node this adapter serves (e.g. `pi-laptop`). Lease/heartbeat/command for any other node id are refused 403, and the adapter rejects unbound/wrong node pre-effect. Unset = fail closed. |
| `ORBITAL_PI_ADAPTER_CMD` | yes, if ON | JSON argv array prefix for the adapter, e.g. `["python3","/opt/orbital/pi_adapter.py"]`. Hub appends `<action> <session> <text> <epoch>`. No shell is involved. Unset/invalid JSON = adapter rejected before any effect (known no-effect). |

### Adapter side (`pi_adapter.py`)

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `ORBITAL_ACP_SESSION` | yes | — | Path to the ACP session manager script (`acp_session.py`, ACP-over-SSH route). Missing = rejected before admission, no marker stranded. |
| `ORBITAL_ACP_REGISTRY` | no | — | Passed through to the manager as `ACP_AGENTS_JSON`. |
| `ORBITAL_PI_AGENT` | no | `pi-laptop` | Agent name handed to the manager on `start`. |
| `ORBITAL_PI_CWD` | no | `/tmp` | Working directory for new Pi sessions. Set this to the real project checkout for real work. |
| `ORBITAL_PI_MODEL` | no | `9router/nara/glm-5.3-flash-free` | Model for new sessions. Override explicitly; do not rely on the default for a different class of work. |

### Hub-injected — do not set manually

The hub sets these per operation when it spawns the adapter.
Setting them yourself can only fence or confuse admission:

- `ORBITAL_NODE` — node id the op was leased to.
- `ORBITAL_HUB_DB` — path to the hub SQLite store (shared fencing
  authority; adapter checks epoch + live lease there).
- `ORBITAL_OP_ID` — the hub's single operation identity. A
  well-formed id is not proof of admission: the adapter requires
  the hub admission row matching op_id+node+session+epoch, and
  fails closed pre-effect without one.

Permission mode for Pi sessions is always `deny` (hard-coded in the
adapter); there is no config to widen it.

## Fail-closed behaviour to expect

- Executor OFF is monitor-only server-side: mailbox compose and ACP
  action/reconcile return 503 with zero outbound, even when their
  backend credentials are configured; projections report
  `backend_configured: false`.
- Adapter not configured / bad template / missing
  `ORBITAL_ACP_SESSION` → rejected, known no-effect, drain marker
  releases.
- Stale epoch, expired lease (>30s heartbeat), or takeover between
  admission and exec → fenced before the ACP call; the manager
  never runs.
- Manager timeout or any nonzero exit after submission →
  outcome-unknown: the op is retained for reconciliation, never
  silently retried. Child exit codes never speak for the adapter;
  only its disposition sentinel does.

## "Recovery" means reconcile, not auto-retry

Recovery in this codebase is **operator reconciliation of retained
ops** (`Hub.reconciliations()` / `Hub.reconcile(...)`, exposed on
the same hub singleton as operator-token-gated
`GET /api/hub/reconciliations` and `POST /api/hub/reconcile`
with body `{op_id, resolution, confirm_terminated?}`; executor
OFF returns 503). The SQLite store retains unresolved operations
across restart. Restart does not resolve or replay them. A retained
op blocks retry/takeover until an operator resolves it as `applied`
(downstream effect confirmed) or `discarded` (confirmed no
effect/superseded). Clearing `unknown` or terminal `in_progress`
entries additionally requires the literal attestation
`confirm_terminated=True` (old adapter/executor can no longer
submit — quiescence, not merely "no effect observed").
`completed_uncommitted` needs no attestation. Attestation never
overrides live proof: an op active on this hub, or a foreign
owner with a fresh liveness heartbeat, still 409s. See
`EXECUTOR-CONTRACT.md` for the full rules.

## Offline qualification rehearsal

From the repository root, run the local test suite (Python 3 and
Node.js). The tests use temporary stores, synthetic tokens, and local
fake managers; do not set `ORBITAL_EXECUTOR=1` in a service, point at a
real ACP manager, or reuse a production database for this rehearsal.

```bash
python3 -m unittest discover -s orbital -p 'test_*.py' -v
python3 orbital/preflight.py  # executor-OFF mock rehearsal, read-only
```

Preflight checks executor OFF, required config key names (never secret
values; bootstrap key presence only), env-file mode 600, runtime files,
mock node-registry probes (no network), and an in-memory approval
dry-run against the real validator. It writes nothing and proves
nothing live.

Record the commit, runtime versions, results/skips, and any deviation:

| Evidence | Local fixture assertion | Not established offline |
|---|---|---|
| Admission/config | The real wrapper rejects a missing adapter command without starting a subprocess or retaining a drain marker; a valid admission carries one op identity into the wrapper. | Real Pi version, negotiation, and session start. |
| Ownership turnover | A stale epoch cannot call the fake manager. A late response cannot overwrite a new owner's session state. | Real agent-side behavior during ownership change. |
| Lost acknowledgment/restart | Reopening the database retains `unknown`; retry and takeover cannot dispatch before reconciliation. | Actual remote effect or quiescence after loss. |
| Reconciliation | Read/status and resolve use the authenticated shared hub; unknown outcomes require literal termination attestation. | Truth of a production attestation. |
| UI controls | Fixture receipts distinguish confirmed/rejected/unknown; unconfigured or stale view cannot start new actions. | Real steer/interrupt/cancel and permission decisions. |

A passing rehearsal is not live qualification or authorization to
activate the executor. Run the live checklist only in a separately
authorized environment.

## Live proof checklist (before trusting a node)

Run against the real hub path, in order; record exact outputs:

1. **Config negative**: executor ON but `ORBITAL_PI_ADAPTER_CMD`
   unset → command rejected, no session created, no marker left.
2. **Lease + start**: lease the node, `start` a session, confirm
   the manager created it with permission `deny`.
3. **Exact-token send**: `send` a prompt asking for one exact
   token reply; the hub returns normalized stdout (stripped, last
   2,000 chars), so require the exact token in that field — do not
   claim raw byte fidelity.
4. **Status/stop/resume**: each returns the real manager state;
   stop on a busy session fails fast (409, not an interrupt).
5. **Fencing negative**: replay a command with the previous epoch
   after takeover → fenced, manager never runs.
6. **Stall negative**: let the heartbeat age past 30s, then send
   → fenced as expired; a late refresh must not revive the epoch.
7. **Reconcile drill**: retain an op (adapter outcome-unknown),
   list it via `GET /api/hub/reconciliations` (operator token),
   resolve via `POST /api/hub/reconcile`
   `{op_id, resolution: applied|discarded, confirm_terminated}`
   on the same hub, confirm the entry clears and retry/takeover
   unblock. `/api/acp/reconcile` is a separate ACP operation
   surface, not Hub reconciliation. Do not substitute a second
   Hub instance on the live store or direct DB edits. Until this
   drill passes live, node qualification stays HOLD.

Until all seven pass on the target machine, treat the node as
unproven: monitor-only, executor OFF.
