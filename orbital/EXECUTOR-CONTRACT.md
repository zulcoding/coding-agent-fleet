# ORBITAL Executor Contract — Slice0 (2026-12-19)

Rizky started the executor 2026-12-19 13:17 WIB (HOLD lifted).
Order (Neon verdict): Slice0 contract/UI shell, Slice1 Hub proof one Pi
laptop node. Merge/deploy/publish/spend stay Rizky gates. Review gate
>=95, max 5 turns.

## Invariants (never cut)
- **Authz**: hub commands require the operator token (same
  `X-Orbital-Operator` as monitor APIs). No anonymous executor path.
  Executor is OFF unless `ORBITAL_EXECUTOR=1`; `/healthz` reports it.
- **Lease/fencing**: each node has a monotonic `lease_epoch` (SQLite WAL,
  synchronous=FULL). Takeover or re-lease after stall increments the
  epoch; every command/heartbeat carrying a stale epoch is rejected
  (409) before any adapter call and audited.
- **Heartbeat/stall**: heartbeat older than 30s => node `STALLED`
  (derived from timestamps, never a stored claim); commands to a
  stalled node fail closed (503), adapter untouched. A late heartbeat
  cannot revive a stalled node under the same epoch (409): re-lease
  is the only way back and increments the epoch.
- **Admission/drain**: a command is admitted only under the exact
  current epoch with a live lease, and admission registers it
  in-flight atomically with that check. Takeover/re-lease is refused
  (409 draining, audited) while any command admitted under the old
  epoch is still in flight — a new epoch is never issued between the
  epoch check and the executor effect; the caller retries after
  drain. Age is not proof of drain: a stale in-flight row blocks
  takeover fail-closed until removed by commit/cleanup or manually
  cleared after confirmed executor termination. Drain/admission/
  commit run in BEGIN IMMEDIATE, atomic across Hub instances sharing
  the store; same-session admission is shared too (busy = honest
  409, incl. stop). Adapter calls run outside the hub lock (up to 300s);
  heartbeat stays responsive.
- **Commit eligibility**: after the adapter wait, epoch must still
  match AND the lease must not have expired (heartbeat age) during
  the call — expiry alone, with no takeover, fences the commit
  (503, audited). Because the adapter already confirmed success
  downstream, the op is kept as a durable
  `completed_uncommitted` reconciliation entry (exact op_id) with
  its drain marker: retry and takeover stay blocked until an
  operator reconciles it (`applied` persists the session state,
  `discarded` drops it), so a caller never repeats an action that
  already took effect. Adapter admission (pi_adapter) likewise
  requires exact epoch + live lease.
- **Terminal disposition**: adapter-owned, separate from child exit
  codes. pi_adapter emits an explicit disposition sentinel after
  forwarding child output (`rejected|completed|unknown`); the wrapper
  trusts only that sentinel (last one wins), never a raw exit code.
  The sentinel is emitted on its own line even when forwarded child
  stderr has no trailing newline.
  Only an explicit pre-submission rejection (fenced/bad-config, no
  effect) or confirmed remote completion releases the drain marker.
  A manager exiting 2/9 (or anything nonzero) after submission,
  timeout, and missing/inconsistent sentinel are outcome-unknown:
  marker retained + `unknown` reconciliation entry until reconciled.
- **Shared operation identity**: hub admission mints the op_id and
  passes it to the adapter (`ORBITAL_OP_ID`); hub and adapter share
  ONE drain row under that identity — no second adapter-owned marker.
  Adapters that do not accept `op_id` are rejected at Hub init (no
  5-arg fallback), and pi_adapter without a valid `ORBITAL_OP_ID`
  fails closed pre-effect instead of minting its own row; a
  well-formed op_id is not proof of admission — pi_adapter requires
  the hub admission row matching op_id+node+session+epoch, so a
  delayed adapter after reconciliation cannot recreate a marker.
  Reconcile
  by op_id clears the identity atomically; rejection cleanup deletes
  marker + entry + audit in one transaction.
- **Recoverable until durable**: admission durably records the op
  (`in_progress`) in the same transaction as the drain marker. After
  confirmed downstream success the marker + op entry clear only
  inside the durable ledger commit; a begin/write/commit failure
  leaves the op `completed_uncommitted` and recoverable, retry and
  takeover blocked until reconcile — work is never silently dropped
  from the ledger and repeated. If even the relabel write fails the
  entry stays `in_progress` but terminal: reconcile recovers it once
  the operator confirms the remote outcome (reconcile during a
  genuinely in-flight adapter call still 409s, including from a
  second Hub instance: admission records owner instance + liveness
  heartbeat, refreshed while the adapter runs).
- **Stop honesty**: stop is close-after-completion, not an
  interrupt. Stop on a busy session fails fast (409, audited,
  "not interrupt; retry after in-flight op"); it never silently
  queues behind a send.
- **Audit**: every lease/heartbeat-fence/command accept+reject —
  including validation rejections (bad action/node/session/text,
  unknown node) — appends an audit row (actor, action, node,
  session, epoch, ok, detail) with sanitized metadata only.
  No secrets, no prompt bodies in audit detail.
- **Adapter honesty**: hub never shells out itself; node adapters
  (Pi via ACP session manager over SSH — proven route; HTTP bridge
  later) return results or raise. Adapter errors surface as 502,
  never fake success.
- **Floating mailbox never covered**: executor UI shell keeps the
  mailbox rail separate from Accept/Reject and executor controls
  (Arena B winner rule, Gemini judge 86 vs 69).

## Slice1 scope
One node (`pi-laptop`): lease -> heartbeat -> start/send/status/stop/
resume through the hub to the ACP session manager (Pi on Rizky's
laptop, free-gateway model, permission deny). Proof = exact-token
replies through the hub path + fencing/stall negative tests.

## Out of scope
Multi-node scheduling, deploy, publish, spend, browser control,
production auth hardening beyond operator token (separate gate).
