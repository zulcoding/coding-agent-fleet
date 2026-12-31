# ORBITAL Console

Cockpit monitoring coding-agent: 3 kolom (project/thread · transcript+approval ·
fleet/gate), dark black-grey tanpa hijau + light muted slate, mobile drawer.

**Monitor-only, executor OFF.** Approval record-only, tidak pernah merge/push/deploy.
Approve push != merge != deploy.

## Auth (wajib)
- [Setup admin awal dan login](../README.md#orbital-console-first-admin-and-login):
  `/install` memerlukan `ORBITAL_BOOTSTRAP_SECRET`; setelah admin dibuat, gunakan
  `/login`. Cookie dapat membaca proyeksi, dan bersama CSRF mengizinkan steer,
  deep-link, dan logout sesuai cakupan yang sudah ada.
- `ORBITAL_OPERATOR_TOKEN` — header `X-Orbital-Operator` tetap bisa digunakan
  untuk membaca dan wajib untuk decision, compose, aksi ACP, dan hub writes.
  Token pengiriman tetap terpisah. UI menyimpan operator token hanya di sessionStorage.
- `ORBITAL_HOOK_TOKEN` — token berbeda untuk `POST /hook` (Bearer).
- Simpan rahasia di `orbital.env` mode 600 di server, tidak di repo/chat/log.
  Hapus rahasia bootstrap setelah instalasi.
- Decision divalidasi terhadap approval server-held yang fresh (<=30m):
  repo+PR+branch+full SHA+action+diff dan `node_id` (jika terikat) harus persis;
  demo/stale/mismatch ditolak 409;
  dedupe per tuple; persist atomik; atribusi `ORBITAL_OPERATOR_ID`.

## Data
- Host status: `GET /api/status`. Opsional via env: `ORBITAL_WATCH_SERVICE`,
  `ORBITAL_WATCH_URL` (localhost), `ORBITAL_CONTAINERS=1`.
- Feed project/gate: `POST /hook` JSON ter-validasi schema ketat
  (`collected_at` wajib, full SHA 40-hex, URL hanya github.com pull,
  status enum, ukuran terbatas). Feed invalid ditolak 400 dan tidak dilabel fresh;
  feed lama ditandai STALE, feed rusak di disk tampil INVALID/OFFLINE.
- CI semantics collector: missing checks = `offline` (bukan pass),
  malformed rollup/check rows = `pending` (bukan pass), neutral/skipped saja =
  `pending` (bukan pass), pass butuh >=1 SUCCESS exact-head.
- Skor review hanya dari `scores.json` key `owner/repo#PR@<full-sha>`.

- Lazy MCP: `GET /api/mcp` (operator/cookie) hanya membaca status
  `stopped`, `starting`, `running`, `stopping`, `failed`. Registrasi,
  startup dan GET tidak menjalankan proses anak. GET tidak memicu reap
  atau memperpanjang waktu idle.
- `POST /api/mcp/ping` wajib header `X-Orbital-Operator` (bukan cookie).
  Body hanya `{"name":"x"}`. Pemakaian pertama memulai proses terdaftar
  dan handshake MCP stdio; ping berikutnya memakai sesi yang sama.
  Hanya `initialize`, `notifications/initialized` dan `ping`, tanpa
  pemanggilan tool, adapter atau aktivasi executor. Batas I/O per ping
  3 detik dan 64 KiB. Nama tidak dikenal: 404; sibuk, backoff, konfigurasi
  atau ping gagal: 503. Output proses dan argv tidak masuk respons.
- Config opsional `ORBITAL_MCP_SERVERS` berupa JSON
  `[{"name":"x","argv":["/path/to/trusted-server"],"idle_timeout":300}]`
  di `orbital.env` mode 600. Hanya gunakan program lokal tepercaya:
  ping menjalankan program sebagai user layanan, tanpa shell, dengan
  `PATH` saja dari environment induk. Ini bukan sandbox. Seluruh registry
  dinonaktifkan jika ada entri tidak valid.
- Server HTTP menjalankan `tick()` tiap detik bila ada registrasi. Lease
  melindungi handshake dan ping; idle dihitung dari pelepasan lease terakhir
  (default 300 detik, `null` menonaktifkan reap karena idle). Shutdown
  menolak lease baru, menunggu lease aktif, lalu menghentikan grup proses.
  Ping gagal langsung mengembalikan 503; `tick()` membersihkan proses
  setelah lease terakhir dilepas. Selama `cleanup_pending`, ping baru
  langsung ditolak (503), termasuk saat reap karena idle. `retry_after`
  adalah saran jeda sebelum mencoba lagi, bukan jaminan proses telah
  berhenti. Backoff ping gagal baru dihitung setelah pembersihan berhasil.
  Restart kembali ke `stopped`. Executor tetap OFF.
- ACP nodes: `GET /api/nodes` (operator/cookie read) — registry read-only
  VM + Oracle + laptop; terdaftar bukan aktivasi, executor tetap OFF.
  Default tiga node tanpa probe remote; override via `ORBITAL_NODES` JSON
  di `orbital.env` (mode 600) mengganti seluruh registry — tulis ketiga
  node, contoh (tanpa quote pembungkus; quote tunggal/ganda juga diterima):
  `ORBITAL_NODES=[{"node_id":"muse-vm","label":"Muse VM","machine":"htch-runtime","endpoint_type":"local","probe":{"kind":"none"},"context_cap":272000},{"node_id":"oracle","label":"Oracle","machine":"ther12k","endpoint_type":"ssh","probe":{"kind":"http","host":"127.0.0.1","port":3020,"path":"/healthz"},"context_cap":272000},{"node_id":"laptop","label":"Laptop","machine":"kiranitrore","endpoint_type":"http-tailnet","probe":{"kind":"tcp","host":"100.x.y.z","port":47822},"context_cap":272000}]`
  Probe host wajib IP loopback/private/tailnet (100.64/10), HTTP probe
  loopback saja, key berbau secret ditolak, `context_cap` maks 272000.
  Host/port probe tidak diproyeksikan ke UI. Sesi ACP membawa `node_id`
  opsional; aksi beralamat node hanya diterima sesi terikat node itu
  (cross-node ditolak), sesi tanpa `node_id` tampil sebagai unbound.

### Machine identity

The cockpit shows three distinct roles in sessions, approvals and receipts:
**Operator client** (phone/browser), **Console host** (Oracle / `ther12k`
by default) and **Work machine** (e.g. Laptop / `kiranitrore` when bound to
`laptop`). The first is a role, not a detected device. The console host is a
registry identity, not a probe result; set `ORBITAL_SERVICE_NODE_ID` only if
the host uses a different registry ID. A work node is never inferred from
the host, client, PR author, or selected session.

Authenticated responses include `machine_path` in `/api/acp` sessions,
permissions and unresolved operations; ACP action/reconcile receipts; and
`/api/feed` approvals and their record-only decision receipts. Its `client.kind`
is `operator-client`; `service` and `work` carry `state`, `node_id`, `label`
and `machine`. `registered` describes registry membership, not reachability
or authorization. `unbound` means no work binding was supplied; `unregistered`
means there is no matching registry entry. New receipts snapshot those
identities when first recorded, including across retries or reconfiguration.
Older receipts return `not_recorded` for identities not captured at the time.
No URLs, IPs, probe fields, tokens or client fingerprints are included.

For PR approvals, the trusted hook can supply `approval.node_id`. The
scheduler collector accepts an optional `ORBITAL_PR_WORK_NODES` JSON object
keyed by `owner/repo#PR@<full-sha>` with registry node IDs as values. A new
PR head is unbound unless explicitly mapped. A record-only decision echoes the
approval's `node_id` when present; this neither routes an action nor changes
the existing PR/SHA/diff decision identity. Its receipt (`executed: false`)
is returned both by `POST /api/decision` and under the matching approval in
`GET /api/feed`.

## Collector (scheduler fallback)
Config via env, tanpa default spesifik environment:
```bash
ORBITAL_REPOS='[["Name","owner/repo"]]'
ORBITAL_SSH_TARGET=user@host
ORBITAL_SSH_KEY=~/.ssh/id_ed25519_example
ORBITAL_SSH_KNOWN_HOSTS=~/.ssh/known_hosts
ORBITAL_SSH_PROXY='nc -X connect -x proxy:3130 %h %p'
python3 collector.py
```

### ACP VM status (schema v1, read-only)

Opt in on the collector with `ORBITAL_ACP_SESSION=/path/to/acp_session.py` and
`ORBITAL_ACP_MONITOR_SESSIONS='name-one name-two'` (at most ten explicit local
session names). `ORBITAL_ACP_MONITOR_NODE_ID` can name the registry node for
these local sessions; otherwise they remain unbound. The collector calls
only `acp_session.py status` and passes a
sanitized `acp` projection to the existing authenticated `/hook`. The collector
omits ACP if the status read fails, the session identity does not match, or
including ACP would put the serialized request over 65,536 bytes. The last
accepted ACP snapshot ages normally. No service or executor configuration
is changed.

`GET /api/acp` with the operator token returns the `schema_version: 1` snapshot,
if present. `as_of` is the oldest session observation in the batch. Status reads
of one session are serialized across collector processes with an flock
held for the whole call and stamped at completion under the lock, so
stamp order matches sample order and a delayed collector cannot
overwrite a newer observation; lock contention past the wait budget
omits ACP rather than guessing an order. Collectors must share the
same writable collector directory for the lock to coordinate them. Each `vm_status` carries:

- `lifecycle` and `error_class`, using the VM status vocabulary; no raw errors.
- The upstream `last_activity_at`, `turn_started_at`, `turn_elapsed_seconds`,
  `silence_seconds` and `silence_state`. Busy-only `warn` starts at 120s and
  `hang` at 600s. These are observations at `as_of`, not deadlines. They do
  not age forward in ORBITAL, cancel a turn, or signal a process. Checkpoint
  fallback keeps lifecycle but returns null clock fields.
- The source `controllable` flag means the VM daemon answered live status; it
  does **not** authorize ORBITAL controls. `lane.verified` reflects a live VM
  Pi attestation matching Sol High or Astra Max exactly, not a model guess.
  A non-Pi adapter or conflicting declared role disables verification. A
  nested session name or adapter that contradicts the enclosing row rejects
  the ACP snapshot.
- `last_usage.after` contains the last measured context `used`, `size`, and
  `observed_ts` if reported. This is historical occupancy, not billing or
  dispatch evidence. The live 272,000-token CCS cap, fresh usage check and
  headroom policy belong to the VM manager, not the projection.

Unsupported or misplaced versions are rejected. `/hook` ignores older ACP
observations without blocking the core feed; per-session `observed_at` ordering: a delayed batch updates only rows it
observed later and cannot revert a session to an older observation. An
equal-time snapshot cannot
prove it is newer and does not replace the stored one, except a v1 upgrade
over legacy data. Sessions absent from a v1 batch are retained only within
the 30-minute freshness window and the 50-row cap; legacy rows are never
retained under a v1 envelope. Rows that leave the snapshot leave an
`observed_at` tombstone (newest 1,000) so delayed replays cannot restore
them as new; a legacy whole replacement raises every known ID's mark
to its envelope boundary, so delayed rows from before an
empty/schema-flip replacement cannot reappear, while never-seen
sessions order purely per session and a pruned session's recovery
sample newer than its own last observation still lands. The last
accepted legacy replacement boundary is persisted separately and
guards later legacy writes even after a never-seen v1 row lands
below it; tombstone cap eviction keeps just-departed IDs on ties. An unversioned snapshot replaces the whole
snapshot only when newer than every stored row. All v1 rows have disabled action capabilities and no transcript
or pending permissions; no daemon IDs or decision tokens are forwarded.
A future control slice must negotiate adapter capabilities, keep queued send
and per-turn wait separate, and bind cancel to the active
turn without invoking close or kill. Bidirectional permissions require
turn-scoped, expiring decisions bound to the daemon's pending request; the
read-only status feed cannot grant them.

## Deploy (separate operator approval)
These are reference commands, not a rollout step for a PR or a local test.
```bash
mkdir -p /opt/orbital && cp orbital.py hub.py pi_adapter.py lazy_mcp.py /opt/orbital/
printf 'ORBITAL_HOOK_TOKEN=...\nORBITAL_OPERATOR_TOKEN=...\n' > /opt/orbital/orbital.env
chmod 600 /opt/orbital/orbital.env
sudo cp orbital.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now orbital
curl -s http://127.0.0.1:3020/healthz
# akses privat tailnet-only (JANGAN Funnel/tunnel publik untuk data nyata):
sudo tailscale serve --bg --https=8444 http://127.0.0.1:3020
```

`KillMode=mixed` sends SIGTERM only to the main process so ORBITAL can
drain active MCP leases before stopping child groups. If cleanup cannot
be proven, ORBITAL reports failure and exits nonzero. Unlike `process`,
`mixed` keeps systemd's final SIGKILL fallback for remaining processes
when the main process exits or the stop timeout expires.

## Executor (OFF default)
Setup config + proof checklist Pi ACP: [`EXECUTOR-SETUP.md`](EXECUTOR-SETUP.md);
semantics: [`EXECUTOR-CONTRACT.md`](EXECUTOR-CONTRACT.md). Aktivasi/deploy
bukan bagian merge — executor tetap OFF sampai operator mengaktifkan.

## Preflight (mock, executor OFF)
Sebelum install / sesudah ubah config, operator bisa rehearsal read-only:
```bash
python3 orbital/preflight.py [--base /opt/orbital] [--json]
```
Cek: executor OFF (`ORBITAL_EXECUTOR=1` = FAIL), key config wajib ada
(nama saja — nilai secret tidak dibaca/dicetak; key bootstrap hanya
dilaporkan keberadaannya supaya dihapus setelah admin terinstall),
`orbital.env` mode 600, file runtime lengkap, port valid (tanpa bind),
registry node ter-parse dengan probe mock (tanpa network, tidak pernah
mengaku reachable), dan approval dry-run in-memory lewat validator asli
(fresh terikat, stale dilabeli STALE, SHA pendek ditolak; tidak ada yang
dipersist). Exit 0 = tidak ada FAIL (WARN boleh), 1 = ada FAIL.
Preflight lolos bukan aktivasi/deploy/bukti live.

## Test
From the repository root:
```bash
# Install Node.js to include the console JS tests.
python3 -m unittest discover -s orbital -p 'test_*.py' -v
```

## Rollback
```bash
sudo tailscale serve --https=8444 off
sudo systemctl disable --now orbital
```
