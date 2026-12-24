# Coding Agent Fleet

[![CI](https://github.com/ther12k/coding-agent-fleet/actions/workflows/ci.yml/badge.svg)](https://github.com/ther12k/coding-agent-fleet/actions/workflows/ci.yml)

Lightweight multi-agent coordination for coding agents, with persistent job queues, atomic claims, leases, and a web console.

## Idea

Several coding agents run on different machines as equal peers. A thin broker coordinates them — it does not write code, run models, or hold agent credentials. It only moves jobs:

- authenticate workers and check their scope
- keep a durable record of each job
- hand out short-lived leases
- collect bounded, structured results
- handle timeouts, retries, and expiry

Agents pull work when they are online. If a machine is asleep or offline, its jobs wait in the queue. A lease that expires returns to the queue.

## How jobs work

1. A job is submitted to the broker with a required capability.
2. The broker routes by capability, using each worker's static capability manifest. The broker, the payload, and the chat cannot expand a worker's capabilities.
3. A worker claims a job atomically. Only one worker can hold a claim.
4. The claim is a short-lived lease with a fencing token. If the worker disappears, the lease expires and the job becomes available again.
5. Results are bounded structured records. Ambiguous disconnects are reported as `effect_unknown` and reconciled, never silently retried as if nothing happened.

A job is only marked taken when a worker is actually active and successfully claims it. If a worker's model quota is exhausted, the job stays in the queue.

## What makes this different

- **Thin broker, not a smart orchestrator.** No LLM, no tool access, no filesystem access in the broker.
- **Equal peers, no permanent planner.** Planning is a per-job role, not a fixed caste.
- **Offline-tolerant by design.** Machines can sleep. The queue is persistent and lives on an always-available server.
- **Capability-routed, no fallback to the wrong machine.** A job that needs a capability only one worker has is never silently rerouted to another worker.
- **Separate trust domain for internal-only work.** An internal-only agent has no fleet token, no broker URL, and no shared files with the fleet. Exchange happens only through a human-approved transfer.
- **Agent-agnostic.** Workers are defined by the capabilities they advertise, not by which coding agent they run.

## Console

A web console shows the fleet, the broker queue, jobs, and capabilities, with a dark/light toggle. It is a view over the broker — it does not bypass claim, permission, or job recording.

## ORBITAL console: first admin and login

The [stdlib ORBITAL console](orbital/README.md) is separate from the Bun broker
console. Its executor remains **OFF by default**; installing an admin does not
turn it on.

1. Put a high-entropy `ORBITAL_BOOTSTRAP_SECRET` in the server's `orbital.env`
   (mode `600`; never commit or log its contents). Use the console over private
   HTTPS. If TLS terminates at a reverse proxy, preserve the public `Host`,
   overwrite `X-Forwarded-Proto`, and block direct access to the origin server.
   `ORBITAL_COOKIE_SECURE=1` can also enforce Secure cookies.
2. Open `/install` (alias `/setup`) and enter the bootstrap secret, username
   (3–64 letters, digits, `_`, `.` or `-`), and a strong password of at least
   12 characters. Without the secret, setup is disabled. A successful install
   creates the only account in `hub.db` and signs you in. Thereafter `/install`
   redirects to `/login` and the setup API refuses a second installation.
   `/api/auth/state` exposes only the `installed` boolean.
3. Remove the bootstrap secret from server config and the service environment
   after installation (rotate it if retained under your operational policy).
   This does not delete the account. Use `/login` for subsequent sessions and
   the console's **Logout** button to revoke the current cookie session.

Passwords are salted and stored as scrypt hashes. Ten consecutive wrong
passwords lock the account for five minutes in SQLite. In-memory limits reject
further attempts for the remainder of a ten-minute window after five setup
failures per peer IP or ten login failures per peer IP. All usernames share
that peer's login budget, so even correct credentials receive HTTP 429 once
it is exhausted. Behind a proxy, clients may share its peer IP for these
limits. These limits do not block the header-token break-glass path.

The 12-hour session cookie is HttpOnly and SameSite=Strict. The console reads
its companion `orbital_csrf` cookie to send the CSRF header across tabs. The
session authorizes reads and, with that header, the existing steer, deep-link,
and logout writes. It **does not** authorize decision, mailbox compose, ACP,
or hub writes: these
still require `X-Orbital-Operator` and any separate send permission already
required. The console's operator-token input still works; use
`/?breakglass=1` to reach it before installation.

## Status

Early prototype. The broker, capability manifests, tokens, and console are being built in this repo. See the issues for the current plan.

## Run the combined prototype

Install Bun 1.5.0. From the project root, install dependencies and build the React console:

```sh
bun install
bun run build
mkdir -p data
bun -e 'const c=crypto.randomUUID(), w=crypto.randomUUID(); await Bun.write("tokens.json", JSON.stringify({[c]:{workerId:"console",submit:["demo.health.read.v1"],work:[]},[w]:{workerId:"worker-a",submit:[],work:["demo.health.read.v1"]}},null,2))'
chmod 600 tokens.json
BROKER_TOKENS_FILE=./tokens.json bun run start
```

Open http://127.0.0.1:3000 and enter the console token (the JSON key for the console identity). Tokens are kept only in browser memory. In another terminal, optionally run the original demo worker:

```sh
WORKER_TOKEN=$(bun -e 'const t=await Bun.file("tokens.json").json(); console.log(Object.keys(t).find(k=>t[k].workerId==="worker-a"))') POLL_INTERVAL_MS=3000 bun run worker
```

Submit `demo.health.read.v1` with target `demo` and payload `{}` to exercise the real queue. No demo data is inserted automatically. The demo worker is not a real Pi adapter. For additional managed peers, add distinct worker tokens and run their own locally configured workers. Restart the broker after editing tokens. Worker IDs serve as host aliases in this initial version; no host discovery or separate host inventory exists. Last contact is observed from lease polls and successful heartbeats, is in-memory, and resets on broker restart; it is not a network-health guarantee. Counters cover the latest 200 jobs only.

The console uses the existing authenticated submit/list/cancel API. Workers, not browsers, call lease/heartbeat/complete. The added GET /v1/fleet exposes authorized worker IDs, capability lists and observed contact times, never tokens. Requeue submits a NEW job for failed/cancelled jobs after confirmation; it does not mutate the original job or retry effect_unknown. Cancellation fences broker results but cannot guarantee that a running external action stops. Target aliases describe work, not a specific host: the existing broker routes by capability only.

Keep the broker private. Do not expose the prototype to the public internet; use a trusted private network and encrypted transport for remote access. The internal trust domain must have no token, no broker URL and no network access to the broker. Token configuration is the actual allowlist; the additional internal-name rejection is only a guardrail, not a substitute for network isolation. The console token must have an empty work list. Existing broker API permits authenticated users to list jobs; do not mix mutually untrusted users or sensitive payloads in this prototype.

## Development and build

After creating the local token file as above, run the broker and Vite in separate terminals:

```sh
BROKER_TOKENS_FILE=./tokens.json bun run dev:broker
```

```sh
bun run dev
```

Open http://127.0.0.1:5173. Vite proxies `/v1` to the broker on port 3000 (override with `BROKER_DEV_URL`). For same-port production use `bun run build` then `bun run start` with the token environment configured as above. Vite emits `console/index.html`, `console/app.js`, and `console/style.css`, matching the existing broker static routes without changing `src/`. No separate production frontend server is needed.

Run `bun run build` before `bun test` (the console API test checks the static entry point). The broker source and original broker tests are unchanged from the preceding combined project. The UI is React + TypeScript, with Vite transpilation; no separate TypeScript type-check is configured because React declaration packages are outside the requested dependency list.

End-to-end, against a real broker and two real worker pollers: `bash tests/e2e-local.sh` (17 checks: full submit → lease → heartbeat → complete lifecycle, capability routing, generation fencing, lease expiry + re-lease, console and auth). It needs `bun`, `node`, and `curl`, and cleans up after itself.

Build verification limitation: Bun was unavailable and npm registry DNS resolution failed in the packaging environment. Generated assets and a dependency lockfile are therefore not included; run `bun install` and `bun run build` locally before starting the combined app. Browser and integration tests have not been run for this revision.

## Elysia 2 and Docker-first setup

This revision migrates only the **HTTP adapter** in `src/server.ts` to **Elysia 2**. `src/broker.ts`, `src/types.ts`, `src/worker.ts`, and `tests/broker.test.ts` retain their original queue, claim, lease, fencing and test semantics. The API is still `/healthz`, `/v1/fleet`, `/v1/jobs`, `/v1/jobs/:id`, `/v1/jobs/:id/{cancel,heartbeat,complete}` and `/v1/workers/lease`. The frontend is React + TypeScript, built by Vite into `console/` and served by Elysia on the broker port.

**Native development:**

```sh
bun install
bun run build
bun test
# Generate tokens.json as described above (never commit it).
BROKER_TOKENS_FILE=./tokens.json bun run start
```

For hot reload, run `BROKER_TOKENS_FILE=./tokens.json bun run dev:broker` and `bun run dev` in separate terminals. The Vite dev URL is `http://127.0.0.1:5173`, with a `/v1` proxy to port 3000.

**Docker-first local run:** Create `tokens.json` (using the command above), then:

```sh
docker compose up --build -d
docker compose logs -f broker
docker compose down  # retains the named data volume
```

The server is bound to host loopback; browser: `http://127.0.0.1:3000`. Compose injects tokens as a file secret; SQLite resides in a persistent named volume. No tokens or secrets are placed in the image. Do not expose this HTTP prototype on a public network. For remote use, require a private tunnel with TLS and an explicit allowlist.

**Isolated verification:**

```sh
docker compose -f compose.verify.yaml -p pi-fleet-verify run --rm verify
docker compose -f compose.verify.yaml -p pi-fleet-verify down
```

The verify service uses an ephemeral filesystem and does not connect to the running fleet. For a reproducible production container build, generate and commit `bun.lock` with an approved Bun install, then change both Docker install steps to `bun install --frozen-lockfile` and include the lockfile in the Docker build context. Until then, Docker installs resolve the declared package version ranges and are not deterministic. The ZIP was created in an environment where Bun and package-registry access were unavailable, so no dependency lock or built `console/` bundle is included. Run the commands above before calling this production-ready.

**Source alignment:** This layout follows the Docker-first Bun/Elysia/Vite/React/TypeScript recommendation in [agentic-development-kit / initialize-project](https://github.com/ther12k/agentic-development-kit/tree/main/plugins/agentic-development/skills/initialize-project). The kit's general PostgreSQL recommendation is intentionally *not* adopted: SQLite is the already-established durable store for this single-broker prototype and changing it would risk atomic-claim semantics. The full initialize-project governance/delivery gates and CI security audits are not claimed as complete.


**Docker development (Bun does not need to be installed on the host):**

```sh
docker compose -f compose.dev.yaml up --build
# Open http://127.0.0.1:5173
docker compose -f compose.dev.yaml down
```

The dev Compose file runs separate Elysia and Vite processes on the private Compose network; `/v1` is proxied through Vite. This environment is separate from the production named volume.
