# Altex-al Sandbox MVP (`docker-compose.sandbox.yml`)

The sandbox overlay separates the privileged **panel** (`altex-al`, holding
PostgreSQL credentials, `jwt.key`, `secret.key`, `config.json`, and LLM keys)
from disposable per-task **worker** containers (`altex-al-worker:local`).

## Components

1. **`altex-al` (panel)**: API, UI, DB-only tools (`report_finding`, `insert_assets`,
   `record_fact`). Never mounts `/var/run/docker.sock` and never executes agent
   commands locally when `ALTEX_AL_SANDBOX=required` (default).
2. **`altex-al-runner` (`:8789` on internal `runner-net`)**: The **only** service
   mounting `/var/run/docker.sock`. Requires `Authorization: Bearer $ALTEX_AL_RUNNER_TOKEN`
   on every endpoint including `GET /v1/health`. Creates and tracks one worker +
   one egress proxy per task by Docker label (`altex-al.task=<id>`).
3. **`altex-al-worker-<id>` (`altex-al-worker:local`)**: Runs as `10001:10001`,
   `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`,
   `--pids-limit 512`, `--memory 2g`, `--cpus 2`, bounded `tmpfs` on `/tmp` and
   `/home/exec`, mounted **only** with `/app/data/tasks/<id>:/workspace:rw`, and
   attached **only** to the per-task `internal: true` network `altex-al-task-<id>`.
4. **`altex-al-egress-<id>` (`altex-al-egress-proxy:local`)**: Attached to
   `altex-al-task-<id>` and `egress-net`. Enforces the task's domain suffix and CIDR
   allowlists (deny by default, blocking RFC1918, loopback, link-local, metadata
   endpoints `169.254.169.254`, `fd00:ec2::254`, `168.63.129.16`, `100.100.100.200`,
   and IPv6 unless explicitly in `ALTEX_AL_SCOPE_CIDRS`) on both HTTP/HTTPS CONNECT
   (`:3128`) and SOCKS5 (`:1080`) with DNS pinning (no rebinding window). Logs
   one JSON line per connection to `/app/data/egress-audit/<id>/egress.jsonl` and stdout.

## Running with the sandbox

The runner, worker and proxy are part of `docker-compose.yml` and
`docker-compose.ghcr.yml`. `install.sh` and `update.sh` generate
`ALTEX_AL_RUNNER_TOKEN` and build the three images:

```bash
./install.sh   # first install
./update.sh    # existing checkout
```

Manual, from a source checkout (put `ALTEX_AL_RUNNER_TOKEN` in `.env` once):

```bash
docker compose build altex-al altex-al-runner
docker compose --profile build-only build altex-al-worker altex-al-egress-proxy
docker compose up -d
```

From the published images:

```bash
docker compose -f docker-compose.ghcr.yml --profile build-only pull
docker compose -f docker-compose.ghcr.yml up -d
```

`docker-compose.sandbox.yml` is kept as a compatibility overlay; it is no longer
required.

## Breaking change: `ALTEX_AL_SANDBOX=required` by default

Starting with this release, `ALTEX_AL_SANDBOX` defaults to **`required`**. If
`altex-al-runner` is unavailable, Altex-al refuses to start new tasks and pauses
running tasks rather than falling back to local execution on the panel.

To opt out explicitly in development (degraded mode — logs a prominent startup
warning banner and records `sandbox=off` in every task event log):

```bash
ALTEX_AL_SANDBOX=off
```

## Security Hardening Notes

- **Tamper-proof egress audit log**: `altex-al-egress-<id>` writes JSONL connection logs to a proxy-only bind mount (`/app/data/egress-audit/<id>/egress.jsonl`, mounted at `/audit:rw` inside the proxy) and stdout. The worker container only mounts `/app/data/tasks/<id>:/workspace:rw` and cannot read, truncate, or forge the egress audit log.
- **Kernel-backed kill-switch (no agent-writable state)**: `altex-al-worker-<id>` runs `/usr/local/bin/altex-al-exec-wrap --init` as PID 1 (reaping all orphaned children). On `POST /v1/tasks/{id}/kill`, `altex-al-runner` executes `/usr/local/bin/altex-al-exec-wrap --kill-uid 10001` as uid `10001` (preserving `--cap-drop ALL`) scanning `/proc` directly (defeating `setsid`, `nohup`, nested double-forked daemons, `trap '' TERM`, and `/tmp` tampering), verifies zero non-PID-1 uid-10001 processes remain, and falls back to force-removing the worker container if any check fails.
- **Browser & `WebFetch` containment**: In `ALTEX_AL_SANDBOX=required` mode, local stdio MCP servers (including the default private browser MCP) are skipped on the panel; `WebFetch` enforces the task's `sandbox.EgressPolicy` on every URL, redirect hop, and pinned dial (with direct retry disabled); and the opt-in panel-hosted shared browser MCP is only attached when `target_gate` is enabled or an explicit egress proxy is configured, with every browser navigation URL gated against the task's `sandbox.EgressPolicy` (execution containment + scope-gated panel fetch/browser; full subresource browser network isolation requires running the shared browser behind `egress-guard` in `EGRESS_MODE=enforce`).

- **No scope drift (`approved_by_operator`)**: Only operator-approved `task_scope` rows (`approved_by_operator = true`, set exclusively via the operator API/UI or `TaskCreateOptions.CompanyIDs`) and operator `task_intercept_rules` grant sandbox egress to Bash, `WebFetch`, and the shared browser. Agent-added (`add_task_scope`), auto-added (`insert_assets`), and expanded rows are coverage-only (`approved_by_operator = false`). Tasks with no approved scope deny all egress by default.

### Operator Scope Writers & Archive Restore Semantics

| Write path | Sets `approved_by_operator` | Notes |
|---|---|---|
| `POST /api/tasks` (`TaskCreateOptions.CompanyIDs`, operator API) | `true` | Operator-selected companies at task creation |
| `POST /api/tasks/{id}/scope` (`AddOperatorScope`) | `true` | Operator API/UI; promotes existing unapproved coverage row if present |
| `POST /api/tasks/{id}/retarget` (`db.RetargetTask`) | `true` | Operator retarget to a newly provisioned target host |
| `add_task_scope` (`AddAgentScope`) | `false` | Agent coverage-only (even if `source="manual"` is passed) |
| `insert_assets` (`AddAutoScope`) | `false` | Auto-discovered coverage-only |
| `spawn_task` (`CompanyScopeByAgent: true`) | `false` | Agent-spawned subtask company links require operator approval before granting sandbox egress |
| Archive restore (`restoreTaskScopes`) | preserved (`false` if absent) | Post-0023 archives preserve `approved_by_operator`; legacy pre-0023 archives default to `false` (fail-closed — operators must re-approve scope rows before sandbox egress is granted) |

### Target-Gate Approval vs. Worker Egress (MVP Behavior)

In `ALTEX_AL_SANDBOX=required` mode, **target-gate approval only clears the tool-call approval gate; worker egress (as well as sandbox `WebFetch` and shared-browser navigation) still requires an operator-approved Task Scope entry (`POST /api/tasks/{id}/scope`) or a task allow rule.**

This behavior is surfaced explicitly rather than failing silently:
- Approving a pending target-gate request via `POST /api/intercept/pending/{id}/decide` or `POST /api/intercept/pending/batch-decide` includes `sandbox_egress_note` in the JSON response when `ALTEX_AL_SANDBOX=required`.
- Every sandbox egress denial from the per-task proxy (`HTTP 403`), `WebFetch`, and the shared browser states verbatim that target-gate approval only clears the tool gate and directs the operator to approve the target in Task Scope.

### Upgrade Notes (Migration `0023`)

- Migration `0023_task_scope_operator_approval.sql` adds `task_scope.approved_by_operator BOOLEAN NOT NULL DEFAULT FALSE` and backfills `approved_by_operator = TRUE` for all existing `source = 'manual'` rows so upgraded operator-scoped tasks retain sandbox egress immediately.
- Goal-derived/agent scopes (`source = 'agent'`, created via `add_task_scope`) and auto-discovered scopes (`source = 'auto'`, created via `insert_assets`) remain `approved_by_operator = FALSE` (coverage-only) and **must be re-approved once via the Task Scope UI (`POST /api/tasks/{id}/scope`)** if sandbox egress is required for those hosts.
