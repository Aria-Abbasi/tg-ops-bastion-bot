# Bastion Ops

A security-hardened Telegram control plane for a single Linux server. Bastion Ops turns a
private Telegram chat into a small operations console: host health, Docker inventory and
lifecycle controls, paginated logs, Alertmanager triage cards, and an append-only audit trail.
Destructive actions are gated by an allowlist, role checks, a fresh six-digit TOTP code, and a
single-use confirmation token.

The project is deliberately small enough to run on the same host it manages. It does not expose
a public dashboard, does not accept arbitrary shell commands, and does not store a Telegram token
or TOTP secret in source control.

## The problem

A solo operator often has SSH, a Docker CLI, a Prometheus instance, and Telegram open at once.
Checking whether a container is healthy means switching tools; restarting it means trusting a
long shell history; and remembering who restarted what usually means reading shell scrollback.
Alertmanager notifications arrive in a chat but carry no safe action buttons.

Bastion Ops puts the common read-only checks one command away, makes the few destructive actions
deliberate, and records every attempt with a correlation id. The server remains the source of
truth: the bot is a control surface, not a replacement for configuration management.

## What it does

- **Host status** - CPU, load average, RAM, swap, disk usage for a configured mount, uptime, and
  the top processes, plus a Docker running/total summary and warning thresholds.
- **Container inventory** - paginated list with image, state, health, uptime, and short id.
  Operators can start, stop, or restart a container; viewers can inspect and read logs.
- **Log tailing** - stable snapshots for Docker containers and allowlisted systemd units, paged
  with Prev / Next / Refresh that edit the same Telegram message.
- **Alert triage** - a FastAPI receiver accepts Alertmanager v4 and generic JSON, validates a
  shared token in constant time, de-duplicates firing alerts, posts a triage card, and persists
  acknowledgement, silence, and resolution state.
- **Audit** - append-only SQLite records for commands, denied attempts, TOTP outcomes, actions,
  and system errors. Operators browse the audit log with paginated inline buttons.
- **Optional IP ban** - an explicit argv template, validated IP addresses, disabled by default,
  dry-run by default, and injectable for tests.

## Architecture

```mermaid
flowchart LR
    TG["Telegram users"] -->|"updates"| BOT["aiogram Bot + Dispatcher"]
    BOT --> AUTH["Allowlist and role middleware"]
    AUTH --> ROUTERS["Command and callback routers"]
    ROUTERS --> FSM["FSM confirmation flow"]
    FSM --> PENDING["PendingActionService"]
    PENDING --> TOTP["pyotp verification"]
    PENDING --> DB[("SQLite WAL")]
    ROUTERS --> METRICS["SystemMetricsService (psutil)"]
    ROUTERS --> DOCKER["DockerManager (SDK in threads)"]
    ROUTERS --> LOGS["LogService snapshots"]
    ROUTERS --> ACTIONS["ActionExecutor"]
    ACTIONS --> DOCKER
    ACTIONS --> CMD["SubprocessRunner argv only"]
    ROUTERS --> AUDIT["AuditRepository"]
    AUDIT --> DB
    AM["Prometheus Alertmanager"] -->|"POST /webhook/alertmanager"| API["FastAPI webhook"]
    API --> ALERTS["AlertRepository"]
    ALERTS --> DB
    API --> NOTIFY["TelegramAlertNotifier"]
    NOTIFY --> TG
    API --> PROBES["/healthz /readyz /metrics"]
    SCHED["APScheduler maintenance"] --> PENDING
    SCHED --> ALERTS
    SCHED --> DB
```

All Telegram, Docker, psutil, network, and subprocess boundaries are injectable. The test suite
runs entirely offline and never needs root, Docker, a live bot token, or an external network.

## Confirmation state machine

The FSM stores the pending token plus the action and target labels used to cross-check it;
confirmation text and preconditions stay in the database. A confirmation can be cancelled from the
card, with `/cancel`, or by expiry. A valid code is consumed before the action runs, so a replay
cannot execute the same request twice.

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> AwaitingCode: Confirm with code
    AwaitingCode --> AwaitingCode: invalid code within attempt limit
    AwaitingCode --> Executing: fresh valid TOTP
    AwaitingCode --> Idle: /cancel or Cancel button
    AwaitingCode --> Idle: expired or too many attempts
    Executing --> Idle: execute, audit, report
```

The TOTP check accepts the current 30-second step and one adjacent step in either direction
(`valid_window=1`). The pending token is bound to the Telegram user, action, target, and
preconditions; it expires after `TOTP_TTL_SECONDS` (maximum 120 seconds).

## Commands

| Command | Access | Behavior |
| --- | --- | --- |
| `/start` | viewer, operator | Welcome card with the role-appropriate command list. |
| `/help` | viewer, operator | Command reference, log-target syntax, and confirmation rules. |
| `/status` | viewer, operator | Host metrics, Docker summary, warnings, and an in-place Refresh button. |
| `/containers [page]` | viewer, operator | Paginated inventory; per-container detail and log buttons. |
| `/logs <target> [lines]` | viewer, operator | Snapshot tail. Targets are container names/ids or `systemd:<unit>`. Lines are 5 through `MAX_LOG_LINES`. |
| `/alerts [page]` | viewer, operator | Active incident list with severity, state, and start time. |
| `/audit [page]` | operator | Newest-first, read-only audit history. |
| `/whoami` | viewer, operator | Telegram id, display name, role, and TOTP configuration state. |
| `/cancel` | viewer, operator | Clears the active FSM confirmation and revokes its token. |
| `/rollback <container>` | operator | Reverts the most recent successful start/stop/restart with a TOTP-gated compensating action. |
| `/ban <ip>` | operator, when enabled | Optional IP block through `BAN_IP_COMMAND`; dry-run by default. |

## Inline callbacks

Callback data is compact and validated by aiogram filters. Unknown or stale payloads fall through
to a single answer that says the action is no longer available.

| Prefix | Fields | Purpose |
| --- | --- | --- |
| `sr` | `status` | Refresh the `/status` card in place, subject to a cooldown. |
| `cn` | page | Container inventory Prev / Refresh / Next. |
| `cm` | short id, page | Open a container detail card without mutating it. |
| `ca` | action, short id, page | `start`, `stop`, `restart`, or `logs`; destructive actions require operator + TOTP. |
| `lg` | motion, token, page | Log pages: `prev`, `next`, `refresh`; clamps at both ends and edits in place. |
| `cf` | decision, token | `confirm` opens the TOTP code entry; `cancel` revokes the pending action. |
| `au` | page | Operator audit pagination. |
| `al` | page | Active alert list pagination. |
| `aa` | action, alert id, page | `ack`, `silence`, or `restart` from a triage card. |

## Roles and authorization

| Capability | viewer | operator | Notes |
| --- | --- | --- | --- |
| Status, containers, logs, alerts, whoami, help | yes | yes | Read-only paths. |
| Start / stop / restart a container | no | yes + TOTP | Role is re-checked on the callback and the FSM message. |
| Roll back the last lifecycle action | no | yes + TOTP | Compensates the newest successful start/stop/restart recorded in the audit log. |
| Acknowledge or silence an alert | no | yes | No TOTP required; both are audited. |
| Restart the alert's container | no | yes + TOTP | Same action gate as a manual restart. |
| Audit history | no | yes | Paginated, read-only. |
| IP ban | no | yes + TOTP | Disabled and dry-run by default. |

Roles come from `OPERATOR_IDS` and `VIEWER_IDS` first, then the SQLite `roles` table. The
allowlist middleware runs before handlers: an unknown user receives one generic refusal and no
server details are echoed. Callback data cannot contain a role; the actor is resolved from the
Telegram user id on every update.

## Repository layout

```text
config.py                 environment parsing and runtime validation
main.py                   polling + webhook process, --check, graceful shutdown
services.py               dependency container and per-user cooldowns
text.py                   HTML escaping, clipping, redaction, time formatting
bot/
  factory.py              Bot, Dispatcher, middleware and router wiring
  routers/                account, status, containers, logs, audit, alerts, actions
  keyboards.py            callback data factories and inline keyboards
  cards.py                Telegram HTML cards
  states.py               TOTP FSM state
  middlewares.py          callback throttling
  scheduler.py            APScheduler maintenance sweep
security/
  auth_guard.py           allowlist middleware, actor resolution, role checks
  totp.py                 TOTP verification and pending-action service
ops/
  docker_manager.py       Docker SDK adapter with allowlist and domain errors
  system_metrics.py       psutil metrics and warning thresholds
  logs.py                 stable snapshots and pagination
  command.py              argv-only subprocess runner
  actions.py              confirmed action execution
db/
  schema.sql              idempotent schema, indexes, append-only triggers
  database.py             WAL, foreign keys, busy timeout, transactions
  audit.py                audit and pending-action repositories
  alerts.py               alert, acknowledgement, silence, resolution state
  roles.py                runtime role mappings
webhook/
  alert_receiver.py       FastAPI receiver, health, readiness, metrics
  models.py               Alertmanager and generic payload validation
  notifier.py             notifier boundary
tests/                    offline pytest suite
```

## Data model

| Table | Purpose |
| --- | --- |
| `audit_log` | Append-only action history. Triggers reject UPDATE and DELETE. |
| `pending_actions` | Single-use confirmation tokens with target, preconditions, expiry, attempts, and consumption time. |
| `used_totp` | Per-user digest of consumed codes, preventing replay across pending actions. |
| `roles` | Optional runtime role mapping for users not listed in environment configuration. |
| `alerts` | Normalized alert state, Telegram message ids, acknowledgement, silence, and source URL. |
| `silences` | Historical silence records with alert id, fingerprint, expiry, creator, and creation time. |
| `alert_delivery_claims` | Per-fingerprint in-flight delivery claims that serialize Telegram sends across retries and are released when delivery fails. |

Every timestamp is written as a UTC ISO-8601 string. Writes go through a serialized
`BEGIN IMMEDIATE` transaction and roll back on error. The schema is installed with
`IF NOT EXISTS` statements and tracked with `PRAGMA user_version`.

### Audit schema

```text
audit_log(
  id, ts, user_id, username, role, action, target,
  totp_verified, success, status_code, output_excerpt, correlation_id
)
```

`output_excerpt` is bounded and redacted before storage. Tokens, secret assignments, and control
characters are removed. TOTP codes are never logged or written to audit rows; only a boolean
verification result is persisted. A correlation id is returned to the operator and can be used to
find the matching record.

## Security model

- **Allowlist before handlers.** A single outer middleware resolves the Telegram user id and
  denies unknown users with a generic response. Refusals are audited and throttled per user.
- **No command injection.** Docker references are matched against a strict name/id pattern and the
  configured allowlist. The optional ban action substitutes a validated IP address into a fixed
  argv template and never uses a shell.
- **Deliberate destructive actions.** The callback selects an action; the confirmation card shows
  the target and preconditions; the FSM collects a code; the code and token are consumed in one
  transaction before the executor runs.
- **Append-only audit.** SQLite triggers abort UPDATE and DELETE on `audit_log`. All entries carry
  the actor, role, target, outcome, and correlation id.
- **Webhook authentication.** `X-Webhook-Token` or `?token=` is compared with
  `hmac.compare_digest`. The receiver enforces a body-size limit and rejects malformed JSON.
- **Secret handling.** Configuration is read from the environment or a local `.env`; the example
  file contains only clearly fake values. Logs redact token-shaped strings, JSON-style secret
  assignments, and control characters. TOTP code messages are accepted only in a private chat.
- **Atomic alert delivery.** Webhook delivery claims are persisted before Telegram is awaited, so
  concurrent Alertmanager retries cannot post duplicate cards; failed delivery releases the claim,
  and a failed resolution card is retried until it succeeds.
- **Least-privilege deployment.** The container runs as a non-root user, drops capabilities, uses
  a read-only root filesystem, and mounts only the data volume and the Docker socket.

### Threat model

The intended deployment is a single trusted host operated by a small team. The bot does not
protect against a compromised Telegram account with an operator user id; TOTP is the second factor
for destructive actions. It does not protect against a malicious host administrator, a compromised
Docker daemon, or an attacker who can read the process environment. The Docker socket is
effectively root-equivalent: only mount it on a host where the bot's container user is trusted.
Public exposure of the webhook port is not required; bind it to a private interface or put it
behind a TLS-terminating reverse proxy.

## Configuration

Copy `.env.example` to `.env`, replace the fake values, and keep the file out of version control.
The complete variable list is:

| Variable | Default | Description |
| --- | --- | --- |
| `BOT_TOKEN` | empty | BotFather token; validated at runtime, not import. |
| `DATABASE_PATH` | `data/bastion.db` | SQLite file; parent directory is created. |
| `LOG_LEVEL` | `INFO` | CRITICAL, ERROR, WARNING, INFO, or DEBUG. |
| `VIEWER_IDS` | empty | Comma/semicolon-separated read-only Telegram ids. |
| `OPERATOR_IDS` | empty | Comma/semicolon-separated operator ids; at least one required to run. |
| `TOTP_SECRET` | empty | Base32 secret; empty disables destructive actions. |
| `TOTP_ISSUER` | `Bastion Ops` | Label shown by authenticator apps during provisioning. |
| `TOTP_TTL_SECONDS` | `120` | Pending token lifetime, 30-120 seconds. |
| `TOTP_MAX_ATTEMPTS` | `3` | Bad-code limit before a token is revoked, 1-10. |
| `DOCKER_HOST` | empty | Empty uses the local socket; tcp URLs only on trusted networks. |
| `DOCKER_TIMEOUT_SECONDS` | `15` | Docker operation timeout, 1-300 seconds. |
| `DISK_PATH` | `/` | Mount point reported by `/status` and measured by psutil. |
| `ALLOWED_CONTAINERS` | empty | Comma-separated names/ids; empty means every visible container. |
| `SYSTEMD_UNITS` | empty | Comma-separated units that `/logs` may read. |
| `LOG_FETCH_TIMEOUT_SECONDS` | `10` | Docker/unit log fetch timeout, 1-120 seconds. |
| `DEFAULT_LOG_LINES` | `40` | Default lines requested by `/logs`, 5-200. |
| `MAX_LOG_LINES` | `200` | Maximum accepted line count, 10-500. |
| `LOG_PAGE_LINES` | `15` | Lines per rendered log page, 5-40. |
| `LOG_LINE_MAX_CHARS` | `200` | Per-line clipping limit, 40-1000. |
| `LOG_SNAPSHOT_TTL_SECONDS` | `600` | Stable snapshot lifetime, 60-3600 seconds. |
| `CONTAINER_PAGE_SIZE` | `5` | Containers per inventory page, 1-10. |
| `AUDIT_PAGE_SIZE` | `8` | Audit rows per page, 1-20. |
| `ALERT_PAGE_SIZE` | `6` | Alerts per page, 1-20. |
| `STATUS_REFRESH_COOLDOWN_SECONDS` | `3` | Minimum time between in-place status refreshes, 0-60. |
| `CALLBACK_RATE_LIMIT` | `10` | Callback events allowed per user per window, 1-100. |
| `CALLBACK_RATE_WINDOW_SECONDS` | `2` | Sliding callback window, 0.5-60 seconds. |
| `WEBHOOK_ENABLED` | `true` | Start the FastAPI receiver with the bot. |
| `WEBHOOK_HOST` | `0.0.0.0` | Bind address for the receiver. |
| `WEBHOOK_PORT` | `8081` | Receiver port, 1-65535. |
| `ALERT_WEBHOOK_TOKEN` | empty | At least 16 characters; required when webhook is enabled. |
| `ALERT_CHAT_ID` | empty | Chat/supergroup that receives triage cards. |
| `ALERT_SOURCE_URL` | empty | Optional Prometheus/Grafana link added to cards. |
| `ALERT_DEDUPE_SECONDS` | `300` | Suppress repeated firing cards for this cooldown. |
| `ALERT_SILENCE_SECONDS` | `3600` | Silence duration applied by the Silence button. |
| `WEBHOOK_MAX_BODY_BYTES` | `65536` | Maximum accepted request body, 1 KiB-1 MiB. |
| `WEBHOOK_MAX_ALERTS` | `100` | Maximum alerts in one v4 payload, 1-500. |
| `METRICS_CPU_WARN` | `85` | CPU warning threshold, 1-100. |
| `METRICS_MEMORY_WARN` | `85` | Memory warning threshold, 1-100. |
| `METRICS_DISK_WARN` | `90` | Disk warning threshold, 1-100. |
| `METRICS_TOP_PROCESSES` | `5` | Bounded top-process rows, 1-20. |
| `BAN_IP_ENABLED` | `false` | Enables `/ban` and the optional ban action. |
| `BAN_IP_DRY_RUN` | `true` | Logs the rendered argv without executing it. |
| `BAN_IP_COMMAND` | `nft add element inet filter blackhole {ip}` | Fixed argv template with exactly one `{ip}` token. |
| `COMMAND_TIMEOUT_SECONDS` | `10` | Timeout for the configured ban command, 1-120. |
| `TELEGRAM_MESSAGE_LIMIT` | `3800` | Generated HTML budget; Telegram hard-limit is 4096. |

Environment parsing validates ranges and shapes eagerly when the process starts, while imports
remain safe without credentials. `python main.py --check` validates the full graph and initializes
the schema without starting the bot or webhook server.

## Quickstart

Requirements: Python 3.11 or newer, a Telegram bot token, and (for container controls) access to
a Docker daemon. Read-only status and tests do not require Docker.

```bash
git clone https://github.com/Aria-Abbasi/tg-ops-bastion-bot.git
cd tg-ops-bastion-bot
cp .env.example .env
# Edit .env: BOT_TOKEN, OPERATOR_IDS, TOTP_SECRET, ALERT_WEBHOOK_TOKEN, ALERT_CHAT_ID.
make install
make lint
make test
make run-check
make run
```

`make run-check` validates the full configuration, including the webhook token and alert chat,
prints a JSON summary of the database path, schema tables, allowlisted ids, TOTP state, and webhook
state, and exits without sending anything to Telegram. Use `make run-check-polling` when the
webhook is intentionally disabled.

Generate a secret for the authenticator app:

```bash
python -c "import pyotp; print(pyotp.random_base32())"
```

Add it to the authenticator as a time-based code (issuer `Bastion Ops`). Do not commit the secret.
The same secret is shared by operators in this single-host design.

### Docker

```bash
cp .env.example .env
# Fill in the real values and set DOCKER_GID to the host docker group:
# export DOCKER_GID=$(stat -c '%g' /var/run/docker.sock)
docker compose up -d --build
docker compose logs -f bastion
curl -fsS http://127.0.0.1:8081/healthz
```

The named volume `bastion-data` holds the SQLite database. The Docker socket mount is required
for inventory and lifecycle actions. The image runs as UID/GID 10001, drops all capabilities, and
uses a read-only root filesystem.

## Alertmanager integration

Configure Alertmanager with a webhook receiver:

```yaml
receivers:
  - name: bastion
    webhook_configs:
      - url: "http://127.0.0.1:8081/webhook/alertmanager?token=REPLACE_WITH_ALERT_WEBHOOK_TOKEN"
        send_resolved: true
        max_alerts: 20
```

Minimal Alertmanager v4 payload:

```json
{
  "version": "4",
  "status": "firing",
  "receiver": "bastion",
  "alerts": [
    {
      "status": "firing",
      "labels": {"alertname": "HighCPU", "severity": "critical", "container": "web"},
      "annotations": {"summary": "CPU above 90%", "description": "web has been hot for five minutes"},
      "startsAt": "2023-08-14T08:00:00Z",
      "generatorURL": "https://prometheus.example.internal/graph",
      "fingerprint": "fp-web-cpu"
    }
  ]
}
```

Send it directly:

```bash
curl -sS -X POST "http://127.0.0.1:8081/webhook/alertmanager" \
  -H "Content-Type: application/json" \
  -H "X-Webhook-Token: $ALERT_WEBHOOK_TOKEN" \
  --data @alert.json
```

A successful receipt looks like:

```json
{"status": "accepted", "received": 1, "notified": 1, "deduplicated": 0, "resolved": 0}
```

A generic JSON object with `title` or `summary`, `severity`, `description`, `container`, and
`labels` is also accepted. Resolved payloads update the original card as a threaded reply keyed by
fingerprint. A resolved fingerprint with no stored firing row is skipped so the rest of the
Alertmanager group is still processed, and the request returns a retryable HTTP 503 after the loop.
Delivery failures return HTTP 502 with a partial receipt and are counted. Oversized, malformed, and
deeply nested JSON bodies are rejected with a 4xx JSON error before normalization.

## Webhook API

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/webhook/alertmanager` | POST | Validate, normalize, de-duplicate, persist, and notify. |
| `/healthz` | GET | Process liveness; returns service name and uptime. |
| `/readyz` | GET | DB ping and bot-token readiness; 503 when not ready. |
| `/metrics` | GET | Prometheus text counters for receipt, delivery, resolution, and rejection. |

The receiver sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer`, `Cache-Control: no-store`, and a restrictive
`Content-Security-Policy`. Interactive API docs are disabled.

## Tests

The suite uses pytest, pytest-asyncio (auto mode), real `aiogram.types.Update` and
`CallbackQuery` objects, a recording offline Bot session, a fake Docker client, fake psutil
module, fake clock, and a recording subprocess adapter. It does not open sockets or require root.

```bash
python -m pytest -q
python -m ruff check .
```

Coverage includes allowlist denials on message and callback paths, role escalation attempts, TOTP
success, failure, expiry, replay, attempt limits, pending-token bindings, audit immutability and
pagination, Docker daemon-down handling, metrics thresholds, log paging and clamping, systemd
allowlists, shell-injection-shaped targets, Alertmanager token rejection, malformed and oversized
payloads, concurrent dedupe, resolution retry, triage keyboard contents, health/readiness, rollback
compensation, TOTP private-chat enforcement, and scheduler sweeps.

## Design decisions

- **SQLite is enough for one host.** A single serialized connection with WAL and a writer lock
  keeps the schema small and backups simple. The audit triggers are a second line of defense after
  repository-only writes.
- **The FSM stores a token and cross-check labels.** Confirmation text, target, and preconditions
  live in the database. The TOTP message handler re-resolves the actor and role, rejects non-private
  chats, and best-effort deletes a code sent to a group, so a stale FSM entry cannot escalate
  permissions and a private-chat handoff cannot be completed from a group.
- **Logs are snapshots.** Prev/Next operate on an immutable list captured at open time; Refresh
  fetches a new bounded tail. This avoids page drift while an application writes logs.
- **Adapters are injectable.** Docker, psutil, clocks, subprocesses, and the notifier are
  constructor arguments. Tests exercise production routing with fake transport instead of
  duplicating handler logic.
- **Defense in depth on commands.** Docker references use a strict regex, allowlist checks happen
  in the adapter, IP addresses are parsed with `ipaddress`, and the runner always receives an argv
  list with `shell=False`. Rollback is a compensating action: it reads the newest successful
  start/stop/restart for the container and applies the inverse (stop becomes start, start becomes
  stop, restart becomes restart) behind the same confirmation and TOTP gate.

## Operations

- Run the bot as a dedicated unprivileged service account, preferably in a container.
- Keep `.env` readable only by that account; do not bake secrets into an image.
- Bind the webhook to localhost or a private network and terminate TLS at a reverse proxy. Allow
  only the proxy and Alertmanager to reach `/webhook/alertmanager`.
- Give the service account access to the Docker socket through a dedicated group, not by running
  the whole container as root.
- Back up `data/bastion.db` together with its `-wal` file, or use SQLite's online backup API.
- Rotate `ALERT_WEBHOOK_TOKEN` and `TOTP_SECRET` by updating the environment and restarting. FSM
  state is in memory and is lost on restart; persisted pending tokens still expire on schedule.
- Watch `/readyz` and `/metrics` from the host monitor. A 503 means the database or bot token is
  not ready.

## Limitations

- One TOTP secret is shared by all operators; there is no per-user secret provisioning UI.
- Log snapshots and callback throttles are in memory and reset on restart.
- Alert dedupe is time-window based; it is not an Alertmanager silence replacement.
- Container control requires Docker socket access, which is a significant privilege on the host.
- The project manages one server. Multi-host fan-out would need a separate transport and conflict
  model.
- The optional ban command is a template for a single local firewall; it is not a general network
  policy engine.
- Systemd log tailing and live firewall commands are host-mode features. The provided container
  image does not include `journalctl` or `nft`, drops all capabilities, and mounts only the data
  volume and Docker socket; run those integrations on the host or build a purpose-specific image
  with the required binaries and minimum capabilities.

## License

MIT. See [LICENSE](LICENSE).
