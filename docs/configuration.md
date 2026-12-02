# Configuration

Lookout is configured entirely through environment variables.

| Variable | Default | Meaning |
|---|---|---|
| `LOOKOUT_BASE_URL` | none (required) | Public origin, `scheme://host[:port]`, no path. Must be `https` unless the host is loopback (`localhost`, `127.0.0.1`, `[::1]`). The host must be a DNS name, an IPv4 address or a bracketed IPv6 address, with an optional numeric port. A trailing slash is stripped. Passkeys need a host name here, not an IP address (browsers refuse them on one): with an IP address, passkeys are unavailable and a warning is logged at startup. |
| `LOOKOUT_LISTEN` | `:8080` | Address of the public HTTP listener. |
| `LOOKOUT_INTERNAL_LISTEN` | `127.0.0.1:8081` | Address of the internal listener (health and metrics). It is loopback-only by default; set `0.0.0.0:8081` to expose it to a metrics scraper on a private network (see [Metrics](#metrics)). |
| `LOOKOUT_DATA_DIR` | `/data` | Directory for persistent state. Lookout creates it with mode 0700; the database files (`lookout.db`, `-wal`, `-shm`) are 0600, and so is `setup-token`. |
| `LOOKOUT_LOG_LEVEL` | `info` | One of `debug`, `info`, `warn`, `error`. |

## Auth, SSO, mail and MFA

Every secret accepts `X` or `X_FILE` (the file's contents, trimmed). Setting both is an error, and an empty file is an error. Error messages name the variable and never echo a value.

| Variable | Default | Meaning |
|---|---|---|
| `LOOKOUT_SECRET_KEY` / `_FILE` | none (required) | At least 32 bytes of random data. It does not sign sessions (they are random tokens stored hashed); it derives the CSRF, TOTP-seal and SSO-state keys. Rotating it invalidates every authenticator-app secret (users must enrol TOTP again) and any SSO sign-in in flight. It does not sign anyone out: to end sessions, disable or reset the account with `lookout admin`, or have users sign out. Generate one with `head -c 32 /dev/urandom \| base64`. |
| `LOOKOUT_TRUSTED_PROXIES` | none | Comma-separated CIDRs or IPs of reverse proxies whose forwarded client address is trusted, e.g. `10.0.0.0/8, 172.16.0.1`. A `/0` entry trusts every client and logs a warning at start. |
| `LOOKOUT_REQUIRE_MFA` | `all` | `off`, `admins` or `all`: who must have a second factor. It applies to password sign-ins only; SSO and passkey sign-ins count as strong, and a passkey also serves as the second factor after a password. |
| `LOOKOUT_OIDC_ISSUER` | none | Issuer URL (`https`). Setting it enables SSO; the three variables below are then required or optional as noted. |
| `LOOKOUT_OIDC_CLIENT_ID` | none | OIDC client id. Required with the issuer. |
| `LOOKOUT_OIDC_CLIENT_SECRET` / `_FILE` | none | OIDC client secret. Required with the issuer. |
| `LOOKOUT_OIDC_NAME` | `Gitea` | Label of the SSO button. |
| `LOOKOUT_OIDC_ALLOWED_USERS` | none | Comma-separated entries that may sign in with SSO. **Prefer `sub:<id>` entries**, which match the provider's immutable subject (the `sub` claim) whatever the person is called. A plain entry matches `preferred_username` exactly as the provider sends it (case matters; `nickname` is never used), and a person can change that name or register an unclaimed one, so list only names that already exist, and turn off renames and open registration on the provider. A plain entry is also bound to the first subject that signs in or links with it (names compare without regard to case): a different subject presenting that name later is refused, including on sign-in of an already linked account that renames itself, and its sessions end. Bindings persist even after an unlink, a rename or the removal of the account, so if someone's Gitea account is recreated with a new subject, list them as `sub:<id>` instead. A listed entry gets a reader account on first sign-in. A linked account the list no longer allows is refused at its next sign-in and its sessions end. Invited users keep SSO access until an admin disables or removes them; listed users keep it while listed. An invite redeemed with SSO marks the identity, so delisting does not apply to it (a plain-name match is still bound to its first subject). SSO never creates the first account: finish setup first. |
| `LOOKOUT_OIDC_ADMIN_SUBS` | none | Comma-separated OIDC `sub` values that are made `admin` on each SSO sign-in (audited, and the user is mailed). SSO never demotes anyone. Admin subs must also be allowed to sign in: list the same subject as `sub:<id>` in `LOOKOUT_OIDC_ALLOWED_USERS`. |
| `LOOKOUT_SMTP_HOST` | none | SMTP server. Setting it enables mail: invites, password-reset links and notices (password changed, new sign-in, MFA changed, role changed, account removed, email changed, which goes to the old address), plus the admin test mail. Without it, an admin sees each invite link once in the UI and password reset is unavailable. |
| `LOOKOUT_SMTP_TLS` | `tls` | `tls` (implicit TLS), `starttls` or `none`. `none` is for a loopback host or a trusted relay only, and is rejected when a username or password is set on a non-loopback host. |
| `LOOKOUT_SMTP_PORT` | `465` for `tls`, `587` for `starttls`, `25` for `none` | SMTP port. |
| `LOOKOUT_SMTP_USERNAME` | none | SMTP login. |
| `LOOKOUT_SMTP_PASSWORD` / `_FILE` | none | SMTP password. Needs a username. |
| `LOOKOUT_SMTP_FROM` | none | Sender address, e.g. `Lookout <lookout@example.com>`. Required when `LOOKOUT_SMTP_HOST` is set. |

## Data sources

Every source is optional. An unset source is disabled, not an error, except Docker: an unset `LOOKOUT_DOCKER_HOST` falls back to `unix:///var/run/docker.sock`, so Docker cannot be turned off, and on a host without that socket it shows as down (and `check-sources` exits non-zero). Lookout only ever reads from them.

| Variable | Default | Meaning |
|---|---|---|
| `LOOKOUT_DOCKER_HOST` | `unix:///var/run/docker.sock` | Docker Engine endpoint: `unix:///path` or `tcp://host:port`. Point it at a read-only socket proxy where you can; see [deploy.md](deploy.md). |
| `LOOKOUT_PROMETHEUS_URL` | none | Prometheus base URL, `http` or `https`, no credentials, e.g. `http://prometheus.example.com:9090`. A trailing slash is stripped. |
| `LOOKOUT_LOKI_URL` | none | Loki base URL, same rules. |
| `LOOKOUT_ALERTMANAGER_URL` | none | Alertmanager base URL, same rules. |
| `LOOKOUT_GRAFANA_URL` | none | Grafana base URL, same rules, plus no query or fragment; a path such as `/grafana` is kept. Used for links out only; see [Grafana links](#grafana-links). Unset, no Grafana links appear. |
| `LOOKOUT_MANIFEST_DIR` | none | Directory of stack manifests, one `<stack>.json` each; see [manifest.md](manifest.md). Mount it read-only. |
| `LOOKOUT_CADDYFILE` | none | Path of the Caddyfile to read routes from. It must be generated in the comment format described in [deploy.md](deploy.md#caddyfile-comment-format). Mount its directory read-only, not the single file. |
| `LOOKOUT_LAN_ONLY_SUFFIXES` | none | Comma-separated host suffixes that are reachable only on the LAN, e.g. `lan.example.com`. Lowercased; a leading dot is ignored. |
| `LOOKOUT_ZFS_METRICS_PREFIX` | none | Prefix of the ZFS textfile series, such as `<prefix>zfs_dataset_used_bytes`. Only `a-z`, `_` and `:`. |

Requests to sources time out after 5 seconds, never follow redirects, and cap the response size. Errors name the source and never include response bodies.

`lookout check-sources` shows which sources are reachable; see [deploy.md](deploy.md).

The Diagrams tab of a stack's page reads Prometheus for its traffic and storage diagrams (route request rates and blackbox probes on the edges, ZFS usage on the dataset nodes, the newest snapshot's age) and Loki for its logging diagram (each container's log and error rate, on the container's node). With Prometheus down or not configured, those edges have no labels and a failing probe can't be shown; with Loki down or not configured, the container nodes show their service name instead of a rate.

### Logs (Loki)

Lookout builds every LogQL query itself; nobody types LogQL or PromQL into it. A stack's Logs tab selects `{compose_project="<stack>"}`, narrowed to `container=~"…"` when it names containers, and only ever containers of that stack. So Loki's streams need a `compose_project` label holding the Compose project name and a `container` label holding the container name. A `level` label (`info`, `warn`, `error` and so on) colours the lines and feeds the error tile.

- **Fetches.** A fetch returns at most the newest 1000 lines of the range (fewer, a quarter, when that many lines are too large for one answer); the tab then says how many it shows and suggests a shorter range. At most 4 fetches run at once across all readers; past that a fetch gets 429 with the code `busy` and the tab says "Logs are busy. Try again in a moment." Each line is cut to 8 KiB, marked with `…`, and invalid UTF-8 is replaced. Only the stream labels `container`, `host`, `job`, `level` and `unit` are passed on; `compose_project` is implied by the stack.
- **The line filter.** A "contains" (`|=`) filter in the explorer is sent to Loki when you press Enter in the box (or switch to `|=` with text in it), so it searches the whole range, not only the lines already shown. Like a range change, that refetch resets the explorer's label matchers, level toggles and open lines. Until you press Enter, the text only filters the lines already fetched: a range change keeps the filter that was last applied, and a filter counts as applied once its fetch succeeds, so pressing Enter again retries one that failed. A filter over 200 characters or with control characters, and the other operators (`!=`, `|~`, `!~`), also filter only the lines already fetched.
- **The error tile.** "Log errors / min" on a stack's Overview is `sum(count_over_time({compose_project="<stack>",level="error"}[1m]))` over the last hour.
- **Loki down.** The Logs tab shows a notice, the error tile shows "—", and the rest of the page works.
- **Loki not configured.** Without `LOOKOUT_LOKI_URL` the Logs tab and the error tile say "Logs aren't configured." Likewise, without `LOOKOUT_PROMETHEUS_URL` the Metrics tab (once, for its charts and scrape targets) and the container page's Metrics section say "Metrics aren't configured."

### Live tail

The Live switch on the Logs tab opens a server-sent event stream.

- **Polling.** The server polls Loki every 2 seconds for lines after the newest one it sent, up to 3 seconds ago, so lines that Loki ingests late are not skipped; lines therefore show up about 3 seconds late. A new tail starts 10 seconds back. A `: ping` comment goes out every 15 seconds.
- **Turning Live on.** When the tab's last fetch ended more than 10 seconds before Live is switched on (or failed), the tab refetches the range first and starts the tail after it, so no lines fall between the two. Like a range change, that refetch resets the explorer's label matchers, level toggles and open lines.
- **New lines.** The explorer redraws all its lines for each line added, so each poll's lines (up to 500) are shown by rebuilding the explorer once from the newest 1000 lines. That keeps the line filter, and a reader who has scrolled up stays put. When the rebuild would lose something (label matchers or level toggles, keyboard focus anywhere in the explorer other than a plain line-filter box, an open line or the open label browser), a poll of up to 5 lines is added line by line instead, keeping it. A rebuild keeps the line filter's and a half-typed label matcher's text, caret and focus. A larger poll still rebuilds the explorer; other focus in the explorer moves to the line list, and the tab says what was lost: "Live view caught up; label filters were cleared." or "Live view caught up; your place in the list was reset." (or both together). While the explorer is paused, lines are held one by one and shown on Resume.
- **Lifetime.** A tail is closed after 5 minutes, and the browser reconnects with the last line it saw (sign-in is checked again then; a cursor more than 10 minutes old resumes from 10 minutes ago). The page closes a tail that has been out of sight for a minute and turns Live off. Live needs a range that ends now.
- **Limits.** At most 3 open tails per session, 6 per user (across all their sessions) and 32 in all. Over any limit, a new tail is refused with 429 and the tab says why.
- **Loki down during a tail.** The tab shows "Live tail interrupted" and the server keeps retrying, backing off up to 10 seconds between tries.

### Time ranges

The Logs and Metrics tabs and the container charts send their range as `from` and `to` in Unix milliseconds. Leaving both out means the last hour; leaving out `from` means an hour before `to`.

- A `to` up to 10 minutes in the future (a client clock that runs fast) moves the whole range back so that it ends at the server's now, keeping its length. A `to` more than 10 minutes ahead is refused.
- `from` must be before `to`, and the range must be from 5 minutes to 30 days long.
- A refused range gets 400 with the code `bad_window`. The Logs and Metrics tabs and the container charts then go back to the last range that worked, once, and say so.
- Charts use a step of the range divided by 240, rounded up to a multiple of 15 seconds and at least 15 seconds, so a series has at most 241 points. A chart shows at most four series, the four with the highest average over the range, and says how many more there are (in Grafana, when it is configured).

### Alerts

The Alerts tab of a stack's page and the `/alerts` page show firing alerts, silenced or inhibited alerts, active silences and Prometheus rules. Lookout only reads them: it never creates, changes or expires a silence.

- **Reads.** Alertmanager's `/api/v2/alerts` and `/api/v2/silences`, and Prometheus's `/api/v1/rules` (every rule group, alerting and recording rules alike). Silences and rules are cached for 15 seconds.
- **Which stack.** An alert belongs to a stack through its `compose_project`, container name or route instance label. A silence concerns a stack when one of its matchers (`=` or a `=~` regex) on `compose_project`, `container` or `name` matches the stack or one of its containers. A rule concerns a stack when it has a `compose_project` label naming it, or its expression contains `compose_project="<stack>"`, `container="<container>"`, `name="<container>"` or `job="<scrape job>"` in exactly that quoted form; expressions are never parsed. `/alerts` lists everything, each row tagged with its stacks or "host", and at most 200 rules.
- **Operator text.** Annotations, rule names and expressions, silence comments and `createdBy` are shown as text. An expression over 400 characters and a silence comment over 200 are cut, with the full text in the tooltip.
- **Sources down.** With Alertmanager down, the Alerts tab and `/alerts` say so in a notice; with Prometheus down, the rules section does. Without `LOOKOUT_ALERTMANAGER_URL` or `LOOKOUT_PROMETHEUS_URL`, those sections say the source isn't configured.
- **The nav.** The Alerts item counts the alerts firing on the host and every stack.

### Change history

Lookout records what changes in each stack: stacks appearing and disappearing, containers created, removed or recreated, image changes, restarts, health changes, OOM kills, and routes and volumes added or removed. Each stack's History tab and the `/changes` page (filterable by stack and kind) show them newest first, 100 at a time with an "Older changes" link, and the host page shows each stack's last change.

- **How.** After each inventory build, each managed stack is reduced to a fingerprint and compared with the stored one; the differences are the changes.
- **What the database holds.** Observability data is never copied into the database. Change history keeps exactly two derived tables: `stack_fingerprints`, each stack's last fingerprint (container names, image refs and IDs, states, health, restart counts, the OOM flag and the last OOM event time, route keys and volume names; never env, labels or command lines), and `changes`, the change events.
- **Baseline.** The first build on an empty history is a silent baseline: it stores fingerprints and records nothing, so a fresh install starts with an empty History. Nothing is recorded from a build while Docker is down or while any container could not be inspected, so an outage never reads as stacks disappearing. While the Caddyfile or the manifests are down, routes and volumes are carried over from the stored fingerprint, and while Prometheus is down, stack health is, so a down source reads as no change. After downtime, only real differences are recorded.
- **Caps.** Each stack records at most 50 changes per build and 200 per rolling hour (stacks appearing and disappearing are not counted). Changes over a cap are folded into one "N more changes suppressed" event per stack per hour.
- **Retention.** Changes are kept for 180 days. They are pruned at startup and once a day after that.
- **Errors.** If the history can't be read, the History tab and `/changes` show a notice and the host page shows "—"; the rest of the page works.

### Grafana links

With `LOOKOUT_GRAFANA_URL` set, pages link out to Grafana 13. Lookout never calls Grafana, and every link opens in a new tab with `rel="noopener noreferrer"`.

- **Dashboards**, by UID, for the last hour: `node-exporter-full` and `smartctl` from the host page, `blackbox` from a route's probe badge (with `var-target=https://<host>/`), and `cadvisor` from a container page (with `var-container=<container name>`).
- **Explore**, in the `panes` URL format: each Metrics chart links its own PromQL for the chart's range, scoped to the stack's containers or route hosts (the network and block I/O charts link their receive or read series); the Logs tab's "Open in Grafana Explore" links the explorer's current LogQL, scoped to the stack, for the tab's range; each scrape target on the Metrics tab links its `up` series for the last hour.
- **Datasources.** Explore links name the datasources by UID: `prometheus` and `loki`. Give your Grafana datasources those UIDs, or the links open with no datasource.

Invalid configuration is reported all at once, each problem prefixed with its variable name.

## Metrics

Lookout serves Prometheus metrics at `GET /metrics` on the internal listener (`LOOKOUT_INTERNAL_LISTEN`), never on the public one. The internal listener is loopback-only by default, so a scraper in another container needs `LOOKOUT_INTERNAL_LISTEN=0.0.0.0:8081` (the `healthcheck` subcommand still probes `127.0.0.1`). `0.0.0.0` listens on every network the container joins, including a shared reverse-proxy network, so anything that can reach that port reads `/healthz` and, unless you set a token, `/metrics`. Set `LOOKOUT_METRICS_TOKEN` whenever you listen on `0.0.0.0`, never add a `ports:` entry for 8081, and attach the container only to networks you trust.

| Variable | Default | Meaning |
|---|---|---|
| `LOOKOUT_METRICS_TOKEN` / `_FILE` | none | A bearer token `/metrics` requires: `Authorization: Bearer <token>`. A request with no token, a different token or another scheme gets `401` with an empty body. The comparison is exact (the `_FILE` contents are trimmed, the header is not). Unset leaves `/metrics` open, and so does a value that is only whitespace; `/healthz` never needs a token. |

Series (every label value comes from a fixed set; no series carries a path, stack or container name, or user):

| Series | Labels | Meaning |
|---|---|---|
| `lookout_build_info` | `version`, `commit` | Always 1. |
| `lookout_http_requests_total` | `route`, `method`, `class` | Requests by registered route pattern (`other` for an unmatched path), method (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, else `other`) and status class (`1xx` to `5xx`, else `other`). |
| `lookout_http_request_duration_seconds` | `route` | Request duration histogram. It includes the live-tail route `GET /api/stacks/{name}/logs/tail`, whose requests last until the stream ends (up to 5 minutes), so exclude that route when aggregating latency. |
| `lookout_inventory_builds_total` | `result` | Inventory builds: `ok`, or `error` when a source failed during the build. It reflects the sources polled during that build, so it can be `ok` while the Docker events stream is down; alert on `lookout_source_up` instead. |
| `lookout_inventory_build_duration_seconds` | none | Build duration histogram. |
| `lookout_inventory_stacks`, `lookout_inventory_containers` | none | Size of the latest build; the `_unmanaged` pseudo-stack is not a stack. |
| `lookout_source_up` | `source` | 1 when an enabled source is ok, 0 when down. A disabled source is absent. |
| `lookout_history_events_total` | `kind` | Change events written. |
| `lookout_history_suppressed_total`, `lookout_history_apply_errors_total` | none | Events dropped by the history caps; builds history failed to apply. |
| `lookout_logs_tails_active`, `lookout_logs_busy_total` | none | Open live log tails; log fetches refused as busy. |

The Go runtime (`go_*`) and process (`process_*`) metrics are included.

## Mail and SSO notes

- With no `LOOKOUT_SMTP_HOST`, nothing is sent. Invite links are shown to the admin once, and the forgot-password page says that reset is unavailable. Recovery then goes through `lookout admin reset-password`.
- Mail is queued in memory and retried on temporary errors (3 attempts); a message still queued at shutdown gets 10 seconds to drain, so a hard kill can lose it.
- Never commit `lookout.env`.
