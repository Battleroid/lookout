# Deploying Lookout

[deploy/compose.yml](../deploy/compose.yml) is a sample deployment. It runs Lookout next to a read-only Docker socket proxy. Lookout never mounts the Docker socket itself.

## What the sample runs

- `lookout-socket-proxy` (`tecnativa/docker-socket-proxy`) mounts `/var/run/docker.sock` read-only and exposes only the API sections Lookout reads: containers, networks, images, events, info and version. With `POST=0` it refuses every write. It joins only the `lookout-docker` network, which is `internal: true`, so it has no route out.
- `lookout` joins `lookout-docker` to reach the proxy, plus the networks it needs for your reverse proxy (`proxy`) and your monitoring stack (`monitoring`).

The proxy filters by API section and HTTP method only. Lookout's own Docker client is the real boundary: it sends `GET` only, to a short allowlist of paths. If you want a stricter second layer, put an HAProxy ACL in front of the socket that allows only those paths.

## Steps

Run these in the directory that holds `compose.yml`.

1. **Create the data directory,** owned by the container user (10001) and private:

   ```sh
   mkdir -p data
   sudo chown 10001:10001 data
   chmod 0700 data
   ```

2. **Create the env file,** `lookout.env`, and keep it out of git. Create it empty with mode 0600 first, so the secret is never in a readable file:

   ```sh
   install -m 0600 /dev/null lookout.env
   ```

   Then edit it. It needs at least:

   ```sh
   LOOKOUT_SECRET_KEY=<at least 32 random bytes, e.g. from: head -c 48 /dev/urandom | base64>
   ```

   Add `LOOKOUT_OIDC_CLIENT_SECRET` or `LOOKOUT_SMTP_PASSWORD` if you use SSO or mail. Each secret also accepts a `_FILE` variant. Set the other variables (`LOOKOUT_BASE_URL`, the source URLs) in the `environment:` block of `compose.yml`. Every variable is described in [configuration.md](configuration.md).

3. **Create the external networks** the sample expects. Skip any you already have, and use the names of your own reverse proxy and monitoring networks:

   ```sh
   docker network create proxy
   docker network create monitoring
   ```

   `lookout-docker` is created by compose. Your Prometheus, Loki and Alertmanager containers must be on `monitoring` for the in-network names in the sample (`http://prometheus:9090` and so on) to resolve; change the URLs to match your service names.

4. **Mount the Caddyfile directory and manifests (optional).**
   - Routes come from a Caddyfile generated with a fixed comment format (see below). Mount the *directory* that holds it, not the file, because a tool that rewrites the file atomically replaces its inode and a single-file bind mount would go stale. The sample uses `./caddy-conf:/caddy-conf:ro` and `LOOKOUT_CADDYFILE=/caddy-conf/Caddyfile`; point the left side at your generated file's directory.
   - Stack manifests are JSON files, one per stack, described in [manifest.md](manifest.md). The sample uses `./manifests:/manifests:ro` and `LOOKOUT_MANIFEST_DIR=/manifests`.
   - Both mounts are read-only. Remove the ones you do not use, along with their variables.

5. **Start it and check the sources:**

   ```sh
   docker compose up -d
   docker exec lookout lookout check-sources
   ```

   `check-sources` builds the inventory once and prints one line per source (`ok`, `disabled` or `down` with a reason), then a count of unmatched targets, routes and route conflicts. A working source shows its counts: containers (and any it could not inspect), manifests loaded and problems (the first 20 invalid files are listed with a reason), and Caddyfile routes, skipped and unverified. An invalid manifest file is a problem, not a down source; the manifest source is down only when its directory cannot be read, and the Caddyfile source when the file cannot be read or is cut off with no earlier good copy. It exits non-zero if any configured source is down. Flags:
   - `--timeout 60s` overall time limit (default 60s, at most 5m). Each source's own deadline is cut to end before it, so every source still gets its line.
   - `--dump` also prints the redacted snapshot as JSON.

   Then follow the first-run steps in the [README](../README.md#signing-in) to create the first admin.

## Caddyfile comment format

Lookout does not parse Caddy configuration. It reads comments from a Caddyfile that a template generated, and cross-checks each comment against the `handle` block after it. A line that breaks the format is skipped and counted, never guessed at. The format, in outline (the authoritative description is the package comment in `internal/sources/caddyfile/parse.go`):

- A zone header starts a section, for example `# ---- internal.example.com (sub-zone of example.com; LAN only)`.
- A route comment sits above the route's `handle` block: `# <stack>: <host>[/path] -> <host>:<port>`, or `-> static <dir>` for a directory served as files. Optional suffixes are `[lan only]` and `[basic auth: true]` or `[basic auth: external]`.
- The upstream must be a plain `host:port`, and the `handle @matcher {` block that follows must reverse-proxy to that upstream (or serve that directory) for the route to count as verified.
- A host is also treated as LAN only when it ends with one of `LOOKOUT_LAN_ONLY_SUFFIXES`.
- A zone whose header description starts with `redirect` (for example `# ---- old.example.com (redirect to example.com)`) contributes no routes: comments under it are ignored.

If your Caddyfile is hand-written, leave `LOOKOUT_CADDYFILE` unset; routes will simply be absent.

## Troubleshooting

Start with `docker exec lookout lookout check-sources`. It builds the inventory once, prints one line per source and exits non-zero when a configured source is down. Add `--dump` to also print the redacted snapshot as JSON (environment variable values never appear in it; error text is a fixed reason, never a raw message). A source line is one of:

| Line | Meaning |
|---|---|
| `<source> ok` | The source answered. Its counts follow in parentheses (containers, manifests loaded and problems, Caddyfile routes, skipped and unverified). |
| `<source> disabled` | Not configured: its URL, directory or file variable is unset. Nothing is wrong; the pages that need it say it isn't configured. (Docker is never disabled: see below.) |
| `<source> down: <reason>` | Configured but failing. The reason is one of a fixed set: `timeout`, `unreachable`, `unexpected status`, `response too large`, `request failed`, `events stream down` (Docker's events), `inconsistent` (Docker listed containers but every inspect failed) or `invalid metrics prefix` (`LOOKOUT_ZFS_METRICS_PREFIX`). |

The sources are `docker`, `prometheus`, `prometheus_datasets` (the ZFS dataset query, tracked apart so one can fail while the other works), `alertmanager`, `manifests` and `caddyfile`. Loki prints `loki configured (not queried yet)` or `loki disabled`: `check-sources` does not call it, so test Loki from a stack's Logs tab.

What to check for a `down` source:

- **Any HTTP source** (`prometheus`, `alertmanager`): the URL, the container network (the Lookout container must share one with the service) and the service itself. `unexpected status` means it answered with something other than success. Requests never follow redirects, so a URL that redirects to another scheme or host fails.
- **`docker`:** the socket proxy must be running, on the `lookout-docker` network, with `CONTAINERS=1`, `NETWORKS=1`, `IMAGES=1`, `EVENTS=1`, `INFO=1` and `VERSION=1`, and `LOOKOUT_DOCKER_HOST` (see [configuration.md](configuration.md)) must name it. `docker ok (N containers, M containers not inspected)` means some containers vanished or were refused during inspection; history records nothing from such a build.
- **`manifests`:** down only when the directory cannot be read (is it mounted, and readable by user 10001?). An invalid file is listed as a problem with a reason, one per line (the first 20), and the source stays `ok`; see [manifest.md](manifest.md).
- **`caddyfile`:** down when the file cannot be read, or is cut off with no earlier good copy. `file truncated, last good copy kept` means the current file was cut short and Lookout kept the previous one. Check that you mounted the directory, not the single file.

Below the sources, `unmatched: N targets, N routes, N route conflicts` counts what could not be joined. With `--dump`, look in the `unmatched` object: a scrape target whose host names no container (or several), a route whose upstream names no container, and routes that disagree about the same host and path. A route can be unmatched and still listed in its stack, when the stack is declared but the upstream is unresolved. A `caddyfile` count of skipped routes means comment lines that broke the format (see above); unverified means the `handle` block did not match its comment.

If `check-sources` works but the app does not, raise the log level (see Operations), and check that `LOOKOUT_BASE_URL` matches the address you browse to.

## Operations

### Backups

Everything Lookout stores is in the data directory (`/data` in the container, `LOOKOUT_DATA_DIR`): accounts, sessions, sign-in settings and change history, in `lookout.db`. Metrics, logs and alerts are never copied into it; they stay in their own systems. It runs in SQLite WAL mode, so next to `lookout.db` there are `lookout.db-wal` and `lookout.db-shm`, and **copying `lookout.db` alone while Lookout runs can lose recent writes or give an inconsistent file**.

The runtime image has no `sqlite3` tool. The simple, safe backup is to stop the container, copy the whole directory and start it again:

```sh
docker compose stop lookout
sudo cp -a data /backups/lookout-data-$(date +%F)
docker compose start lookout
```

The files are mode 0600 and owned by 10001, so the copy needs root, and the copy keeps that mode. To back up without stopping Lookout, use `sqlite3` from the host or a throwaway container against the data directory: `sqlite3 data/lookout.db ".backup '/backups/lookout.db'"` takes a consistent snapshot of a live WAL database. Treat the backup as a secret: it holds password hashes and sealed TOTP secrets, and `LOOKOUT_SECRET_KEY` is needed to read the TOTP ones, so keep that key (not the backup) in a separate place. To restore, stop Lookout, put the files back with the same owner and mode, and start it. Because the history is derived, losing it costs only the past changes: the next build records a fresh baseline.

### History retention and caps

Change history is kept for 180 days. It is pruned at startup and once a day. Each stack writes at most 50 changes per build and 200 per rolling hour; changes over a cap are folded into one "N more changes suppressed" event per stack per hour. See [configuration.md](configuration.md#change-history) for what is recorded and when nothing is.

### Metrics

Lookout serves Prometheus metrics at `/metrics` on the internal listener, never the public one. It is loopback-only by default; set `LOOKOUT_INTERNAL_LISTEN=0.0.0.0:8081` to let a scraper on a private network reach it, and set `LOOKOUT_METRICS_TOKEN` so the scrape needs a bearer token. The series and the variables are in [configuration.md](configuration.md#metrics). A scrape job for the sample setup:

```yaml
scrape_configs:
  - job_name: lookout
    authorization:
      credentials_file: /etc/prometheus/lookout-token
    static_configs:
      - targets: ["lookout:8081"]
```

`lookout_source_up` is the series to alert on: 0 means an enabled source is down, the same fact `check-sources` prints.

### Log levels

Lookout logs JSON lines to stderr, so `docker logs lookout` shows them. `LOOKOUT_LOG_LEVEL` is one of `debug`, `info` (the default), `warn` or `error`. Use `debug` while diagnosing and put it back afterwards. Whatever the level, secrets, environment values, tokens and response bodies are never logged. Changing the level needs a restart: `docker compose up -d` after editing the environment.

## Updating

The image tag in the sample `compose.yml` follows the latest release. Set it to the release you want, then `docker compose pull && docker compose up -d`.
