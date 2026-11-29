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

## Updating

The image tag in the sample `compose.yml` follows the latest release. Set it to the release you want, then `docker compose pull && docker compose up -d`.
