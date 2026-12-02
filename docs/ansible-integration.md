# Deploying Lookout with Ansible

This guide is for an Ansible role that already deploys Docker Compose stacks
and wants to deploy Lookout as one of them, and to feed it a manifest per
stack. It assumes nothing about your repository layout. Every name, path and
domain below is a placeholder (`example.com`, `/opt/stacks`, `notes`); swap in
your own.

The role is assumed to have these variables. If yours are called something
else, only the template changes.

- **`stack_def`:** the stack being rendered, from its `stack.yml`:

  ```yaml
  name: notes
  images: { app: "example/notes:1.2.3" }
  volumes:
    data:  { class: fast, owner: 10001, mode: "0700", props: { recordsize: "16384", quota: "10737418240" } }
    cache: { class: fast, snapshot: false }   # snapshot defaults to true; quota is a byte string or absent
  proxy:
    - { host: notes, upstream: "notes:8080", lan_only: false, basic_auth: false }   # domain: <zone> optional
    - { host: notes, path: /docs, static: site }   # exactly one of upstream / static; path optional
  audit_allow:
    notes: { host-mount: "reason text" }   # service -> check -> reason
  ```

- **`stack_volumes`:** a flat list, one item per volume of every enabled
  stack. Each item is the volume's own dict plus `stack`, `name`, `dataset`
  (`<class dataset>/appdata/<stack>/<vol>`) and `path`
  (`<class mountpoint>/appdata/<stack>/<vol>`).
- **`proxy_routes`:** a flat list, one item per proxy entry. Each item is the
  entry plus `stack`, `zone`, `id`, `path` (`''` when absent) and `fqdn`
  (`zone` when `host` is `@`, else `host.zone`).
- **`storage_classes`:** `{fast: {dataset: "fastpool/data", mountpoint: "/fast"}, bulk: {...}}`.
- **`lookout_lan_only_zones`:** a list of zones that are reachable only on
  the LAN. It is the same idea as `LOOKOUT_LAN_ONLY_SUFFIXES`.
- **`lookout_data_path`, `lookout_caddy_conf_dir`:** the host paths of
  Lookout's data volume (see below) and of the directory that holds the
  Caddyfile.
- **`lookout_manifests_dir`:** where manifests are written on the host, e.g.
  `/opt/stacks/lookout/manifests`.

## 1. A stack for Lookout itself

Lookout is a stack like any other. It has two services, matching the sample
[`deploy/compose.yml`](../deploy/compose.yml): `lookout-socket-proxy`, the only
container that sees the Docker socket, and `lookout`, which reaches Docker
through it. See [deploy.md](deploy.md) for what the proxy does and doesn't
guarantee.

`stack.yml`:

```yaml
name: lookout
images:
  lookout: "ghcr.io/battleroid/lookout:X.Y.Z"        # pin the release you run; see the note below
  socket_proxy: "tecnativa/docker-socket-proxy:0.3.0"
volumes:
  data: { class: fast, owner: 10001, mode: "0700" }  # the image runs as 10001:10001
proxy:
  - { host: lookout, upstream: "lookout:8080", lan_only: true }
audit_allow:
  lookout-socket-proxy:
    docker-socket: "mounts the Docker socket read-only behind a GET-only proxy: POST=0, and only CONTAINERS, NETWORKS, IMAGES, EVENTS, INFO and VERSION are enabled"
  lookout:
    host-mount: "read-only binds of the Caddyfile directory and the manifests directory, nothing else"
```

Pin the Lookout release you run in place of `X.Y.Z`. `/metrics` needs the
first release that includes it; check the CHANGELOG.

`docker-compose.yml.j2`:

```yaml
services:
  lookout-socket-proxy:
    image: {{ stack_def.images.socket_proxy }}
    container_name: lookout-socket-proxy
    restart: unless-stopped
    read_only: true
    # Same entrypoint as deploy/compose.yml: it renders the proxy's config into
    # /tmp because the root filesystem is read-only. Re-check on image bumps.
    entrypoint:
      - sh
      - -c
      - >-
        sed 's/$${BIND_CONFIG}/[::]:2375 v4v6/g'
        /usr/local/etc/haproxy/haproxy.cfg.template > /tmp/haproxy.cfg
        && exec haproxy -W -db -f /tmp/haproxy.cfg
    tmpfs: [/tmp, /run]
    environment:
      CONTAINERS: 1
      NETWORKS: 1
      IMAGES: 1
      EVENTS: 1
      INFO: 1
      VERSION: 1
      POST: 0
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
    healthcheck:
      test: ["CMD", "wget", "-q", "--spider", "http://127.0.0.1:2375/_ping"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 10s
    networks: [lookout-docker]

  lookout:
    image: {{ stack_def.images.lookout }}
    container_name: lookout
    restart: unless-stopped
    read_only: true
    depends_on:
      lookout-socket-proxy:
        condition: service_healthy
    env_file: lookout.env           # secrets only; see below
    environment:
      LOOKOUT_BASE_URL: https://lookout.internal.example.com
      LOOKOUT_TRUSTED_PROXIES: 172.18.0.0/16        # your reverse proxy's network
      LOOKOUT_INTERNAL_LISTEN: 0.0.0.0:8081         # so Prometheus can scrape /metrics
      LOOKOUT_DOCKER_HOST: tcp://lookout-socket-proxy:2375
      LOOKOUT_PROMETHEUS_URL: http://prometheus:9090
      LOOKOUT_LOKI_URL: http://loki:3100
      LOOKOUT_ALERTMANAGER_URL: http://alertmanager:9093
      LOOKOUT_GRAFANA_URL: https://grafana.internal.example.com
      LOOKOUT_MANIFEST_DIR: /manifests
      LOOKOUT_CADDYFILE: /caddy-conf/Caddyfile
    volumes:
      - {{ lookout_data_path }}:/data
      - {{ lookout_caddy_conf_dir }}:/caddy-conf:ro     # the directory, not the file
      - {{ lookout_manifests_dir }}:/manifests:ro
    healthcheck:
      test: ["CMD", "lookout", "healthcheck"]
      interval: 30s
      timeout: 5s
      start_period: 10s
      start_interval: 2s
    networks: [proxy, monitoring, lookout-docker]

networks:
  proxy: { external: true }
  monitoring: { external: true }
  lookout-docker: { internal: true }
```

Notes:

- **No `ports:`.** The reverse proxy reaches Lookout at `lookout:8080` over the
  `proxy` network. Prometheus reaches `lookout:8081` over the `monitoring`
  network. Nothing is published on the host, and you should never add a
  `ports:` entry for 8081.
- **Why `0.0.0.0:8081`.** The internal listener is loopback-only by default,
  and a scraper in another container can't reach that. But `0.0.0.0` listens
  on every network the container joins, including `proxy`, which every app
  behind your reverse proxy shares, so port 8081 answers there too. With this
  layout, set `LOOKOUT_METRICS_TOKEN` (it is required here, not optional; see
  below). `/healthz` stays open to anything that can reach the port.. See [configuration.md](configuration.md#metrics).
- **Mount directories, not files.** Tools that rewrite the Caddyfile
  atomically replace its inode, and a single-file bind mount would keep
  pointing at the old one.
- **The data volume** is `lookout_data_path`, the `path` of the `data` item in
  `stack_volumes` for stack `lookout`, with owner 10001 and mode 0700.

### Secrets

Keep secrets out of the compose file and out of the manifests. Render them
into `lookout.env` with mode 0600, from your vault:

`lookout.env.j2`:

```jinja
LOOKOUT_SECRET_KEY={{ vault_lookout_secret_key }}
LOOKOUT_OIDC_CLIENT_SECRET={{ vault_lookout_oidc_client_secret }}
LOOKOUT_SMTP_PASSWORD={{ vault_lookout_smtp_password }}
LOOKOUT_METRICS_TOKEN={{ vault_lookout_metrics_token }}
```

Leave out the lines for features you don't use. Each secret also accepts a
`_FILE` variant if you'd rather mount a file; setting both is an error.

### Audit allowances

If your role audits stacks (for example, flagging host mounts or the Docker
socket), Lookout needs two allowances, both in its `audit_allow` above:

- **The socket proxy mounts the Docker socket read-only** (`docker-socket`).
  It is the only container that sees the socket, and it refuses every write.
  The socket bind is covered by this check alone; the proxy has no other host
  mounts, so it needs no `host-mount` allowance.
- **Lookout's host mounts are read-only** (`host-mount`), and are only the Caddyfile
  directory and the manifests directory (plus its own data volume).

## 2. A manifest per stack

Lookout reads one JSON manifest per stack from `LOOKOUT_MANIFEST_DIR`, written
to `<manifests>/<stack>.json`. The format is [contract v1](manifest.md); this
template renders it from `stack_def`, `stack_volumes`, `proxy_routes` and
`storage_classes`.

`lookout-manifest.json.j2`:

```jinja
{#- Renders Lookout manifest contract v1 for stack_def. No secrets, not even names. -#}
{%- set lan_zones = lookout_lan_only_zones | default([]) -%}
{%- set routes = [] -%}
{%- for r in proxy_routes if r.stack == stack_def.name -%}
  {#- exposure, in order: LAN-only, external basic auth, basic auth, public -#}
  {%- set ns = namespace(lan=(r.lan_only | default(false) | bool)) -%}
  {%- for z in lan_zones -%}
    {%- if r.fqdn == z or r.fqdn.endswith('.' ~ z) -%}{%- set ns.lan = true -%}{%- endif -%}
  {%- endfor -%}
  {%- if ns.lan -%}
    {%- set exposure = 'lan_only' -%}
  {%- elif r.basic_auth | default(false) == 'external' -%}
    {%- set exposure = 'basic_auth_external' -%}
  {%- elif r.basic_auth | default(false) | bool -%}
    {%- set exposure = 'basic_auth' -%}
  {%- else -%}
    {%- set exposure = 'public' -%}
  {%- endif -%}
  {%- set is_static = r.static is defined and r.static | length > 0 -%}
  {%- set route = {'fqdn': r.fqdn, 'exposure': exposure, 'static': is_static} -%}
  {%- if r.path | default('') != '' -%}
    {%- set route = route | combine({'path': r.path}) -%}
  {%- endif -%}
  {%- if not is_static -%}
    {%- set route = route | combine({'upstream': r.upstream}) -%}
  {%- endif -%}
  {%- set _ = routes.append(route) -%}
{%- endfor -%}
{%- set volumes = [] -%}
{%- set pools = namespace(map={}) -%}
{%- for v in stack_volumes if v.stack == stack_def.name -%}
  {%- set _ = volumes.append({
        'name': v.name,
        'class': v.class,
        'dataset': v.dataset,
        'path': v.path,
        'quota_bytes': ((v.props | default({})).quota | default(0)) | int,
        'snapshot': v.snapshot | default(true) | bool
      }) -%}
  {%- set pools.map = pools.map | combine({v.class: storage_classes[v.class].dataset.split('/')[0]}) -%}
{%- endfor -%}
{%- set manifest = {
      'version': 1,
      'stack': stack_def.name,
      'routes': routes,
      'volumes': volumes,
      'pools': pools.map
    } -%}
{{ manifest | to_nice_json(indent=2, sort_keys=False) }}
```

The tasks that write it. The primary form goes in the role that deploys each
stack, which runs once per stack with `stack_def` already set to that stack's
parsed `stack.yml`, so it is one task with no loop:

```yaml
- name: Create the manifests directory
  ansible.builtin.file:
    path: "{{ lookout_manifests_dir }}"
    state: directory
    mode: "0755"

- name: Render this stack's Lookout manifest
  ansible.builtin.template:
    src: lookout-manifest.json.j2
    dest: "{{ lookout_manifests_dir }}/{{ stack_def.name }}.json"
    mode: "0644"
```

If you would rather write every manifest from one play-level task, loop over
the stacks and set `stack_def` for each. This assumes `enabled_stacks` is a
list of stack names and `stacks` is a map from name to the parsed
`stack.yml`; those variable names are assumptions, so adapt them to your role.

```yaml
- name: Render a Lookout manifest per stack
  ansible.builtin.template:
    src: lookout-manifest.json.j2
    dest: "{{ lookout_manifests_dir }}/{{ item }}.json"
    mode: "0644"
  vars:
    stack_def: "{{ stacks[item] }}"
  loop: "{{ enabled_stacks }}"
```

(Equivalently, loop over `{{ stacks | dict2items }}` and set
`stack_def: "{{ item.value }}"`, using `item.key` in `dest`.)

These tasks don't delete the manifest of a stack you remove. Delete its file
yourself; Lookout then shows the stack from Docker alone, or drops it when it
has no containers left (for example after `docker compose down`).

What the template maps:

| Stack definition | Manifest |
| --- | --- |
| `lan_only: true`, or the fqdn is a LAN-only zone or under one | `exposure: lan_only` |
| `basic_auth: external` | `exposure: basic_auth_external` |
| `basic_auth: true` | `exposure: basic_auth` |
| anything else | `exposure: public` |
| `props.quota` (a byte string) | `quota_bytes` as an integer; `0` when absent |
| `snapshot` | `snapshot`, `true` when absent |
| `static: <name>` | `static: true`, and `upstream` is left out |
| first path element of the class's `dataset` | `pools.<class>` |

A manifest for stack `notes` (a quota on `data`, a `cache` volume with
snapshots off, and a static `/docs` route), as the template renders it:

```json
{
  "version": 1,
  "stack": "notes",
  "routes": [
    {
      "fqdn": "notes.example.com",
      "exposure": "public",
      "static": false,
      "upstream": "notes:8080"
    },
    {
      "fqdn": "notes.example.com",
      "exposure": "public",
      "static": true,
      "path": "/docs"
    }
  ],
  "volumes": [
    {
      "name": "data",
      "class": "fast",
      "dataset": "fastpool/data/appdata/notes/data",
      "path": "/fast/appdata/notes/data",
      "quota_bytes": 10737418240,
      "snapshot": true
    },
    {
      "name": "cache",
      "class": "fast",
      "dataset": "fastpool/data/appdata/notes/cache",
      "path": "/fast/appdata/notes/cache",
      "quota_bytes": 0,
      "snapshot": false
    }
  ],
  "pools": {
    "fast": "fastpool"
  }
}
```

The manifest holds no secrets or secret names, and Lookout rejects a file
that does (see the [rules](manifest.md#rules)). Don't add fields from your
vault or env files to it. `description`, `readme_url`, `data_mounts` and
`metrics` are optional extras you can add to the dict if your stack
definitions carry them.

## 3. A Prometheus scrape job

Lookout serves `/metrics` on its internal listener (see
[configuration.md](configuration.md#metrics)). With the `monitoring` network
shared and `LOOKOUT_INTERNAL_LISTEN=0.0.0.0:8081` set above, add a job:

```yaml
scrape_configs:
  - job_name: lookout
    metrics_path: /metrics
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/secrets/lookout-metrics-token
    static_configs:
      - targets: ["lookout:8081"]
```

Write the token once, for both sides:

- **Lookout:** `LOOKOUT_METRICS_TOKEN` in `lookout.env`, as above (or
  `LOOKOUT_METRICS_TOKEN_FILE` pointing at the same file, which you then
  also mount read-only into the Lookout container).
- **Prometheus:** a file with just the token, mode 0600, mounted read-only
  into the Prometheus container at the `credentials_file` path.

Without a token, `/metrics` is open to anything that can reach port 8081,
which with `0.0.0.0:8081` includes the `proxy` network. Treat the token as
required in this layout. `/healthz` never needs one.

## 4. SSO and passkeys

For sign-in with Gitea, create an OAuth2 application there:

- **Redirect URI:** `https://lookout.internal.example.com/login/sso/callback`,
  your `LOOKOUT_BASE_URL` plus `/login/sso/callback`. Register one URI per
  hostname Lookout answers on; during a move, list the old and the new.
- Put its client id in
  `LOOKOUT_OIDC_CLIENT_ID` and its client secret in
  `LOOKOUT_OIDC_CLIENT_SECRET` (vaulted), with `LOOKOUT_OIDC_ISSUER` set to your Gitea's URL. Allow people
  with `LOOKOUT_OIDC_ALLOWED_USERS`, preferring `sub:<id>` entries. See
  [configuration.md](configuration.md).

Passkeys are bound to the host name in `LOOKOUT_BASE_URL`, which is the
WebAuthn relying-party ID. If Lookout moves to a different hostname, for
example from `lookout.internal.example.com` to a public
`lookout.example.com`, the existing passkeys stop working: browsers only offer
a passkey on the host it was registered for. Plan for people to enrol again
after the move (SSO and passwords keep working), and update the Gitea redirect URI.

## 5. Upgrading

Before every upgrade, back up the database. It is one SQLite database in the
data volume, `lookout.db` with its `-wal` and `-shm` files, so stop Lookout
and copy the directory, or snapshot the `data` dataset if it's on ZFS.

From 0.3.0 on, the change-history tables (`stack_fingerprints` and `changes`)
are created on the first start. The first build on an empty history is a silent baseline, so History
starts out empty; see [Change history](configuration.md#change-history).
Then bump the image tag in `stack.yml` and let your role redeploy the stack.
