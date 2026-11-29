# Configuration

Lookout is configured entirely through environment variables.

| Variable | Default | Meaning |
|---|---|---|
| `LOOKOUT_BASE_URL` | none (required) | Public origin, `scheme://host[:port]`, no path. Must be `https` unless the host is loopback (`localhost`, `127.0.0.1`, `[::1]`). The host must be a DNS name, an IPv4 address or a bracketed IPv6 address, with an optional numeric port. A trailing slash is stripped. |
| `LOOKOUT_LISTEN` | `:8080` | Address of the public HTTP listener. |
| `LOOKOUT_INTERNAL_LISTEN` | `127.0.0.1:8081` | Address of the internal listener (health and metrics). It is loopback-only by default; set `:8081` to expose it to a metrics scraper on a private network. |
| `LOOKOUT_DATA_DIR` | `/data` | Directory for persistent state. |
| `LOOKOUT_LOG_LEVEL` | `info` | One of `debug`, `info`, `warn`, `error`. |

Invalid configuration is reported all at once, each problem prefixed with its variable name.

Later milestones add sources, auth and mail settings.
