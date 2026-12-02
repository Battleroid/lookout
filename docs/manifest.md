# Stack manifests (contract v1)

Lookout can read one small JSON manifest per stack. A manifest tells Lookout
things it cannot learn from the container runtime alone: which hostnames a
stack serves and how they are exposed, which storage locations it owns, and
which metrics targets belong to it.

Manifests are optional. A stack without one still appears from live inventory;
the manifest only adds detail.

## Location

Set `LOOKOUT_MANIFEST_DIR` to a directory. Lookout reads every `*.json` file
directly inside it (no recursion) and re-checks the directory every 30 seconds
by file name, size and modification time. Mount the directory read-only; Lookout
never writes to it.

The file for stack `shop` must be named `shop.json`, and its `stack` field must
be `shop`.

## Rules

- The file must be a regular file of at most 256 KiB. Symlinks are refused.
- Unknown fields are rejected, as is trailing data after the JSON document.
- `version` must be `1`.
- `stack` matches `^[a-z0-9][a-z0-9_.-]{0,62}$` and equals the file name
  without `.json`.
- `readme_url`, when set, is an `https` URL.
- Manifests carry no secrets, not even secret names. A file with any key
  (at any depth) matching `passw(or)?d|secret|token|api_?key|private_?key|credential`,
  case-insensitively, is rejected.

A file that breaks a rule is skipped and reported as a problem (file name and a
short reason naming the field path, never file content); other manifests keep
loading.

## Fields

| Field | Type | Notes |
| --- | --- | --- |
| `version` | integer | Required, `1`. |
| `stack` | string | Required. |
| `description` | string | Optional. |
| `readme_url` | string | Optional, `https`. |
| `routes` | array | See below. |
| `volumes` | array | See below. |
| `data_mounts` | array | See below. |
| `metrics` | array | See below. |
| `pools` | object | Storage class to pool name, strings only. |

**routes**

| Field | Notes |
| --- | --- |
| `fqdn` | Required, a valid DNS name. |
| `path` | Optional; starts with `/` when set. |
| `upstream` | `host:port`. Required unless `static` is true. |
| `exposure` | Required: `public`, `lan_only`, `basic_auth` or `basic_auth_external`. |
| `static` | Boolean; the route serves files rather than proxying. |

**volumes** (storage the stack owns)

| Field | Notes |
| --- | --- |
| `name` | Required. |
| `class` | Free-form storage class, e.g. a key of `pools`. |
| `dataset` | Dataset name; must not contain `..`. |
| `path` | Host path; must not contain `..`. |
| `quota_bytes` | Integer, 0 or more; 0 means no quota. |
| `snapshot` | Boolean; whether snapshots are expected. |

**data_mounts** (host paths the stack uses but does not own): `path` (required,
no `..`), `read_only` (boolean), `note` (string).

**metrics**: `job` (required) and `target` (`host:port`).

## Example

```json
{
  "version": 1,
  "stack": "shop",
  "description": "storefront and checkout",
  "readme_url": "https://example.com/docs/shop/README.md",
  "routes": [
    {
      "fqdn": "shop.example.com",
      "path": "/",
      "upstream": "shop:8080",
      "exposure": "public",
      "static": false
    }
  ],
  "volumes": [
    {
      "name": "data",
      "class": "fast",
      "dataset": "pool/appdata/shop/data",
      "path": "/pool/appdata/shop/data",
      "quota_bytes": 10737418240,
      "snapshot": true
    }
  ],
  "data_mounts": [
    { "path": "/srv/media", "read_only": true, "note": "product images" }
  ],
  "metrics": [{ "job": "shop", "target": "shop:9090" }],
  "pools": { "fast": "pool" }
}
```

## Schema

[`internal/sources/manifest/schema.json`](../internal/sources/manifest/schema.json)
is a JSON Schema (draft 2020-12) for the same rules. The Go validation is the
authority; a test keeps the two in agreement (same fields, enums and patterns).
Two checks are Go-only: the stack name must equal the file name, and `upstream`
and `target` port ranges are checked numerically.

To render manifests from an Ansible role's stack definitions, see
[ansible-integration.md](ansible-integration.md#2-a-manifest-per-stack).
