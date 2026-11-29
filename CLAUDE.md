# CLAUDE.md

Lookout is a read-only observability app for the Docker Compose stacks on one host. It discovers stacks from Docker and shows their containers, mounts, networks, routes, logs, metrics, alerts and change history, with links out to Grafana. It is a single Go binary with server-rendered pages (Patchbay) and small vanilla-JS islands, and it never writes to Docker or anything else.

Design notes and milestone plans are kept privately by the maintainer. If a sibling checkout of the maintainer's private infrastructure repo is present, its `docs/lookout/` holds the design spec and plans.

## Layout

- **`cmd/lookout`:** the binary, with subcommands `serve`, `healthcheck` and `version`.
- **`internal/<pkg>`:** feature packages, wired in `internal/app`. Others are `config`, `version` and `web`.
- **`internal/web/templates`, `internal/web/static`:** templates and static files (`css`, `js`, `vendor`). The Patchbay kit is vendored in `static/vendor/patchbay`, pinned with hashes in `static/vendor/VENDOR.md`; its component guide and READMEs are vendored in `docs/dev/patchbay`.
- **`deploy/compose.yml`:** a sample compose file.
- **`docs/`:** `configuration.md`, the vendored kit docs.
- **`scripts/`:** `vendor-patchbay.sh` and `check-no-html.mjs`.
- **`.github/workflows/`:** `ci`, `pr-title`, `security` and `release`.

## Commands

There is no Go on the host. The Makefile runs everything in pinned containers, so you only need Docker.

```sh
make test                          # check-no-html, then go vet and go test -race
make test-go PKG=./internal/web/...  # narrow the Go tests
make lint                          # golangci-lint
make vuln                          # govulncheck
make fmt                           # gofmt -s -w
make tidy                          # go mod tidy
make build                         # binary into bin/lookout
make image                         # runtime image lookout:dev
make smoke                         # run the image and check its healthcheck and home page
make vendor-patchbay KIT=../patchbay-ui-kit REF=<commit>
make help                          # every target
```

Run `make test && make lint` before committing.

## Rules

- **Read-only, always.**
  - Never make a Docker write call: no `POST`, `PUT`, `DELETE`, exec, restart or anything else that mutates. The Docker client allows only `GET` on an allowlist of paths.
  - Environment variable values never leave the Docker client. Reduce `Config.Env` to key names there, and never render, cache, store or log a value. Mask labels and args that match the secret pattern.
  - No write actions in the UI. Links out to Grafana or Alertmanager are fine.
- **No inline styles, scripts or handlers in markup.** That means no `style=` and no `on*=`. JS positions elements through CSSOM or `data-style` plus the kit's `pbStyled`.
- **User text is never HTML.** Set text, never markup. No `innerHTML`, `DOMParser`, `template.HTML` or `text/template` for markup. `scripts/check-no-html.mjs` (run by `make test`) enforces it.
- **Every route declares its access level** (`public`, `reader` or `admin`). Errors under `/api/` are JSON.
- **SQLite** (from milestone 2 on):
  - Tables are STRICT, and timestamps are INTEGER unix milliseconds.
  - Writes go through `db.Tx`, and no transaction is held across client I/O.
  - Observability data is never copied into the database.
- **Auth rules** (from milestone 2; keep them):
  - Roles are exactly `admin` and `reader`. New users are `reader` unless an admin picks `admin` on the invite or uses CLI `create-user --admin`. Setup creates the first admin, and subs in `LOOKOUT_OIDC_ADMIN_SUBS` are promoted on SSO. The last active admin can never be demoted, disabled or removed, on any path (UI, CLI, OIDC). SSO never demotes.
  - Cookies are `__Host-` prefixed, `Secure`, `HttpOnly`, `Path=/`, no `Domain`; session and OIDC are `SameSite=Lax`, challenge cookies `Strict`. Sessions store only the SHA-256 of the token, last 7 days idle and 30 absolute, and every sign-in creates a new one. Revoke all sessions on password change or reset, MFA reset, disable, removal and demotion; a disabled or removed user gets 401 or a redirect on the next request.
  - CSRF: `http.CrossOriginProtection` on everything, plus the HMAC token on POST/PUT/PATCH/DELETE for requests with a session.
  - Secrets accept `X` or `X_FILE`. Config errors name the variable and never echo a value. `LOOKOUT_REQUIRE_MFA` defaults to `all` and covers password sessions only.
  - The setup token lives 0600 in `<data>/setup-token`, is never logged, works once for 30 minutes, and is submitted by form, never in a URL.
  - OIDC sign-in is only for a linked identity, an allowlisted user (prefer `sub:<id>`; plain names bind durably to the first subject) or a valid invite.
  - Passwords are Argon2id (m=19456, t=2, p=1); CLI passwords come from stdin only. No transaction is held across network or mail I/O. Every route declares its access.
- **Use kit components for UI.** All UI comes from the Patchbay kit (https://github.com/Battleroid/patchbay-ui-kit). Before building or changing any UI:
  - Read the component guide (`docs/dev/patchbay/COMPONENT-GUIDE.md`) to pick the component that fits.
  - Read that component's `docs/dev/patchbay/components/<Name>/README.md`, and follow its markup, hooks and events exactly.
  - Copy the markup from the kit clone's `components/<Name>/example.html` (examples are not vendored; the clone sits next to this repo).
  - Space stacked components with `pb-stack` (the guide's "Space between components"): never margins, `<br>` or inline style.
  - Don't add a stack inside a container that already spaces its children: `pb-shell__inner`, `pb-form`, `pb-fieldset`, `pb-dash`, `pb-layout__aside`, `pb-settings__main`, `pb-auth__card` and `pb-choices`. A `pb-card`, `pb-dialog__body`, `pb-notice__body`, a plain `section` or `div` and the main column of `pb-layout` don't space their children, so give them a stack when they hold more than one thing.
  - Don't hand-roll something the kit already has. If nothing fits, say so in the PR and keep any custom part small and built from kit tokens.
- **Keep the kit current.** At the start of a plan or session that touches UI, compare the pin in `internal/web/static/vendor/VENDOR.md` with the kit's `main`:
  - Run `git -C ../patchbay-ui-kit fetch && git -C ../patchbay-ui-kit log -1 origin/main`. If there's no local clone, clone the repo above next to this one first.
  - If the pin is behind, run `make vendor-patchbay KIT=../patchbay-ui-kit REF=<commit>`. It updates the files, the docs and the hashes together.
  - Check the kit's `CHANGELOG.md` for breaking renames.
- **Releases are automatic.** Commit messages and PR titles use Conventional Commits, e.g. `feat: stack page`, `fix(web): ...`, `docs: ...`. PRs are squash-merged, so the title is what release-please reads. It keeps a `chore: release X.Y.Z` PR open with the semver bump and `CHANGELOG.md`; merging it tags the release and pushes `ghcr.io/battleroid/lookout` (`.github/workflows/release.yml`). Never tag, edit `CHANGELOG.md` or bump versions by hand.
