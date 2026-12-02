# Lookout

Lookout is read-only observability for the Docker Compose stacks on one host. Telemetry for a Docker host already exists but is scattered: logs in Loki, metrics in Prometheus, alerts in Alertmanager, routing in the Caddyfile, storage in ZFS, and the meaning of it all only in each stack's own config. Lookout pulls it together. Open a stack and see its containers, mounts, networks, routes, logs, metrics, alerts, change history and diagrams of traffic, logging and storage, with links out to Grafana for drill-down. It discovers new stacks on its own. It is strictly read-only: it never changes stacks, config, logging or anything else.

## Status

v1: every milestone of the design is implemented.

- Host overview, stack pages and container pages, discovered from Docker, with optional per-stack manifests and routes read from a generated Caddyfile.
- Logs (Loki, with a live tail) and Metrics (Prometheus) tabs, and links out to Grafana.
- Alerts: firing and silenced alerts, silences and Prometheus rules, per stack and for the whole host.
- Change history: containers created, recreated, restarted or killed, image and health changes, routes and volumes, kept for 180 days.
- Diagrams of traffic, logging and storage for each stack.
- A command palette (Ctrl+K, or ⌘K) that jumps to any page, stack, container, hostname, image, network or dataset.
- Accounts and sign-in: passwords, TOTP, passkeys and SSO, with admin and reader roles.
- Prometheus metrics of its own on the internal listener, and `lookout check-sources` to see which data sources work.

Design notes and milestone plans are kept privately by the maintainer.

## Quick start

The toolchains run in containers, so you only need Docker (from WSL or Linux).

```sh
make test     # no-inline-HTML check, go vet and go test -race
make image    # build the runtime image lookout:dev
make smoke    # run the image, wait for its healthcheck, fetch the home page, stop it
make help     # every target
```

See [CLAUDE.md](CLAUDE.md) for the layout and development rules.

## Development

`make e2e-isolated` runs the Playwright suite (`test/e2e`) against the synthetic `lookout-fakes` in an isolated compose project (`deploy/e2e/compose.yml`, with no published ports and no route out). It builds `lookout:dev`, signs in as a throwaway admin, runs axe on the pages and always tears the project down. The report lands in `test/e2e/playwright-report`.

## Signing in

Lookout has its own accounts. Roles are `admin` and `reader`. Passwords, TOTP, passkeys and SSO through your Gitea (any OIDC provider) are supported. Mail is optional.

First run:

1. Set `LOOKOUT_BASE_URL` and `LOOKOUT_SECRET_KEY` (see [deploy/compose.yml](deploy/compose.yml)) and start the container.
2. While there are no users, Lookout writes a setup token to `<data>/setup-token` (mode 0600; `/data/setup-token` in the container). The log only says where it was written, never the token. It is valid for 30 minutes and works once; a restart within that time keeps the same token, and a later restart replaces an expired one.
3. Read it with `docker exec lookout cat /data/setup-token`, open `https://lookout.example.com/setup`, paste it and create the first admin. The file is deleted and `/setup` then answers 404.
4. Sign in. With the default `LOOKOUT_REQUIRE_MFA=all` you are asked to set up a second factor (TOTP or a passkey) for password sign-ins.
5. Invite other people from the admin pages. They arrive with the role chosen on the invite (reader by default). Without mail, the invite link is shown to you once.

Recovery and bootstrap from the host (passwords are read from stdin only, never from arguments):

```sh
printf '%s\n' "$PASSWORD" | docker exec -i lookout lookout admin create-user --username alice --email alice@example.com --admin --password-stdin
printf '%s\n' "$PASSWORD" | docker exec -i lookout lookout admin reset-password --username alice --password-stdin
docker exec lookout lookout admin reset-mfa --username alice
docker exec lookout lookout admin set-role --username alice --role reader
docker exec lookout lookout admin list-users
```

`create-user` and `reset-password` make the user change that password at the next sign-in unless you pass `--keep-password`. The last active admin can never be demoted, disabled or removed, by any path.

Mail is optional. Set `LOOKOUT_SMTP_HOST` and `LOOKOUT_SMTP_FROM` to enable invites by email, password-reset links and security notices. SSO is optional too; see the allowlist advice in [docs/configuration.md](docs/configuration.md) (prefer `sub:<id>` entries).

## Configuration

Lookout is configured through `LOOKOUT_*` environment variables. See [docs/configuration.md](docs/configuration.md).

## Deploying

[docs/deploy.md](docs/deploy.md) walks through the sample [deploy/compose.yml](deploy/compose.yml): Lookout behind a read-only Docker socket proxy. After `docker compose up`, run `docker exec lookout lookout check-sources` to see which data sources are reachable.

## Releases

Releases are automatic.

1. Commits and PR titles use [Conventional Commits](https://www.conventionalcommits.org/) (`feat: ...`, `fix: ...`, `docs: ...`). PRs are squash-merged, so the title is what counts.
2. release-please keeps a `chore: release X.Y.Z` PR open with the version bump and `CHANGELOG.md`.
3. Merging that PR tags the release, runs the tests, and pushes `ghcr.io/battleroid/lookout` for amd64 and arm64 with the tags `X.Y.Z`, `X.Y` and `latest`. The first release is 0.1.0. From 1.0 on, an `X` tag is added too.

### One-time repository setup

- In the GitHub repo, go to Settings, then Actions, then General, then Workflow permissions. Allow GitHub Actions to create and approve pull requests, so release-please can open its PR.
- Protect `main` with a branch protection rule that requires at least one human review, so a token can't approve its own pull request.
- After the first release, make the `lookout` package public, or have your Docker host log in to `ghcr.io` (`docker login ghcr.io`).

## Documentation

- [Deploying](docs/deploy.md), with troubleshooting and operations
- [Configuration](docs/configuration.md)
- [Stack manifests](docs/manifest.md)
- [Ansible integration](docs/ansible-integration.md)
- [Patchbay kit docs](docs/dev/patchbay), vendored

## License

MIT. See [LICENSE](LICENSE).
