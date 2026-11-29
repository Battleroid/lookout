# Lookout

Lookout is read-only observability for the Docker Compose stacks on one host. Telemetry for a Docker host already exists but is scattered: logs in Loki, metrics in Prometheus, alerts in Alertmanager, routing in the Caddyfile, storage in ZFS, and the meaning of it all only in each stack's own config. Lookout pulls it together. Open a stack and see its containers, mounts, networks, routes, logs, metrics, alerts, change history and diagrams of traffic, logging and storage, with links out to Grafana for drill-down. It discovers new stacks on its own. It is strictly read-only: it never changes stacks, config, logging or anything else.

## Status

Milestone 1 of 8: the scaffold and release pipeline. The binary serves a Patchbay-styled hello page, a healthcheck and its version, and the image is built and published by CI. Sources, auth and the real pages arrive in later milestones; design notes and milestone plans are kept privately by the maintainer.

## Quick start

The toolchains run in containers, so you only need Docker (from WSL or Linux).

```sh
make test     # no-inline-HTML check, go vet and go test -race
make image    # build the runtime image lookout:dev
make smoke    # run the image, wait for its healthcheck, fetch the home page, stop it
make help     # every target
```

See [CLAUDE.md](CLAUDE.md) for the layout and development rules.

## Configuration

Lookout is configured through `LOOKOUT_*` environment variables. See [docs/configuration.md](docs/configuration.md).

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

- [Configuration](docs/configuration.md)
- [Patchbay kit docs](docs/dev/patchbay), vendored

## License

MIT. See [LICENSE](LICENSE).
