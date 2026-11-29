# Toolchains run in containers; nothing is installed on the host.
DEV_IMAGE  := lookout-dev:$(shell sha256sum docker/dev.Dockerfile | cut -c1-12)
NODE_IMAGE := node:24.22.3-alpine3.24
CACHE      ?= $(HOME)/.cache/lookout
TAG        ?= dev
IMAGE      ?= lookout:$(TAG)
PKG        ?= ./...
ARGS       ?=

# Create the cache dirs as the invoking user before any container mounts them;
# otherwise docker creates $(CACHE) as root on a fresh machine (a CI runner) and
# go inside the container, running as that user, cannot write to it.
$(shell mkdir -p $(CACHE)/go-build $(CACHE)/go-mod $(CACHE)/golangci)

DOCKER_RUN := docker run --rm -u $(shell id -u):$(shell id -g) \
	-e HOME=/tmp -e GOCACHE=/cache/go-build -e GOMODCACHE=/cache/go-mod \
	-e GOLANGCI_LINT_CACHE=/cache/golangci -e GOFLAGS=-buildvcs=false \
	-v $(CACHE):/cache -v $(CURDIR):/src -w /src

.PHONY: help check-no-html dev-image go test test-go lint vuln fmt tidy build image smoke e2e-isolated clean vendor-patchbay

help: ## list targets
	@grep -E '^[a-z0-9-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "%-12s %s\n", $$1, $$2}'

$(CACHE):
	mkdir -p $(CACHE)/go-build $(CACHE)/go-mod $(CACHE)/golangci

dev-image: | $(CACHE) ## build the toolchain image if missing
	@docker image inspect $(DEV_IMAGE) >/dev/null 2>&1 || docker build -q -t $(DEV_IMAGE) -f docker/dev.Dockerfile docker >/dev/null

go: dev-image ## run a go command, e.g. make go ARGS="mod tidy"
	$(DOCKER_RUN) $(DEV_IMAGE) go $(ARGS)

test: check-no-html test-go ## all tests

check-no-html: | $(CACHE) ## user text is never rendered as HTML (scripts/check-no-html.mjs)
	$(DOCKER_RUN) -e CI=1 $(NODE_IMAGE) node scripts/check-no-html.mjs

test-go: dev-image ## go vet + go test -race; narrow with PKG=./internal/version/...
	$(DOCKER_RUN) $(DEV_IMAGE) sh -c 'go vet $(PKG) && go test -race -count=1 $(PKG)'

lint: dev-image ## golangci-lint
	$(DOCKER_RUN) $(DEV_IMAGE) golangci-lint run $(PKG)

vuln: dev-image ## govulncheck
	$(DOCKER_RUN) $(DEV_IMAGE) govulncheck $(PKG)

fmt: dev-image ## gofmt -s -w
	$(DOCKER_RUN) $(DEV_IMAGE) gofmt -s -w .

tidy: dev-image ## go mod tidy
	$(DOCKER_RUN) $(DEV_IMAGE) go mod tidy

build: dev-image ## build the binary into bin/lookout
	$(DOCKER_RUN) -e CGO_ENABLED=0 $(DEV_IMAGE) go build -trimpath -o bin/lookout ./cmd/lookout

image: ## build the runtime image (IMAGE=lookout:dev)
	docker build -q --build-arg VERSION=dev --build-arg COMMIT=$(shell git rev-parse --short HEAD 2>/dev/null || echo unknown) -t $(IMAGE) . >/dev/null

smoke: ## run the image, wait for its healthcheck, fetch the sign-in page, always stop it
	@set -e; \
	docker run -d --rm --name lookout-smoke -e LOOKOUT_BASE_URL=http://127.0.0.1:8080 -e LOOKOUT_SECRET_KEY=$$(head -c 32 /dev/urandom | base64 | tr -d '\n') $(IMAGE) >/dev/null; \
	trap 'docker stop lookout-smoke >/dev/null 2>&1 || true' EXIT; \
	status=; \
	for i in $$(seq 1 60); do \
		status=$$(docker inspect -f '{{.State.Health.Status}}' lookout-smoke 2>/dev/null) || { echo "container exited"; docker logs lookout-smoke 2>&1 || true; exit 1; }; \
		[ "$$status" = healthy ] && break; \
		sleep 1; \
	done; \
	echo "$$status"; \
	[ "$$status" = healthy ] || { docker logs lookout-smoke; exit 1; }; \
	docker exec lookout-smoke wget -qO- http://127.0.0.1:8080/login | grep -q Lookout

e2e-isolated: ## Playwright e2e against lookout-fakes in an isolated compose project (scripts/e2e.sh)
	IMAGE=$(IMAGE) bash scripts/e2e.sh

clean: ## remove build output
	rm -rf bin

vendor-patchbay: ## re-vendor the Patchbay kit: KIT=<clone> REF=<commit>; rewrites VENDOR.md hashes and docs/dev/patchbay
	KIT="$(KIT)" REF="$(REF)" bash scripts/vendor-patchbay.sh
