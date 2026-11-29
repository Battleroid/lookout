# Runtime image: the lookout binary. Static files are embedded, so CGO stays off.

FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine3.24 AS build
ARG VERSION=dev
ARG COMMIT=unknown
ARG TARGETOS TARGETARCH
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-buildvcs=false
# drop the * once go.sum exists (first dependency, M2)
COPY go.mod go.sum* ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/root/.cache/go-build --mount=type=cache,target=/go/pkg/mod \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X github.com/Battleroid/lookout/internal/version.Version=${VERSION} -X github.com/Battleroid/lookout/internal/version.Commit=${COMMIT}" -o /out/lookout ./cmd/lookout

FROM alpine:3.24.4
RUN apk add --no-cache ca-certificates tzdata \
 && addgroup -S -g 10001 lookout && adduser -S -D -H -u 10001 -G lookout lookout \
 && mkdir /data && chown 10001:10001 /data
COPY --from=build /out/lookout /usr/local/bin/lookout
ENV LOOKOUT_DATA_DIR=/data LOOKOUT_LISTEN=:8080 LOOKOUT_INTERNAL_LISTEN=127.0.0.1:8081
USER 10001:10001
VOLUME /data
EXPOSE 8080
# Docker runs the first probe only after --interval; --start-interval probes
# faster during the start period so a fresh container turns healthy quickly.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --start-interval=2s CMD ["lookout","healthcheck"]
ENTRYPOINT ["lookout"]
CMD ["serve"]
