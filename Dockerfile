# syntax=docker/dockerfile:1

# Build stage
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine AS builder
ENV GOTOOLCHAIN=auto
ARG TARGETOS
ARG TARGETARCH
WORKDIR /app
# git is not in the Go image: scripts/prepare-veepin.sh applies the veepin
# overlay with `git apply`, which is strict (no fuzz) by construction.
RUN apk add --no-cache git bash findutils coreutils
COPY go.mod go.sum ./
# The patched veepin copy has to exist before anything is compiled, so the
# pinned source, the manifest and the patch go in before the rest of the tree
# (.dockerignore keeps the parent .git out, so the script verifies the copy
# against the committed manifest instead of trusting Git metadata).
COPY third_party/veepin ./third_party/veepin/
COPY patches/veepin ./patches/veepin/
COPY scripts/prepare-veepin.sh ./scripts/
RUN scripts/prepare-veepin.sh
RUN GOWORK=off go mod download && GOWORK=off go mod verify
COPY *.go ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY deploy/v1/ ./deploy/v1/
COPY config.example.yaml docker-compose.e2e.yml ./
COPY debian/ssh-gate.config.yaml ./debian/
COPY deploy/vpn/transparent/config.example.yaml deploy/vpn/transparent/ssh-gate-transparent.service ./deploy/vpn/transparent/
COPY ui/ ./ui/
COPY stats_ui/ ./stats_ui/
# Absolute path: Go rejects a relative GOWORK. build/veepin.work selects
# build/veepin-patched over the published v0.9.9 module.
ENV GOWORK=/app/build/veepin.work
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o ssh-gate ./cmd/ssh-gate

# Runtime stage
FROM alpine:3.22.7
COPY --from=builder /app/ssh-gate /usr/bin/ssh-gate
COPY --from=builder /app/deploy/v1/default.yaml /etc/ssh-gate/config.yaml
COPY LICENSE THIRD-PARTY-NOTICES /usr/share/doc/ssh-gate/
# The administrative client verifies the service UID by name. Empty named
# volumes inherit the owner and mode of the state directory.
RUN addgroup -S -g 10001 ssh-gate && adduser -S -H -u 10001 -G ssh-gate ssh-gate && \
    mkdir -p /var/lib/ssh-gate /run/ssh-gate && \
    chown ssh-gate:ssh-gate /var/lib/ssh-gate /run/ssh-gate && \
    chmod 0700 /var/lib/ssh-gate /run/ssh-gate
USER 10001:10001
ENTRYPOINT ["/usr/bin/ssh-gate"]
