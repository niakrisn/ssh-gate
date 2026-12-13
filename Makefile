export GOWORK := $(CURDIR)/build/veepin.work

.PHONY: verify prepare build test-config test test-veepin test-pki test-ui vet
verify: vet test-config test test-veepin test-pki test-ui
	bash scripts/test-prepare-veepin.sh

prepare:
	scripts/prepare-veepin.sh

build: prepare
	CGO_ENABLED=0 go build -trimpath -o build/ssh-gate ./cmd/ssh-gate

test-config: build
	build/ssh-gate -t --config deploy/v1/default.yaml
	build/ssh-gate -t --config deploy/v1/example.yaml

vet: prepare
	go vet ./...

test: prepare
	go test -race -count=1 ./...

test-veepin: prepare
	go test -race -count=1 ./build/veepin-patched/ikev2 ./build/veepin-patched/internal/ikev2/ike

# Regression coverage for the separate 0.8 tool. The 1.0 PKI runs in go test.
test-pki:
	bash scripts/test-ssh-gate-vpn-pki.sh

test-ui:
	for file in internal/web/assets/local/*.js internal/web/assets/vpn/*.js; do \
		node --check "$$file" || exit 1; \
	done
	node --check stats_ui/stats.js
	node --check ui/app.js
	node scripts/test-connections.cjs
