# Shared protocol tags. Full adds QUIC; lite must not, so HTTP/3 fails closed.
# See internal/engine/registry_lite.go for the curated registry.
PROTO_TAGS := with_utls,with_wireguard,with_awg,with_gvisor,with_xhttp,with_trusttunnel
TAGS ?= with_quic,$(PROTO_TAGS)
LDFLAGS := -s -w -buildid=
ifneq ($(RELEASE_VERSION),)
LDFLAGS += -X github.com/ordo-systems/keen-proxy/internal/api.releaseVersion=$(RELEASE_VERSION)
LDFLAGS += -X github.com/ordo-systems/keen-proxy/internal/api.releaseRevision=$(RELEASE_REVISION)
LDFLAGS += -X github.com/ordo-systems/keen-proxy/internal/subscription.releaseVersion=$(RELEASE_VERSION)
endif

# Use the compiler pinned by go.mod, not whichever Go is on PATH.
GO ?= env GOTOOLCHAIN=go$(shell awk '$$1 == "go" {print $$2}' go.mod) go

.PHONY: openwrt-packages test test-race vulncheck sbom vet build build-router build-router-lite build-router-ci build-router-lite-ci clean integration test-install check-language check-secrets test-secrets docs docs-preview memory-regression memory-regression-unit memory-stress memory-build-settings

check-language:
	python3 -B -m unittest discover -s test/language -v
	python3 tools/check-language.py

test-install:
	python3 -B -m unittest discover -s test/install -v

test-secrets:
	python3 -B -m unittest discover -s test/secrets -v

# Scan commits reachable from HEAD. CI uses the same script for pull requests.
check-secrets:
	tools/scan-secrets.sh history

test: check-language test-install memory-regression-unit test-secrets
	$(GO) test -tags $(TAGS) ./internal/... ./cmd/...
	$(GO) test -tags keenproxy_lite,$(PROTO_TAGS) ./internal/engine/ ./internal/links/

# The race detector needs cgo and a C toolchain on Linux, whatever CGO_ENABLED says.
test-race:
	CGO_ENABLED=1 $(GO) test -race -tags $(TAGS) ./internal/... ./cmd/...
	CGO_ENABLED=1 $(GO) test -race -tags keenproxy_lite,$(PROTO_TAGS) ./internal/engine/ ./internal/links/

# Known vulnerabilities in reachable Go code and the pinned toolchain's standard
# library. Needs network access.
vulncheck:
	tools/vulncheck.sh .

# SPDX SBOM of the router binaries already built in dist/.
sbom:
	tools/generate-sbom.sh dist dist/keenproxy.spdx.json "$(or $(RELEASE_VERSION),dev)"

vet:
	$(GO) vet -tags $(TAGS) ./...
	$(GO) vet -tags keenproxy_lite,$(PROTO_TAGS) ./internal/engine/ ./internal/links/

# Share the actual full-build tags and compiler with both memory fixtures.
memory-build-settings:
	@printf '%s\n' '$(TAGS)'
	@$(GO) env GOVERSION

# Compare full daemons against the fixed accepted checkpoint before building.
memory-regression-unit:
	python3 -B -m unittest discover -s test/memory -p 'test_*.py' -v

memory-regression: memory-regression-unit
	sh test/memory/run.sh
# Continuous AWG stress of the current daemon only. Not a baseline comparison.
# Local builds require this and memory-regression. -o memory-stress and
# -o memory-regression only acknowledge both successful steps in the same job.
# Missing gate targets remain fatal. -o is not a bypass or a cache.
memory-stress:
	sh test/memory/run.sh --stress

build: memory-regression memory-stress
	$(GO) build -tags $(TAGS) -o bin/keenproxy ./cmd/keenproxy

# Public targets keep both memory gates. CI-only names share the recipe,
# but are not prerequisites of the public targets: parallel make
# must not compile before a failing gate finishes. CI-only names do not certify memory.
build-router: memory-regression memory-stress

# Cross-compile Linux router binaries; x86 uses baseline v1 and 32-bit SSE2.
build-router build-router-ci:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 $(GO) build -tags $(TAGS) -trimpath -ldflags "$(LDFLAGS)" -o dist/keenproxy-linux-amd64 ./cmd/keenproxy
	CGO_ENABLED=0 GOOS=linux GOARCH=386 GO386=sse2 $(GO) build -tags $(TAGS) -trimpath -ldflags "$(LDFLAGS)" -o dist/keenproxy-linux-386 ./cmd/keenproxy
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=5,softfloat $(GO) build -tags $(TAGS) -trimpath -ldflags "$(LDFLAGS)" -o dist/keenproxy-linux-armv5 ./cmd/keenproxy
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -tags $(TAGS) -trimpath -ldflags "$(LDFLAGS)" -o dist/keenproxy-linux-arm64 ./cmd/keenproxy
	CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat $(GO) build -tags $(TAGS) -trimpath -ldflags "$(LDFLAGS)" -o dist/keenproxy-linux-mipsle ./cmd/keenproxy
	CGO_ENABLED=0 GOOS=linux GOARCH=mips GOMIPS=softfloat $(GO) build -tags $(TAGS) -trimpath -ldflags "$(LDFLAGS)" -o dist/keenproxy-linux-mipsbe ./cmd/keenproxy

# Use the reduced protocol registry for memory-constrained routers.
# See internal/engine/registry_lite.go for supported protocols.
LITE_TAGS := keenproxy_lite,$(PROTO_TAGS)
build-router-lite: memory-regression memory-stress
build-router-lite build-router-lite-ci:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 $(GO) build -tags $(LITE_TAGS) -trimpath -ldflags "$(LDFLAGS)" -o dist/keenproxy-lite-linux-amd64 ./cmd/keenproxy
	CGO_ENABLED=0 GOOS=linux GOARCH=386 GO386=sse2 $(GO) build -tags $(LITE_TAGS) -trimpath -ldflags "$(LDFLAGS)" -o dist/keenproxy-lite-linux-386 ./cmd/keenproxy
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=5,softfloat $(GO) build -tags $(LITE_TAGS) -trimpath -ldflags "$(LDFLAGS)" -o dist/keenproxy-lite-linux-armv5 ./cmd/keenproxy
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -tags $(LITE_TAGS) -trimpath -ldflags "$(LDFLAGS)" -o dist/keenproxy-lite-linux-arm64 ./cmd/keenproxy
	CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat $(GO) build -tags $(LITE_TAGS) -trimpath -ldflags "$(LDFLAGS)" -o dist/keenproxy-lite-linux-mipsle ./cmd/keenproxy
	CGO_ENABLED=0 GOOS=linux GOARCH=mips GOMIPS=softfloat $(GO) build -tags $(LITE_TAGS) -trimpath -ldflags "$(LDFLAGS)" -o dist/keenproxy-lite-linux-mipsbe ./cmd/keenproxy

# Package dist/ release binaries as OpenWrt ipk and apk v3 (Docker, see tools/openwrt).
openwrt-packages:
	sh tools/openwrt/package.sh $(or $(RELEASE_VERSION),v$(shell cat version.txt))

clean:
	rm -rf bin dist site

# Build the documentation site, as the Pages workflow does.
DOCS_VENV := .venv-docs
DOCS_PORT ?= 8097
$(DOCS_VENV)/bin/mkdocs: requirements-docs.txt
	python3 -m venv $(DOCS_VENV)
	$(DOCS_VENV)/bin/pip install -q -r requirements-docs.txt
	touch $@

docs: $(DOCS_VENV)/bin/mkdocs
	DOCS_SITE_URL=http://localhost:$(DOCS_PORT)/ $(DOCS_VENV)/bin/mkdocs build --strict

# Serve the built site at http://localhost:$(DOCS_PORT)/ (Russian at /ru/).
docs-preview: docs
	python3 -m http.server $(DOCS_PORT) --bind 127.0.0.1 --directory site

# Exercise real interception inside disposable Docker network namespaces.
integration:
	CGO_ENABLED=0 GOOS=linux $(GO) build -tags $(TAGS) -o dist/keenproxy-test ./cmd/keenproxy
	CGO_ENABLED=0 GOOS=linux $(GO) build -tags $(TAGS) -o dist/sbserver-test ./test/netns/sbserver
	CGO_ENABLED=0 GOOS=linux $(GO) build -o dist/mkgeo-test ./test/netns/mkgeo
	CGO_ENABLED=0 GOOS=linux $(GO) build -o dist/provider-test ./test/netns/provider
	CGO_ENABLED=0 GOOS=linux $(GO) test -c -tags $(TAGS),keenproxy_netns -o dist/keenproxy-daemon-test ./internal/daemon
	docker run --rm --privileged -v $(CURDIR)/dist/keenproxy-test:/work/keenproxy:ro \
		-v $(CURDIR)/dist/keenproxy-daemon-test:/work/keenproxy-daemon-test:ro \
		-v $(CURDIR)/dist/sbserver-test:/work/sbserver:ro \
		-v $(CURDIR)/dist/mkgeo-test:/work/mkgeo:ro \
		-v $(CURDIR)/dist/provider-test:/work/provider:ro \
		-v $(CURDIR)/tools:/work/tools:ro \
		-v $(CURDIR)/test/install:/work/test/install:ro \
		-v $(CURDIR)/test/netns:/work/test/netns:ro debian:bookworm-slim sh -c '\
		apt-get -qq update >/dev/null && apt-get -qq install -y --no-install-recommends \
		iptables iproute2 iputils-ping dnsmasq-base curl dnsutils python3 >/dev/null 2>&1 && \
		ip netns add firewall-recovery-test && \
		ip netns exec firewall-recovery-test /work/keenproxy-daemon-test -test.run "^TestFirewallRecoversWhenChainDisappearsBeforeInsert$$" -test.v && \
		ip netns del firewall-recovery-test && \
		for backend in legacy nft; do \
			ip netns add dnat-router && \
			ip netns exec dnat-router sh /work/test/netns/dnat.sh $$backend && \
			for ns in dnat-client dnat-server dnat-wan dnat-router; do ip netns del $$ns || exit; done || exit; \
		done && sh /work/test/netns/run.sh'

.PHONY: integration-openwrt
integration-openwrt:
	sh test/openwrt/run.sh $(GO) build -tags $(TAGS)

.PHONY: integration-luci
integration-luci:
	sh test/luci/run.sh $(GO) build -tags $(TAGS)

.PHONY: integration-entware
integration-entware:
	sh test/entware/run.sh $(GO) build -tags $(TAGS)
