VERSION ?= 0.1.0
LDFLAGS = -ldflags="-s -w -X main.version=$(VERSION)"

.PHONY: all build agent tunnel crypt clean test dist release

all: build

build: agent tunnel crypt

agent:
	go build $(LDFLAGS) -o muster-agent ./cmd/muster-agent

tunnel:
	go build $(LDFLAGS) -o muster-tunnel ./cmd/muster-tunnel

crypt:
	go build $(LDFLAGS) -o muster-crypt ./cmd/muster-crypt

clean:
	rm -f muster-agent muster-tunnel muster-crypt
	rm -rf dist

test:
	go test ./...

PLATFORMS = linux/amd64 linux/arm64 darwin/amd64 darwin/arm64

# Cross-compilation targets
dist: export CGO_ENABLED=0
dist: export GOAMD64=v1
dist:
	@mkdir -p dist
	GOOS=linux GOARCH=amd64 go build $(LDFLAGS) -o dist/muster-agent-linux-amd64 ./cmd/muster-agent
	GOOS=linux GOARCH=arm64 go build $(LDFLAGS) -o dist/muster-agent-linux-arm64 ./cmd/muster-agent
	GOOS=darwin GOARCH=amd64 go build $(LDFLAGS) -o dist/muster-agent-darwin-amd64 ./cmd/muster-agent
	GOOS=darwin GOARCH=arm64 go build $(LDFLAGS) -o dist/muster-agent-darwin-arm64 ./cmd/muster-agent
	GOOS=linux GOARCH=amd64 go build $(LDFLAGS) -o dist/muster-tunnel-linux-amd64 ./cmd/muster-tunnel
	GOOS=linux GOARCH=arm64 go build $(LDFLAGS) -o dist/muster-tunnel-linux-arm64 ./cmd/muster-tunnel
	GOOS=darwin GOARCH=amd64 go build $(LDFLAGS) -o dist/muster-tunnel-darwin-amd64 ./cmd/muster-tunnel
	GOOS=darwin GOARCH=arm64 go build $(LDFLAGS) -o dist/muster-tunnel-darwin-arm64 ./cmd/muster-tunnel
	GOOS=linux GOARCH=amd64 go build $(LDFLAGS) -o dist/muster-crypt-linux-amd64 ./cmd/muster-crypt
	GOOS=linux GOARCH=arm64 go build $(LDFLAGS) -o dist/muster-crypt-linux-arm64 ./cmd/muster-crypt
	GOOS=darwin GOARCH=amd64 go build $(LDFLAGS) -o dist/muster-crypt-darwin-amd64 ./cmd/muster-crypt
	GOOS=darwin GOARCH=arm64 go build $(LDFLAGS) -o dist/muster-crypt-darwin-arm64 ./cmd/muster-crypt

# Build dist + generate checksums for GitHub release upload
release: clean dist
	cd dist && shasum -a 256 * > checksums.txt
	@echo ""
	@echo "Release artifacts (v$(VERSION)):"
	@ls -lh dist/
	@echo ""
	@echo "Upload with: gh release create v$(VERSION) dist/* --title v$(VERSION)"
