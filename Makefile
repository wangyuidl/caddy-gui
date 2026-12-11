.PHONY: all web build linux test vet dev clean

all: build

# Build the React frontend into web/dist (embedded by go:embed, so this
# must run before every `go build`).
web:
	cd web && npm ci && npm run build

build: web
	go build -trimpath -o caddy-gui .

# Cross-compile a static Linux binary (default arch: amd64).
linux: web
	GOOS=linux GOARCH=$${ARCH:-amd64} CGO_ENABLED=0 go build -trimpath -o caddy-gui-linux-$${ARCH:-amd64} .

test:
	go test ./...

vet:
	go vet ./...

# Local development server (no systemd/apt side effects; skip validation
# because a real caddy binary may not be present).
dev:
	go run . -addr 127.0.0.1:8090 -db data/caddy-gui.db -caddyfile ./Caddyfile -skip-validate

clean:
	rm -f caddy-gui caddy-gui-linux-*
