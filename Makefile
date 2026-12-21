GO ?= go
GOFMT ?= gofmt
GOLANGCI_LINT ?= golangci-lint
GOVULNCHECK ?= govulncheck
DOCKER ?= docker
BINARY ?= bin/gateway
IMAGE ?= mcp-gateway:local

.PHONY: fmt vet lint vuln test test-race test-integration build docker-build validate-contracts

fmt:
	$(GOFMT) -s -w .

vet:
	$(GO) vet ./...

lint:
	$(GOLANGCI_LINT) run ./...

vuln:
	$(GOVULNCHECK) ./...

test:
	$(GO) test -cover ./...

test-race:
	$(GO) test -race -cover ./...

test-integration:
	$(GO) test -race -v ./internal/store/postgres/...

build:
	@mkdir -p $(dir $(BINARY))
	$(GO) build -trimpath -ldflags="-s -w" -o $(BINARY) ./cmd/gateway

docker-build:
	$(DOCKER) build -t $(IMAGE) .

validate-contracts:
	$(GO) test -v -cover ./internal/contract/...
