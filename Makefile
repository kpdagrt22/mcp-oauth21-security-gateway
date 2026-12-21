GO ?= go
GOFMT ?= gofmt
GOLANGCI_LINT ?= golangci-lint
GOVULNCHECK ?= govulncheck
DOCKER ?= docker
BINARY ?= bin/gateway
IMAGE ?= mcp-gateway:local
TERRAFORM ?= terraform
TFLINT ?= tflint
CHECKOV ?= checkov
TF_DIR ?= deploy/terraform

.PHONY: fmt vet lint vuln test test-race test-integration build docker-build validate-contracts tf-fmt tf-validate tf-lint tf-checkov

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

tf-fmt:
	$(TERRAFORM) fmt -check -recursive $(TF_DIR)

tf-validate:
	$(TERRAFORM) -chdir=$(TF_DIR) init -backend=false -input=false -no-color
	$(TERRAFORM) -chdir=$(TF_DIR) validate -no-color

tf-lint:
	cd $(TF_DIR) && $(TFLINT) --init
	cd $(TF_DIR) && $(TFLINT) --recursive --format compact

tf-checkov:
	$(CHECKOV) -d $(TF_DIR) --framework terraform --compact
