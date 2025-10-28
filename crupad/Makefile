# Go development Makefile for CruPad backend

.PHONY: help install-tools lint vet staticcheck vuln-check quality-check build clean test

# Colors for output
GREEN := \033[0;32m
YELLOW := \033[0;33m
RED := \033[0;31m
NC := \033[0m # No Color

help: ## Show this help message
	@echo "Available commands:"
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "  $(GREEN)%-20s$(NC) %s\n", $$1, $$2}'

install-tools: ## Install all required development tools
	@echo "$(YELLOW)Installing development tools...$(NC)"
	@go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.5.0
	@go install honnef.co/go/tools/cmd/staticcheck@latest
	@go install golang.org/x/vuln/cmd/govulncheck@latest
	@echo "$(GREEN)✓ Tools installed successfully$(NC)"

deps: ## Download and tidy dependencies
	@echo "$(YELLOW)Downloading dependencies...$(NC)"
	@go mod download
	@go mod tidy
	@echo "$(GREEN)✓ Dependencies updated$(NC)"

vet: ## Run go vet
	@echo "$(YELLOW)Running go vet...$(NC)"
	@go vet ./...
	@echo "$(GREEN)✓ go vet passed$(NC)"

staticcheck: ## Run staticcheck
	@echo "$(YELLOW)Running staticcheck...$(NC)"
	@staticcheck ./...
	@echo "$(GREEN)✓ staticcheck passed$(NC)"

lint: ## Run golangci-lint
	@echo "$(YELLOW)Running golangci-lint...$(NC)"
	@golangci-lint run ./...
	@echo "$(GREEN)✓ golangci-lint passed$(NC)"

vuln-check: ## Run vulnerability check
	@echo "$(YELLOW)Running vulnerability check...$(NC)"
	@govulncheck ./...
	@echo "$(GREEN)✓ vulnerability check passed$(NC)"

quality-check: vet staticcheck lint vuln-check ## Run all code quality checks
	@echo "$(GREEN)🎉 All code quality checks passed!$(NC)"

test: ## Run tests
	@echo "$(YELLOW)Running tests...$(NC)"
	@go test -v ./...
	@echo "$(GREEN)✓ Tests passed$(NC)"

test-coverage: ## Run tests with coverage
	@echo "$(YELLOW)Running tests with coverage...$(NC)"
	@go test -race -coverprofile=coverage.out ./...
	@go tool cover -html=coverage.out -o coverage.html
	@echo "$(GREEN)✓ Coverage report generated: coverage.html$(NC)"

build: ## Build the application
	@echo "$(YELLOW)Building application...$(NC)"
	@go build -o bin/crupad ./cmd/...
	@echo "$(GREEN)✓ Build completed$(NC)"

clean: ## Clean build artifacts
	@echo "$(YELLOW)Cleaning...$(NC)"
	@rm -rf bin/
	@rm -f coverage.out coverage.html
	@echo "$(GREEN)✓ Clean completed$(NC)"

fmt: ## Format code
	@echo "$(YELLOW)Formatting code...$(NC)"
	@go fmt ./...
	@echo "$(GREEN)✓ Code formatted$(NC)"

# Quick development cycle
dev-check: fmt quality-check test ## Format, run quality checks and tests