.PHONY: run test test-fast test-integration test-coverage lint build \
        docker-up docker-down tidy migrate migrate-down swag gen

APP_NAME := troth
GO := go
BUILD_DIR := ./build

run:
	$(GO) run ./cmd/api

# Fast unit tests — no DB required, all in-memory mocks
test-fast:
	$(GO) test -race -count=1 -short -coverprofile=coverage.out \
		`$(GO) list ./... | grep -v /db/` 2>&1

# Full unit test suite with coverage report
test:
	$(GO) test -race -count=1 -coverprofile=coverage.out ./...
	$(GO) tool cover -func=coverage.out | tee coverage.txt

# Integration tests (testcontainers-backed, requires Docker)
test-integration:
	$(GO) test -race -count=1 -tags=integration -coverprofile=coverage.int.out \
		./internal/... -run TestIntegration
	$(GO) tool cover -func=coverage.int.out | tee coverage-int.txt

# Coverage HTML report
test-coverage: test
	$(GO) tool cover -html=coverage.out -o coverage.html

lint:
	golangci-lint run ./...

build:
	CGO_ENABLED=0 $(GO) build -o $(BUILD_DIR)/$(APP_NAME) ./cmd/api

docker-up:
	docker compose up -d --build

docker-down:
	docker compose down

tidy:
	$(GO) mod tidy
	$(GO) mod verify

migrate:
	@test -n "$(DATABASE_DSN)" || (echo "DATABASE_DSN is required"; exit 1)
	migrate -path db/migrations -database "$(DATABASE_DSN)" up

migrate-down:
	@test -n "$(DATABASE_DSN)" || (echo "DATABASE_DSN is required"; exit 1)
	migrate -path db/migrations -database "$(DATABASE_DSN)" down -all

swag:
	swag init -g cmd/api/main.go -o docs

sqlc-gen:
	sqlc generate

mockery-gen:
	mockery --config .mockery.yaml --all --log-level warn

gen: sqlc-gen mockery-gen