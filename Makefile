.PHONY: all gen build test lint

all: gen build

gen:
	buf generate

build:
	go build ./...

test:
	go test ./...

lint:
	buf lint
	golangci-lint run ./... 2>/dev/null || go vet ./...
