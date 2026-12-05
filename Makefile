.PHONY: all build test vet fmt clean

all: fmt vet test build

build:
	go build ./...
	go build -o bin/mirage ./cmd/mirage

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

clean:
	rm -rf bin