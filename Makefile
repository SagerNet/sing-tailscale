.PHONY: test fmt lint lint_install

export GOTOOLCHAIN := local
unexport GOROOT

test:
	go test -race ./...

fmt:
	@golangci-lint fmt

lint:
	go mod tidy -diff
	GOOS=linux golangci-lint run ./...
	GOOS=android GOARCH=arm64 golangci-lint run ./...
	GOOS=windows golangci-lint run ./...
	GOOS=darwin golangci-lint run ./...
	GOOS=freebsd golangci-lint run ./...

lint_install:
	go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0
