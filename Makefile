BINARY := bin/wordyeah-captcha
PKG := ./...

.PHONY: build test vet fmt lint docker clean

build:
	@mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BINARY) ./cmd/wordyeah-captcha
	@ls -lh $(BINARY)

test:
	go test -race -count=1 -v $(PKG)

vet:
	go vet $(PKG)

fmt:
	@test -z "$$(gofmt -l .)" || (echo "Unformatted files:"; gofmt -l .; exit 1)

lint: fmt vet

docker:
	docker build -t wordyeah-captcha:local .

clean:
	rm -rf bin/ coverage.out
