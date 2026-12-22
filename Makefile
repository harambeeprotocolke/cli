.PHONY: build test vet fmt tidy release clean

VERSION?=$(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")

build:
	CGO_ENABLED=0 go build -trimpath -o hb-cli .

vet:
	go vet ./...

test:
	go test ./... -count=1 -timeout 10m

fmt:
	gofmt -l -w .

tidy:
	go mod tidy

release:
	scripts/release.sh $(VERSION) dist

clean:
	rm -rf hb-cli dist build
