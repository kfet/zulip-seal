.DEFAULT_GOAL := all

BINDIR  := bin
COVGATE := go tool covgate
GO_LICENSES := go run github.com/google/go-licenses@v1.6.0

.PHONY: all _parallel fmt tidy vet test test-race-cover check-no-leak check-licenses cross clean publish

# Bare `make` runs the full CI pipeline. fmt + tidy change files, so they run
# first; the rest run in parallel.
all: fmt tidy
	@$(MAKE) -j --no-print-directory _parallel

_parallel: vet check-no-leak test-race-cover cross check-licenses

fmt:
	@gofmt -s -w .

tidy:
	@go mod tidy

vet:
	go vet ./... && GOOS=darwin go vet ./...

$(BINDIR):
	@mkdir -p $@

test:
	go test ./...

# Race + shuffle + 100% coverage gate (paths in .covignore excluded).
test-race-cover: | $(BINDIR)
	go test -race -shuffle=on -cover ./... -coverprofile=$(BINDIR)/coverage.tmp.out
	$(COVGATE) -profile=$(BINDIR)/coverage.tmp.out -out=$(BINDIR)/coverage.out -ignore=.covignore -min=100

# The library must compile for every platform its users ship to.
cross:
	for t in darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 linux/arm windows/amd64; do \
		GOOS=$${t%/*} GOARCH=$${t#*/} CGO_ENABLED=0 go build ./... || exit 1; done

check-no-leak:
	./scripts/check-no-leak.sh

check-licenses:
	$(GO_LICENSES) check ./... --disallowed_types=forbidden,restricted 2>/dev/null

clean:
	rm -rf $(BINDIR)

RELEASE_TAG := v$(shell cat VERSION)

# A library release is a tag on main. No assets.
publish:
	@if [ -n "$$(git status --porcelain)" ]; then echo "ABORT: working tree is dirty."; exit 1; fi
	@[ "$$(git rev-parse -q --verify refs/tags/$(RELEASE_TAG)^{commit})" = "$$(git rev-parse HEAD)" ] || { echo "ABORT: $(RELEASE_TAG) does not point at HEAD."; exit 1; }
	@[ "$$(git rev-parse --abbrev-ref HEAD)" = main ] || { echo "ABORT: not on main."; exit 1; }
	git push --atomic origin main $(RELEASE_TAG)
