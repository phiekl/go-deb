# SPDX-FileCopyrightText: 2026 Philip Eklöf
#
# SPDX-License-Identifier: MIT

.PHONY: test race vet tools fuzz

test:
	go test -count=1 ./...

race:
	go test -count=1 -race ./...

# The tests must build on systems other than Unix too.
vet:
	@files=$$(gofmt -l .) || exit 1; if [ -n "$$files" ]; then echo "not formatted with gofmt:"; echo "$$files"; exit 1; fi
	go vet ./...
	GOOS=windows go vet ./...
	@command -v staticcheck >/dev/null || { echo "staticcheck isn't in PATH, and make tools installs it"; exit 1; }
	staticcheck ./...

# This installs what vet needs besides Go.
tools:
	go install honnef.co/go/tools/cmd/staticcheck@v0.8.2

FUZZTIME ?= 10s
# A worker reports nothing while it minimizes an input that expands coverage.
# With few workers, the default of 60s leaves fuzzing stalled most of the time.
FUZZMINIMIZETIME ?= 5s
FUZZ_TESTS := FuzzOpen FuzzTar FuzzStanza
# Every fuzz test runs, and the target fails at the end if any of them failed.
fuzz:
	failed=; for t in $(FUZZ_TESTS); do \
		go test . -run '^$$' -fuzz "^$$t\$$" -fuzztime=$(FUZZTIME) -fuzzminimizetime=$(FUZZMINIMIZETIME) -parallel=2 || failed="$$failed $$t"; \
	done; \
	if [ -n "$$failed" ]; then echo "failed:$$failed"; exit 1; fi
