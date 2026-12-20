CARGO ?= cargo
JOBS ?= 2
THREADS ?= 2
BIN := target/release/kkeeper
UNIT := $(if $(XDG_CONFIG_HOME),$(XDG_CONFIG_HOME),$(HOME)/.config)/systemd/user/kkeeper.service

.DEFAULT_GOAL := help
.PHONY: help build clean fmt lint test e2e install-bin install

help: ## List the targets
	@grep -E '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-12s %s\n", $$1, $$2}'

build: ## Release binary at target/release/kkeeper
	$(CARGO) build --locked -j $(JOBS) --release

clean: ## Remove target/
	$(CARGO) clean

fmt: ## Format Rust sources
	$(CARGO) fmt

lint: ## rustfmt check, then clippy with warnings denied
	$(CARGO) fmt --check
	$(CARGO) clippy --locked -j $(JOBS) --all-targets -- -D warnings

test: ## Unit and integration tests
	timeout 5m $(CARGO) test --locked -j $(JOBS) -- --test-threads=$(THREADS)

e2e: ## Headless BDD acceptance suite
	timeout 5m $(CARGO) test --locked -j $(JOBS) --test e2e_bdd -- --test-threads=$(THREADS)

install-bin: build ## Install kkeeper binary to ~/.local/bin
	install -Dm0755 $(BIN) "$(HOME)/.local/bin/kkeeper"

install: install-bin ## Binary to ~/.local/bin, user unit, daemon restarted
	install -Dm0644 contrib/systemd/kkeeper.service "$(UNIT)"
	systemctl --user daemon-reload
	systemctl --user import-environment PATH
	systemctl --user enable kkeeper
	systemctl --user restart kkeeper
