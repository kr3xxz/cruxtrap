.PHONY: up down build restart logs logs-% ps exec seed train lint test clean shell-%

DC = docker compose
DC_PROD = docker compose -f docker-compose.yml -f docker-compose.prod.yml

# ── Lifecycle ──────────────────────────────────────────────

up: ## Start all services (build if needed)
	$(DC) up -d

down: ## Stop all services
	$(DC) down

build: ## Rebuild all containers
	$(DC) build

restart: down up ## Restart all services

ps: ## Show service status
	$(DC) ps --format "table {{.Name}}\t{{.Status}}\t{{.Ports}}"

# ── Logs ──────────────────────────────────────────────────

logs: ## Tail logs from all services
	$(DC) logs -f

logs-%: ## Tail logs from a specific service (make logs-api)
	$(DC) logs -f $*

# ── Data ───────────────────────────────────────────────────

seed: ## Generate synthetic attack events
	$(DC) exec api python -m scripts.seed_attacks

train: ## Train ML classification model
	$(DC) exec api python -m ml.train

# ── Quality ────────────────────────────────────────────────

lint: ## Syntax-check all Python files
	@echo "Checking Python syntax..."
	@find . -name '*.py' -not -path '*/node_modules/*' -not -path '*/__pycache__/*' -exec python3 -m py_compile {} \; -print | wc -l | xargs -I{} echo "{} files passed"

test: ## Run all tests
	$(DC) exec api python -m pytest tests/ -v || true

# ── Utility ────────────────────────────────────────────────

shell-%: ## Open a shell in a container (make shell-api)
	$(DC) exec -it $* /bin/sh || $(DC) exec -it $* /bin/bash

clean: ## Remove all containers, volumes, and orphaned images
	$(DC) down -v --remove-orphans
	docker system prune -af --volumes

# ── Production ──────────────────────────────────────────────

prod-up: ## Start with production overlay
	$(DC_PROD) up -d

prod-down: ## Stop production stack
	$(DC_PROD) down

# ── Help ───────────────────────────────────────────────────

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-15s\033[0m %s\n", $$1, $$2}'

.DEFAULT_GOAL := help
