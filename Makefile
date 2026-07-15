.PHONY: up down build restart logs logs-% ps exec seed train lint typecheck test test-unit test-api test-frontend clean shell-% help migrate

SHELL := /bin/bash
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

seed: ## Generate 5000 synthetic attack events with realistic metrics
	$(DC) exec -T api python -m scripts.seed_attacks

train: ## Train XGBoost + Isolation Forest ML models
	$(DC) exec -T api python -m ml.train

migrate: ## Run database migrations
	$(DC) exec -T api python -m scripts.run_migrations

# ── Quality ────────────────────────────────────────────────

lint: ## Lint Python with ruff
	@echo "Running ruff linter..."
	@ruff check . --ignore E741,W191 --exclude node_modules,dashboard,ml/models

typecheck: ## Type-check Python with mypy
	@echo "Running mypy type checker..."
	@mypy api/ pipeline/ ml/ intelligence/ --ignore-missing-imports --check-untyped-defs || true

format: ## Format Python with ruff
	@echo "Formatting Python code..."
	@ruff format . --exclude node_modules,dashboard,ml/models

check: lint typecheck test ## Run all quality checks (lint + typecheck + test) on host

# ── Testing ───────────────────────────────────────────────

test: ## Run ALL tests (requires Docker services up)
	$(DC) exec -T api python -m pytest tests/ -q --timeout=30 --tb=short

test-unit: ## Run unit tests only (no external deps)
	$(DC) exec -T api python -m pytest tests/test_pipeline.py tests/test_session_system.py tests/test_correlator.py tests/test_ml.py -q --timeout=30 --tb=short

test-api: ## Run API tests (no federation/threat-platform/enterprise)
	$(DC) exec -T api python -m pytest tests/test_api.py -q --timeout=30 --tb=short -k "not federation and not TestThreatPlatform and not TestIOCs and not TestEnterprise"

test-frontend: ## Run frontend tests
	@cd dashboard && npx vitest run --reporter=verbose

# ── Development ────────────────────────────────────────────

dev: up logs ## Start services and follow logs

shell-%: ## Open a shell in a container (make shell-api)
	$(DC) exec -it $* /bin/sh || $(DC) exec -it $* /bin/bash

clean: ## Remove all containers, volumes, and orphaned images
	$(DC) down -v --remove-orphans
	docker system prune -af --volumes

reset: down ## Destroy and recreate everything (WARNING: removes all data)
	$(DC) down -v
	$(DC) up -d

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