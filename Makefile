SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

PROFILE ?= core
GO_IMAGE ?= golang:1.26.7-bookworm
NODE_IMAGE ?= node:24.19.0-bookworm-slim
DUCKDB_IMAGE ?= duckdb/duckdb:1.5.5@sha256:d17f30055ff2eeb7f45c7ac2b7e574542b91cfc7f41b73c049b99e40f5dc5b73
BROWSER_IMAGE ?= zenika/alpine-chrome:with-puppeteer
RLS_DB_IMAGE ?= supabase/postgres:17.6.1.136
AUTH_IMAGE ?= supabase/gotrue:v2.189.0
HELM_VERSION ?= 4.2.3
HELM_BIN ?= $(CURDIR)/.cache/toolchains/helm/v$(HELM_VERSION)/helm
LOAD_DURATION ?= 5s
LOAD_CPUS ?= 4
COMPOSE_WRAPPER := deploy/compose/bin/compose.sh

.PHONY: help doctor leak-check lint phase0-check migration-integrity migrate-status migrate-up seed local-credentials-path smoke-local-identities smoke-provider-callback smoke-local-webhook smoke-local-message-flow smoke-local-campaign-flow smoke-local-provider-reconciliation smoke-local-import-security smoke-local-report smoke-local-archive generate generate-db-docs test-deployment toolchain-pull deps apply-vendor-patches test-unit test-parquet-compat test-contract test-rls test-auth-real test-redpanda-topics test-integration test-golden test-e2e test-load test-security-contract test-security build-multiarch test-all prepare-local bootstrap up down logs reset-local rotate-local-secrets backup-local restore-verify drill-dr drill-dr-local quickstart-up quickstart-down

help: ## Show available targets
	@awk 'BEGIN {FS = ":.*##"; printf "Usage: make <target>\n\n"} /^[a-zA-Z0-9_.-]+:.*##/ {printf "  %-24s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

doctor: ## Validate host prerequisites without modifying the host
	@bash scripts/doctor.sh

leak-check: ## Run zero-leak OSS hygiene and git author check
	@bash scripts/oss-leak-check.sh

lint: ## Run repository and structured-file lint
	@bash scripts/lint.sh

phase0-check: ## Run repository baseline checks
	@bash scripts/phase0-check.sh

migration-integrity: ## Print canonical migration version/checksum release evidence
	@python3 scripts/migration_release_integrity.py --format env

migrate-status: ## Report local migration state and fail on checksum/source drift
	@PROFILE="$(PROFILE)" bash scripts/local-db-operation.sh status

migrate-up: ## Apply pending local migrations and least-privilege runtime roles
	@PROFILE="$(PROFILE)" bash scripts/local-db-operation.sh migrate-up

seed: ## Apply deterministic local/CI fixtures idempotently after migrations
	@PROFILE="$(PROFILE)" bash scripts/local-db-operation.sh seed

local-credentials-path: ## Print only the guarded 0600 demo credential file path
	@deploy/compose/bin/demo-credentials-path.sh

smoke-local-identities: ## Verify real ES256 login and JWT/PostgREST tenant scope
	@deploy/compose/bin/smoke-local-identities.sh "$(PROFILE)"

smoke-provider-callback: ## Verify authenticated durable provider callback replay
	@deploy/compose/bin/smoke-provider-callback.sh "$(PROFILE)"

smoke-local-webhook: ## Verify the full-profile signed webhook path and broker replay
	@deploy/compose/bin/smoke-local-webhook.sh full

smoke-local-message-flow: ## Run end-to-end HTTP/Outbox/Pipeline/Provider/DLR/Ledger smoke
	@deploy/compose/bin/smoke-local-message-flow.sh "$(PROFILE)"

smoke-local-campaign-flow: ## Run end-to-end Template/Segment/Snapshot/Campaign/DLR smoke
	@deploy/compose/bin/smoke-local-campaign-flow.sh "$(PROFILE)"

smoke-local-provider-reconciliation: ## Prove ambiguous-submit reconciliation and broker replay locally
	@deploy/compose/bin/smoke-local-provider-reconciliation.sh test

smoke-local-import-security: ## Prove isolated MinIO, ClamAV, PostgreSQL, and import data-plane gates
	@deploy/compose/bin/smoke-local-import-security.sh test

smoke-local-report: ## Reconcile a local report across PostgreSQL, ClickHouse, and MinIO
	@deploy/compose/bin/smoke-local-report.sh full

smoke-local-archive: ## Prove a local audit hash-chain and MinIO Object-Lock artifact
	@deploy/compose/bin/smoke-local-archive.sh full

generate: ## Regenerate deterministic Go/TypeScript API and event indexes
	@python3 scripts/generate-contract-index.py

generate-db-docs: ## Regenerate the migration-backed ERD and data dictionary
	@python3 scripts/generate_database_dictionary.py

test-deployment: ## Run deterministic production/DR/offline manifest tests
	@python3 -m unittest discover -s scripts/tests -p 'test_phase8_*.py'
	@PYTHONDONTWRITEBYTECODE=1 python3 -m unittest deploy.compose.tests.test_local_smoke_scripts
	@python3 scripts/helm_render_acceptance.py --helm "$(HELM_BIN)"

toolchain-pull: ## Pull the pinned Go, Node, Postgres, GoTrue, and Helm toolchains
	docker pull $(GO_IMAGE)
	docker pull $(NODE_IMAGE)
	docker pull $(RLS_DB_IMAGE)
	docker pull $(AUTH_IMAGE)
	@HELM_VERSION="$(HELM_VERSION)" bash scripts/bootstrap-helm.sh

deps: ## Populate the frontend dependency cache; use OFFLINE=1 to forbid network
	@NODE_IMAGE="$(NODE_IMAGE)" bash scripts/bootstrap-dependencies.sh

apply-vendor-patches: ## Restore reviewed local patches after go mod vendor
	@bash scripts/apply-vendor-patches.sh

test-unit: ## Run backend and frontend unit tests in pinned containers
	@bash scripts/test-unit.sh

test-parquet-compat: ## Read generated Parquet with the pinned independent DuckDB CLI
	@GO_IMAGE="$(GO_IMAGE)" DUCKDB_IMAGE="$(DUCKDB_IMAGE)" DUCKDB_VERSION="1.5.5" bash scripts/test-parquet-compat.sh

test-contract: ## Validate OpenAPI, AsyncAPI, event, webhook, and provider contracts
	@bash scripts/test-contracts.sh

test-rls: ## Run PostgreSQL migration and FORCE-RLS attack tests
	@RLS_DB_IMAGE="$(RLS_DB_IMAGE)" bash scripts/test-rls.sh

test-auth-real: ## Run real GoTrue + PostgreSQL 17 + Go Auth runtime acceptance (F1c)
	@RLS_DB_IMAGE="$(RLS_DB_IMAGE)" AUTH_IMAGE="$(AUTH_IMAGE)" GO_IMAGE="$(GO_IMAGE)" RLS_AUTH_E2E=only bash scripts/test-rls.sh

test-redpanda-topics: prepare-local ## Verify isolated Redpanda main/DLQ provisioning and idempotency
	@bash scripts/test-redpanda-topics.sh

test-integration: test-rls test-redpanda-topics ## Run real PostgreSQL and Redpanda integration gates

test-golden: ## Run the locked SMS encoding/segment golden-vector suite
	@GO_IMAGE="$(GO_IMAGE)" bash scripts/test-golden.sh

test-e2e: ## Run the real browser login, BFF rotation, tenant context, and logout smoke
	@NODE_IMAGE="$(NODE_IMAGE)" BROWSER_IMAGE="$(BROWSER_IMAGE)" bash scripts/test-e2e.sh

test-load: ## Run the short parallel message-acceptance load diagnostic
	@GO_IMAGE="$(GO_IMAGE)" LOAD_DURATION="$(LOAD_DURATION)" LOAD_CPUS="$(LOAD_CPUS)" bash scripts/test-load.sh

test-security-contract: ## Test the fail-closed security snapshot, output, and Trivy DB contracts
	@PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v \
		scripts.tests.test_security_scan_contract \
		scripts.tests.test_security_scan_output \
		scripts.tests.test_trivy_db_cache

test-security: test-security-contract ## Scan source for secrets and high/critical dependency vulnerabilities
	@bash scripts/security-scan.sh

build-multiarch: ## Build every core application image for linux/amd64 and linux/arm64
	@bash scripts/build-multiarch.sh

test-all: leak-check lint test-unit test-contract test-rls test-auth-real test-golden test-e2e ## Run core OSS quality gates

quickstart-up: ## Start the lightweight local Quickstart stack (http://localhost:8080)
	@docker compose up -d --build --wait

quickstart-down: ## Stop the lightweight Quickstart stack without deleting volumes
	@docker compose down --remove-orphans

prepare-local: ## Generate guarded local config and secrets without starting containers
	@deploy/compose/bin/bootstrap.sh "$(PROFILE)"

bootstrap: ## Generate local secrets and start/verify the selected Enterprise Compose profile
	@bash scripts/bootstrap.sh "$(PROFILE)"

up: ## Start the selected Enterprise Compose profile
	@$(COMPOSE_WRAPPER) "$(PROFILE)" up -d --build --wait

down: ## Stop Enterprise Compose services without deleting volumes
	@$(COMPOSE_WRAPPER) "$(PROFILE)" down --remove-orphans

logs: ## Follow logs; set SERVICE=name to restrict output
	@$(COMPOSE_WRAPPER) "$(PROFILE)" logs -f $(SERVICE)

reset-local: ## Delete only local Compose volumes; requires CONFIRM=local-only
	@CONFIRM="$(CONFIRM)" PROFILE="$(PROFILE)" bash deploy/compose/bin/reset.sh

rotate-local-secrets: ## Reset local volumes and replace generated secrets; requires CONFIRM=rotate-local-only
	@CONFIRM="$(CONFIRM)" PROFILE="$(PROFILE)" bash deploy/compose/bin/rotate-local-secrets.sh

backup-local: ## Create a checksummed local PostgreSQL system-of-record backup
	@PROFILE="$(PROFILE)" BACKUP_DIR="$(BACKUP_DIR)" bash scripts/backup-local.sh

restore-verify: ## Restore a local backup into an isolated temporary PostgreSQL 17
	@BACKUP="$(BACKUP)" RLS_DB_IMAGE="$(RLS_DB_IMAGE)" bash scripts/restore-verify.sh

drill-dr: ## Validate operator-supplied DR evidence only; set STAGE (default database)
	@deploy/dr/phase8-drill.sh validate "$(or $(STAGE),database)"

drill-dr-local: ## Run the deterministic local-only warm-standby safety model
	@PYTHONDONTWRITEBYTECODE=1 deploy/dr/phase8_local_rehearsal.py
