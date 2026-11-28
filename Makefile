.PHONY: help install check run serve up down submodules bootstrap brand lint

help:
	@echo "SYNDRAKON — make targets"
	@echo "  make install      install syndrakon-core (editable)"
	@echo "  make submodules   init/update vendored engines"
	@echo "  make check        adapter + local-model health"
	@echo "  make run OBJ=..   run an authorized engagement"
	@echo "  make serve        launch the console API on :8900"
	@echo "  make up / down    docker compose up -d / down"
	@echo "  make bootstrap    create+push the 6 private repos in the org"

install:
	pip install -e ./core

submodules:
	git submodule update --init --recursive

check:
	syndrakon check

run:
	syndrakon run --objective "$(OBJ)"

serve:
	uvicorn syndrakon.api:app --host 127.0.0.1 --port 8900

up:
	docker compose up -d

down:
	docker compose down

bootstrap:
	./scripts/bootstrap_optimiumnexus.sh

lint:
	ruff check core/syndrakon
