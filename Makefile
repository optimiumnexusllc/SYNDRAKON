.PHONY: help install deploy service update uninstall appliance apply-branding \
        check run serve mcp up down submodules bootstrap brand lint test

help:
	@echo "SYNDRAKON — make targets"
	@echo "  make install      run ./install.sh (core + config)"
	@echo "  make deploy       ./install.sh --all (docker + service + appliance)"
	@echo "  make service      sudo ./install.sh --service (systemd)"
	@echo "  make update       pull + rebuild + restart (scripts/update.sh)"
	@echo "  make uninstall    remove service + stack"
	@echo "  make appliance    generate system branding artifacts (dry-run safe)"
	@echo "  make apply-branding  sudo apply shell/splash/GRUB branding"
	@echo "  make submodules   init/update vendored engines"
	@echo "  make check        adapter + local-model health"
	@echo "  make run OBJ=..   run an authorized engagement"
	@echo "  make serve        launch the console API on :8900"
	@echo "  make up / down    docker compose up -d / down"
	@echo "  make bootstrap    create+push the private repos in the org"
	@echo "  make test / lint  pytest / ruff"

deploy:
	./install.sh --all

service:
	sudo ./install.sh --service

update:
	./scripts/update.sh

uninstall:
	./deploy/uninstall.sh

appliance:
	syndrakon appliance --out build/appliance

apply-branding:
	sudo ./deploy/appliance/apply-branding.sh --apply

test:
	pytest -q core/tests

install:
	./install.sh

submodules:
	git submodule update --init --recursive

check:
	syndrakon check

doctor:
	syndrakon doctor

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
