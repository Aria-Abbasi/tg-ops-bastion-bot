# Bastion Ops developer commands. Override BOOTSTRAP_PYTHON for the venv
# interpreter and PYTHON for tooling before the venv exists.
BOOTSTRAP_PYTHON ?= python3
PYTHON ?= python3
VENV ?= .venv
VENV_PYTHON := $(VENV)/bin/python
# Prefer the project virtualenv after "make install"; fall back to PYTHON.
RUN_PYTHON = $(shell test -x $(VENV_PYTHON) && echo $(VENV_PYTHON) || echo $(PYTHON))
COMPOSE ?= docker compose

.PHONY: install test lint format run run-check run-check-polling docker-build docker-up docker-down clean

install:
	$(BOOTSTRAP_PYTHON) -m venv $(VENV)
	$(VENV_PYTHON) -m pip install --upgrade pip
	$(VENV_PYTHON) -m pip install -e ".[dev]"

test:
	$(RUN_PYTHON) -m pytest -q

lint:
	$(RUN_PYTHON) -m ruff check .

format:
	$(RUN_PYTHON) -m ruff format .

run:
	$(RUN_PYTHON) main.py

run-check:
	$(RUN_PYTHON) main.py --check

run-check-polling:
	$(RUN_PYTHON) main.py --check --no-webhook

docker-build:
	$(COMPOSE) build

docker-up:
	$(COMPOSE) up -d

docker-down:
	$(COMPOSE) down

clean:
	rm -rf $(VENV) .pytest_cache .ruff_cache htmlcov .coverage
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
