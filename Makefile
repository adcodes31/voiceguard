.PHONY: install run test benchmark lint docker-build docker-up clean

PYTHON ?= python
VENV_PY ?= .venv/bin/python
ifeq ($(OS),Windows_NT)
	VENV_PY := .venv/Scripts/python.exe
endif

PY := $(shell if [ -x "$(VENV_PY)" ]; then echo "$(VENV_PY)"; else echo "$(PYTHON)"; fi)

install:
	$(PYTHON) -m venv .venv
	$(VENV_PY) -m pip install --upgrade pip
	$(VENV_PY) -m pip install -r requirements.lock
	cd frontend && npm ci && npm run build

run:
	$(PY) -m scripts.run_platform

test:
	$(PY) -m pytest tests/ -v --tb=short

benchmark:
	$(PY) -m scripts.run_benchmark

lint:
	$(PY) -m ruff check src/ tests/ scripts/

docker-build:
	docker build -t voiceguard:latest .

docker-up:
	docker compose up --build

clean:
	rm -rf .pytest_cache .ruff_cache voiceguard.db* datasets/benchmark_report*
