.PHONY: install dev run test lint fmt clean

install:
	pip install -e .

dev:
	pip install -e ".[dev]"

run:
	python -m offsec.main "$(TASK)"

test:
	pytest -q

lint:
	ruff check src tests

fmt:
	ruff format src tests

clean:
	rm -rf .pytest_cache .ruff_cache .mypy_cache **/__pycache__ coverage.xml .coverage
