.PHONY: run test docs lint docker
PY ?= python3

run:
	$(PY) bot.py

test:
	@for f in tests/test_*.py; do echo "== $$f"; $(PY) $$f || exit 1; done

docs:
	$(PY) scripts/gen_docs.py

lint:
	ruff check . --select E9,F63,F7,F82

docker:
	docker compose up -d --build
