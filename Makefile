.PHONY: backend-sync backend-dev backend-test backend-lint frontend-install frontend-dev frontend-build compose-config

backend-sync:
	cd backend && uv sync --python 3.12

backend-dev:
	cd backend && uv run uvicorn app.main:app --reload --host 127.0.0.1 --port 8000

backend-test:
	cd backend && uv run pytest -v

backend-lint:
	cd backend && uv run ruff check . && uv run mypy app

frontend-install:
	cd frontend && npm install

frontend-dev:
	cd frontend && npm run dev

frontend-build:
	cd frontend && npm run build

compose-config:
	docker compose --profile full config -q
