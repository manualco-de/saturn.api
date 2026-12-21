# saturn.api

Part of Project Saturn. See the workspace `brain/` folder for the design.

## Setup

```
pyenv virtualenv saturn.api   # or any virtualenv
pyenv activate saturn.api
cp .env.example .env
make install
```

## Make targets

| Target | What it does |
|---|---|
| `make install` | Install the app and dev dependencies |
| `make format` | Fix lint issues and format the code |
| `make lint` | `ruff check` and `ruff format --check` |
| `make types` | `mypy` in strict mode |
| `make test` | `pytest` |
| `make check` | lint, types and test |
| `make run` | Run the API with reload |
| `make openapi` | Write `openapi.json` (runs with `ENVIRONMENT=test`, so no secrets are needed) |
| `make db-up` | Start PostgreSQL 17 (`compose.dev.yml`) |
| `make migrate` | Apply migrations (`alembic upgrade head`) |
| `make revision m="message"` | Autogenerate a migration |

`openapi.json` is committed; a test fails when it is out of date. `make openapi` writes to `openapi.json.tmp` and moves it over `openapi.json` only if the generator succeeds, so a failure leaves the file unchanged.

## Database

```
make db-up
make migrate
```

`compose.dev.yml` starts PostgreSQL 17 with the `saturn` database. Tests use a separate `saturn_test` database
(`TEST_DATABASE_URL`, default `postgresql+asyncpg://saturn:saturn@localhost:5432/saturn_test`); create it once:

```
docker compose -f compose.dev.yml exec db createdb -U saturn saturn_test
```

Migrations run once per test session, and each test runs inside a transaction that is rolled back.
Each feature adds its models import to `app/models.py` so Alembic autogenerate sees them.

## Docker image

One image runs the API, the worker and migrations. Build it from the repo root:

```
docker build -t saturn-api .
```

| Process | Command |
|---|---|
| API (default) | `docker run saturn-api` |
| Worker | `docker run saturn-api python worker.py` |
| Migrations | `docker run saturn-api alembic upgrade head` |

Pass configuration with environment variables (`--env-file .env`); the image contains no `.env` file.
