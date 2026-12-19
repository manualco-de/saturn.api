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
| `make openapi` | Write `openapi.json` |

`openapi.json` is committed; a test fails when it is out of date.
