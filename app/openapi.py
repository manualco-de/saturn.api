import json

from app.main import create_app


def build_schema() -> dict[str, object]:
    return create_app().openapi()


if __name__ == "__main__":
    print(json.dumps(build_schema(), indent=2))
