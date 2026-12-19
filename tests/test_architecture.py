import ast
from pathlib import Path

CHECKS_DIR = Path(__file__).parent.parent / "app" / "checks"


def _imported_modules(path: Path) -> set[str]:
    modules: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
    return modules


def test_checks_never_import_httpx() -> None:
    offenders = [
        str(path.relative_to(CHECKS_DIR))
        for path in CHECKS_DIR.rglob("*.py")
        if any(m == "httpx" or m.startswith("httpx.") for m in _imported_modules(path))
    ]

    assert offenders == [], f"checks must use the guarded client, not httpx: {offenders}"
