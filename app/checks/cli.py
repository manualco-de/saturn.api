import argparse
import asyncio
import sys
from pathlib import Path

from app.checks.service import ChecklistError, export_checklist, import_checklist, parse_checklist
from app.core.database import session_factory


def _checklist_files(path: Path) -> list[Path]:
    return sorted(path.glob("*.yaml")) if path.is_dir() else [path]


async def _import(path: Path) -> int:
    try:
        documents = [
            document
            for file in _checklist_files(path)
            for document in parse_checklist(file.read_text())
        ]
        async with session_factory() as session:
            result = await import_checklist(session, documents)
    except ChecklistError as error:
        for where, message in error.errors.items():
            print(f"{where}: {message}", file=sys.stderr)
        return 1
    for label, keys in (
        ("created", result.created),
        ("updated", result.updated),
        ("unchanged", result.unchanged),
    ):
        print(f"{label}: {', '.join(keys) or '-'}")
    return 0


async def _export(directory: Path) -> int:
    async with session_factory() as session:
        texts = await export_checklist(session)
    directory.mkdir(parents=True, exist_ok=True)
    for category, text in texts.items():
        (directory / f"{category}.yaml").write_text(text)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.checks.cli")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("import").add_argument("path", type=Path)
    commands.add_parser("export").add_argument("path", type=Path)
    arguments = parser.parse_args(argv)
    run = _import if arguments.command == "import" else _export
    return asyncio.run(run(arguments.path))


if __name__ == "__main__":
    sys.exit(main())
