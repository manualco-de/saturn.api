import argparse
import asyncio
import sys

from sqlalchemy import update

from app.auth.models import User
from app.core.database import session_factory


async def make_admin(email: str) -> int:
    async with session_factory() as session:
        result = await session.execute(
            update(User).where(User.email == email).values(is_admin=True)
        )
        await session.commit()
    if result.rowcount == 0:  # type: ignore[attr-defined]
        print(f"No user with email {email}", file=sys.stderr)
        return 1
    print(f"{email} is now an admin")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.auth.cli")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("make-admin").add_argument("email")
    arguments = parser.parse_args(argv)
    return asyncio.run(make_admin(arguments.email))


if __name__ == "__main__":
    sys.exit(main())
