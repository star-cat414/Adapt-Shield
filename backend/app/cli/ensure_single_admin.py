"""Ensure the single env-configured administrator (ops CLI).

Usage, from ``backend/`` with the virtual environment active::

    python -m app.cli.ensure_single_admin             # upsert configured admin
    python -m app.cli.ensure_single_admin --enforce-single   # also delete other users

Credentials come only from INITIAL_ADMIN_* environment variables (backend
``.env``). The password is Argon2id-hashed and never printed or logged.
"""

from __future__ import annotations

import argparse
import sys

from app.core.config import get_settings
from app.db.init_db import ensure_single_admin
from app.db.session import session_scope


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Ensure the single env-configured AIR administrator exists."
    )
    parser.add_argument(
        "--enforce-single",
        action="store_true",
        help="Also delete every other user account (single-administrator deployment).",
    )
    args = parser.parse_args(argv)

    settings = get_settings()
    if not settings.initial_admin_username or not settings.initial_admin_password.get_secret_value():
        print(
            "INITIAL_ADMIN_USERNAME and INITIAL_ADMIN_PASSWORD must be set in backend/.env.",
            file=sys.stderr,
        )
        return 1

    with session_scope() as session:
        username = ensure_single_admin(
            session, settings, enforce_single=args.enforce_single
        )
    if username is None:
        print("Failed to ensure the administrator account.", file=sys.stderr)
        return 1
    print(f"Administrator account ensured: {username}")
    if args.enforce_single:
        print("Single-administrator mode enforced: all other users removed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
