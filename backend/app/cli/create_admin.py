"""Create the first administrator account without exposing a public registration route.

Usage, from ``backend/`` with the virtual environment active::

    python -m app.cli.create_admin

The password is read with :func:`getpass`, never echoed, never stored in shell history and
never written to logs or audit details. The command refuses to run when any administrator
account already exists.
"""

from __future__ import annotations

import argparse
import getpass
import sys

from pydantic import ValidationError
from sqlalchemy import select

from app.core.permissions import RoleName
from app.core.security import hash_password
from app.db.init_db import seed_default_roles
from app.db.session import session_scope
from app.models.role import Role
from app.models.user import User
from app.schemas.user import UserAdminCreate
from app.services.audit_service import record_audit


def _safe_validation_message(exc: ValidationError) -> str:
    parts: list[str] = []
    for error in exc.errors():
        location = ".".join(str(item) for item in error.get("loc", ()))
        message = str(error.get("msg", "Invalid value"))
        parts.append(f"{location}: {message}" if location else message)
    return "; ".join(parts)


def _read_password() -> str:
    password = getpass.getpass("Initial administrator password: ")
    confirmation = getpass.getpass("Confirm password: ")
    if password != confirmation:
        raise ValueError("Passwords do not match.")
    return password


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Create the first administrator account for AIR/SOC.",
    )
    parser.add_argument("--username", help="Administrator username (prompted if omitted).")
    parser.add_argument("--email", help="Administrator email (prompted if omitted).")
    args = parser.parse_args(argv)

    username = args.username or input("Administrator username: ").strip()
    email = args.email or input("Administrator email: ").strip()

    try:
        password = _read_password()
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    with session_scope() as session:
        seed_default_roles(session)
        session.flush()

        existing_admin = session.scalar(
            select(User.id)
            .join(User.roles)
            .where(Role.name == RoleName.ADMINISTRATOR)
            .limit(1)
        )
        if existing_admin is not None:
            print(
                "An administrator account already exists. "
                "Use the authenticated user-management API to add more administrators.",
                file=sys.stderr,
            )
            return 1

        try:
            data = UserAdminCreate(
                username=username,
                email=email,
                password=password,
                is_active=True,
                roles=[RoleName.ADMINISTRATOR],
            )
        except ValidationError as exc:
            print(f"Invalid input: {_safe_validation_message(exc)}", file=sys.stderr)
            return 1

        administrator = session.scalar(
            select(Role).where(Role.name == RoleName.ADMINISTRATOR)
        )
        if administrator is None:
            print("The administrator role could not be created.", file=sys.stderr)
            return 1

        user = User(
            username=data.username,
            email=str(data.email).strip().lower(),
            hashed_password=hash_password(data.password.get_secret_value()),
            is_active=True,
        )
        user.roles = [administrator]
        session.add(user)
        session.flush()

        record_audit(
            session,
            action="user.initial_admin_created",
            resource_type="user",
            resource_id=user.id,
            details={"username": user.username, "roles": [RoleName.ADMINISTRATOR]},
        )
        created_username = user.username

    print(f"Administrator '{created_username}' created. Sign in and change the password.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
