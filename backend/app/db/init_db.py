"""Reference-data initialization.

This module does not create tables. Apply migrations with Alembic first:

    alembic upgrade head

It seeds role names/descriptions and — only when INITIAL_ADMIN_* environment
variables are configured — ensures the single administrator account those
variables describe (Argon2id hash only; the plaintext env value is never
stored or logged). User-management endpoints are not part of this deployment.
"""

import logging

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.security import password_hasher
from app.db.session import session_scope
from app.models.role import Role
from app.models.user import User

logger = logging.getLogger("air.init_db")

DEFAULT_ROLES: dict[str, str] = {
    "administrator": "Full platform administration, user management and configuration access.",
    "analyst": "Alert triage, incident investigation and incident assignment.",
    "operator": "Authorized manual firewall response operations and action history.",
    "viewer": "Read-only visibility retained from Phase 2; cannot mutate anything.",
}


def seed_default_roles(session: Session) -> list[str]:
    """Create any missing default roles and return the names that were added."""

    created: list[str] = []
    for name, description in DEFAULT_ROLES.items():
        exists = session.scalar(select(Role.id).where(Role.name == name))
        if exists is None:
            session.add(Role(name=name, description=description))
            created.append(name)

    if created:
        session.flush()
    return created


def ensure_single_admin(
    session: Session, settings: Settings, *, enforce_single: bool = False
) -> str | None:
    """Ensure the env-configured single administrator exists with that password.

    The configured password is re-hashed (Argon2id) on every call, so the
    environment is the source of truth. When no such user exists yet but
    exactly one administrator does, that account is repurposed in place
    (preserving its ID and audit history). Deletion of other accounts only
    happens with ``enforce_single=True`` (used by the ops CLI, never at app
    startup, so tests/ephemeral databases are never mutated unexpectedly).
    Returns the admin username, or None when not configured.
    """
    username = (settings.initial_admin_username or "").strip()
    password = settings.initial_admin_password.get_secret_value()
    if not username or not password:
        return None

    seed_default_roles(session)
    session.flush()
    administrator = session.scalar(
        select(Role).where(Role.name == "administrator")
    )
    if administrator is None:
        logger.error("Administrator role missing; cannot ensure initial admin.")
        return None

    email = (settings.initial_admin_email or f"{username}@air.local").strip().lower()
    user = session.scalar(
        select(User).where(func.lower(User.username) == username.lower())
    )
    if user is None:
        admins = session.scalars(
            select(User).join(User.roles).where(Role.name == "administrator")
        ).all()
        if len(admins) == 1:
            user = admins[0]
        else:
            user = User(username=username, email=email, hashed_password="", is_active=True)
            session.add(user)
            session.flush()

    user.username = username
    user.email = email
    # Hash directly with Argon2id: the env-configured initial password is
    # operator-trusted (lab credential), while API-driven password changes
    # still enforce the full strength policy via hash_password().
    user.hashed_password = password_hasher.hash(password)
    user.is_active = True
    user.roles = [administrator]
    session.flush()

    if enforce_single:
        others = session.scalars(select(User).where(User.id != user.id)).all()
        for other in others:
            session.delete(other)
        session.flush()

    session.commit()
    logger.info("Single administrator account ensured (username=%s).", username)
    return username


def main() -> None:
    with session_scope() as session:
        created = seed_default_roles(session)

    if created:
        logger.info("Created default roles: %s", ", ".join(created))
        print(f"Created roles: {', '.join(created)}")
    else:
        print("Default roles already exist; nothing to do.")


if __name__ == "__main__":
    main()
