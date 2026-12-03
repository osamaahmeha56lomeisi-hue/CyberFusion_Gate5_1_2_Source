from __future__ import annotations

import argparse
import getpass
import re

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.crypto import hash_password
from app.db.session import get_session_factory
from app.models import Role, User
from app.security.rbac import seed_rbac


def _normalized_username(value: str) -> str:
    username = value.strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{2,99}", username):
        raise ValueError("Username must be 3-100 chars: lowercase letters, digits, dot, underscore, hyphen")
    return username


def command_seed_rbac() -> None:
    settings = get_settings()
    database_url = settings.migration_database_url or settings.database_url
    engine = create_engine(database_url, pool_pre_ping=True)
    try:
        with engine.connect() as connection:
            if connection.dialect.name == "postgresql":
                current_user = connection.exec_driver_sql("SELECT current_user").scalar_one()
                if current_user != "cf_migrator":
                    raise SystemExit("RBAC seeding must use MIGRATION_DATABASE_URL as cf_migrator.")
        with Session(engine) as db:
            seed_rbac(db)
    finally:
        engine.dispose()
    print("RBAC roles and permissions seeded using the migration role.")


def command_create_admin() -> None:
    settings = get_settings()
    factory = get_session_factory(settings)
    username = _normalized_username(input("Admin username: "))
    email_value = input("Admin email (optional): ").strip() or None
    password = getpass.getpass("Admin password (minimum 14 characters): ")
    confirmation = getpass.getpass("Confirm password: ")
    if len(password) < 14:
        raise SystemExit("Password must contain at least 14 characters.")
    if password != confirmation:
        raise SystemExit("Passwords do not match.")

    with factory() as db:
        admin_role = db.scalar(select(Role).where(Role.name == "ADMIN"))
        if admin_role is None:
            raise SystemExit("RBAC is not seeded. Run: python -m app.cli seed-rbac")
        if db.scalar(select(User).where(User.username == username)):
            raise SystemExit("Username already exists.")
        if email_value and db.scalar(select(User).where(User.email == email_value)):
            raise SystemExit("Email already exists.")
        db.add(
            User(
                username=username,
                email=email_value,
                password_hash=hash_password(password),
                role_id=admin_role.id,
                status="ACTIVE",
            )
        )
        db.commit()
    print(f"Administrator '{username}' created. No default password was used.")


def command_grant_runtime_permissions() -> None:
    """Grant least-privilege table access to the non-owner cf_app role.

    This command must run using the cf_migrator connection, after Alembic migrations.
    """
    settings = get_settings()
    migration_url = settings.migration_database_url or settings.database_url
    engine = create_engine(migration_url, pool_pre_ping=True)
    statements = [
        "GRANT USAGE ON SCHEMA public TO cf_app",
        "GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO cf_app",
        "GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO cf_app",
        "REVOKE UPDATE, DELETE ON TABLE audit_events, job_events, scope_snapshots, scope_snapshot_targets FROM cf_app",
        "REVOKE INSERT, UPDATE, DELETE ON TABLE roles, permissions, role_permissions FROM cf_app",
        "ALTER DEFAULT PRIVILEGES FOR ROLE cf_migrator IN SCHEMA public GRANT SELECT, INSERT, UPDATE ON TABLES TO cf_app",
        "ALTER DEFAULT PRIVILEGES FOR ROLE cf_migrator IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO cf_app",
    ]
    with engine.begin() as connection:
        if connection.dialect.name != "postgresql":
            raise SystemExit("Runtime permission grants must be applied against PostgreSQL.")
        current_user = connection.exec_driver_sql("SELECT current_user").scalar_one()
        if current_user != "cf_migrator":
            raise SystemExit(
                "Refusing to grant runtime permissions: connect with MIGRATION_DATABASE_URL as cf_migrator."
            )
        for statement in statements:
            connection.exec_driver_sql(statement)
    engine.dispose()
    print("Least-privilege grants applied to cf_app.")


def main() -> None:
    parser = argparse.ArgumentParser(prog="cyberfusion")
    parser.add_argument("command", choices=["seed-rbac", "create-admin", "grant-runtime-permissions"])
    args = parser.parse_args()
    if args.command == "seed-rbac":
        command_seed_rbac()
    elif args.command == "create-admin":
        command_create_admin()
    elif args.command == "grant-runtime-permissions":
        command_grant_runtime_permissions()


if __name__ == "__main__":
    main()
