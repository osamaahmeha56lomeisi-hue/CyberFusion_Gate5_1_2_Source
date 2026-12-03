from __future__ import annotations

import json
from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

from app.core.config import get_settings

REQUIRED_TABLES = {
    "roles",
    "permissions",
    "role_permissions",
    "users",
    "user_sessions",
    "auth_login_attempts",
    "audit_events",
    "scopes",
    "scope_targets",
    "scope_snapshots",
    "scope_snapshot_targets",
    "assessments",
    "assessment_configs",
    "jobs",
    "job_events",
    "outbox_events",
}
REQUIRED_TRIGGERS = {
    "protect_audit_events_mutation",
    "protect_job_events_mutation",
    "protect_scope_snapshots_mutation",
    "protect_scope_snapshot_targets_mutation",
}
IMMUTABLE_TABLES = {
    "audit_events",
    "job_events",
    "scope_snapshots",
    "scope_snapshot_targets",
}


def _check(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def main() -> None:
    settings = get_settings()
    migration_url = settings.migration_database_url
    _check(bool(migration_url), "MIGRATION_DATABASE_URL is required for PostgreSQL verification")

    migration_engine = create_engine(migration_url, pool_pre_ping=True)
    runtime_engine = create_engine(settings.database_url, pool_pre_ping=True)
    results: dict[str, object] = {}

    try:
        with migration_engine.connect() as connection:
            version_num = int(connection.scalar(text("SHOW server_version_num")))
            _check(version_num >= 170000, f"Expected PostgreSQL 17+, found server_version_num={version_num}")
            results["postgresql_version"] = connection.scalar(text("SHOW server_version"))

            current_user = connection.scalar(text("SELECT current_user"))
            role = connection.execute(
                text("SELECT rolsuper, rolcreatedb, rolcreaterole FROM pg_roles WHERE rolname = current_user")
            ).mappings().one()
            _check(not role["rolsuper"], "Migration role must not be PostgreSQL superuser")
            _check(not role["rolcreatedb"], "Migration role must not have CREATEDB")
            _check(not role["rolcreaterole"], "Migration role must not have CREATEROLE")
            _check(current_user == "cf_migrator", f"Expected cf_migrator, got {current_user}")
            _check(
                connection.scalar(text("SELECT has_schema_privilege(current_user, 'public', 'CREATE')")),
                "cf_migrator must own/create objects in public schema for migrations",
            )
            results["migration_role"] = current_user

            tables = set(
                connection.scalars(
                    text(
                        "SELECT table_name FROM information_schema.tables "
                        "WHERE table_schema = 'public' AND table_type = 'BASE TABLE'"
                    )
                ).all()
            )
            missing_tables = sorted(REQUIRED_TABLES - tables)
            _check(not missing_tables, f"Missing database tables: {missing_tables}")
            results["required_tables"] = len(REQUIRED_TABLES)
            seeded_roles = set(
                connection.scalars(text("SELECT name FROM roles WHERE name IN ('ADMIN','ANALYST','AUDITOR')"))
                .all()
            )
            _check(seeded_roles == {"ADMIN", "ANALYST", "AUDITOR"}, "RBAC seed is incomplete")
            results["rbac_roles"] = sorted(seeded_roles)

            triggers = set(
                connection.scalars(
                    text(
                        "SELECT tg.tgname FROM pg_trigger tg "
                        "JOIN pg_class c ON c.oid = tg.tgrelid "
                        "JOIN pg_namespace n ON n.oid = c.relnamespace "
                        "WHERE n.nspname = 'public' AND NOT tg.tgisinternal AND tg.tgenabled <> 'D'"
                    )
                ).all()
            )
            missing_triggers = sorted(REQUIRED_TRIGGERS - triggers)
            _check(not missing_triggers, f"Missing enabled immutable-record triggers: {missing_triggers}")
            results["immutable_triggers"] = sorted(REQUIRED_TRIGGERS)

            # Verify PostgreSQL accepts the queue-claim locking syntax without taking
            # a long-lived lock or changing any application data.
            connection.execute(text("SELECT id FROM jobs WHERE false FOR UPDATE SKIP LOCKED")).all()
            results["skip_locked_syntax"] = "PASS"

            # Prove the audit trigger rejects mutation. End the inspection transaction,
            # then use an outer transaction plus a savepoint so the probe leaves no row.
            connection.rollback()
            probe_id = uuid4()
            action = "GATE_5_1_POSTGRES_TRIGGER_PROBE"
            outer_transaction = connection.begin()
            connection.execute(
                text(
                    "INSERT INTO audit_events "
                    "(id, actor_type, actor_user_id, action, resource_type, resource_id, result, "
                    "ip_address, request_id, correlation_id, metadata, created_at) "
                    "VALUES (:id, 'SYSTEM', NULL, :action, NULL, NULL, 'SUCCESS', NULL, "
                    "'gate-5-1-probe', NULL, CAST(:metadata AS JSON), :created_at)"
                ),
                {
                    "id": probe_id,
                    "action": action,
                    "metadata": json.dumps({"probe": True}),
                    "created_at": datetime.now(timezone.utc),
                },
            )
            savepoint = connection.begin_nested()
            try:
                connection.execute(
                    text("UPDATE audit_events SET action = 'MUTATED' WHERE id = :id"),
                    {"id": probe_id},
                )
            except DBAPIError:
                savepoint.rollback()
                stored_action = connection.scalar(
                    text("SELECT action FROM audit_events WHERE id = :id"), {"id": probe_id}
                )
                _check(stored_action == action, "Audit row changed despite immutability trigger")
                results["audit_trigger_blocks_update"] = "PASS"
            else:
                savepoint.commit()
                outer_transaction.rollback()
                raise RuntimeError("Audit immutability trigger did not reject UPDATE")
            outer_transaction.rollback()

        with runtime_engine.connect() as connection:
            runtime_user = connection.scalar(text("SELECT current_user"))
            role = connection.execute(
                text("SELECT rolsuper, rolcreatedb, rolcreaterole FROM pg_roles WHERE rolname = current_user")
            ).mappings().one()
            _check(not role["rolsuper"], "Runtime API role must not be PostgreSQL superuser")
            _check(not role["rolcreatedb"], "Runtime API role must not have CREATEDB")
            _check(not role["rolcreaterole"], "Runtime API role must not have CREATEROLE")
            _check(runtime_user == "cf_app", f"API must connect as cf_app, got {runtime_user}")
            _check(
                not connection.scalar(text("SELECT has_schema_privilege(current_user, 'public', 'CREATE')")),
                "Runtime API role must not have CREATE on public schema",
            )
            for table_name in IMMUTABLE_TABLES:
                has_update = connection.scalar(
                    text("SELECT has_table_privilege(current_user, :table_name, 'UPDATE')"),
                    {"table_name": f"public.{table_name}"},
                )
                has_delete = connection.scalar(
                    text("SELECT has_table_privilege(current_user, :table_name, 'DELETE')"),
                    {"table_name": f"public.{table_name}"},
                )
                _check(not has_update and not has_delete, f"Runtime role can mutate immutable table {table_name}")
            _check(
                connection.scalar(text("SELECT has_table_privilege(current_user, 'public.users', 'INSERT')")),
                "Runtime API role must be able to create users via the controlled API/admin path",
            )
            for table_name in ("roles", "permissions", "role_permissions"):
                can_insert = connection.scalar(
                    text("SELECT has_table_privilege(current_user, :table_name, 'INSERT')"),
                    {"table_name": f"public.{table_name}"},
                )
                can_update = connection.scalar(
                    text("SELECT has_table_privilege(current_user, :table_name, 'UPDATE')"),
                    {"table_name": f"public.{table_name}"},
                )
                can_delete = connection.scalar(
                    text("SELECT has_table_privilege(current_user, :table_name, 'DELETE')"),
                    {"table_name": f"public.{table_name}"},
                )
                _check(
                    not can_insert and not can_update and not can_delete,
                    f"Runtime role must be read-only for RBAC table {table_name}",
                )
            results["runtime_role"] = runtime_user
            results["runtime_role_least_privilege"] = "PASS"

        print(json.dumps({"status": "PASS", "checks": results}, indent=2, default=str))
    finally:
        migration_engine.dispose()
        runtime_engine.dispose()


if __name__ == "__main__":
    main()
