from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Permission, Role

PERMISSIONS: dict[str, str] = {
    "scope:create": "Create a new scope",
    "scope:read:own": "Read scopes owned by the current user",
    "scope:read:any": "Read any scope",
    "scope:validate:own": "Validate a scope owned by the current user",
    "scope:approve:any": "Activate an approved scope",
    "scope:revoke:any": "Revoke an active scope",
    "audit:read:any": "Read audit events",
    "user:manage": "Manage users",
    "policy:manage": "Manage security policies",
}

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "ADMIN": set(PERMISSIONS),
    "ANALYST": {"scope:create", "scope:read:own", "scope:validate:own"},
    "AUDITOR": {"scope:read:any", "audit:read:any"},
}

ROLE_DESCRIPTIONS = {
    "ADMIN": "System administrator; still subject to target Scope and execution Policy.",
    "ANALYST": "Creates and reviews owned scopes; cannot approve or execute tools in Gate 5.1.",
    "AUDITOR": "Read-only access to scope and audit information.",
}


def seed_rbac(session: Session) -> None:
    permissions_by_key: dict[str, Permission] = {}
    for key, description in PERMISSIONS.items():
        permission = session.scalar(select(Permission).where(Permission.key == key))
        if permission is None:
            permission = Permission(key=key, description=description)
            session.add(permission)
        else:
            permission.description = description
        permissions_by_key[key] = permission

    for role_name, permission_keys in ROLE_PERMISSIONS.items():
        role = session.scalar(select(Role).where(Role.name == role_name))
        if role is None:
            role = Role(name=role_name, description=ROLE_DESCRIPTIONS[role_name])
            session.add(role)
            session.flush()
        else:
            role.description = ROLE_DESCRIPTIONS[role_name]
        role.permissions = [permissions_by_key[key] for key in sorted(permission_keys)]

    session.commit()
