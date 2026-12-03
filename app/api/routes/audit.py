from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import Principal, require_permissions
from app.db.session import get_db
from app.models import AuditEvent

router = APIRouter(prefix="/api/v1/audit", tags=["audit"])


@router.get("/events")
def list_audit_events(
    limit: int = Query(default=50, ge=1, le=200),
    before: datetime | None = None,
    resource_type: str | None = None,
    resource_id: UUID | None = None,
    _principal: Principal = Depends(require_permissions("audit:read:any")),
    db: Session = Depends(get_db),
) -> list[dict[str, object]]:
    query = select(AuditEvent).order_by(AuditEvent.created_at.desc()).limit(limit)
    if before:
        query = query.where(AuditEvent.created_at < before)
    if resource_type:
        query = query.where(AuditEvent.resource_type == resource_type)
    if resource_id:
        query = query.where(AuditEvent.resource_id == resource_id)
    rows = db.scalars(query).all()
    return [
        {
            "id": str(row.id),
            "actor_type": row.actor_type,
            "actor_user_id": str(row.actor_user_id) if row.actor_user_id else None,
            "action": row.action,
            "resource_type": row.resource_type,
            "resource_id": str(row.resource_id) if row.resource_id else None,
            "result": row.result,
            "ip_address": row.ip_address,
            "request_id": row.request_id,
            "correlation_id": row.correlation_id,
            "metadata": row.metadata_json,
            "created_at": row.created_at.isoformat(),
        }
        for row in rows
    ]
