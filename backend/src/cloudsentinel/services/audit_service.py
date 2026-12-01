import uuid
from typing import Any

from sqlalchemy.orm import Session

from cloudsentinel.db.models import AuditLogModel


def record_audit_event(
    session: Session,
    *,
    action: str,
    user_id: uuid.UUID | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    ip_address: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> AuditLogModel:
    entry = AuditLogModel(
        user_id=user_id,
        action=action,
        target_type=target_type,
        target_id=target_id,
        ip_address=ip_address,
        event_metadata=metadata or {},
    )
    session.add(entry)
    return entry
