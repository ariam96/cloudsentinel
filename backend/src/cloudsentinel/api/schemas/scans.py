import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict

from cloudsentinel.domain import ScanStatus


class ScanTriggerRequest(BaseModel):
    environment_id: uuid.UUID


class ScanResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    environment_id: uuid.UUID
    status: ScanStatus
    triggered_by: uuid.UUID | None
    started_at: datetime
    completed_at: datetime | None
    posture_score: float | None
    total_resources: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    attack_path_count: int
    warnings: list[dict[str, Any]]
    summary_metrics: dict[str, Any]
    error_message: str | None


class ScanListResponse(BaseModel):
    items: list[ScanResponse]
    total: int
    limit: int
    offset: int
