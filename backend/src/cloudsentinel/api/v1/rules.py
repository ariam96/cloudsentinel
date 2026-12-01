from typing import Annotated

from fastapi import APIRouter, Depends

from cloudsentinel.api.deps import get_current_user, get_detection_engine
from cloudsentinel.api.schemas.findings import RuleCatalogItemResponse
from cloudsentinel.db.models import UserModel
from cloudsentinel.detection.engine import DetectionEngine

router = APIRouter(prefix="/rules", tags=["rules"])


@router.get("", response_model=list[RuleCatalogItemResponse])
def list_security_rules(
    engine: Annotated[DetectionEngine, Depends(get_detection_engine)],
    _user: Annotated[UserModel, Depends(get_current_user)],
) -> list[RuleCatalogItemResponse]:
    return [
        RuleCatalogItemResponse(
            rule_id=meta.rule_id,
            name=meta.name,
            description=meta.description,
            severity=meta.severity,
            category=meta.category,
            resource_types=list(meta.resource_types),
            references=list(meta.references),
        )
        for meta in engine.registry.list_metadata()
    ]
