"""Environment registration and listing endpoints."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.orm import Session

from cloudsentinel.api.deps import get_client_ip, get_current_user, get_db, require_roles
from cloudsentinel.api.errors import AppError
from cloudsentinel.api.schemas.environments import (
    DemoScenarioListResponse,
    EnvironmentCreateRequest,
    EnvironmentResponse,
)
from cloudsentinel.db.models import EnvironmentModel, UserModel
from cloudsentinel.db.repositories.environments import (
    get_environment,
    get_environment_by_name,
    list_environments,
)
from cloudsentinel.discovery.demo_provider import (
    AVAILABLE_SCENARIOS,
    list_available_demo_scenarios,
)
from cloudsentinel.domain import EnvironmentMode, UserRole
from cloudsentinel.services.audit_service import record_audit_event

router = APIRouter(prefix="/environments", tags=["environments"])


@router.get("/demo-scenarios", response_model=DemoScenarioListResponse)
def get_demo_scenarios(
    _user: Annotated[UserModel, Depends(get_current_user)],
) -> DemoScenarioListResponse:
    return DemoScenarioListResponse(scenarios=list_available_demo_scenarios())


@router.get("", response_model=list[EnvironmentResponse])
def get_environments(
    session: Annotated[Session, Depends(get_db)],
    _user: Annotated[UserModel, Depends(get_current_user)],
) -> list[EnvironmentResponse]:
    rows = list_environments(session)
    return [EnvironmentResponse.model_validate(r) for r in rows]


@router.post("", response_model=EnvironmentResponse, status_code=status.HTTP_201_CREATED)
def create_environment(
    body: EnvironmentCreateRequest,
    request: Request,
    session: Annotated[Session, Depends(get_db)],
    actor: Annotated[UserModel, Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST))],
) -> EnvironmentResponse:
    name = body.name.strip()
    if get_environment_by_name(session, name) is not None:
        raise AppError(
            status_code=status.HTTP_409_CONFLICT,
            title="Duplicate Environment",
            detail=f"Environment named '{name}' already exists.",
        )

    if body.mode == EnvironmentMode.DEMO and body.demo_scenario not in AVAILABLE_SCENARIOS:
        raise AppError(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            title="Invalid Demo Scenario",
            detail=f"Unsupported demo_scenario '{body.demo_scenario}'.",
        )

    env = EnvironmentModel(
        name=name,
        mode=body.mode.value,
        aws_account_id=body.aws_account_id,
        aws_role_arn=body.aws_role_arn,
        external_id=body.external_id,
        regions=[r.strip() for r in body.regions if r.strip()],
        demo_scenario=body.demo_scenario if body.mode == EnvironmentMode.DEMO else None,
        created_by=actor.id,
    )
    session.add(env)
    session.flush()
    record_audit_event(
        session,
        action="environment.create",
        user_id=actor.id,
        target_type="environment",
        target_id=str(env.id),
        ip_address=get_client_ip(request),
        metadata={"mode": env.mode, "name": env.name},
    )
    session.commit()
    session.refresh(env)
    return EnvironmentResponse.model_validate(env)


@router.get("/{environment_id}", response_model=EnvironmentResponse)
def get_environment_detail(
    environment_id: uuid.UUID,
    session: Annotated[Session, Depends(get_db)],
    _user: Annotated[UserModel, Depends(get_current_user)],
) -> EnvironmentResponse:
    env = get_environment(session, environment_id)
    if env is None:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            title="Environment Not Found",
            detail=f"Environment '{environment_id}' does not exist.",
        )
    return EnvironmentResponse.model_validate(env)
