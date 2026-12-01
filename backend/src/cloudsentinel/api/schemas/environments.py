import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, model_validator

from cloudsentinel.domain import EnvironmentMode


class EnvironmentCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=255)
    mode: EnvironmentMode
    regions: list[str] = Field(default_factory=lambda: ["us-east-1"], min_length=1, max_length=20)
    demo_scenario: str | None = Field(default=None, max_length=128)
    aws_account_id: str | None = Field(default=None, pattern=r"^\d{12}$")
    aws_role_arn: str | None = Field(
        default=None,
        pattern=r"^arn:aws[a-z-]*:iam::\d{12}:role/[\w+=,.@/-]+$",
    )
    external_id: str | None = Field(default=None, min_length=8, max_length=255)

    @model_validator(mode="after")
    def validate_mode_fields(self) -> "EnvironmentCreateRequest":
        if self.mode == EnvironmentMode.DEMO:
            if not self.demo_scenario:
                self.demo_scenario = "vulnerable_enterprise"
        elif not self.aws_account_id and not self.aws_role_arn:
            raise ValueError("AWS mode requires either aws_account_id or aws_role_arn.")
        return self


class EnvironmentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    mode: EnvironmentMode
    aws_account_id: str | None
    aws_role_arn: str | None
    regions: list[str]
    demo_scenario: str | None
    created_at: datetime
    updated_at: datetime


class DemoScenarioListResponse(BaseModel):
    scenarios: list[str]
