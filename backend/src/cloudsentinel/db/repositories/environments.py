import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from cloudsentinel.db.models import EnvironmentModel


def list_environments(session: Session) -> list[EnvironmentModel]:
    stmt = select(EnvironmentModel).order_by(EnvironmentModel.name.asc())
    return list(session.scalars(stmt).all())


def get_environment(session: Session, env_id: uuid.UUID) -> EnvironmentModel | None:
    return session.get(EnvironmentModel, env_id)


def get_environment_by_name(session: Session, name: str) -> EnvironmentModel | None:
    stmt = select(EnvironmentModel).where(EnvironmentModel.name == name)
    return session.scalar(stmt)
