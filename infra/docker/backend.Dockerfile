# Multi-stage production Dockerfile for CloudSentinel Backend
FROM python:3.12-slim-bookworm AS builder

COPY --from=ghcr.io/astral-sh/uv:0.13.10 /uv /usr/local/bin/uv

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

COPY backend/pyproject.toml backend/uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

COPY backend/src ./src
COPY backend/alembic ./alembic
COPY backend/alembic.ini ./
RUN uv sync --frozen --no-dev

FROM python:3.12-slim-bookworm AS runtime

RUN groupadd --gid 10001 cloudsentinel \
    && useradd --uid 10001 --gid cloudsentinel --shell /usr/sbin/nologin --create-home cloudsentinel

WORKDIR /app
COPY --from=builder --chown=cloudsentinel:cloudsentinel /app/.venv /app/.venv
COPY --from=builder --chown=cloudsentinel:cloudsentinel /app/src /app/src
COPY --from=builder --chown=cloudsentinel:cloudsentinel /app/alembic /app/alembic
COPY --from=builder --chown=cloudsentinel:cloudsentinel /app/alembic.ini /app/alembic.ini

ENV PATH="/app/.venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER cloudsentinel
EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health/live', timeout=3)" || exit 1

CMD ["sh", "-c", "alembic upgrade head && exec uvicorn cloudsentinel.main:app --host 0.0.0.0 --port 8000"]
