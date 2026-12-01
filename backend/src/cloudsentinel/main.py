"""FastAPI application factory with security middleware, structured logging, and health probes."""

import uuid
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager

import structlog
from fastapi import FastAPI, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import inspect, text

from cloudsentinel import __version__
from cloudsentinel.api.errors import register_exception_handlers
from cloudsentinel.api.v1.router import api_v1_router
from cloudsentinel.config import Settings, get_settings
from cloudsentinel.db.session import create_db_engine, create_session_factory
from cloudsentinel.detection.engine import DetectionEngine
from cloudsentinel.graph.engine import AttackPathGraphEngine
from cloudsentinel.logging_config import configure_logging
from cloudsentinel.remediation.engine import DefaultRemediationEngine
from cloudsentinel.scoring.engine import DefaultRiskScoringEngine
from cloudsentinel.services.auth_service import AuthService
from cloudsentinel.services.scan_service import ScanService


def create_app(
    settings: Settings | None = None,
    *,
    bootstrap_data: bool = True,
) -> FastAPI:
    """Instantiate and configure the CloudSentinel FastAPI application."""
    cfg = settings or get_settings()
    configure_logging(log_level=cfg.log_level, log_json=cfg.log_json)

    engine = create_db_engine(cfg.database_url)
    session_factory = create_session_factory(engine)
    auth_service = AuthService(cfg)
    detection_engine = DetectionEngine()
    graph_engine = AttackPathGraphEngine()
    scoring_engine = DefaultRiskScoringEngine()
    remediation_engine = DefaultRemediationEngine()
    scan_service = ScanService(
        detection_runner=detection_engine,
        graph_engine=graph_engine,
        scoring_engine=scoring_engine,
        remediation_engine=remediation_engine,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
        if bootstrap_data and inspect(engine).has_table("users"):
            with session_factory() as session:
                auth_service.ensure_bootstrap_data(session)
        try:
            yield
        finally:
            engine.dispose()

    app = FastAPI(
        title=cfg.app_name,
        version=__version__,
        docs_url="/docs" if cfg.env != "production" else None,
        redoc_url="/redoc" if cfg.env != "production" else None,
        lifespan=lifespan,
    )

    app.state.settings = cfg
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.auth_service = auth_service
    app.state.detection_engine = detection_engine
    app.state.scan_service = scan_service

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
    )

    @app.middleware("http")
    async def request_context_and_security_headers(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        request.state.request_id = request_id
        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(request_id=request_id)

        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        return response

    register_exception_handlers(app)
    app.include_router(api_v1_router, prefix=cfg.api_v1_prefix)

    @app.get("/health/live", tags=["health"])
    def health_live() -> dict[str, str]:
        """Process liveness probe."""
        return {"status": "ok", "service": cfg.app_name, "version": __version__}

    @app.get("/health/ready", tags=["health"])
    def health_ready(response: Response) -> dict[str, str]:
        """Database connectivity readiness probe."""
        try:
            with app.state.engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return {"status": "ready", "database": "connected"}
        except Exception:
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
            return {"status": "not_ready", "database": "unavailable"}

    return app


app = create_app()
