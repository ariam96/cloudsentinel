from fastapi import APIRouter

from cloudsentinel.api.v1 import (
    auth,
    dashboard,
    environments,
    findings,
    graph,
    resources,
    rules,
    scans,
)

api_v1_router = APIRouter()
api_v1_router.include_router(auth.router)
api_v1_router.include_router(dashboard.router)
api_v1_router.include_router(environments.router)
api_v1_router.include_router(scans.router)
api_v1_router.include_router(resources.router)
api_v1_router.include_router(findings.router)
api_v1_router.include_router(graph.router)
api_v1_router.include_router(rules.router)
