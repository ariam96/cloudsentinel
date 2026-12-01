"""Aggregated v1 API router."""

from fastapi import APIRouter

from cloudsentinel.api.v1 import auth, environments, resources, scans

api_v1_router = APIRouter()
api_v1_router.include_router(auth.router)
api_v1_router.include_router(environments.router)
api_v1_router.include_router(scans.router)
api_v1_router.include_router(resources.router)
