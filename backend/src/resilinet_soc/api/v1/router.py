"""API v1 router registry."""

from fastapi import APIRouter

from resilinet_soc.api.v1.auth import router as auth_router
from resilinet_soc.api.v1.health import router as health_router
from resilinet_soc.api.v1.incidents import router as incidents_router
from resilinet_soc.api.v1.reports import router as reports_router

api_v1_router = APIRouter()
api_v1_router.include_router(auth_router)
api_v1_router.include_router(health_router)
api_v1_router.include_router(incidents_router)
api_v1_router.include_router(reports_router)
