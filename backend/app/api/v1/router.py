from fastapi import APIRouter

from app.api.v1.endpoints.agents import machine as machine_router
from app.api.v1.endpoints.agents import router as agents_router
from app.api.v1.endpoints.assets import router as assets_router
from app.api.v1.endpoints.auth import router as auth_router
from app.api.v1.endpoints.detections import router as detections_router
from app.api.v1.endpoints.events import router as events_router
from app.api.v1.endpoints.intelligence import router as intelligence_router
from app.api.v1.endpoints.network import router as network_router
from app.api.v1.endpoints.operations import router as operations_router
from app.api.v1.endpoints.organizations import router as org_router
from app.api.v1.endpoints.system import router as system_router
from app.api.v1.endpoints.vulnerabilities import router as vulnerability_router
from app.api.v1.endpoints.workspace import router as workspace_router

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(system_router)

api_router.include_router(auth_router)
api_router.include_router(org_router)
api_router.include_router(workspace_router)
api_router.include_router(assets_router)
api_router.include_router(agents_router)
api_router.include_router(machine_router)

api_router.include_router(events_router)

api_router.include_router(detections_router)

api_router.include_router(network_router)

api_router.include_router(vulnerability_router)

api_router.include_router(intelligence_router)
api_router.include_router(operations_router)
