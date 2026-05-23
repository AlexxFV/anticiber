from fastapi import APIRouter

from app.api.routes import alerts, c2, config, dashboard, history, ioc, ips, malware, osint, phishing, server_logs, urls

api_router = APIRouter()
api_router.include_router(dashboard.router)
api_router.include_router(ips.router)
api_router.include_router(urls.router)
api_router.include_router(phishing.router)
api_router.include_router(c2.router)
api_router.include_router(server_logs.router)
api_router.include_router(ioc.router)
api_router.include_router(osint.router)
api_router.include_router(malware.router)
api_router.include_router(config.router)
api_router.include_router(alerts.router)
api_router.include_router(history.router)

