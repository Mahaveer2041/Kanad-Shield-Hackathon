from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from contextlib import asynccontextmanager
import logging

from app.config import settings
from app.database import init_db
from app.api import (
    auth, capture, pcap, alerts, cases,
    evidence, investigate, reports, dashboard, websocket, zeek, threats, assets, ml
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Starting NetForensics Platform...")
    init_db()
    _seed_default_admin()
    logger.info("Database initialised.")
    yield
    logger.info("NetForensics shutting down.")


def _seed_default_admin():
    """Create the default admin account on first startup."""
    from app.database import SessionLocal
    from app.models.user import User, UserRole
    from app.core.security import hash_password
    db = SessionLocal()
    try:
        if not db.query(User).filter(User.username == "admin").first():
            admin = User(
                username="admin",
                email="admin@netforensics.ccb.gov.in",
                full_name="System Administrator",
                role=UserRole.admin,
                hashed_password=hash_password("admin@123"),
                is_active=True,
            )
            db.add(admin)
            db.commit()
            logger.info("Default admin created: admin / admin@123")
    finally:
        db.close()


app = FastAPI(
    title="NetForensics Platform",
    description="Network & Packet Forensics Platform for Cyber Crime Investigation",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://localhost:5173", "*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Routers
app.include_router(auth.router,        prefix="/api/auth",        tags=["Authentication"])
app.include_router(capture.router,     prefix="/api/capture",     tags=["Live Capture"])
app.include_router(pcap.router,        prefix="/api/pcap",        tags=["PCAP Analysis"])
app.include_router(alerts.router,      prefix="/api/alerts",      tags=["Alerts"])
app.include_router(cases.router,       prefix="/api/cases",       tags=["Cases"])
app.include_router(evidence.router,    prefix="/api/evidence",    tags=["Evidence"])
app.include_router(investigate.router, prefix="/api/investigate", tags=["Investigation"])
app.include_router(reports.router,     prefix="/api/reports",     tags=["Reports"])
app.include_router(dashboard.router,   prefix="/api/dashboard",   tags=["Dashboard"])
app.include_router(websocket.router,   prefix="/ws",              tags=["WebSocket"])
app.include_router(zeek.router,        prefix="/api/zeek",         tags=["Zeek Analysis"])
app.include_router(threats.router,     prefix="/api/threats",      tags=["Threat Intelligence"])
app.include_router(assets.router,      prefix="/api/assets",       tags=["Asset Inventory"])
app.include_router(ml.router,          prefix="/api/ml",           tags=["ML Models"])


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "NetForensics Platform", "version": "1.0.0"}
