"""
Zeek analysis API.
POST /api/zeek/{id}/run      — run Zeek on session PCAP (async via Celery)
GET  /api/zeek/{id}/status   — check if Zeek results are available
GET  /api/zeek/{id}/summary  — aggregate stats
GET  /api/zeek/{id}/{log}    — individual log: conn, dns, http, ssl, files, weird, notice, x509, ssh, ftp
"""
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
import os

from app.database import get_db
from app.core.security import get_current_user
from app.models.packet_flow import CaptureSession
from app.capture.zeek_runner import load_zeek_cache, ZEEK_AVAILABLE
from app.config import settings

router = APIRouter()

VALID_LOGS = {
    "conn", "dns", "http", "ssl", "files", "weird", "notice",
    "x509", "ssh", "ftp", "smtp", "dhcp", "ntp", "rdp",
    "software", "known_hosts", "known_services", "capture_loss",
}


def _get_session_or_404(session_id: int, db: Session) -> CaptureSession:
    s = db.query(CaptureSession).filter(CaptureSession.id == session_id).first()
    if not s:
        raise HTTPException(status_code=404, detail="Session not found")
    return s


def _get_cache_or_404(session_id: int) -> dict:
    data = load_zeek_cache(session_id, settings.pcap_storage_path)
    if data is None:
        raise HTTPException(
            status_code=404,
            detail="Zeek analysis not yet run. POST /api/zeek/{id}/run first."
        )
    return data


@router.post("/{session_id}/run")
def run_zeek(
    session_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """Trigger Zeek analysis on a session's PCAP. Runs async via Celery."""
    if not ZEEK_AVAILABLE:
        raise HTTPException(status_code=503, detail="Zeek is not installed on this server")

    session = _get_session_or_404(session_id, db)
    if not session.pcap_storage_path or not os.path.exists(session.pcap_storage_path):
        raise HTTPException(status_code=404, detail="PCAP file not found for this session")

    from app.tasks.zeek_tasks import run_zeek_task
    task = run_zeek_task.delay(session_id)
    return {"status": "queued", "task_id": task.id, "session_id": session_id}


@router.get("/{session_id}/status")
def zeek_status(
    session_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """Check if Zeek analysis results are cached."""
    _get_session_or_404(session_id, db)
    data = load_zeek_cache(session_id, settings.pcap_storage_path)
    if data is None:
        return {"session_id": session_id, "available": False, "zeek_installed": ZEEK_AVAILABLE}
    meta = data.get("_meta", {})
    summary = data.get("_summary", {})
    return {
        "session_id": session_id,
        "available": True,
        "zeek_installed": ZEEK_AVAILABLE,
        "zeek_version": meta.get("zeek_version"),
        "logs_available": summary.get("logs_available", []),
        "connections": summary.get("connections", 0),
        "dns_queries": summary.get("dns_queries", 0),
        "http_transactions": summary.get("http_transactions", 0),
        "tls_sessions": summary.get("tls_sessions", 0),
        "weird_events": summary.get("weird_events", 0),
        "notices": summary.get("notices", 0),
    }


@router.get("/{session_id}/summary")
def zeek_summary(
    session_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """Full aggregate summary of Zeek analysis."""
    _get_session_or_404(session_id, db)
    data = _get_cache_or_404(session_id)
    return {"session_id": session_id, **data.get("_summary", {})}


@router.get("/{session_id}/{log_name}")
def zeek_log(
    session_id: int,
    log_name: str,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
    limit: int = Query(default=500, le=5000),
    offset: int = Query(default=0, ge=0),
    q: str = Query(default=None, description="Filter records containing this string"),
):
    """Return entries from a specific Zeek log."""
    if log_name not in VALID_LOGS:
        raise HTTPException(status_code=400, detail=f"Unknown log '{log_name}'. Valid: {sorted(VALID_LOGS)}")

    _get_session_or_404(session_id, db)
    data = _get_cache_or_404(session_id)
    records: list = data.get(log_name, [])

    # Simple text search across record values
    if q:
        q_lower = q.lower()
        records = [
            r for r in records
            if q_lower in json_str(r).lower()
        ]

    total = len(records)
    page = records[offset: offset + limit]
    return {
        "session_id": session_id,
        "log": log_name,
        "total": total,
        "offset": offset,
        "limit": limit,
        "records": page,
    }


def json_str(obj) -> str:
    try:
        import json
        return json.dumps(obj, default=str)
    except Exception:
        return str(obj)
