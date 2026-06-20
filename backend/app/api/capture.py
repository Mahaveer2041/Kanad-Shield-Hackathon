from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from sqlalchemy.orm import Session
from datetime import datetime, timezone
import os
from app.database import get_db
from app.core.security import get_current_user, require_analyst
from app.models.packet_flow import CaptureSession
from app.schemas.capture import CaptureStartRequest, CaptureSessionOut
from app.capture import live_capture
from app.capture.realtime_processor import get_or_create_processor, remove_processor, get_processor
from app.config import settings

router = APIRouter()


@router.post("/start", response_model=CaptureSessionOut)
def start_live_capture(
    payload: CaptureStartRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user=Depends(require_analyst),
):
    session = CaptureSession(
        name=payload.name,
        description=payload.description,
        session_type="live",
        interface=payload.interface,
        filter_expression=payload.filter_expression,
        status="running",
        initiated_by=current_user.id,
    )
    db.add(session)
    db.commit()
    db.refresh(session)

    pcap_path = os.path.join(settings.pcap_storage_path, f"session_{session.id}.pcap")
    os.makedirs(settings.pcap_storage_path, exist_ok=True)

    # Create RealtimeProcessor for this session
    processor = get_or_create_processor(session.id)

    def _realtime_callback(pkt, session_id: int):
        """Called in the sniffer thread for every captured packet."""
        processor.process(pkt)

    live_capture.start_capture(
        session_id=session.id,
        interface=payload.interface,
        bpf_filter=payload.filter_expression,
        pcap_path=pcap_path,
        callback=_realtime_callback,
    )

    return CaptureSessionOut.model_validate(session)


@router.post("/stop/{session_id}", response_model=CaptureSessionOut)
def stop_live_capture(
    session_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(require_analyst),
):
    # Grab final stats from processor before stopping
    proc = get_processor(session_id)
    rt_stats = proc.get_stats_snapshot() if proc else {}

    stats = live_capture.stop_capture(session_id)
    remove_processor(session_id)

    session = db.query(CaptureSession).filter(CaptureSession.id == session_id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")

    session.status = "completed"
    session.ended_at = datetime.now(timezone.utc)
    session.total_packets = stats.get("packet_count", rt_stats.get("packet_count", 0))
    session.total_bytes = stats.get("byte_count", rt_stats.get("byte_count", 0))

    pcap_path = os.path.join(settings.pcap_storage_path, f"session_{session.id}.pcap")
    if os.path.exists(pcap_path):
        from app.capture.pcap_reader import get_pcap_metadata
        meta = get_pcap_metadata(pcap_path)
        session.pcap_sha256 = meta["sha256"]
        session.pcap_size_bytes = meta["size_bytes"]
        session.pcap_filename = f"session_{session.id}.pcap"
        session.pcap_storage_path = pcap_path

    db.commit()
    db.refresh(session)

    # Trigger full DPI + Zeek analysis pipeline
    from app.tasks.pcap_tasks import analyse_session
    from app.tasks.zeek_tasks import run_zeek_task
    analyse_session.delay(session.id)
    run_zeek_task.delay(session.id)

    return CaptureSessionOut.model_validate(session)


@router.get("/stats/{session_id}")
def capture_stats(session_id: int, current_user=Depends(get_current_user)):
    proc = get_processor(session_id)
    if proc:
        return proc.get_stats_snapshot()
    raw = live_capture.get_capture_stats(session_id)
    if raw is None:
        return {"session_id": session_id, "running": False}
    return raw


@router.get("/stats/{session_id}/dns")
def capture_dns_log(session_id: int, current_user=Depends(get_current_user)):
    proc = get_processor(session_id)
    if not proc:
        return {"session_id": session_id, "running": False, "records": []}
    return {"session_id": session_id, "records": proc.get_dns_log()}


@router.get("/stats/{session_id}/http")
def capture_http_log(session_id: int, current_user=Depends(get_current_user)):
    proc = get_processor(session_id)
    if not proc:
        return {"session_id": session_id, "running": False, "records": []}
    return {"session_id": session_id, "records": proc.get_http_log()}


@router.get("/stats/{session_id}/tls")
def capture_tls_log(session_id: int, current_user=Depends(get_current_user)):
    proc = get_processor(session_id)
    if not proc:
        return {"session_id": session_id, "running": False, "records": []}
    return {"session_id": session_id, "records": proc.get_tls_log()}


@router.get("/stats/{session_id}/alerts")
def capture_alerts(session_id: int, current_user=Depends(get_current_user)):
    proc = get_processor(session_id)
    if not proc:
        return {"session_id": session_id, "records": []}
    return {"session_id": session_id, "records": proc.get_alerts()}


@router.get("/active")
def active_captures(current_user=Depends(get_current_user)):
    return {"active_sessions": live_capture.list_active_sessions()}


@router.get("/sessions", response_model=list[CaptureSessionOut])
def list_sessions(db: Session = Depends(get_db), current_user=Depends(get_current_user)):
    sessions = db.query(CaptureSession).order_by(CaptureSession.started_at.desc()).limit(50).all()
    return [CaptureSessionOut.model_validate(s) for s in sessions]


@router.get("/interfaces")
def list_interfaces(current_user=Depends(get_current_user)):
    """Return available network interfaces for capture."""
    import subprocess
    import re
    try:
        out = subprocess.check_output(["ip", "link", "show"], text=True)
        ifaces = re.findall(r"^\d+:\s+(\S+):", out, re.MULTILINE)
        ifaces = [i.split("@")[0] for i in ifaces if not i.startswith("veth")]
        return {"interfaces": ifaces}
    except Exception:
        return {"interfaces": ["eth0", "wlan0"]}


@router.get("/sessions/{session_id}", response_model=CaptureSessionOut)
def get_session(session_id: int, db: Session = Depends(get_db), current_user=Depends(get_current_user)):
    session = db.query(CaptureSession).filter(CaptureSession.id == session_id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    return CaptureSessionOut.model_validate(session)
