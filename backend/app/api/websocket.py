"""
WebSocket endpoints:
  /ws/dashboard           → real-time dashboard updates (alert counts, recent alerts)
  /ws/alerts              → new alerts pushed as they fire
  /ws/traffic             → rolling stats for all active sessions (2s interval)
  /ws/session/{id}        → per-session stats (legacy polling)
  /ws/live/{id}           → FULL real-time stream: decoded packets + stats + alerts
"""
import asyncio
import json
import time
import queue as _queue
import logging
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy import func, desc
from typing import Set
from datetime import datetime, timezone

router = APIRouter()
logger = logging.getLogger(__name__)


# ── Alert broadcast manager ───────────────────────────────────────────────────

class ConnectionManager:
    def __init__(self):
        self.alert_clients: Set[WebSocket] = set()
        self.traffic_clients: Set[WebSocket] = set()

    async def connect_alerts(self, ws: WebSocket):
        await ws.accept()
        self.alert_clients.add(ws)

    async def connect_traffic(self, ws: WebSocket):
        await ws.accept()
        self.traffic_clients.add(ws)

    def disconnect(self, ws: WebSocket):
        self.alert_clients.discard(ws)
        self.traffic_clients.discard(ws)

    async def broadcast_alert(self, alert_data: dict):
        dead = set()
        for ws in list(self.alert_clients):
            try:
                await ws.send_text(json.dumps(alert_data, default=str))
            except Exception:
                dead.add(ws)
        self.alert_clients -= dead

    async def broadcast_traffic(self, stat_data: dict):
        dead = set()
        for ws in list(self.traffic_clients):
            try:
                await ws.send_text(json.dumps(stat_data, default=str))
            except Exception:
                dead.add(ws)
        self.traffic_clients -= dead


manager = ConnectionManager()


# ── Dashboard real-time event stream ─────────────────────────────────────────

@router.websocket("/dashboard")
async def dashboard_ws(websocket: WebSocket):
    """
    Pushes incremental dashboard updates every 3 seconds:
      {type: "dashboard_update", open: N, critical: N, last_hour: N,
       active_captures: N, new_alerts: [...]}
    Clients receive live counts and new alert rows without polling.
    """
    await websocket.accept()
    from app.database import SessionLocal
    from app.models.alert import Alert, AlertSeverity, AlertStatus
    from app.models.packet_flow import CaptureSession

    db = SessionLocal()
    try:
        last_alert_id = db.query(func.max(Alert.id)).scalar() or 0
        while True:
            await asyncio.sleep(3)
            try:
                # New alerts since last check
                new_rows = (
                    db.query(Alert)
                    .filter(Alert.id > last_alert_id)
                    .order_by(Alert.id)
                    .limit(50)
                    .all()
                )
                # Always push fresh counts
                open_count = db.query(func.count(Alert.id)).filter(
                    Alert.status == AlertStatus.open
                ).scalar() or 0
                crit_count = db.query(func.count(Alert.id)).filter(
                    Alert.severity == AlertSeverity.critical,
                    Alert.status == AlertStatus.open,
                ).scalar() or 0
                from datetime import timedelta
                since_1h = datetime.now(timezone.utc) - timedelta(hours=1)
                hour_count = db.query(func.count(Alert.id)).filter(
                    Alert.detected_at >= since_1h
                ).scalar() or 0
                active_captures = db.query(func.count(CaptureSession.id)).filter(
                    CaptureSession.status == "running"
                ).scalar() or 0

                payload = {
                    "type": "dashboard_update",
                    "open": open_count,
                    "critical": crit_count,
                    "last_hour": hour_count,
                    "active_captures": active_captures,
                    "new_alerts": [
                        {
                            "id": a.id,
                            "title": a.title,
                            "severity": a.severity.value if a.severity else "info",
                            "attack_category": a.attack_category.value if a.attack_category else "unknown",
                            "src_ip": a.src_ip,
                            "dst_ip": a.dst_ip,
                            "detected_at": a.detected_at.isoformat() if a.detected_at else None,
                        }
                        for a in new_rows
                    ],
                }
                if new_rows:
                    last_alert_id = new_rows[-1].id
                await websocket.send_text(json.dumps(payload))
            except Exception as e:
                logger.warning(f"[WS/dashboard] DB error: {e}")
                try:
                    db.rollback()
                except Exception:
                    pass
    except WebSocketDisconnect:
        pass
    finally:
        db.close()


# ── Alert feed (per-client subscription) ─────────────────────────────────────

@router.websocket("/alerts")
async def alerts_ws(websocket: WebSocket):
    await manager.connect_alerts(websocket)
    try:
        while True:
            await asyncio.sleep(30)
            await websocket.send_text(json.dumps({
                "type": "ping",
                "ts": datetime.now(timezone.utc).isoformat(),
            }))
    except WebSocketDisconnect:
        manager.disconnect(websocket)


# ── Global traffic stats feed ─────────────────────────────────────────────────

@router.websocket("/traffic")
async def traffic_ws(websocket: WebSocket):
    await manager.connect_traffic(websocket)
    try:
        while True:
            await asyncio.sleep(2)
            from app.capture.live_capture import list_active_sessions, get_capture_stats
            from app.capture.realtime_processor import get_processor
            sessions = list_active_sessions()
            for sid in sessions:
                proc = get_processor(sid)
                if proc:
                    await websocket.send_text(json.dumps(proc.get_stats_snapshot(), default=str))
                else:
                    stats = get_capture_stats(sid)
                    if stats:
                        await websocket.send_text(json.dumps({
                            "type": "traffic_stats", "data": stats
                        }, default=str))
    except WebSocketDisconnect:
        manager.disconnect(websocket)


# ── Per-session legacy stats ───────────────────────────────────────────────────

@router.websocket("/session/{session_id}")
async def session_ws(websocket: WebSocket, session_id: int):
    await websocket.accept()
    try:
        from app.capture.live_capture import get_capture_stats
        from app.capture.realtime_processor import get_processor
        while True:
            proc = get_processor(session_id)
            if proc:
                await websocket.send_text(json.dumps(proc.get_stats_snapshot(), default=str))
            else:
                stats = get_capture_stats(session_id)
                if stats:
                    await websocket.send_text(json.dumps({
                        "type": "session_stats",
                        "session_id": session_id,
                        "data": stats,
                        "ts": datetime.now(timezone.utc).isoformat(),
                    }, default=str))
                else:
                    await websocket.send_text(json.dumps({
                        "type": "session_ended",
                        "session_id": session_id,
                    }))
                    break
            await asyncio.sleep(1)
    except WebSocketDisconnect:
        pass


# ── FULL real-time live capture stream ────────────────────────────────────────

@router.websocket("/live/{session_id}")
async def live_capture_ws(websocket: WebSocket, session_id: int):
    """
    Streams:
      {type:"packet", ...}  — one per decoded packet (Scapy-decoded)
      {type:"stats",  ...}  — rolling stats snapshot every second
      {type:"alert",  ...}  — inline detection alerts
      {type:"session_ended"} — when capture is stopped
    """
    await websocket.accept()
    logger.info(f"[WS] Live client connected to session {session_id}")

    last_stats_ts = 0.0
    last_alert_count = 0

    try:
        while True:
            from app.capture.realtime_processor import get_processor
            from app.capture.live_capture import get_capture_stats

            proc = get_processor(session_id)

            if proc is None:
                # Check if the sniffer is still running (no processor = not started yet or stopped)
                raw_stats = get_capture_stats(session_id)
                if raw_stats is None:
                    await websocket.send_text(json.dumps({
                        "type": "session_ended",
                        "session_id": session_id,
                    }))
                    break
                await asyncio.sleep(0.2)
                continue

            # ── Drain packet queue (up to 500 per tick) ──────────────────────
            sent = 0
            while sent < 500:
                try:
                    msg = proc.packet_output_queue.get_nowait()
                    await websocket.send_text(json.dumps(msg, default=str))
                    sent += 1
                except _queue.Empty:
                    break

            # ── Stats snapshot every second ────────────────────────────────
            now = time.monotonic()
            if now - last_stats_ts >= 1.0:
                snap = proc.get_stats_snapshot()
                await websocket.send_text(json.dumps(snap, default=str))
                last_stats_ts = now

                # Push any new inline alerts
                alerts = proc.get_alerts()
                if len(alerts) > last_alert_count:
                    for alert in alerts[last_alert_count:]:
                        await websocket.send_text(json.dumps(alert, default=str))
                    last_alert_count = len(alerts)

            await asyncio.sleep(0.05)  # 20 Hz poll — stays well within cache window

    except WebSocketDisconnect:
        logger.info(f"[WS] Live client disconnected from session {session_id}")
    except Exception as e:
        logger.warning(f"[WS] Live stream error for session {session_id}: {e}")


# ── Push helpers (called from detection pipeline) ─────────────────────────────

async def push_alert(alert_dict: dict):
    """Push a new alert to all connected alert subscribers."""
    await manager.broadcast_alert({"type": "new_alert", "data": alert_dict})
