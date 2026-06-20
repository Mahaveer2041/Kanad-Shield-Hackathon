from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from typing import Optional
from datetime import datetime
from app.database import get_db
from app.core.security import get_current_user, require_analyst
from app.models.alert import Alert, AlertStatus, AlertSeverity, AttackCategory
from app.models.packet_flow import CaptureSession
from app.schemas.alert import AlertOut, AlertUpdate, AlertFilter


def _enrich(alert: Alert, db: Session) -> AlertOut:
    out = AlertOut.model_validate(alert)
    if alert.session_id:
        sess = db.query(CaptureSession.name).filter(CaptureSession.id == alert.session_id).scalar()
        out.session_name = sess
    return out

router = APIRouter()


@router.get("/", response_model=list[AlertOut])
def list_alerts(
    severity: Optional[AlertSeverity] = None,
    status: Optional[AlertStatus] = None,
    attack_category: Optional[AttackCategory] = None,
    src_ip: Optional[str] = None,
    dst_ip: Optional[str] = None,
    session_id: Optional[int] = None,
    case_id: Optional[int] = None,
    from_time: Optional[datetime] = None,
    to_time: Optional[datetime] = None,
    limit: int = Query(default=100, le=1000),
    offset: int = 0,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    q = db.query(Alert)
    if severity:
        q = q.filter(Alert.severity == severity)
    if status:
        q = q.filter(Alert.status == status)
    if attack_category:
        q = q.filter(Alert.attack_category == attack_category)
    if src_ip:
        q = q.filter(Alert.src_ip == src_ip)
    if dst_ip:
        q = q.filter(Alert.dst_ip == dst_ip)
    if session_id:
        q = q.filter(Alert.session_id == session_id)
    if case_id:
        q = q.filter(Alert.case_id == case_id)
    if from_time:
        q = q.filter(Alert.detected_at >= from_time)
    if to_time:
        q = q.filter(Alert.detected_at <= to_time)

    alerts = q.order_by(Alert.detected_at.desc()).offset(offset).limit(limit).all()
    return [_enrich(a, db) for a in alerts]


@router.get("/stats")
def alert_stats(db: Session = Depends(get_db), current_user=Depends(get_current_user)):
    from sqlalchemy import func
    total = db.query(func.count(Alert.id)).scalar()
    by_severity = db.query(Alert.severity, func.count(Alert.id)).group_by(Alert.severity).all()
    by_category = db.query(Alert.attack_category, func.count(Alert.id)).group_by(Alert.attack_category).all()
    by_status = db.query(Alert.status, func.count(Alert.id)).group_by(Alert.status).all()
    open_count = db.query(func.count(Alert.id)).filter(Alert.status == AlertStatus.open).scalar()
    return {
        "total": total,
        "open": open_count,
        "by_severity": {str(s): c for s, c in by_severity},
        "by_category": {str(c): n for c, n in by_category},
        "by_status": {str(s): c for s, c in by_status},
    }


@router.get("/{alert_id}", response_model=AlertOut)
def get_alert(alert_id: int, db: Session = Depends(get_db), current_user=Depends(get_current_user)):
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return _enrich(alert, db)


@router.patch("/{alert_id}", response_model=AlertOut)
def update_alert(
    alert_id: int,
    payload: AlertUpdate,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    from datetime import timezone
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    # Audit trail: append status change to analyst_notes automatically
    if payload.status and payload.status != alert.status:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        entry = f"\n[{ts}] {current_user.username}: {alert.status} → {payload.status}"
        alert.analyst_notes = (alert.analyst_notes or "") + entry

    for field, value in payload.model_dump(exclude_none=True).items():
        setattr(alert, field, value)
    db.commit()
    db.refresh(alert)
    return _enrich(alert, db)


@router.post("/{alert_id}/assign-case")
def assign_to_case(
    alert_id: int,
    case_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(require_analyst),
):
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.case_id = case_id
    alert.status = AlertStatus.investigating
    db.commit()
    return {"ok": True, "alert_id": alert_id, "case_id": case_id}
