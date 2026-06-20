from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from sqlalchemy.orm import Session
from app.database import get_db
from app.core.security import get_current_user
from app.models.case import Case
from app.models.alert import Alert
from app.models.evidence import Evidence
from app.models.packet_flow import PacketFlow
from app.forensics.report_generator import generate_case_report
from sqlalchemy import func

router = APIRouter()


@router.get("/case/{case_id}/pdf")
def generate_report(
    case_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    alerts = db.query(Alert).filter(Alert.case_id == case_id).all()
    evidence_items = db.query(Evidence).filter(Evidence.case_id == case_id).all()

    # Flow summary for the case's linked sessions
    session_ids = [s.id for s in case.sessions]
    total_flows = 0
    total_bytes = 0
    if session_ids:
        total_flows = db.query(func.count(PacketFlow.id)).filter(
            PacketFlow.session_id.in_(session_ids)
        ).scalar() or 0
        result = db.query(
            func.sum(PacketFlow.fwd_bytes + PacketFlow.bwd_bytes)
        ).filter(PacketFlow.session_id.in_(session_ids)).scalar() or 0
        total_bytes = result

    flows_summary = {
        "total_flows": total_flows,
        "total_bytes": total_bytes,
        "total_bytes_human": _human_bytes(total_bytes),
    }

    alert_dicts = [
        {
            "title": a.title,
            "severity": a.severity.value,
            "attack_category": a.attack_category.value,
            "detected_at": a.detected_at.isoformat() if a.detected_at else "",
            "src_ip": a.src_ip,
            "dst_ip": a.dst_ip,
            "protocol": a.protocol,
            "dst_port": a.dst_port,
            "detection_method": a.detection_method.value if a.detection_method else None,
            "mitre_technique": a.mitre_technique,
            "mitre_tactic": a.mitre_tactic,
            "confidence": a.confidence,
            "investigator_summary": a.investigator_summary,
            "recommended_action": a.recommended_action,
        }
        for a in alerts
    ]

    evidence_dicts = [
        {
            "evidence_number": e.evidence_number,
            "evidence_type": e.evidence_type.value,
            "title": e.title,
            "sha256_hash": e.sha256_hash,
            "collected_by_id": e.collected_by_id,
            "collected_at": e.collected_at.isoformat() if e.collected_at else "",
            "is_sealed": e.is_sealed,
        }
        for e in evidence_items
    ]

    case_dict = {
        "case_number": case.case_number,
        "fir_number": case.fir_number,
        "title": case.title,
        "description": case.description,
        "incident_type": case.incident_type,
        "priority": case.priority.value,
        "status": case.status.value,
    }

    investigator_dict = {
        "full_name": current_user.full_name,
        "badge_number": current_user.badge_number,
        "department": current_user.department,
        "email": current_user.email,
    }

    pdf_bytes = generate_case_report(
        case_data=case_dict,
        alerts=alert_dicts,
        evidence_items=evidence_dicts,
        flows_summary=flows_summary,
        investigator=investigator_dict,
    )

    filename = f"forensic_report_{case.case_number.replace('-', '_')}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _human_bytes(b: int) -> str:
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if b < 1024:
            return f"{b:.1f} {unit}"
        b /= 1024
    return f"{b:.1f} PB"
