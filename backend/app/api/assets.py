"""
Asset Inventory API — RevealX-inspired device discovery and profiling.
Aggregates all unique IPs from flows, computes risk scores, and surfaces
per-asset behavioral stats.
"""
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from sqlalchemy import func, desc, or_
from typing import Optional
import ipaddress

from app.database import get_db
from app.core.security import get_current_user
from app.models.packet_flow import PacketFlow
from app.models.alert import Alert, AlertSeverity

router = APIRouter()

# RFC-1918 + loopback private ranges
_PRIVATE = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
]


def _is_internal(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in _PRIVATE)
    except ValueError:
        return False


def _risk_score(alert_rows: list) -> float:
    """Weighted severity score normalized to 0–100."""
    weights = {"critical": 25, "high": 10, "medium": 4, "low": 1, "info": 0}
    raw = sum(weights.get(sev or "info", 0) for sev in alert_rows)
    return min(100.0, round(raw, 1))


def _risk_label(score: float) -> str:
    if score >= 75:
        return "critical"
    if score >= 40:
        return "high"
    if score >= 15:
        return "medium"
    if score > 0:
        return "low"
    return "none"


def _classify_role(ip: str, dst_ports: set) -> str:
    """Rough role classification by well-known destination ports."""
    server_ports = {80, 443, 8080, 8443, 22, 21, 25, 53, 110, 143, 3306, 5432, 27017, 6379, 3389}
    if dst_ports & server_ports:
        return "server"
    if 53 in dst_ports:
        return "dns_server"
    if not _is_internal(ip):
        return "external"
    return "workstation"


@router.get("/")
def list_assets(
    search: Optional[str] = None,
    risk_level: Optional[str] = Query(None, description="none|low|medium|high|critical"),
    asset_type: Optional[str] = Query(None, description="internal|external"),
    sort_by: str = Query("risk_score", description="risk_score|alert_count|bytes|last_seen"),
    limit: int = Query(100, le=500),
    offset: int = 0,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """Return discovered assets with risk scores and behavioral stats."""

    # All unique src IPs from flows
    src_rows = db.query(
        PacketFlow.src_ip.label("ip"),
        func.count(PacketFlow.id).label("flow_count"),
        func.sum(PacketFlow.fwd_bytes + PacketFlow.bwd_bytes).label("total_bytes"),
        func.sum(PacketFlow.fwd_bytes).label("bytes_sent"),
        func.sum(PacketFlow.bwd_bytes).label("bytes_recv"),
        func.min(PacketFlow.start_time).label("first_seen"),
        func.max(PacketFlow.end_time).label("last_seen"),
    ).group_by(PacketFlow.src_ip).all()

    # Unique dst IPs (external targets not also a source)
    dst_ips_only = db.query(PacketFlow.dst_ip).filter(
        ~PacketFlow.dst_ip.in_(db.query(PacketFlow.src_ip))
    ).distinct().all()
    dst_extra = {r[0] for r in dst_ips_only}

    # Alert counts + severities per IP
    alert_q = db.query(
        Alert.src_ip, Alert.severity,
        func.count(Alert.id).label("cnt"),
    ).group_by(Alert.src_ip, Alert.severity).all()

    ip_alert_sev: dict = {}  # ip -> list of severity strings
    ip_alert_cnt: dict = {}  # ip -> total alerts
    for src_ip, sev, cnt in alert_q:
        if not src_ip:
            continue
        ip_alert_sev.setdefault(src_ip, [])
        ip_alert_sev[src_ip].extend([sev.value if sev else "info"] * cnt)
        ip_alert_cnt[src_ip] = ip_alert_cnt.get(src_ip, 0) + cnt

    # Destination ports per IP (for role classification)
    port_q = db.query(
        PacketFlow.src_ip,
        func.array_agg(PacketFlow.dst_port.distinct()),
    ).group_by(PacketFlow.src_ip).all()
    ip_ports: dict = {r[0]: set(p for p in (r[1] or []) if p) for r in port_q}

    # Build asset list
    assets = []
    seen_ips: set = set()

    for row in src_rows:
        ip = row.ip
        if not ip:
            continue
        seen_ips.add(ip)
        sevs = ip_alert_sev.get(ip, [])
        risk = _risk_score(sevs)
        role = _classify_role(ip, ip_ports.get(ip, set()))
        internal = _is_internal(ip)
        assets.append({
            "ip": ip,
            "is_internal": internal,
            "asset_type": "internal" if internal else "external",
            "role": role,
            "flow_count": row.flow_count or 0,
            "total_bytes": row.total_bytes or 0,
            "bytes_sent": row.bytes_sent or 0,
            "bytes_recv": row.bytes_recv or 0,
            "alert_count": ip_alert_cnt.get(ip, 0),
            "risk_score": risk,
            "risk_level": _risk_label(risk),
            "first_seen": row.first_seen.isoformat() if row.first_seen else None,
            "last_seen": row.last_seen.isoformat() if row.last_seen else None,
        })

    # Add dst-only IPs as external assets
    for ip in dst_extra:
        if ip in seen_ips or not ip:
            continue
        seen_ips.add(ip)
        sevs = ip_alert_sev.get(ip, [])
        risk = _risk_score(sevs)
        assets.append({
            "ip": ip,
            "is_internal": _is_internal(ip),
            "asset_type": "internal" if _is_internal(ip) else "external",
            "role": "external" if not _is_internal(ip) else "workstation",
            "flow_count": 0,
            "total_bytes": 0,
            "bytes_sent": 0,
            "bytes_recv": 0,
            "alert_count": ip_alert_cnt.get(ip, 0),
            "risk_score": risk,
            "risk_level": _risk_label(risk),
            "first_seen": None,
            "last_seen": None,
        })

    # Filter
    if search:
        assets = [a for a in assets if search in a["ip"]]
    if risk_level:
        assets = [a for a in assets if a["risk_level"] == risk_level]
    if asset_type:
        assets = [a for a in assets if a["asset_type"] == asset_type]

    # Sort
    rev = True
    if sort_by == "last_seen":
        assets.sort(key=lambda a: a["last_seen"] or "", reverse=True)
    elif sort_by == "alert_count":
        assets.sort(key=lambda a: a["alert_count"], reverse=True)
    elif sort_by == "bytes":
        assets.sort(key=lambda a: a["total_bytes"], reverse=True)
    else:
        assets.sort(key=lambda a: a["risk_score"], reverse=True)

    total = len(assets)
    return {
        "total": total,
        "assets": assets[offset: offset + limit],
        "summary": {
            "total": total,
            "internal": sum(1 for a in assets if a["is_internal"]),
            "external": sum(1 for a in assets if not a["is_internal"]),
            "high_risk": sum(1 for a in assets if a["risk_score"] >= 40),
            "critical_risk": sum(1 for a in assets if a["risk_score"] >= 75),
        },
    }


@router.get("/{ip}/profile")
def asset_profile(
    ip: str,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """Deep profile for a single IP: all flows, alerts, protocols, timeline."""
    # Flows where this IP is src or dst
    flows = db.query(PacketFlow).filter(
        or_(PacketFlow.src_ip == ip, PacketFlow.dst_ip == ip)
    ).order_by(desc(PacketFlow.start_time)).limit(200).all()

    # Alerts
    alerts = db.query(Alert).filter(
        or_(Alert.src_ip == ip, Alert.dst_ip == ip)
    ).order_by(desc(Alert.detected_at)).limit(50).all()

    # Protocol breakdown
    proto_q = db.query(
        PacketFlow.protocol, func.count(PacketFlow.id).label("cnt")
    ).filter(or_(PacketFlow.src_ip == ip, PacketFlow.dst_ip == ip)).group_by(PacketFlow.protocol).all()

    # Top peers (IPs this asset communicates with)
    peers_as_src = db.query(
        PacketFlow.dst_ip.label("peer"),
        func.count(PacketFlow.id).label("cnt"),
        func.sum(PacketFlow.fwd_bytes).label("bytes"),
    ).filter(PacketFlow.src_ip == ip).group_by(PacketFlow.dst_ip).order_by(desc("cnt")).limit(10).all()

    peers_as_dst = db.query(
        PacketFlow.src_ip.label("peer"),
        func.count(PacketFlow.id).label("cnt"),
        func.sum(PacketFlow.bwd_bytes).label("bytes"),
    ).filter(PacketFlow.dst_ip == ip).group_by(PacketFlow.src_ip).order_by(desc("cnt")).limit(10).all()

    # Activity timeline (hourly)
    timeline: dict = {}
    for f in flows:
        if f.start_time:
            bucket = f.start_time.strftime("%Y-%m-%dT%H:00:00Z")
            timeline[bucket] = timeline.get(bucket, 0) + 1

    # Severity counts from alerts
    sevs = [a.severity.value if a.severity else "info" for a in alerts]
    risk = _risk_score(sevs)

    # Top destination ports
    dst_ports = db.query(
        PacketFlow.dst_port, func.count(PacketFlow.id).label("cnt")
    ).filter(PacketFlow.src_ip == ip).group_by(PacketFlow.dst_port).order_by(desc("cnt")).limit(20).all()

    return {
        "ip": ip,
        "is_internal": _is_internal(ip),
        "risk_score": risk,
        "risk_level": _risk_label(risk),
        "total_flows": len(flows),
        "total_alerts": len(alerts),
        "protocols": [{"protocol": str(r[0]) if r[0] else "unknown", "count": r[1]} for r in proto_q],
        "peers_contacted": [{"ip": r.peer, "flows": r.cnt, "bytes": r.bytes or 0} for r in peers_as_src],
        "peers_received_from": [{"ip": r.peer, "flows": r.cnt, "bytes": r.bytes or 0} for r in peers_as_dst],
        "top_dst_ports": [{"port": r[0], "count": r[1]} for r in dst_ports if r[0]],
        "activity_timeline": [{"time": t, "flows": c} for t, c in sorted(timeline.items())],
        "recent_alerts": [
            {
                "id": a.id,
                "title": a.title,
                "severity": a.severity.value if a.severity else "unknown",
                "category": a.attack_category.value if a.attack_category else "unknown",
                "src_ip": a.src_ip,
                "dst_ip": a.dst_ip,
                "mitre_technique": a.mitre_technique,
                "mitre_tactic": a.mitre_tactic,
                "detected_at": str(a.detected_at),
                "status": a.status.value if a.status else "open",
            }
            for a in alerts
        ],
    }
