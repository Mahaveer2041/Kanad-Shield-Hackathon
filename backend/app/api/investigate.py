from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from sqlalchemy import or_, and_
from typing import Optional
from datetime import datetime
from app.database import get_db
from app.core.security import get_current_user
from app.models.packet_flow import PacketFlow
from app.models.alert import Alert
from app.schemas.capture import FlowOut, FlowFilter

router = APIRouter()


@router.get("/flows", response_model=list[FlowOut])
def search_flows(
    src_ip: Optional[str] = None,
    dst_ip: Optional[str] = None,
    protocol: Optional[str] = None,
    dst_port: Optional[int] = None,
    session_id: Optional[int] = None,
    from_time: Optional[datetime] = None,
    to_time: Optional[datetime] = None,
    min_bytes: Optional[int] = None,
    has_alert: Optional[bool] = None,
    limit: int = Query(default=200, le=2000),
    offset: int = 0,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    q = db.query(PacketFlow)
    if src_ip:
        q = q.filter(PacketFlow.src_ip == src_ip)
    if dst_ip:
        q = q.filter(PacketFlow.dst_ip == dst_ip)
    if protocol:
        q = q.filter(PacketFlow.protocol == protocol.upper())
    if dst_port:
        q = q.filter(PacketFlow.dst_port == dst_port)
    if session_id:
        q = q.filter(PacketFlow.session_id == session_id)
    if from_time:
        q = q.filter(PacketFlow.start_time >= from_time)
    if to_time:
        q = q.filter(PacketFlow.start_time <= to_time)
    if min_bytes is not None:
        q = q.filter((PacketFlow.fwd_bytes + PacketFlow.bwd_bytes) >= min_bytes)
    if has_alert:
        q = q.filter(PacketFlow.alerts.any())

    flows = q.order_by(PacketFlow.start_time.desc()).offset(offset).limit(limit).all()
    return [FlowOut.model_validate(f) for f in flows]


@router.get("/timeline/{session_id}")
def get_timeline(
    session_id: int,
    interval_seconds: int = 60,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """Returns time-bucketed traffic + threat breakdown for timeline visualisation."""
    flows = (
        db.query(PacketFlow)
        .filter(PacketFlow.session_id == session_id)
        .order_by(PacketFlow.start_time)
        .all()
    )
    if not flows:
        return {"buckets": [], "events": []}

    SEV_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1}

    buckets: dict = {}
    events = []

    for f in flows:
        if not f.start_time:
            continue
        bucket_ts = int(f.start_time.timestamp() // interval_seconds) * interval_seconds
        if bucket_ts not in buckets:
            buckets[bucket_ts] = {
                "ts": bucket_ts,
                "bytes": 0, "packets": 0, "flows": 0,
                "alerts": 0, "critical": 0, "high": 0, "medium": 0, "low": 0,
                "threat_score": 0,
                "categories": set(),
            }
        b = buckets[bucket_ts]
        b["bytes"]   += (f.fwd_bytes or 0) + (f.bwd_bytes or 0)
        b["packets"] += (f.fwd_packets or 0) + (f.bwd_packets or 0)
        b["flows"]   += 1

        for a in f.alerts:
            sev = a.severity.value if a.severity else "low"
            b["alerts"] += 1
            b[sev] = b.get(sev, 0) + 1
            b["threat_score"] += SEV_WEIGHT.get(sev, 1)
            cat = a.attack_category.value if a.attack_category else "unknown"
            b["categories"].add(cat)
            events.append({
                "ts": int(f.start_time.timestamp()),
                "severity": sev,
                "category": cat,
                "title": a.title,
                "src_ip": a.src_ip,
                "dst_ip": a.dst_ip,
                "rule_id": a.rule_id,
                "mitre": a.mitre_technique,
            })

    result_buckets = []
    for b in sorted(buckets.values(), key=lambda x: x["ts"]):
        b["categories"] = sorted(b["categories"])
        b["threat_score"] = min(b["threat_score"], 100)
        result_buckets.append(b)

    return {"buckets": result_buckets, "events": events}


@router.get("/graph/{session_id}")
def get_network_graph(
    session_id: int,
    limit: int = 500,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """Returns nodes and edges for the D3 force-directed graph visualisation."""
    flows = (
        db.query(PacketFlow)
        .filter(PacketFlow.session_id == session_id)
        .limit(limit)
        .all()
    )

    nodes: dict = {}
    edges = []

    for f in flows:
        for ip in [f.src_ip, f.dst_ip]:
            if ip not in nodes:
                nodes[ip] = {
                    "id": ip,
                    "ip": ip,
                    "bytes": 0,
                    "flow_count": 0,
                    "alert_count": 0,
                    "is_internal": _is_internal(ip),
                }
            nodes[ip]["bytes"] += (f.fwd_bytes or 0) + (f.bwd_bytes or 0)
            nodes[ip]["flow_count"] += 1
            nodes[ip]["alert_count"] += len(f.alerts)

        alert_count = len(f.alerts)
        edges.append({
            "source": f.src_ip,
            "target": f.dst_ip,
            "protocol": f.protocol.value if f.protocol else "OTHER",
            "bytes": (f.fwd_bytes or 0) + (f.bwd_bytes or 0),
            "packets": (f.fwd_packets or 0) + (f.bwd_packets or 0),
            "alert_count": alert_count,
            "has_alert": alert_count > 0,
        })

    return {"nodes": list(nodes.values()), "edges": edges}


@router.get("/ip-profile/{ip}")
def ip_profile(ip: str, db: Session = Depends(get_db), current_user=Depends(get_current_user)):
    """Full profile of an IP: accurate aggregated stats + recent flows and alerts."""
    from sqlalchemy import func, desc

    # ── Accurate totals via SQL aggregation (no row limit) ─────────────────────
    src_agg = db.query(
        func.count(PacketFlow.id).label("flows"),
        func.coalesce(func.sum(PacketFlow.fwd_bytes), 0).label("bytes_sent"),
        func.coalesce(func.sum(PacketFlow.bwd_bytes), 0).label("bytes_recv"),
        func.min(PacketFlow.start_time).label("first_seen"),
        func.max(PacketFlow.end_time).label("last_seen"),
    ).filter(PacketFlow.src_ip == ip).one()

    dst_agg = db.query(
        func.count(PacketFlow.id).label("flows"),
        func.coalesce(func.sum(PacketFlow.bwd_bytes), 0).label("bytes_sent"),
        func.coalesce(func.sum(PacketFlow.fwd_bytes), 0).label("bytes_recv"),
        func.min(PacketFlow.start_time).label("first_seen"),
        func.max(PacketFlow.end_time).label("last_seen"),
    ).filter(PacketFlow.dst_ip == ip).one()

    total_flows  = (src_agg.flows or 0) + (dst_agg.flows or 0)
    bytes_sent   = (src_agg.bytes_sent or 0) + (dst_agg.bytes_sent or 0)
    bytes_recv   = (src_agg.bytes_recv or 0) + (dst_agg.bytes_recv or 0)
    first_seen   = min(t for t in [src_agg.first_seen, dst_agg.first_seen] if t) if any([src_agg.first_seen, dst_agg.first_seen]) else None
    last_seen    = max(t for t in [src_agg.last_seen,  dst_agg.last_seen]  if t) if any([src_agg.last_seen,  dst_agg.last_seen])  else None

    # ── Accurate alert totals ──────────────────────────────────────────────────
    alert_total = db.query(func.count(Alert.id)).filter(
        or_(Alert.src_ip == ip, Alert.dst_ip == ip)
    ).scalar() or 0

    # Severity breakdown
    sev_rows = db.query(Alert.severity, func.count(Alert.id)).filter(
        or_(Alert.src_ip == ip, Alert.dst_ip == ip)
    ).group_by(Alert.severity).all()
    severity_breakdown = {r[0].value if r[0] else "unknown": r[1] for r in sev_rows}

    # Category breakdown
    cat_rows = db.query(Alert.attack_category, func.count(Alert.id)).filter(
        or_(Alert.src_ip == ip, Alert.dst_ip == ip)
    ).group_by(Alert.attack_category).order_by(desc(func.count(Alert.id))).all()
    top_categories = [
        {"category": r[0].value if r[0] else "unknown", "count": r[1]}
        for r in cat_rows
    ]

    # ── Protocol breakdown ─────────────────────────────────────────────────────
    proto_rows = db.query(PacketFlow.protocol, func.count(PacketFlow.id)).filter(
        or_(PacketFlow.src_ip == ip, PacketFlow.dst_ip == ip)
    ).group_by(PacketFlow.protocol).all()
    protocols = {str(r[0].value if r[0] else "OTHER"): r[1] for r in proto_rows}

    # ── Top peers ──────────────────────────────────────────────────────────────
    peer_rows = db.query(
        PacketFlow.dst_ip.label("peer"), func.count(PacketFlow.id).label("cnt")
    ).filter(PacketFlow.src_ip == ip).group_by(PacketFlow.dst_ip).order_by(desc("cnt")).limit(20).all()
    top_peers = [{"ip": r.peer, "flows": r.cnt} for r in peer_rows]

    # ── Recent alerts (last 20) ────────────────────────────────────────────────
    recent_alerts = db.query(Alert).filter(
        or_(Alert.src_ip == ip, Alert.dst_ip == ip)
    ).order_by(desc(Alert.detected_at)).limit(20).all()

    return {
        "ip": ip,
        "is_internal": _is_internal(ip),
        "total_flows": total_flows,
        "bytes_sent": bytes_sent,
        "bytes_recv": bytes_recv,
        "total_bytes": bytes_sent + bytes_recv,
        "first_seen": first_seen.isoformat() if first_seen else None,
        "last_seen": last_seen.isoformat() if last_seen else None,
        "total_alerts": alert_total,
        "severity_breakdown": severity_breakdown,
        "top_categories": top_categories,
        "protocols": protocols,
        "top_peers": top_peers,
        "recent_alerts": [
            {
                "id": a.id,
                "title": a.title,
                "severity": a.severity.value if a.severity else "unknown",
                "category": a.attack_category.value if a.attack_category else "unknown",
                "src_ip": a.src_ip,
                "dst_ip": a.dst_ip,
                "mitre_technique": a.mitre_technique,
                "detected_at": str(a.detected_at),
                "status": a.status.value if a.status else "open",
            }
            for a in recent_alerts
        ],
    }


def _is_internal(ip: str) -> bool:
    try:
        parts = [int(p) for p in ip.split(".")]
        n = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]
        ranges = [(167772160, 184549375), (2886729728, 2887778303), (3232235520, 3232301055)]
        return any(lo <= n <= hi for lo, hi in ranges)
    except Exception:
        return False
