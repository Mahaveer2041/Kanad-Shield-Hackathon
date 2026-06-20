from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func, desc
from datetime import datetime, timezone, timedelta
from app.database import get_db
from app.core.security import get_current_user
from app.models.alert import Alert, AlertSeverity, AlertStatus
from app.models.packet_flow import PacketFlow, CaptureSession
from app.models.case import Case

router = APIRouter()


@router.get("/summary")
def dashboard_summary(db: Session = Depends(get_db), current_user=Depends(get_current_user)):
    """Top-level stats for the main dashboard."""
    now = datetime.now(timezone.utc)
    last_24h = now - timedelta(hours=24)

    total_alerts = db.query(func.count(Alert.id)).scalar() or 0
    open_alerts = db.query(func.count(Alert.id)).filter(Alert.status == AlertStatus.open).scalar() or 0
    critical_alerts = db.query(func.count(Alert.id)).filter(
        Alert.severity == AlertSeverity.critical,
        Alert.status == AlertStatus.open,
    ).scalar() or 0
    alerts_24h = db.query(func.count(Alert.id)).filter(Alert.detected_at >= last_24h).scalar() or 0

    total_flows = db.query(func.count(PacketFlow.id)).scalar() or 0
    total_bytes = db.query(func.sum(PacketFlow.fwd_bytes + PacketFlow.bwd_bytes)).scalar() or 0
    active_sessions = db.query(func.count(CaptureSession.id)).filter(CaptureSession.status == "running").scalar() or 0

    open_cases = db.query(func.count(Case.id)).filter(Case.status.in_(["open", "active"])).scalar() or 0

    return {
        "alerts": {
            "total": total_alerts,
            "open": open_alerts,
            "critical_open": critical_alerts,
            "last_24h": alerts_24h,
        },
        "traffic": {
            "total_flows": total_flows,
            "total_bytes": total_bytes,
            "total_bytes_human": _human_bytes(total_bytes),
            "active_sessions": active_sessions,
        },
        "cases": {
            "open": open_cases,
        },
    }


@router.get("/recent-alerts")
def recent_alerts(
    limit: int = 20,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    alerts = (
        db.query(Alert)
        .filter(Alert.status == AlertStatus.open)
        .order_by(desc(Alert.detected_at))
        .limit(limit)
        .all()
    )
    return [
        {
            "id": a.id,
            "title": a.title,
            "severity": a.severity.value,
            "attack_category": a.attack_category.value,
            "src_ip": a.src_ip,
            "dst_ip": a.dst_ip,
            "detected_at": a.detected_at.isoformat(),
        }
        for a in alerts
    ]


@router.get("/traffic-trend")
def traffic_trend(
    hours: int = 24,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """Hourly traffic volume for the trend chart."""
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=hours)
    flows = (
        db.query(PacketFlow)
        .filter(PacketFlow.start_time >= since)
        .all()
    )
    buckets = {}
    for f in flows:
        if not f.start_time:
            continue
        hour_key = f.start_time.strftime("%Y-%m-%dT%H:00:00Z")
        if hour_key not in buckets:
            buckets[hour_key] = {"time": hour_key, "bytes": 0, "flows": 0, "alerts": 0}
        buckets[hour_key]["bytes"] += (f.fwd_bytes or 0) + (f.bwd_bytes or 0)
        buckets[hour_key]["flows"] += 1
        buckets[hour_key]["alerts"] += len(f.alerts)

    return {"data": sorted(buckets.values(), key=lambda x: x["time"])}


@router.get("/top-talkers")
def top_talkers(
    limit: int = 10,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    rows = (
        db.query(
            PacketFlow.src_ip,
            func.sum(PacketFlow.fwd_bytes).label("total_bytes"),
            func.count(PacketFlow.id).label("flow_count"),
        )
        .group_by(PacketFlow.src_ip)
        .order_by(desc("total_bytes"))
        .limit(limit)
        .all()
    )
    return [{"ip": r.src_ip, "bytes": r.total_bytes or 0, "flows": r.flow_count} for r in rows]


@router.get("/protocol-breakdown")
def protocol_breakdown(db: Session = Depends(get_db), current_user=Depends(get_current_user)):
    rows = (
        db.query(PacketFlow.protocol, func.count(PacketFlow.id).label("count"))
        .group_by(PacketFlow.protocol)
        .all()
    )
    return [{"protocol": str(r.protocol), "count": r.count} for r in rows]


@router.get("/attack-distribution")
def attack_distribution(db: Session = Depends(get_db), current_user=Depends(get_current_user)):
    from app.models.alert import AttackCategory
    rows = (
        db.query(Alert.attack_category, func.count(Alert.id).label("count"))
        .group_by(Alert.attack_category)
        .all()
    )
    return [{"category": r.attack_category.value if r.attack_category else "unknown", "count": r.count} for r in rows]


@router.get("/threat-briefing")
def threat_briefing(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """Threat briefing — RevealX-style summary of active attack campaigns."""
    from app.models.alert import AttackCategory

    now = datetime.now(timezone.utc)
    last_24h = now - timedelta(hours=24)

    # Active campaigns = open alerts in last 24h grouped by category
    rows = (
        db.query(
            Alert.attack_category,
            Alert.severity,
            func.count(Alert.id).label("cnt"),
            func.count(Alert.src_ip.distinct()).label("sources"),
            func.max(Alert.detected_at).label("last_seen"),
        )
        .filter(Alert.status == AlertStatus.open, Alert.detected_at >= last_24h)
        .group_by(Alert.attack_category, Alert.severity)
        .order_by(desc("cnt"))
        .all()
    )

    # Aggregate by category
    campaigns: dict = {}
    for row in rows:
        cat = row.attack_category.value if row.attack_category else "unknown"
        sev = row.severity.value if row.severity else "info"
        if cat not in campaigns:
            campaigns[cat] = {"category": cat, "total": 0, "sources": 0,
                              "max_severity": "info", "last_seen": None}
        campaigns[cat]["total"] += row.cnt
        campaigns[cat]["sources"] = max(campaigns[cat]["sources"], row.sources)
        # Track highest severity
        sev_rank = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
        if sev_rank.get(sev, 0) > sev_rank.get(campaigns[cat]["max_severity"], 0):
            campaigns[cat]["max_severity"] = sev
        if row.last_seen:
            ls = row.last_seen.isoformat()
            if not campaigns[cat]["last_seen"] or ls > campaigns[cat]["last_seen"]:
                campaigns[cat]["last_seen"] = ls

    campaign_list = sorted(campaigns.values(), key=lambda c: c["total"], reverse=True)

    # Top attacked destination IPs in last 24h
    top_targets = (
        db.query(Alert.dst_ip, func.count(Alert.id).label("cnt"))
        .filter(Alert.dst_ip.isnot(None), Alert.detected_at >= last_24h)
        .group_by(Alert.dst_ip)
        .order_by(desc("cnt"))
        .limit(5)
        .all()
    )

    # Top source IPs
    top_sources = (
        db.query(Alert.src_ip, func.count(Alert.id).label("cnt"))
        .filter(Alert.src_ip.isnot(None), Alert.detected_at >= last_24h)
        .group_by(Alert.src_ip)
        .order_by(desc("cnt"))
        .limit(5)
        .all()
    )

    # Trend: alerts per hour last 6h
    last_6h = now - timedelta(hours=6)
    hourly_rows = (
        db.query(Alert)
        .filter(Alert.detected_at >= last_6h)
        .all()
    )
    hourly: dict = {}
    for a in hourly_rows:
        if a.detected_at:
            bucket = a.detected_at.strftime("%Y-%m-%dT%H:00:00Z")
            hourly[bucket] = hourly.get(bucket, 0) + 1

    threat_score_raw = sum(
        {"critical": 10, "high": 5, "medium": 2, "low": 1}.get(c["max_severity"], 0) * c["total"]
        for c in campaign_list
    )
    overall_score = min(100, round(threat_score_raw / max(1, len(campaign_list)), 1))

    return {
        "generated_at": now.isoformat(),
        "overall_threat_score": overall_score,
        "active_campaigns": campaign_list[:10],
        "top_targets": [{"ip": r[0], "alert_count": r[1]} for r in top_targets],
        "top_sources": [{"ip": r[0], "alert_count": r[1]} for r in top_sources],
        "alert_trend_6h": [{"time": t, "count": c} for t, c in sorted(hourly.items())],
    }


@router.get("/session-summary")
def session_summary(db: Session = Depends(get_db), current_user=Depends(get_current_user)):
    """Breakdown of sessions by type and status — separates live captures from PCAP imports."""
    live_running = db.query(func.count(CaptureSession.id)).filter(
        CaptureSession.session_type == "live", CaptureSession.status == "running"
    ).scalar() or 0
    live_total = db.query(func.count(CaptureSession.id)).filter(
        CaptureSession.session_type == "live"
    ).scalar() or 0
    pcap_total = db.query(func.count(CaptureSession.id)).filter(
        CaptureSession.session_type == "pcap"
    ).scalar() or 0
    pcap_completed = db.query(func.count(CaptureSession.id)).filter(
        CaptureSession.session_type == "pcap", CaptureSession.status == "completed"
    ).scalar() or 0
    pcap_analysing = db.query(func.count(CaptureSession.id)).filter(
        CaptureSession.session_type == "pcap", CaptureSession.status == "analysing"
    ).scalar() or 0

    # Alert counts split by session type
    live_alert_q = (
        db.query(func.count(Alert.id))
        .join(CaptureSession, Alert.session_id == CaptureSession.id)
        .filter(CaptureSession.session_type == "live", Alert.status == AlertStatus.open)
        .scalar() or 0
    )
    pcap_alert_q = (
        db.query(func.count(Alert.id))
        .join(CaptureSession, Alert.session_id == CaptureSession.id)
        .filter(CaptureSession.session_type == "pcap", Alert.status == AlertStatus.open)
        .scalar() or 0
    )

    return {
        "live": {"running": live_running, "total": live_total, "open_alerts": live_alert_q},
        "pcap": {"total": pcap_total, "completed": pcap_completed, "analysing": pcap_analysing, "open_alerts": pcap_alert_q},
    }


@router.get("/geo-distribution")
def geo_distribution(db: Session = Depends(get_db), current_user=Depends(get_current_user)):
    """
    Source country distribution from flows with GeoIP lat/lon.
    Falls back to live lookup for any IPs not yet in the DB country field.
    """
    from app.geoip import lookup as geo_lookup

    # Flows with country already resolved in DB
    db_rows = (
        db.query(
            PacketFlow.src_country,
            func.count(PacketFlow.id).label("connections"),
        )
        .filter(PacketFlow.src_country.isnot(None), PacketFlow.src_country != "")
        .group_by(PacketFlow.src_country)
        .order_by(desc("connections"))
        .limit(50)
        .all()
    )

    # Alert counts by country (from alerts that have src_country resolved)
    alert_country_rows = (
        db.query(
            PacketFlow.src_country,
            func.count(Alert.id).label("alerts"),
        )
        .join(Alert, Alert.src_ip == PacketFlow.src_ip)
        .filter(PacketFlow.src_country.isnot(None), PacketFlow.src_country != "")
        .group_by(PacketFlow.src_country)
        .all()
    )
    alert_by_country = {r.src_country: r.alerts for r in alert_country_rows}

    if not db_rows:
        # GeoIP not yet populated in DB — live-resolve a sample of distinct src IPs
        sample_ips = (
            db.query(PacketFlow.src_ip.distinct())
            .filter(PacketFlow.src_ip.isnot(None))
            .limit(200)
            .all()
        )
        country_acc: dict = {}
        for (ip,) in sample_ips:
            geo = geo_lookup(ip)
            if not geo or not geo["country_code"]:
                continue
            cc = geo["country_code"]
            if cc not in country_acc:
                country_acc[cc] = {
                    "country_code": cc,
                    "country_name": geo["country_name"],
                    "connections": 0,
                    "alerts": 0,
                    "lat": geo["lat"],
                    "lon": geo["lon"],
                }
            country_acc[cc]["connections"] += 1

        if not country_acc:
            public_flows = db.query(func.count(PacketFlow.id)).filter(PacketFlow.src_ip.isnot(None)).scalar() or 0
            return {"has_data": False, "countries": [], "public_flows": public_flows}

        countries = sorted(country_acc.values(), key=lambda x: -x["connections"])[:30]
        return {"has_data": True, "countries": countries, "source": "live_sample"}

    # Build one geo lookup per unique country to get lat/lon
    geo_meta: dict = {}
    sample_per_country = (
        db.query(PacketFlow.src_country, PacketFlow.src_ip)
        .filter(PacketFlow.src_country.isnot(None), PacketFlow.src_country != "")
        .distinct(PacketFlow.src_country)
        .all()
    )
    for cc, ip in sample_per_country:
        if cc and cc not in geo_meta:
            geo = geo_lookup(ip or "")
            if geo:
                geo_meta[cc] = {"lat": geo["lat"], "lon": geo["lon"], "country_name": geo["country_name"]}

    countries = []
    for r in db_rows:
        cc = r.src_country
        meta = geo_meta.get(cc, {})
        countries.append({
            "country_code": cc,
            "country_name": meta.get("country_name", cc),
            "connections": r.connections,
            "alerts": alert_by_country.get(cc, 0),
            "lat": meta.get("lat"),
            "lon": meta.get("lon"),
        })

    return {"has_data": True, "countries": countries, "source": "db"}


def _human_bytes(b: int) -> str:
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if b < 1024:
            return f"{b:.1f} {unit}"
        b /= 1024
    return f"{b:.1f} PB"
