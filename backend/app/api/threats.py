"""
Threat Intelligence & Detection API.
Provides: IOC lookup, session threat summary, MITRE ATT&CK coverage,
behavioral profile summary, beaconing analysis, and anomaly score export.
"""
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from sqlalchemy import func, desc
from typing import Optional

from app.database import get_db
from app.core.security import get_current_user
from app.models.alert import Alert, AttackCategory, AlertSeverity
from app.detection.threat_intel import get_threat_intel
from app.detection.dga_scorer import score_dga
from app.ml.anomaly_detector import get_detector

router = APIRouter()


# ── MITRE ATT&CK coverage matrix ───────────────────────────────────────────────
MITRE_MATRIX = [
    # (tactic, technique_id, technique_name, category_key)
    ("Reconnaissance",         "T1595", "Active Scanning",             "port_scan"),
    ("Initial Access",         "T1190", "Exploit Public-Facing App",   "exploit_attempt"),
    ("Initial Access",         "T1189", "Drive-by Compromise",         "exploit_attempt"),
    ("Execution",              "T1059", "Command & Script Interpreter", "exploit_attempt"),
    ("Persistence",            "T1547", "Boot Autostart Execution",    "anomaly"),
    ("Privilege Escalation",   "T1068", "Exploitation for Priv Esc",   "exploit_attempt"),
    ("Defense Evasion",        "T1550.002", "Pass the Hash",           "lateral_movement"),
    ("Credential Access",      "T1110", "Brute Force",                 "brute_force"),
    ("Credential Access",      "T1558.003", "Kerberoasting",           "lateral_movement"),
    ("Credential Access",      "T1557.002", "ARP Cache Poisoning",     "arp_spoofing"),
    ("Discovery",              "T1018", "Remote System Discovery",      "lateral_movement"),
    ("Lateral Movement",       "T1210", "Exploit Remote Services",     "exploit_attempt"),
    ("Collection",             "T1040", "Network Sniffing",            "tls_anomaly"),
    ("Command and Control",    "T1071.001", "Web Protocols (HTTP C2)", "beaconing"),
    ("Command and Control",    "T1071.004", "DNS",                     "dns_tunneling"),
    ("Command and Control",    "T1568.002", "DGA",                     "malware_callback"),
    ("Command and Control",    "T1095", "Non-Std Layer Protocol",      "icmp_covert_channel"),
    ("Exfiltration",           "T1041", "Exfil over C2 Channel",      "data_exfiltration"),
    ("Exfiltration",           "T1048", "Exfil over Alt Protocol",     "data_exfiltration"),
    ("Impact",                 "T1496", "Resource Hijacking",          "crypto_mining"),
    ("Impact",                 "T1499", "Endpoint DoS",                "ddos"),
    ("Impact",                 "T1498", "Network DoS",                 "ddos"),
]

# Severity color for frontend
SEVERITY_COLOR = {
    "critical": "#ef4444",
    "high":     "#f97316",
    "medium":   "#eab308",
    "low":      "#22c55e",
    "info":     "#64748b",
}


@router.get("/intel/check")
def threat_intel_check(
    ip: Optional[str] = Query(None),
    domain: Optional[str] = Query(None),
    hash: Optional[str] = Query(None),
    ja3: Optional[str] = Query(None),
    ua: Optional[str] = Query(None),
    payload: Optional[str] = Query(None),
    current_user=Depends(get_current_user),
):
    """Check one or more indicators against the threat intel database."""
    engine = get_threat_intel()
    results = {}

    if ip:
        m = engine.check_ip(ip)
        results["ip"] = {"indicator": ip, **m.to_dict()}

    if domain:
        m = engine.check_domain(domain)
        results["domain"] = {"indicator": domain, **m.to_dict()}
        # Also run DGA scoring
        dga = score_dga(domain)
        results["domain"]["dga_score"] = dga["score"]
        results["domain"]["is_dga"] = dga["is_dga"]
        results["domain"]["dga_reasons"] = dga.get("reasons", [])

    if hash:
        m = engine.check_hash(hash)
        results["hash"] = {"indicator": hash, **m.to_dict()}

    if ja3:
        m = engine.check_ja3(ja3)
        results["ja3"] = {"indicator": ja3, **m.to_dict()}

    if ua:
        m = engine.check_useragent(ua)
        results["user_agent"] = {"indicator": ua[:200], **m.to_dict()}

    if payload:
        matches = engine.check_payload(payload[:4096])
        results["payload"] = [m.to_dict() for m in matches]

    return {"status": "ok", "results": results}


@router.get("/session/{session_id}/summary")
def session_threat_summary(
    session_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """Complete threat summary for a capture session."""
    alerts = db.query(Alert).filter(Alert.session_id == session_id).all()

    if not alerts:
        return {
            "session_id": session_id,
            "total_alerts": 0,
            "threat_score": 0.0,
            "severity_breakdown": {},
            "category_breakdown": {},
            "top_src_ips": [],
            "top_dst_ips": [],
            "timeline": [],
            "mitre_coverage": [],
        }

    # Severity breakdown
    sev_counts: dict = {}
    for a in alerts:
        s = a.severity.value if a.severity else "unknown"
        sev_counts[s] = sev_counts.get(s, 0) + 1

    # Category breakdown
    cat_counts: dict = {}
    for a in alerts:
        c = a.attack_category.value if a.attack_category else "unknown"
        cat_counts[c] = cat_counts.get(c, 0) + 1

    # Top source IPs
    src_ip_counts: dict = {}
    for a in alerts:
        if a.src_ip:
            src_ip_counts[a.src_ip] = src_ip_counts.get(a.src_ip, 0) + 1
    top_src = sorted(src_ip_counts.items(), key=lambda x: -x[1])[:10]

    # Top destination IPs
    dst_ip_counts: dict = {}
    for a in alerts:
        if a.dst_ip:
            dst_ip_counts[a.dst_ip] = dst_ip_counts.get(a.dst_ip, 0) + 1
    top_dst = sorted(dst_ip_counts.items(), key=lambda x: -x[1])[:10]

    # Alert timeline (hourly buckets)
    timeline: dict = {}
    for a in alerts:
        if a.detected_at:
            bucket = a.detected_at.strftime("%Y-%m-%dT%H:00:00Z")
            timeline[bucket] = timeline.get(bucket, 0) + 1

    # Threat score: weighted severity sum normalized to 0..100
    weight_map = {"critical": 10, "high": 5, "medium": 2, "low": 1, "info": 0}
    raw_score = sum(weight_map.get(a.severity.value if a.severity else "info", 0) for a in alerts)
    threat_score = min(100.0, raw_score * 2)

    # MITRE coverage: which techniques fired
    fired_techniques: set = set()
    for a in alerts:
        if a.mitre_technique:
            fired_techniques.add(a.mitre_technique)

    mitre_coverage = []
    for tactic, tid, tname, cat in MITRE_MATRIX:
        fired = tid in fired_techniques or cat in cat_counts
        mitre_coverage.append({
            "tactic": tactic,
            "technique_id": tid,
            "technique_name": tname,
            "category": cat,
            "fired": fired,
            "alert_count": cat_counts.get(cat, 0),
        })

    # Recent alerts
    recent = sorted(alerts, key=lambda a: a.detected_at or "", reverse=True)[:20]
    recent_list = [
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
            "investigator_summary": a.investigator_summary,
        }
        for a in recent
    ]

    return {
        "session_id": session_id,
        "total_alerts": len(alerts),
        "threat_score": round(threat_score, 1),
        "severity_breakdown": sev_counts,
        "category_breakdown": cat_counts,
        "top_src_ips": [{"ip": ip, "count": c} for ip, c in top_src],
        "top_dst_ips": [{"ip": ip, "count": c} for ip, c in top_dst],
        "timeline": [{"time": t, "count": c} for t, c in sorted(timeline.items())],
        "mitre_coverage": mitre_coverage,
        "recent_alerts": recent_list,
    }


@router.get("/mitre-matrix")
def mitre_attack_matrix(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """MITRE ATT&CK technique coverage across all sessions."""
    # Count alerts per category across all sessions
    cat_counts_raw = (
        db.query(Alert.attack_category, func.count(Alert.id))
        .group_by(Alert.attack_category)
        .all()
    )
    cat_counts = {(r[0].value if r[0] else "unknown"): r[1] for r in cat_counts_raw}

    fired_techniques_raw = (
        db.query(Alert.mitre_technique, func.count(Alert.id))
        .filter(Alert.mitre_technique.isnot(None))
        .group_by(Alert.mitre_technique)
        .all()
    )
    fired_techniques = {r[0]: r[1] for r in fired_techniques_raw}

    matrix = []
    for tactic, tid, tname, cat in MITRE_MATRIX:
        alert_count = fired_techniques.get(tid, 0) + cat_counts.get(cat, 0)
        matrix.append({
            "tactic": tactic,
            "technique_id": tid,
            "technique_name": tname,
            "category": cat,
            "fired": alert_count > 0,
            "alert_count": alert_count,
        })
    return {"techniques": matrix, "total_covered": sum(1 for m in matrix if m["fired"])}


@router.get("/behavioral/summary")
def behavioral_summary(current_user=Depends(get_current_user)):
    """Export the behavioral profiler's per-IP baselines."""
    detector = get_detector()
    return detector.get_behavioral_summary()


@router.get("/dga/score")
def dga_score_endpoint(
    domain: str = Query(..., description="Domain name to score"),
    current_user=Depends(get_current_user),
):
    """Score a domain for DGA (Domain Generation Algorithm) likelihood."""
    result = score_dga(domain)
    return {
        "domain": domain,
        "score": result["score"],
        "is_dga": result["is_dga"],
        "reasons": result.get("reasons", []),
        "entropy": result.get("entropy"),
        "vowel_ratio": result.get("vowel_ratio"),
        "max_consonant_run": result.get("max_consonant_run"),
        "bigram_perplexity": result.get("bigram_perplexity"),
    }


@router.get("/stats/global")
def global_threat_stats(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """Global threat statistics across all sessions."""
    total_alerts = db.query(func.count(Alert.id)).scalar() or 0
    critical = db.query(func.count(Alert.id)).filter(Alert.severity == AlertSeverity.critical).scalar() or 0
    high = db.query(func.count(Alert.id)).filter(Alert.severity == AlertSeverity.high).scalar() or 0
    open_alerts = db.query(func.count(Alert.id)).filter(Alert.status == "open").scalar() or 0

    top_attackers = (
        db.query(Alert.src_ip, func.count(Alert.id).label("count"))
        .filter(Alert.src_ip.isnot(None))
        .group_by(Alert.src_ip)
        .order_by(desc("count"))
        .limit(10)
        .all()
    )
    top_targets = (
        db.query(Alert.dst_ip, func.count(Alert.id).label("count"))
        .filter(Alert.dst_ip.isnot(None))
        .group_by(Alert.dst_ip)
        .order_by(desc("count"))
        .limit(10)
        .all()
    )
    top_categories = (
        db.query(Alert.attack_category, func.count(Alert.id).label("count"))
        .group_by(Alert.attack_category)
        .order_by(desc("count"))
        .limit(10)
        .all()
    )
    recent = (
        db.query(Alert)
        .order_by(desc(Alert.detected_at))
        .limit(10)
        .all()
    )

    return {
        "total_alerts": total_alerts,
        "critical_alerts": critical,
        "high_alerts": high,
        "open_alerts": open_alerts,
        "top_attackers": [{"ip": r[0], "count": r[1]} for r in top_attackers],
        "top_targets": [{"ip": r[0], "count": r[1]} for r in top_targets],
        "top_categories": [
            {"category": r[0].value if r[0] else "unknown", "count": r[1]}
            for r in top_categories
        ],
        "recent_alerts": [
            {
                "id": a.id, "title": a.title,
                "severity": a.severity.value if a.severity else "unknown",
                "category": a.attack_category.value if a.attack_category else "unknown",
                "src_ip": a.src_ip, "dst_ip": a.dst_ip,
                "detected_at": str(a.detected_at),
            }
            for a in recent
        ],
    }
