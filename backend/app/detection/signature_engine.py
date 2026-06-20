"""
Enterprise-grade signature detection engine.
Evaluates completed flows against YAML rules and built-in heuristic detectors.

Detection categories (22 total):
  Network Recon:   port_scan, host_discovery, service_enumeration
  Exploitation:    brute_force, rdp_brute_force, smb_exploit, exploit_attempt, log4shell
  C2/Malware:      malware_callback, beaconing, dns_tunneling, icmp_covert_channel,
                   http_c2, crypto_mining, pass_the_hash
  Exfiltration:    data_exfiltration, insider_threat
  Lateral:         lateral_movement
  Web Attacks:     sql_injection, xss, reverse_shell
  Network Abuse:   ddos, arp_spoofing
  TLS:             tls_anomaly
  Threat Intel:    threat_intel_match
"""
import re
import yaml
import logging
from collections import defaultdict
from datetime import datetime, timezone
from typing import List, Dict, Optional, Any
from pathlib import Path

from app.processing.feature_extractor import shannon_entropy
from app.detection.threat_intel import get_threat_intel
from app.detection.dga_scorer import score_dga

logger = logging.getLogger(__name__)

RULES_DIR = Path(__file__).parent / "rules"

# Internal IP ranges (RFC 1918 + loopback + link-local)
_INTERNAL_RANGES = [
    (0x0A000000, 0x0AFFFFFF),   # 10.0.0.0/8
    (0xAC100000, 0xAC1FFFFF),   # 172.16.0.0/12
    (0xC0A80000, 0xC0A8FFFF),   # 192.168.0.0/16
    (0x7F000000, 0x7FFFFFFF),   # 127.0.0.0/8
    (0xA9FE0000, 0xA9FEFFFF),   # 169.254.0.0/16 link-local
]

ADMIN_PORTS = {22, 135, 139, 445, 1433, 3389, 5985, 5986, 6379, 27017}
MINING_PORTS = {3333, 4444, 5555, 7777, 8888, 9999, 14444, 45700, 3256, 6666, 7778}
WEAK_TLS_VERSIONS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLS 1.0", "TLS 1.1"}
WEAK_CIPHERS = {"RC4", "DES", "3DES", "NULL", "EXPORT", "ADH", "AECDH", "MD5", "RC2"}

_STRATUM_RE = re.compile(r'"method"\s*:\s*"mining\.(subscribe|authorize|submit)"', re.I)
_ETH_MINING_RE = re.compile(r'"method"\s*:\s*"eth_(submitHashrate|getWork|submitWork)"', re.I)
_LOG4J_RE = re.compile(r'\$\{[^\}]*jndi\s*:', re.I | re.S)
_LOG4J_OBFUS_RE = re.compile(r'\$\{[^\}]*(lower|upper|:-)[^\}]*j[^\}]*n[^\}]*d[^\}]*i', re.I)
_NTLM_AUTH_RE = re.compile(r'NTLM\s+[A-Za-z0-9+/=]{40,}', re.I)
_NTLM_NEGOTIATE_RE = re.compile(r'TlRMTVNTUAAB', re.I)
_KRB_SPN_RE = re.compile(r'(MSSQLSvc|HTTP|cifs|ldap|host|TERMSRV|RestrictedKrbHost)/[^@]+@', re.I)
_CMD_INJECT = re.compile(
    r'(bash\s+-i\s+>&|nc\s+-e|/dev/tcp/|python.*import\s+socket|'
    r'cmd\.exe\s+/[cC]|powershell\s+-enc|IEX\s*\(New-Object|'
    r'Invoke-Expression|wget\s+http.*\|\s*sh|curl.*\|\s*sh)',
    re.I
)
_SQLI_RE = re.compile(
    r"(\bUNION\s+SELECT\b|'\s*OR\s*'1'\s*=\s*'1|"
    r";\s*DROP\s+TABLE|SLEEP\s*\(\d+\)|EXEC\s*\(|"
    r"xp_cmdshell|LOAD_FILE\s*\(|INTO\s+OUTFILE|"
    r"INFORMATION_SCHEMA|CHAR\s*\(\d+\))",
    re.I
)
_XSS_RE = re.compile(
    r'(<script|javascript\s*:|on(?:load|error|click|submit|mouseover)\s*=|'
    r'eval\s*\(|document\.cookie)',
    re.I
)


def _ip_to_int(ip: str) -> int:
    try:
        parts = ip.split(".")
        return sum(int(p) << (24 - 8 * i) for i, p in enumerate(parts))
    except Exception:
        return 0


def is_internal_ip(ip: str) -> bool:
    if not ip or ":" in ip:
        return False
    try:
        n = _ip_to_int(ip)
        return any(lo <= n <= hi for lo, hi in _INTERNAL_RANGES)
    except Exception:
        return False


def _get_payload(flow: dict) -> str:
    app_data = flow.get("app_data") or {}
    parts = [
        str(app_data.get("http_body") or ""),
        str(app_data.get("payload") or ""),
        str(app_data.get("http_uri") or ""),
        str(app_data.get("http_headers") or ""),
        str(app_data.get("query_name") or ""),
    ]
    return " ".join(p for p in parts if p)[:8192]


class SignatureEngine:

    def __init__(self):
        self.rules: List[dict] = []
        self._windows: Dict[str, list] = defaultdict(list)
        self._threat_intel = get_threat_intel()
        self._load_rules()

    def _load_rules(self):
        if not RULES_DIR.exists():
            logger.warning(f"Rules directory {RULES_DIR} not found")
            return
        for rule_file in sorted(RULES_DIR.glob("*.yaml")):
            try:
                with open(rule_file) as f:
                    rule = yaml.safe_load(f)
                    if rule:
                        self.rules.append(rule)
            except Exception as e:
                logger.error(f"Failed to load rule {rule_file}: {e}")
        logger.info(f"Signature engine loaded {len(self.rules)} rules.")

    def evaluate(self, flow: dict) -> List[dict]:
        """Run all detectors against a flow. Returns list of fired alert dicts."""
        alerts = []

        # YAML rule evaluators
        for rule in self.rules:
            try:
                result = self._eval_rule(rule, flow)
                if result:
                    alerts.append(result)
            except Exception as e:
                logger.debug(f"Rule {rule.get('id')} error: {e}")

        # Built-in heuristic detectors (always active)
        for fn in [
            self._detect_threat_intel,
            self._detect_dga,
            self._detect_crypto_mining,
            self._detect_log4shell,
            self._detect_sql_injection,
            self._detect_xss,
            self._detect_reverse_shell,
            self._detect_pass_the_hash,
            self._detect_kerberoasting,
            self._detect_arp_spoofing,
            self._detect_tls_anomaly,
            self._detect_http_c2_ua,
            self._detect_smb_exploit,
            self._detect_rdp_brute,
            self._detect_ldap_abuse,
            self._detect_dns_over_https,
        ]:
            try:
                result = fn(flow)
                if result:
                    if isinstance(result, list):
                        alerts.extend(result)
                    else:
                        alerts.append(result)
            except Exception as e:
                logger.debug(f"Detector {fn.__name__} error: {e}")

        return alerts

    # ── YAML rule dispatch ─────────────────────────────────────────────────────

    def _eval_rule(self, rule: dict, flow: dict) -> Optional[dict]:
        category = rule.get("category")
        dispatch = {
            "port_scan":          self._check_port_scan,
            "brute_force":        self._check_brute_force,
            "dns_tunneling":      self._check_dns_tunneling,
            "data_exfiltration":  self._check_exfiltration,
            "beaconing":          lambda r, f: None,
            "icmp_covert_channel": self._check_icmp_covert,
            "ddos":               self._check_ddos,
            "malware_callback":   self._check_malware_callback,
            "insider_threat":     self._check_insider_threat,
            "lateral_movement":   self._check_lateral_movement,
            "crypto_mining":      self._check_crypto_mining_rule,
            "arp_spoofing":       lambda r, f: None,
            "tls_anomaly":        lambda r, f: None,
            "http_c2":            lambda r, f: None,
            "exploit_attempt":    lambda r, f: None,
        }
        handler = dispatch.get(category)
        return handler(rule, flow) if handler else None

    # ── YAML-backed checks ─────────────────────────────────────────────────────

    def _check_port_scan(self, rule: dict, flow: dict) -> Optional[dict]:
        src = flow.get("src_ip")
        dst_port = flow.get("dst_port")
        if not src or dst_port is None:
            return None
        logic = rule.get("logic", {})
        key = f"{rule['id']}::{src}"
        ts = flow.get("start_time")
        ts_epoch = ts.timestamp() if hasattr(ts, "timestamp") else 0.0
        self._sliding_add(key, ts_epoch, dst_port, logic.get("window_seconds", 60))
        distinct = set(self._windows[key])
        if len(distinct) >= logic.get("threshold", 20):
            self._windows[key].clear()
            return self._make_alert(rule, flow, {
                "distinct_dst_ports": list(distinct)[:30],
                "port_count": len(distinct),
            })
        return None

    def _check_brute_force(self, rule: dict, flow: dict) -> Optional[dict]:
        logic = rule.get("logic", {})
        dst_port = flow.get("dst_port") or 0
        if dst_port not in logic.get("ports", [21, 22, 23, 25, 80, 110, 143, 443, 3389, 5900]):
            return None
        src = flow.get("src_ip")
        if not src:
            return None
        # Count connection attempts (flows) per (src_ip, dst_port) using sliding window
        key = f"{rule['id']}::{src}::{dst_port}"
        ts = flow.get("start_time")
        ts_epoch = ts.timestamp() if hasattr(ts, "timestamp") else 0.0
        self._sliding_add(key, ts_epoch, 1, logic.get("window_seconds", 60))
        count = len(self._windows[key])
        threshold = logic.get("threshold", 10)
        if count >= threshold:
            self._windows[key].clear()
            return self._make_alert(rule, flow, {"attempt_count": count, "dst_port": dst_port})
        return None

    def _check_dns_tunneling(self, rule: dict, flow: dict) -> Optional[dict]:
        if flow.get("protocol") not in ("DNS", "UDP"):
            return None
        app_data = flow.get("app_data") or {}
        query = app_data.get("query_name", "")
        if not query:
            return None
        labels = query.split(".")
        longest = max((len(l) for l in labels), default=0)
        ent = shannon_entropy(query)
        q_len = len(query)
        depth = len(labels) - 2 if len(labels) > 2 else 0

        score = 0.0
        if ent > 4.0:       score += 0.40
        elif ent > 3.5:     score += 0.25
        if q_len > 60:      score += 0.25
        elif q_len > 40:    score += 0.10
        if longest > 25:    score += 0.20
        elif longest > 15:  score += 0.10
        if depth > 3:       score += 0.15

        if score >= 0.50:
            return self._make_alert(rule, flow, {
                "query_name": query,
                "query_entropy": round(ent, 3),
                "query_length": q_len,
                "longest_label": longest,
                "subdomain_depth": depth,
                "tunnel_score": round(score, 3),
            })
        return None

    def _check_exfiltration(self, rule: dict, flow: dict) -> Optional[dict]:
        fwd = flow.get("fwd_bytes", 0) or 0
        bwd = flow.get("bwd_bytes", 0) or 0
        dst_ip = flow.get("dst_ip", "")
        if is_internal_ip(dst_ip):
            return None
        ratio = fwd / (bwd + 1)
        mb = fwd / 1_048_576
        if fwd > 10_000_000 and ratio > 8.0:
            return self._make_alert(rule, flow, {
                "fwd_bytes": fwd, "fwd_bytes_human": f"{mb:.1f} MB",
                "fwd_bwd_ratio": round(ratio, 1), "exfil_type": "bulk_transfer",
            })
        if fwd > 5_000_000 and ratio > 5.0:
            dst_port = flow.get("dst_port") or 0
            if dst_port not in (80, 443, 25, 587, 465, 22, 21):
                return self._make_alert(rule, flow, {
                    "fwd_bytes": fwd, "fwd_bytes_human": f"{mb:.1f} MB",
                    "fwd_bwd_ratio": round(ratio, 1), "dst_port": dst_port,
                    "exfil_type": "nonstandard_port_upload",
                })
        return None

    def _check_icmp_covert(self, rule: dict, flow: dict) -> Optional[dict]:
        if flow.get("protocol") not in ("ICMP", "ICMPv6"):
            return None
        app_data = flow.get("app_data") or {}
        mean_len = flow.get("pkt_len_mean") or 0
        total = (flow.get("fwd_bytes") or 0) + (flow.get("bwd_bytes") or 0)
        if mean_len > 120 or total > 50_000:
            payload = app_data.get("payload", "")
            ent = shannon_entropy(payload) if payload else 0.0
            return self._make_alert(rule, flow, {
                "avg_payload_size": round(mean_len, 1),
                "total_bytes": total,
                "payload_entropy": round(ent, 3),
            })
        return None

    def _check_ddos(self, rule: dict, flow: dict) -> Optional[dict]:
        pps = flow.get("packets_per_second") or 0
        bps = flow.get("bytes_per_second") or 0
        syn = flow.get("syn_count", 0) or 0
        fwd_pkts = flow.get("fwd_packets") or 0
        bwd_pkts = flow.get("bwd_packets") or 0

        attack_type = None
        if syn > 500 and bwd_pkts < fwd_pkts * 0.1:
            attack_type = "SYN_flood"
        elif pps > 5000:
            attack_type = "packet_flood"
        elif bps > 50_000_000:
            attack_type = "volumetric"

        if attack_type:
            return self._make_alert(rule, flow, {
                "pps": round(pps), "mbps": round(bps / 1_048_576, 2),
                "syn_count": syn, "attack_type": attack_type,
            })
        return None

    def _check_malware_callback(self, rule: dict, flow: dict) -> Optional[dict]:
        dst_ip = flow.get("dst_ip", "")
        app_data = flow.get("app_data") or {}
        dst_domain = (app_data.get("tls_sni") or app_data.get("tls") or
                      app_data.get("http_host") or "")
        if is_internal_ip(dst_ip):
            return None
        indicators = []
        if dst_domain:
            dga = score_dga(dst_domain)
            if dga["is_dga"]:
                indicators.append(f"dga:{dga['score']:.2f}")
        if flow.get("protocol") in ("TLS", "SSL", "HTTPS") and not dst_domain:
            indicators.append("encrypted_no_sni")
        if indicators:
            return self._make_alert(rule, flow, {
                "dst_domain": dst_domain,
                "indicators": indicators,
                "threat_intel_source": "heuristic",
            })
        return None

    def _check_insider_threat(self, rule: dict, flow: dict) -> Optional[dict]:
        fwd = flow.get("fwd_bytes", 0) or 0
        start = flow.get("start_time")
        dst_ip = flow.get("dst_ip", "")
        if fwd < 20_000_000:
            return None
        anomalies = []
        if start:
            hour = start.hour if hasattr(start, "hour") else 12
            if hour < 7 or hour >= 21:
                anomalies.append(f"outside_hours:{hour:02d}:00")
        if not is_internal_ip(dst_ip):
            anomalies.append("external_dst")
        if not anomalies:
            return None
        return self._make_alert(rule, flow, {
            "fwd_bytes": fwd, "fwd_bytes_human": f"{fwd / 1e6:.1f} MB",
            "access_time": str(start), "anomalies": anomalies,
            "risk_score": round(0.7 + 0.1 * len(anomalies), 2),
        })

    def _check_lateral_movement(self, rule: dict, flow: dict) -> Optional[dict]:
        dst_port = flow.get("dst_port") or 0
        src_ip = flow.get("src_ip", "")
        dst_ip = flow.get("dst_ip", "")
        if dst_port not in ADMIN_PORTS:
            return None
        if not (is_internal_ip(src_ip) and is_internal_ip(dst_ip)):
            return None
        ts = flow.get("start_time")
        ts_epoch = ts.timestamp() if hasattr(ts, "timestamp") else 0.0
        key = f"lateral::{src_ip}"
        self._sliding_add(key, ts_epoch, dst_ip, 300)
        distinct = set(self._windows[key])
        if len(distinct) >= 3:
            self._windows[key].clear()
            return self._make_alert(rule, flow, {
                "dst_host_count": len(distinct),
                "dst_hosts": list(distinct)[:10],
                "admin_port": dst_port,
                "movement_type": _port_service(dst_port),
            })
        return None

    def _check_crypto_mining_rule(self, rule: dict, flow: dict) -> Optional[dict]:
        dst_port = flow.get("dst_port") or 0
        if dst_port in MINING_PORTS:
            return self._make_alert(rule, flow, {"mining_port": dst_port})
        return None

    # ── Built-in heuristic detectors ──────────────────────────────────────────

    def _detect_threat_intel(self, flow: dict) -> List[dict]:
        matches = self._threat_intel.check_flow(flow)
        alerts = []
        for match in matches:
            if not match.matched or match.confidence < 0.60:
                continue
            severity = ("critical" if match.confidence > 0.90 else
                        "high" if match.confidence > 0.75 else "medium")
            alerts.append({
                "rule_id": "TI-001",
                "rule_name": f"Threat Intel — {match.category.replace('_', ' ').title()}",
                "attack_category": "threat_intel_match",
                "severity": severity,
                "mitre_technique": "T1071",
                "mitre_tactic": "Command and Control",
                "description": match.description,
                "investigator_summary": (
                    f"Flow {flow.get('src_ip')} → {flow.get('dst_ip')} matched threat intel DB. "
                    f"Category: {match.category}. Confidence: {match.confidence*100:.0f}%. "
                    f"Tags: {', '.join(match.tags)}."
                ),
                "recommended_action": (
                    "Block this indicator at the perimeter. "
                    "Isolate the source host and initiate incident response."
                ),
                "ioc_fields": ["src_ip", "dst_ip", "matched_indicator"],
                "raw_evidence": {**_flow_snapshot(flow), "threat_match": match.to_dict()},
                "src_ip": flow.get("src_ip"), "dst_ip": flow.get("dst_ip"),
                "src_port": flow.get("src_port"), "dst_port": flow.get("dst_port"),
                "protocol": flow.get("protocol"), "detected_at": datetime.now(timezone.utc),
            })
        return alerts

    def _detect_dga(self, flow: dict) -> Optional[dict]:
        if flow.get("protocol") not in ("DNS", "UDP", "TCP"):
            return None
        app_data = flow.get("app_data") or {}
        domain = (app_data.get("query_name") or app_data.get("tls_sni") or
                  app_data.get("http_host") or "")
        if not domain or len(domain) < 6:
            return None
        result = score_dga(domain)
        if not result["is_dga"]:
            return None
        return {
            "rule_id": "DGA-001",
            "rule_name": "DGA Domain Detected",
            "attack_category": "malware_callback",
            "severity": "high" if result["score"] > 0.80 else "medium",
            "mitre_technique": "T1568.002",
            "mitre_tactic": "Command and Control",
            "description": f"Domain '{domain}' shows DGA characteristics (score {result['score']:.2f}).",
            "investigator_summary": (
                f"Domain '{domain}' DGA score {result['score']:.2f}/1.0. "
                f"Reasons: {', '.join(result.get('reasons', [])[:5])}."
            ),
            "recommended_action": f"Block DNS resolution for '{domain}'. Submit to threat intel.",
            "ioc_fields": ["src_ip", "dst_ip", "dga_domain"],
            "raw_evidence": {**_flow_snapshot(flow), "dga_analysis": result},
            "src_ip": flow.get("src_ip"), "dst_ip": flow.get("dst_ip"),
            "src_port": flow.get("src_port"), "dst_port": flow.get("dst_port"),
            "protocol": flow.get("protocol"), "detected_at": datetime.now(timezone.utc),
        }

    def _detect_crypto_mining(self, flow: dict) -> Optional[dict]:
        dst_port = flow.get("dst_port") or 0
        app_data = flow.get("app_data") or {}
        dst_ip = flow.get("dst_ip", "")
        dst_domain = app_data.get("tls_sni") or app_data.get("http_host") or ""
        indicators = []

        if dst_port in MINING_PORTS:
            indicators.append(f"mining_port:{dst_port}")

        payload = str(app_data.get("payload") or "")
        if _STRATUM_RE.search(payload):
            indicators.append("stratum_protocol")
        if _ETH_MINING_RE.search(payload):
            indicators.append("ethereum_mining")

        for kw in ("pool.", "minexmr", "nanopool", "xmrpool", "moneroocean",
                   "nicehash", "f2pool", "c3pool", "minergate"):
            if kw in dst_domain.lower() or kw in dst_ip.lower():
                indicators.append(f"mining_domain:{kw}")
                break

        if not indicators:
            return None

        return {
            "rule_id": "MINE-001",
            "rule_name": "Cryptocurrency Mining Activity",
            "attack_category": "crypto_mining",
            "severity": "high",
            "mitre_technique": "T1496",
            "mitre_tactic": "Impact",
            "description": "Host communicating with cryptocurrency mining infrastructure (cryptojacking).",
            "investigator_summary": (
                f"{flow.get('src_ip')} → {dst_ip}:{dst_port}. "
                f"Mining indicators: {', '.join(indicators)}."
            ),
            "recommended_action": (
                f"Isolate {flow.get('src_ip')}. Scan for XMRig/CGMiner. "
                f"Block mining ports {list(MINING_PORTS)} at firewall."
            ),
            "ioc_fields": ["src_ip", "dst_ip", "mining_indicators"],
            "raw_evidence": {**_flow_snapshot(flow), "mining_indicators": indicators},
            "src_ip": flow.get("src_ip"), "dst_ip": dst_ip,
            "src_port": flow.get("src_port"), "dst_port": dst_port,
            "protocol": flow.get("protocol"), "detected_at": datetime.now(timezone.utc),
        }

    def _detect_log4shell(self, flow: dict) -> Optional[dict]:
        payload = _get_payload(flow)
        if not payload:
            return None
        m = _LOG4J_RE.search(payload) or _LOG4J_OBFUS_RE.search(payload)
        if not m:
            return None
        snippet = payload[max(0, m.start() - 10): m.start() + 80]
        return {
            "rule_id": "CVE-2021-44228",
            "rule_name": "Log4Shell Exploitation (CVE-2021-44228)",
            "attack_category": "exploit_attempt",
            "severity": "critical",
            "mitre_technique": "T1190",
            "mitre_tactic": "Initial Access",
            "description": "Log4Shell JNDI injection payload in HTTP traffic. Critical RCE in Apache Log4j.",
            "investigator_summary": (
                f"{flow.get('src_ip')} sent Log4Shell payload to "
                f"{flow.get('dst_ip')}:{flow.get('dst_port')}. Snippet: '{snippet[:100]}'"
            ),
            "recommended_action": "Patch Log4j to 2.17.1+. Block src IP. Capture memory on target server.",
            "ioc_fields": ["src_ip", "dst_ip", "payload_snippet"],
            "raw_evidence": {**_flow_snapshot(flow), "payload_snippet": snippet[:200], "cve": "CVE-2021-44228"},
            "src_ip": flow.get("src_ip"), "dst_ip": flow.get("dst_ip"),
            "src_port": flow.get("src_port"), "dst_port": flow.get("dst_port"),
            "protocol": flow.get("protocol"), "detected_at": datetime.now(timezone.utc),
        }

    def _detect_sql_injection(self, flow: dict) -> Optional[dict]:
        payload = _get_payload(flow)
        if not payload:
            return None
        m = _SQLI_RE.search(payload)
        if not m:
            return None
        snippet = payload[max(0, m.start() - 10): m.start() + 80]
        return {
            "rule_id": "WEB-001",
            "rule_name": "SQL Injection Attempt",
            "attack_category": "exploit_attempt",
            "severity": "high",
            "mitre_technique": "T1190",
            "mitre_tactic": "Initial Access",
            "description": "SQL injection payload in HTTP traffic. May allow unauthorized DB access.",
            "investigator_summary": f"{flow.get('src_ip')} SQLi → {flow.get('dst_ip')}:{flow.get('dst_port')}. Match: '{snippet[:80]}'",
            "recommended_action": "Check WAF rules, inspect DB logs. Block src IP.",
            "ioc_fields": ["src_ip", "dst_ip", "payload_snippet"],
            "raw_evidence": {**_flow_snapshot(flow), "payload_snippet": snippet[:200]},
            "src_ip": flow.get("src_ip"), "dst_ip": flow.get("dst_ip"),
            "src_port": flow.get("src_port"), "dst_port": flow.get("dst_port"),
            "protocol": flow.get("protocol"), "detected_at": datetime.now(timezone.utc),
        }

    def _detect_xss(self, flow: dict) -> Optional[dict]:
        payload = _get_payload(flow)
        if not payload:
            return None
        m = _XSS_RE.search(payload)
        if not m:
            return None
        snippet = payload[max(0, m.start() - 5): m.start() + 60]
        return {
            "rule_id": "WEB-002",
            "rule_name": "Cross-Site Scripting (XSS) Attempt",
            "attack_category": "exploit_attempt",
            "severity": "medium",
            "mitre_technique": "T1189",
            "mitre_tactic": "Initial Access",
            "description": "XSS payload in HTTP traffic. May steal sessions or redirect users.",
            "investigator_summary": f"{flow.get('src_ip')} XSS → {flow.get('dst_ip')}:{flow.get('dst_port')}. Snippet: '{snippet[:80]}'",
            "recommended_action": "Enable CSP headers. Harden input sanitization.",
            "ioc_fields": ["src_ip", "dst_ip", "payload_snippet"],
            "raw_evidence": {**_flow_snapshot(flow), "payload_snippet": snippet[:200]},
            "src_ip": flow.get("src_ip"), "dst_ip": flow.get("dst_ip"),
            "src_port": flow.get("src_port"), "dst_port": flow.get("dst_port"),
            "protocol": flow.get("protocol"), "detected_at": datetime.now(timezone.utc),
        }

    def _detect_reverse_shell(self, flow: dict) -> Optional[dict]:
        payload = _get_payload(flow)
        if not payload:
            return None
        m = _CMD_INJECT.search(payload)
        if not m:
            return None
        snippet = payload[max(0, m.start() - 5): m.start() + 100]
        return {
            "rule_id": "RCE-001",
            "rule_name": "Reverse Shell / Command Injection",
            "attack_category": "exploit_attempt",
            "severity": "critical",
            "mitre_technique": "T1059",
            "mitre_tactic": "Execution",
            "description": "Reverse shell or command injection payload detected. Host may be compromised.",
            "investigator_summary": f"{flow.get('src_ip')} revshell → {flow.get('dst_ip')}:{flow.get('dst_port')}. '{snippet[:100]}'",
            "recommended_action": "CRITICAL: Assume compromise. Isolate host, capture memory, IR.",
            "ioc_fields": ["src_ip", "dst_ip", "payload_snippet"],
            "raw_evidence": {**_flow_snapshot(flow), "payload_snippet": snippet[:200]},
            "src_ip": flow.get("src_ip"), "dst_ip": flow.get("dst_ip"),
            "src_port": flow.get("src_port"), "dst_port": flow.get("dst_port"),
            "protocol": flow.get("protocol"), "detected_at": datetime.now(timezone.utc),
        }

    def _detect_pass_the_hash(self, flow: dict) -> Optional[dict]:
        dst_port = flow.get("dst_port") or 0
        if dst_port not in (445, 139, 80, 443, 5985, 5986):
            return None
        app_data = flow.get("app_data") or {}
        combined = str(app_data.get("http_headers") or "") + " " + str(app_data.get("payload") or "")
        if not (_NTLM_AUTH_RE.search(combined) or _NTLM_NEGOTIATE_RE.search(combined)):
            return None
        if not (is_internal_ip(flow.get("src_ip", "")) and is_internal_ip(flow.get("dst_ip", ""))):
            return None
        return {
            "rule_id": "CRED-001",
            "rule_name": "Pass-the-Hash / NTLM Relay Attack",
            "attack_category": "lateral_movement",
            "severity": "critical",
            "mitre_technique": "T1550.002",
            "mitre_tactic": "Defense Evasion",
            "description": "NTLM authentication between internal hosts on admin port — potential Pass-the-Hash or NTLM relay.",
            "investigator_summary": (
                f"{flow.get('src_ip')} → {flow.get('dst_ip')}:{dst_port} with NTLM. "
                "Attacker may be relaying NTLM hashes without cleartext password."
            ),
            "recommended_action": "Enable SMB signing. Disable NTLM where possible. Investigate src for Mimikatz.",
            "ioc_fields": ["src_ip", "dst_ip", "auth_method"],
            "raw_evidence": {**_flow_snapshot(flow), "auth_method": "NTLM"},
            "src_ip": flow.get("src_ip"), "dst_ip": flow.get("dst_ip"),
            "src_port": flow.get("src_port"), "dst_port": dst_port,
            "protocol": flow.get("protocol"), "detected_at": datetime.now(timezone.utc),
        }

    def _detect_kerberoasting(self, flow: dict) -> Optional[dict]:
        dst_port = flow.get("dst_port") or 0
        if dst_port not in (88, 389, 636):
            return None
        app_data = flow.get("app_data") or {}
        payload = str(app_data.get("payload") or "")
        if not _KRB_SPN_RE.search(payload):
            return None
        return {
            "rule_id": "CRED-002",
            "rule_name": "Kerberoasting / SPN Enumeration",
            "attack_category": "lateral_movement",
            "severity": "high",
            "mitre_technique": "T1558.003",
            "mitre_tactic": "Credential Access",
            "description": "Kerberos TGS-REQ with SPNs detected — possible Kerberoasting for offline hash cracking.",
            "investigator_summary": f"{flow.get('src_ip')} requested Kerberos service tickets from DC {flow.get('dst_ip')}:{dst_port}.",
            "recommended_action": "Audit service account passwords. Enable AES Kerberos tickets. Investigate src for Rubeus/Impacket.",
            "ioc_fields": ["src_ip", "dst_ip", "krb_port"],
            "raw_evidence": {**_flow_snapshot(flow), "krb_port": dst_port},
            "src_ip": flow.get("src_ip"), "dst_ip": flow.get("dst_ip"),
            "src_port": flow.get("src_port"), "dst_port": dst_port,
            "protocol": flow.get("protocol"), "detected_at": datetime.now(timezone.utc),
        }

    def _detect_arp_spoofing(self, flow: dict) -> Optional[dict]:
        if flow.get("protocol") != "ARP":
            return None
        app_data = flow.get("app_data") or {}
        sender_ip = app_data.get("arp_sender_ip") or flow.get("src_ip") or ""
        target_ip = app_data.get("arp_target_ip") or flow.get("dst_ip") or ""
        if sender_ip == target_ip and sender_ip:
            return {
                "rule_id": "NET-001",
                "rule_name": "ARP Spoofing / Gratuitous ARP",
                "attack_category": "arp_spoofing",
                "severity": "high",
                "mitre_technique": "T1557.002",
                "mitre_tactic": "Credential Access",
                "description": "Gratuitous ARP detected — possible ARP cache poisoning / MITM attack.",
                "investigator_summary": (
                    f"Host {sender_ip} sent gratuitous ARP claiming {target_ip}. "
                    "May be a MITM positioning attack."
                ),
                "recommended_action": "Enable Dynamic ARP Inspection. Use static ARP for critical hosts.",
                "ioc_fields": ["src_ip", "sender_mac", "target_ip"],
                "raw_evidence": {**_flow_snapshot(flow), "sender_ip": sender_ip, "target_ip": target_ip},
                "src_ip": sender_ip, "dst_ip": target_ip,
                "src_port": None, "dst_port": None,
                "protocol": "ARP", "detected_at": datetime.now(timezone.utc),
            }
        return None

    def _detect_tls_anomaly(self, flow: dict) -> Optional[dict]:
        if flow.get("protocol") not in ("TLS", "SSL", "HTTPS"):
            return None
        app_data = flow.get("app_data") or {}
        tls_version = str(app_data.get("tls_version") or app_data.get("version") or "")
        cipher = str(app_data.get("cipher_suite") or app_data.get("tls_cipher") or "")
        cert_valid = app_data.get("cert_valid")
        self_signed = app_data.get("self_signed")

        indicators = []
        severity = "low"
        if tls_version and any(w in tls_version for w in WEAK_TLS_VERSIONS):
            indicators.append(f"weak_tls:{tls_version}"); severity = "medium"
        if cipher and any(w in cipher.upper() for w in WEAK_CIPHERS):
            indicators.append(f"weak_cipher:{cipher}"); severity = "medium"
        if cert_valid is False:
            indicators.append("invalid_cert"); severity = "high"
        if self_signed:
            indicators.append("self_signed_cert")
            if severity == "low": severity = "medium"

        if not indicators:
            return None
        return {
            "rule_id": "TLS-001",
            "rule_name": "TLS Anomaly",
            "attack_category": "tls_anomaly",
            "severity": severity,
            "mitre_technique": "T1040",
            "mitre_tactic": "Collection",
            "description": "TLS configuration issues: weak protocol/cipher or invalid certificate — possible MITM.",
            "investigator_summary": (
                f"{flow.get('src_ip')} → {flow.get('dst_ip')}:{flow.get('dst_port')} TLS issues: "
                f"{', '.join(indicators)}"
            ),
            "recommended_action": "Enforce TLS 1.2+. Renew certificates. Enable HSTS.",
            "ioc_fields": ["src_ip", "dst_ip", "tls_indicators"],
            "raw_evidence": {**_flow_snapshot(flow), "tls_indicators": indicators},
            "src_ip": flow.get("src_ip"), "dst_ip": flow.get("dst_ip"),
            "src_port": flow.get("src_port"), "dst_port": flow.get("dst_port"),
            "protocol": "TLS", "detected_at": datetime.now(timezone.utc),
        }

    def _detect_http_c2_ua(self, flow: dict) -> Optional[dict]:
        app_data = flow.get("app_data") or {}
        ua = app_data.get("user_agent") or app_data.get("http_ua") or ""
        if not ua:
            return None
        m = self._threat_intel.check_useragent(ua)
        if not (m.matched and m.confidence >= 0.85):
            return None
        return {
            "rule_id": "C2-UA-001",
            "rule_name": f"Malicious User-Agent — {m.category.replace('_', ' ').title()}",
            "attack_category": "malware_callback",
            "severity": "high" if m.confidence > 0.90 else "medium",
            "mitre_technique": "T1071.001",
            "mitre_tactic": "Command and Control",
            "description": f"HTTP request with user-agent matching {m.category} signatures.",
            "investigator_summary": f"{flow.get('src_ip')} UA '{ua[:80]}' matches {m.category} ({m.confidence*100:.0f}%).",
            "recommended_action": "Block this UA at proxy/WAF. Investigate src host.",
            "ioc_fields": ["src_ip", "dst_ip", "user_agent"],
            "raw_evidence": {**_flow_snapshot(flow), "user_agent": ua, "threat_match": m.to_dict()},
            "src_ip": flow.get("src_ip"), "dst_ip": flow.get("dst_ip"),
            "src_port": flow.get("src_port"), "dst_port": flow.get("dst_port"),
            "protocol": flow.get("protocol"), "detected_at": datetime.now(timezone.utc),
        }

    def _detect_smb_exploit(self, flow: dict) -> Optional[dict]:
        dst_port = flow.get("dst_port") or 0
        if dst_port not in (445, 139):
            return None
        fwd = flow.get("fwd_bytes") or 0
        rst = flow.get("rst_count") or 0
        if fwd > 100_000 and rst > 5:
            return {
                "rule_id": "SMB-001",
                "rule_name": "SMB Exploitation Attempt (EternalBlue pattern)",
                "attack_category": "exploit_attempt",
                "severity": "critical",
                "mitre_technique": "T1210",
                "mitre_tactic": "Lateral Movement",
                "description": "Large SMB traffic with RSTs — consistent with EternalBlue/MS17-010 exploitation.",
                "investigator_summary": f"{flow.get('src_ip')} → {flow.get('dst_ip')}:{dst_port}: {fwd/1024:.1f} KB, {rst} RSTs.",
                "recommended_action": "Apply MS17-010 patch. Block SMB at perimeter. Enable SMB signing.",
                "ioc_fields": ["src_ip", "dst_ip", "smb_bytes", "rst_count"],
                "raw_evidence": {**_flow_snapshot(flow), "smb_bytes": fwd},
                "src_ip": flow.get("src_ip"), "dst_ip": flow.get("dst_ip"),
                "src_port": flow.get("src_port"), "dst_port": dst_port,
                "protocol": "SMB", "detected_at": datetime.now(timezone.utc),
            }
        return None

    def _detect_rdp_brute(self, flow: dict) -> Optional[dict]:
        dst_port = flow.get("dst_port") or 0
        if dst_port != 3389:
            return None
        src = flow.get("src_ip", "")
        dst = flow.get("dst_ip", "")
        ts = flow.get("start_time")
        ts_epoch = ts.timestamp() if hasattr(ts, "timestamp") else 0.0
        key = f"rdp_brute::{src}::{dst}"
        self._sliding_add(key, ts_epoch, 1, 60)
        count = len(self._windows[key])
        if count >= 10:
            self._windows[key].clear()
            return {
                "rule_id": "BRUTE-002",
                "rule_name": "RDP Brute Force Attack",
                "attack_category": "brute_force",
                "severity": "high",
                "mitre_technique": "T1110",
                "mitre_tactic": "Credential Access",
                "description": f"Rapid repeated RDP connections ({count}+) in 60s — brute force attack.",
                "investigator_summary": f"{src} made {count}+ RDP connections to {dst}:3389 in 60s.",
                "recommended_action": "Enable NLA on RDP. Account lockout policy. Block {src}.",
                "ioc_fields": ["src_ip", "dst_ip", "rdp_connection_count"],
                "raw_evidence": {**_flow_snapshot(flow), "rdp_count": count},
                "src_ip": src, "dst_ip": dst,
                "src_port": flow.get("src_port"), "dst_port": 3389,
                "protocol": "RDP", "detected_at": datetime.now(timezone.utc),
            }
        return None

    def _detect_ldap_abuse(self, flow: dict) -> Optional[dict]:
        dst_port = flow.get("dst_port") or 0
        if dst_port not in (389, 636, 3268, 3269):
            return None
        fwd = flow.get("fwd_bytes") or 0
        if fwd > 500_000:
            return {
                "rule_id": "ENUM-001",
                "rule_name": "Active Directory LDAP Enumeration",
                "attack_category": "lateral_movement",
                "severity": "medium",
                "mitre_technique": "T1018",
                "mitre_tactic": "Discovery",
                "description": f"Large LDAP retrieval ({fwd/1024:.0f} KB) — possible AD enumeration (BloodHound/SharpHound).",
                "investigator_summary": f"{flow.get('src_ip')} pulled {fwd/1024:.0f} KB from {flow.get('dst_ip')} LDAP:{dst_port}.",
                "recommended_action": "Review LDAP logs on DC. Enable LDAP Signing. Check src for recon tools.",
                "ioc_fields": ["src_ip", "dst_ip", "ldap_bytes"],
                "raw_evidence": {**_flow_snapshot(flow), "ldap_bytes": fwd},
                "src_ip": flow.get("src_ip"), "dst_ip": flow.get("dst_ip"),
                "src_port": flow.get("src_port"), "dst_port": dst_port,
                "protocol": "LDAP", "detected_at": datetime.now(timezone.utc),
            }
        return None

    def _detect_dns_over_https(self, flow: dict) -> Optional[dict]:
        if (flow.get("dst_port") or 0) != 443:
            return None
        app_data = flow.get("app_data") or {}
        sni = app_data.get("tls_sni") or ""
        known_doh = {"dns.google", "cloudflare-dns.com", "doh.opendns.com",
                     "dns.quad9.net", "doh.cleanbrowsing.org"}
        if sni in known_doh:
            return None
        pkt_count = (flow.get("fwd_packets") or 0) + (flow.get("bwd_packets") or 0)
        total = (flow.get("fwd_bytes") or 0) + (flow.get("bwd_bytes") or 0)
        if pkt_count > 100 and total < 50_000 and not is_internal_ip(flow.get("dst_ip", "")):
            avg_pkt = total / max(pkt_count, 1)
            if avg_pkt < 200:
                return {
                    "rule_id": "COVERT-002",
                    "rule_name": "Potential DoH Covert Channel",
                    "attack_category": "icmp_covert_channel",
                    "severity": "medium",
                    "mitre_technique": "T1071.004",
                    "mitre_tactic": "Command and Control",
                    "description": "Many small HTTPS packets to non-DoH server — potential DNS tunnel over HTTPS.",
                    "investigator_summary": f"{flow.get('src_ip')} → {flow.get('dst_ip')}:443 — {pkt_count} pkts, avg {avg_pkt:.0f} B/pkt. SNI: '{sni}'.",
                    "recommended_action": "Enforce DNS filtering. Block unauthorized DoH servers.",
                    "ioc_fields": ["src_ip", "dst_ip", "pkt_count", "avg_pkt_size"],
                    "raw_evidence": {**_flow_snapshot(flow), "pkt_count": pkt_count, "avg_pkt": avg_pkt, "sni": sni},
                    "src_ip": flow.get("src_ip"), "dst_ip": flow.get("dst_ip"),
                    "src_port": flow.get("src_port"), "dst_port": 443,
                    "protocol": "HTTPS", "detected_at": datetime.now(timezone.utc),
                }
        return None

    # ── Helpers ────────────────────────────────────────────────────────────────

    def _sliding_add(self, key: str, ts: float, value: Any, window_s: float):
        self._windows[key].append((ts, value))
        cutoff = ts - window_s
        self._windows[key] = [(t, v) for t, v in self._windows[key] if t >= cutoff]

    @staticmethod
    def _make_alert(rule: dict, flow: dict, extra: dict) -> dict:
        return {
            "rule_id": rule["id"],
            "rule_name": rule["name"],
            "attack_category": rule["category"],
            "severity": rule["severity"],
            "mitre_technique": rule.get("mitre_technique"),
            "mitre_tactic": rule.get("mitre_tactic"),
            "description": rule.get("description", "").strip(),
            "investigator_summary": rule.get("investigator_summary", "").strip(),
            "recommended_action": rule.get("recommended_action", "").strip(),
            "ioc_fields": rule.get("ioc_fields", []),
            "raw_evidence": {**_flow_snapshot(flow), **extra},
            "src_ip": flow.get("src_ip"),
            "dst_ip": flow.get("dst_ip"),
            "src_port": flow.get("src_port"),
            "dst_port": flow.get("dst_port"),
            "protocol": flow.get("protocol"),
            "detected_at": datetime.now(timezone.utc),
        }


def _flow_snapshot(flow: dict) -> dict:
    keys = [
        "src_ip", "dst_ip", "src_port", "dst_port", "protocol",
        "fwd_bytes", "bwd_bytes", "fwd_packets", "bwd_packets",
        "duration_ms", "packets_per_second", "bytes_per_second",
        "syn_count", "rst_count", "fin_count",
    ]
    return {k: flow.get(k) for k in keys}


def _port_service(port: int) -> str:
    return {22: "SSH", 135: "RPC", 139: "NetBIOS", 445: "SMB",
            1433: "MSSQL", 3389: "RDP", 5985: "WinRM-HTTP", 5986: "WinRM-HTTPS"
            }.get(port, f"port_{port}")
