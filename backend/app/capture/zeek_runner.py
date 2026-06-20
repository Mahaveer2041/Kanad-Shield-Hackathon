"""
Zeek integration for PCAP analysis.
Runs Zeek 8.x on a PCAP file and parses its JSON logs:
  conn, dns, http, ssl, files, weird, notice, x509, ssh, ftp, smtp, dhcp, ntp
"""
import subprocess
import os
import json
import tempfile
import shutil
import logging
from typing import Optional

logger = logging.getLogger(__name__)

ZEEK_BIN = "/opt/zeek/bin/zeek"
ZEEK_AVAILABLE = os.path.exists(ZEEK_BIN)

# Core Zeek scripts to load (available in default Zeek install)
_ZEEK_BASE_CMD = [
    ZEEK_BIN,
    "-C",               # ignore checksum errors (common in captured PCAPs)
    "LogAscii::use_json=T",  # JSON log format
]

# These policy scripts ship with Zeek 8 and add richer analysis
_ZEEK_POLICY_SCRIPTS = [
    "frameworks/files/hash-all-files",   # MD5/SHA1/SHA256 for every file
    "frameworks/files/extract-all-files",# save extracted files
    "policy/protocols/conn/known-hosts.zeek",
    "policy/protocols/conn/known-services.zeek",
    "policy/protocols/ssl/validate-certs.zeek",
    "policy/protocols/ssl/weak-keys.zeek",
    "policy/protocols/http/detect-sqli.zeek",
    "policy/protocols/dns/detect-external-names.zeek",
]

_ALL_LOG_NAMES = [
    "conn", "dns", "http", "ssl", "files", "weird", "notice",
    "x509", "ssh", "ftp", "smtp", "dhcp", "ntp", "rdp", "sip",
    "snmp", "software", "known_hosts", "known_services",
    "capture_loss", "pe", "intel",
]


def run_zeek_on_pcap(pcap_path: str, session_id: int, cache_dir: str) -> dict:
    """
    Run Zeek on `pcap_path` and return a dict of parsed log arrays.
    Results are cached to `<cache_dir>/session_<id>_zeek.json`.

    Returns:
        dict with keys per log name → list of record dicts, plus '_meta' and '_summary'.
    """
    if not ZEEK_AVAILABLE:
        return {"error": "Zeek not installed at /opt/zeek/bin/zeek", "available": False}

    if not os.path.exists(pcap_path):
        return {"error": f"PCAP file not found: {pcap_path}"}

    cache_path = os.path.join(cache_dir, f"session_{session_id}_zeek.json")

    # Use a temp working directory so Zeek log files land there cleanly
    work_dir = tempfile.mkdtemp(prefix=f"zeek_{session_id}_")
    try:
        logs = _run_and_parse(pcap_path, work_dir)
        logs["_summary"] = _build_summary(logs)
        logs["_meta"]["session_id"] = session_id
        logs["_meta"]["pcap"] = pcap_path

        os.makedirs(cache_dir, exist_ok=True)
        with open(cache_path, "w") as f:
            json.dump(logs, f, default=str)
        logger.info(f"Zeek analysis complete for session {session_id}: "
                    f"{len(logs.get('conn', []))} conns, "
                    f"{len(logs.get('dns', []))} dns, "
                    f"{len(logs.get('http', []))} http")
        return logs

    except Exception as e:
        logger.exception(f"Zeek run failed for session {session_id}: {e}")
        return {"error": str(e)}
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


def load_zeek_cache(session_id: int, cache_dir: str) -> Optional[dict]:
    """Load cached Zeek results. Returns None if not yet analysed."""
    path = os.path.join(cache_dir, f"session_{session_id}_zeek.json")
    if not os.path.exists(path):
        return None
    try:
        with open(path) as f:
            return json.load(f)
    except Exception as e:
        logger.warning(f"Failed to load Zeek cache for session {session_id}: {e}")
        return None


# ── Internal helpers ──────────────────────────────────────────────────────────

def _run_and_parse(pcap_path: str, work_dir: str) -> dict:
    """Execute Zeek and parse its output logs."""
    stderr_output = ""

    # Try with policy scripts first; fall back to bare minimum if they fail
    for attempt, extra_scripts in enumerate([_ZEEK_POLICY_SCRIPTS, []]):
        cmd = _ZEEK_BASE_CMD + ["-r", pcap_path] + extra_scripts
        logger.info(f"Zeek attempt {attempt+1}: {' '.join(cmd[:6])}...")
        try:
            result = subprocess.run(
                cmd,
                cwd=work_dir,
                capture_output=True,
                text=True,
                timeout=300,
            )
            stderr_output = result.stderr or ""
            # If conn.log was produced, we're good regardless of return code
            if os.path.exists(os.path.join(work_dir, "conn.log")):
                break
            if attempt == 0:
                logger.warning(f"Zeek attempt 1 failed (rc={result.returncode}), retrying without policy scripts")
        except subprocess.TimeoutExpired:
            return {"error": "Zeek timed out (>300s)", "_meta": {"returncode": -1}}

    # Parse all available logs
    logs: dict = {"_meta": {
        "returncode": result.returncode,
        "stderr": stderr_output[:1000],
        "zeek_version": _get_zeek_version(),
        "logs_found": [],
    }}

    for name in _ALL_LOG_NAMES:
        path = os.path.join(work_dir, f"{name}.log")
        if os.path.exists(path):
            records = _parse_json_log(path)
            if records:
                logs[name] = records
                logs["_meta"]["logs_found"].append(name)

    return logs


def _parse_json_log(log_path: str) -> list[dict]:
    """Parse a Zeek JSON-format log (one object per line, skip comment lines)."""
    records = []
    try:
        with open(log_path, "r", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    except Exception as e:
        logger.warning(f"Failed parsing {log_path}: {e}")
    return records


def _build_summary(logs: dict) -> dict:
    """Aggregate key metrics from parsed Zeek logs for the dashboard."""
    conn  = logs.get("conn",   [])
    dns   = logs.get("dns",    [])
    http  = logs.get("http",   [])
    ssl   = logs.get("ssl",    [])
    files = logs.get("files",  [])
    weird = logs.get("weird",  [])
    notice = logs.get("notice", [])
    ssh   = logs.get("ssh",    [])

    # Bytes transferred
    total_orig = sum(r.get("orig_bytes") or 0 for r in conn)
    total_resp = sum(r.get("resp_bytes") or 0 for r in conn)

    # Unique hosts
    src_ips = {r.get("id.orig_h") for r in conn if r.get("id.orig_h")}
    dst_ips = {r.get("id.resp_h") for r in conn if r.get("id.resp_h")}

    # Service distribution from conn log
    services: dict[str, int] = {}
    for r in conn:
        svc = r.get("service") or r.get("proto") or "unknown"
        if isinstance(svc, list):
            svc = svc[0] if svc else "unknown"
        services[svc] = services.get(svc, 0) + 1

    # Top talkers by bytes
    ip_bytes: dict[str, int] = {}
    for r in conn:
        h = r.get("id.orig_h")
        b = (r.get("orig_bytes") or 0) + (r.get("resp_bytes") or 0)
        if h:
            ip_bytes[h] = ip_bytes.get(h, 0) + b
    top_talkers = sorted(ip_bytes.items(), key=lambda x: -x[1])[:10]

    # Weird events
    weird_types: dict[str, int] = {}
    for r in weird:
        n = r.get("name", "unknown")
        weird_types[n] = weird_types.get(n, 0) + 1

    # Notice types
    notice_types: dict[str, int] = {}
    for r in notice:
        n = r.get("note", "unknown")
        notice_types[n] = notice_types.get(n, 0) + 1

    # HTTPS SNIs
    snis = list({r.get("server_name") for r in ssl if r.get("server_name")})[:20]

    # HTTP methods
    http_methods: dict[str, int] = {}
    for r in http:
        m = r.get("method") or "unknown"
        http_methods[m] = http_methods.get(m, 0) + 1

    # File MIME types
    mime_types: dict[str, int] = {}
    for r in files:
        mt = r.get("mime_type") or "unknown"
        mime_types[mt] = mime_types.get(mt, 0) + 1

    # SSH auth stats
    ssh_logins = len([r for r in ssh if r.get("auth_success")])
    ssh_failures = len([r for r in ssh if not r.get("auth_success")])

    return {
        "connections": len(conn),
        "unique_src_ips": len(src_ips),
        "unique_dst_ips": len(dst_ips),
        "total_orig_bytes": total_orig,
        "total_resp_bytes": total_resp,
        "total_bytes": total_orig + total_resp,
        "dns_queries": len(dns),
        "http_transactions": len(http),
        "tls_sessions": len(ssl),
        "files_seen": len(files),
        "weird_events": len(weird),
        "notices": len(notice),
        "ssh_logins": ssh_logins,
        "ssh_failures": ssh_failures,
        "service_distribution": services,
        "top_talkers": [{"ip": ip, "bytes": b} for ip, b in top_talkers],
        "weird_types": weird_types,
        "notice_types": notice_types,
        "tls_snis": snis,
        "http_methods": http_methods,
        "file_mime_types": mime_types,
        "logs_available": [k for k in logs if not k.startswith("_")],
    }


def _get_zeek_version() -> str:
    try:
        r = subprocess.run([ZEEK_BIN, "--version"], capture_output=True, text=True, timeout=5)
        return (r.stdout or r.stderr).strip().split("\n")[0]
    except Exception:
        return "unknown"
