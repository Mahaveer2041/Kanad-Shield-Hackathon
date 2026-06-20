import os
import json
import shutil
import hashlib
import logging
from collections import Counter, defaultdict
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Form, Query
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
from app.database import get_db
from app.core.security import get_current_user, require_analyst
from app.models.packet_flow import CaptureSession
from app.schemas.capture import CaptureSessionOut, PacketInspect
from app.capture.pcap_reader import get_pcap_metadata, read_pcap_dpkt
from app.config import settings

logger = logging.getLogger(__name__)
router = APIRouter()


@router.post("/upload", response_model=CaptureSessionOut)
async def upload_pcap(
    file: UploadFile = File(...),
    name: str = Form(...),
    description: str = Form(None),
    case_id: int = Form(None),
    db: Session = Depends(get_db),
    current_user=Depends(require_analyst),
):
    if not file.filename.endswith((".pcap", ".pcapng", ".cap")):
        raise HTTPException(status_code=400, detail="File must be .pcap, .pcapng, or .cap")

    os.makedirs(settings.pcap_storage_path, exist_ok=True)
    safe_name = "".join(c for c in file.filename if c.isalnum() or c in (".", "_", "-"))
    dest_path = os.path.join(settings.pcap_storage_path, f"upload_{current_user.id}_{safe_name}")

    with open(dest_path, "wb") as out:
        shutil.copyfileobj(file.file, out)

    meta = get_pcap_metadata(dest_path)

    session = CaptureSession(
        name=name,
        description=description,
        session_type="pcap",
        pcap_filename=file.filename,
        pcap_storage_path=dest_path,
        pcap_sha256=meta["sha256"],
        pcap_size_bytes=meta["size_bytes"],
        total_packets=meta["packet_count"],
        status="analysing",
        initiated_by=current_user.id,
    )
    db.add(session)
    db.commit()
    db.refresh(session)

    from app.tasks.pcap_tasks import analyse_session
    analyse_session.delay(session.id)

    return CaptureSessionOut.model_validate(session)


@router.get("/{session_id}/packets", response_model=list[PacketInspect])
def get_packets(
    session_id: int,
    limit: int = Query(default=200, le=2000),
    offset: int = 0,
    protocol: str = None,
    src_ip: str = None,
    dst_ip: str = None,
    src_port: int = None,
    dst_port: int = None,
    keyword: str = None,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """
    Return packets with optional filters:
    - protocol, src_ip, dst_ip, src_port, dst_port
    - keyword: full-text search in payload_ascii and decoded_fields
    """
    session = _get_session_or_404(session_id, db)
    if not os.path.exists(session.pcap_storage_path):
        raise HTTPException(status_code=404, detail="PCAP file missing")

    packets = []
    count = 0
    keyword_lower = keyword.lower() if keyword else None

    for i, pkt in enumerate(read_pcap_dpkt(session.pcap_storage_path)):
        # Apply filters
        if protocol and pkt.get("protocol") != protocol.upper() and pkt.get("decoded_layer") != protocol.upper():
            continue
        if src_ip and pkt.get("src_ip") != src_ip:
            continue
        if dst_ip and pkt.get("dst_ip") != dst_ip:
            continue
        if src_port and pkt.get("src_port") != src_port:
            continue
        if dst_port and pkt.get("dst_port") != dst_port:
            continue
        if keyword_lower:
            ascii_payload = pkt.get("payload_ascii", "") or ""
            fields_str = json.dumps(pkt.get("decoded_fields", {})).lower()
            if keyword_lower not in ascii_payload.lower() and keyword_lower not in fields_str:
                continue

        count += 1
        if count <= offset:
            continue
        if len(packets) >= limit:
            break

        payload = pkt.get("payload") or b""
        packets.append(PacketInspect(
            index=i,
            timestamp=pkt["timestamp"],
            src_ip=pkt.get("src_ip", ""),
            dst_ip=pkt.get("dst_ip", ""),
            src_port=pkt.get("src_port"),
            dst_port=pkt.get("dst_port"),
            protocol=pkt.get("decoded_layer") or pkt.get("protocol", "OTHER"),
            length=pkt.get("length", 0),
            ttl=pkt.get("ttl"),
            flags=pkt.get("flags"),
            payload_hex=pkt.get("payload_hex", "")[:512] if pkt.get("payload_hex") else None,
            payload_ascii=pkt.get("payload_ascii", "")[:2048] if pkt.get("payload_ascii") else None,
            decoded_layer=pkt.get("decoded_layer"),
            decoded_fields=pkt.get("decoded_fields"),
        ))

    return packets


@router.get("/{session_id}/proto-stats")
def get_proto_stats(
    session_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """
    Protocol distribution, top talkers, top ports, DPI summary.
    Scans the entire PCAP file.
    """
    session = _get_session_or_404(session_id, db)
    if not os.path.exists(session.pcap_storage_path):
        raise HTTPException(status_code=404, detail="PCAP file missing")

    proto_counts: Counter = Counter()
    app_proto_counts: Counter = Counter()
    src_ip_bytes: dict = defaultdict(int)
    dst_ip_bytes: dict = defaultdict(int)
    src_ip_pkts: dict = defaultdict(int)
    dst_port_counts: Counter = Counter()
    tls_ja3s: Counter = Counter()
    dns_queries: Counter = Counter()
    http_hosts: Counter = Counter()
    http_methods: Counter = Counter()
    total_packets = 0
    total_bytes = 0
    encrypted_bytes = 0
    arp_count = 0
    fragment_count = 0

    for pkt in read_pcap_dpkt(session.pcap_storage_path):
        total_packets += 1
        length = pkt.get("length", 0)
        total_bytes += length

        proto = pkt.get("protocol", "OTHER")
        layer = pkt.get("decoded_layer") or proto
        proto_counts[proto] += 1
        if layer != proto:
            app_proto_counts[layer] += 1

        src_ip = pkt.get("src_ip", "")
        dst_ip = pkt.get("dst_ip", "")
        src_ip_bytes[src_ip] += length
        dst_ip_bytes[dst_ip] += length
        src_ip_pkts[src_ip] += 1

        if pkt.get("dst_port"):
            dst_port_counts[pkt["dst_port"]] += 1

        if pkt.get("fragment"):
            fragment_count += 1

        if proto == "ARP":
            arp_count += 1

        # TLS JA3
        fields = pkt.get("decoded_fields") or {}
        if layer in ("HTTPS", "TLS") and fields.get("ja3"):
            tls_ja3s[fields["ja3"]] += 1
        if layer in ("HTTPS", "TLS") and fields.get("encrypted"):
            encrypted_bytes += length

        # DNS query names
        if layer == "DNS" and not fields.get("is_response") and fields.get("query_name"):
            dns_queries[fields["query_name"]] += 1

        # HTTP metadata
        if layer == "HTTP":
            if fields.get("host"):
                http_hosts[fields["host"]] += 1
            if fields.get("method"):
                http_methods[fields["method"]] += 1

    top_src_ips = sorted(src_ip_bytes.items(), key=lambda x: -x[1])[:15]
    top_dst_ips = sorted(dst_ip_bytes.items(), key=lambda x: -x[1])[:15]
    top_ports = dst_port_counts.most_common(20)

    return {
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "encrypted_bytes": encrypted_bytes,
        "encrypted_pct": round(encrypted_bytes / total_bytes * 100, 1) if total_bytes else 0,
        "fragment_packets": fragment_count,
        "arp_packets": arp_count,
        "protocol_breakdown": dict(proto_counts.most_common(20)),
        "app_protocol_breakdown": dict(app_proto_counts.most_common(20)),
        "top_src_ips": [{"ip": ip, "bytes": b, "packets": src_ip_pkts[ip]} for ip, b in top_src_ips],
        "top_dst_ips": [{"ip": ip, "bytes": b} for ip, b in top_dst_ips],
        "top_dst_ports": [{"port": p, "count": c} for p, c in top_ports],
        "tls_ja3_fingerprints": [{"ja3": h, "count": c} for h, c in tls_ja3s.most_common(10)],
        "top_dns_queries": [{"name": n, "count": c} for n, c in dns_queries.most_common(20)],
        "http_hosts": [{"host": h, "count": c} for h, c in http_hosts.most_common(20)],
        "http_methods": dict(http_methods),
    }


@router.get("/{session_id}/sessions")
def get_reconstructed_sessions(
    session_id: int,
    session_type: str = Query(default=None, description="http | dns | tls | tcp_stream"),
    limit: int = Query(default=200, le=1000),
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """
    Returns reconstructed application sessions.
    Reads from the JSON cache written by the Celery analysis task.
    If cache is missing (e.g., old session), runs reconstruction on-demand.
    """
    session = _get_session_or_404(session_id, db)

    cache_path = os.path.join(settings.pcap_storage_path, f"session_{session_id}_recon.json")

    if os.path.exists(cache_path):
        with open(cache_path) as f:
            data = json.load(f)
    elif session.pcap_storage_path and os.path.exists(session.pcap_storage_path):
        # On-demand reconstruction for sessions analysed before this feature existed
        from app.capture.session_reconstructor import SessionReconstructor
        recon = SessionReconstructor(max_streams=2000)
        for pkt in read_pcap_dpkt(session.pcap_storage_path):
            recon.feed(pkt)
        data = recon.get_results(flush=True)
        # Cache for next time
        with open(cache_path, "w") as f:
            json.dump(data, f, default=str)
    else:
        raise HTTPException(status_code=404, detail="Session reconstruction data not available")

    if session_type:
        result = data.get(session_type, [])
        if isinstance(result, list):
            result = result[:limit]
        return {"type": session_type, "sessions": result, "total": len(data.get(session_type, []))}

    return {
        "summary": data.get("summary", {}),
        "http": data.get("http", [])[:limit],
        "dns": data.get("dns", [])[:limit],
        "tls": data.get("tls", [])[:limit],
        "tcp_streams": data.get("tcp_streams", [])[:50],
    }


@router.get("/{session_id}/follow-stream")
def follow_stream(
    session_id: int,
    src_ip: str = Query(...),
    dst_ip: str = Query(...),
    src_port: int = Query(...),
    dst_port: int = Query(...),
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """
    Follow a specific TCP stream (Wireshark-style).
    Returns client payload, server payload, and combined interleaved view.
    """
    session = _get_session_or_404(session_id, db)
    if not session.pcap_storage_path or not os.path.exists(session.pcap_storage_path):
        raise HTTPException(status_code=404, detail="PCAP file missing")

    from app.capture.session_reconstructor import SessionReconstructor
    recon = SessionReconstructor(max_streams=50000)
    for pkt in read_pcap_dpkt(session.pcap_storage_path):
        recon.feed(pkt)

    result = recon.get_follow_stream(src_ip, dst_ip, src_port, dst_port)
    if not result:
        raise HTTPException(status_code=404, detail="Stream not found in this capture")
    return result


@router.get("/{session_id}/search")
def search_payload(
    session_id: int,
    keyword: str = Query(..., min_length=2),
    limit: int = Query(default=100, le=500),
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """Full-text search in packet payloads and decoded fields."""
    session = _get_session_or_404(session_id, db)
    if not session.pcap_storage_path or not os.path.exists(session.pcap_storage_path):
        raise HTTPException(status_code=404, detail="PCAP file missing")

    keyword_lower = keyword.lower()
    matches = []

    for i, pkt in enumerate(read_pcap_dpkt(session.pcap_storage_path)):
        if len(matches) >= limit:
            break

        ascii_payload = pkt.get("payload_ascii", "") or ""
        fields_str = json.dumps(pkt.get("decoded_fields") or {})

        if keyword_lower in ascii_payload.lower() or keyword_lower in fields_str.lower():
            payload = pkt.get("payload") or b""
            matches.append({
                "index": i,
                "timestamp": pkt["timestamp"],
                "src_ip": pkt.get("src_ip"),
                "dst_ip": pkt.get("dst_ip"),
                "src_port": pkt.get("src_port"),
                "dst_port": pkt.get("dst_port"),
                "protocol": pkt.get("decoded_layer") or pkt.get("protocol"),
                "length": pkt.get("length"),
                "match_in": "payload" if keyword_lower in ascii_payload.lower() else "decoded_fields",
                "payload_snippet": ascii_payload[:512],
                "decoded_fields": pkt.get("decoded_fields"),
            })

    return {"keyword": keyword, "matches": matches, "total": len(matches), "limited": len(matches) >= limit}


@router.get("/{session_id}/hexdump/{packet_index}")
def get_hexdump(
    session_id: int,
    packet_index: int,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """Return full hex dump for a specific packet (Wireshark-style)."""
    session = _get_session_or_404(session_id, db)
    if not session.pcap_storage_path or not os.path.exists(session.pcap_storage_path):
        raise HTTPException(status_code=404, detail="PCAP file missing")

    for i, pkt in enumerate(read_pcap_dpkt(session.pcap_storage_path)):
        if i == packet_index:
            payload = pkt.get("payload") or b""
            hex_lines = _format_hexdump(payload)
            return {
                "index": i,
                "timestamp": pkt["timestamp"],
                "src_ip": pkt.get("src_ip"),
                "dst_ip": pkt.get("dst_ip"),
                "protocol": pkt.get("decoded_layer") or pkt.get("protocol"),
                "length": pkt.get("length"),
                "flags": pkt.get("flags"),
                "ttl": pkt.get("ttl"),
                "decoded_layer": pkt.get("decoded_layer"),
                "decoded_fields": pkt.get("decoded_fields"),
                "payload_bytes": len(payload),
                "payload_full_hex": payload.hex(),
                "hexdump": hex_lines,
                "vlan_id": pkt.get("vlan_id"),
                "ip_version": pkt.get("ip_version"),
                "ip_flags": pkt.get("ip_flags"),
                "fragment": pkt.get("fragment"),
            }

    raise HTTPException(status_code=404, detail=f"Packet index {packet_index} not found")


@router.get("/capabilities")
def get_dpi_capabilities(current_user=Depends(get_current_user)):
    """Return available DPI tiers (dpkt / Scapy / tshark)."""
    from app.capture.dpi_engine import get_capabilities
    return get_capabilities()


@router.get("/{session_id}/dpi")
def get_dpi_packets(
    session_id: int,
    limit: int = Query(default=100, le=500),
    display_filter: str = Query(default=None, description="Wireshark display filter e.g. 'http' or 'dns.qry.name contains google'"),
    engine: str = Query(default="scapy", description="scapy | tshark"),
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """
    Deep packet inspection using Scapy (tier 2) or tshark/pyshark (tier 3).
    - engine=scapy: Scapy native layers (HTTP, DNS, DHCP, ARP, NTP, ICMP …)
    - engine=tshark: Wireshark dissectors via pyshark (5000+ protocols, HTTP/2, QUIC, SMTP …)
    """
    session = _get_session_or_404(session_id, db)
    if not os.path.exists(session.pcap_storage_path):
        raise HTTPException(status_code=404, detail="PCAP file missing")

    if engine == "tshark":
        from app.capture.dpi_engine import analyse_packets_pyshark, is_tshark_available
        if not is_tshark_available():
            raise HTTPException(
                status_code=503,
                detail="tshark not installed. Run: sudo apt-get install tshark"
            )
        packets = analyse_packets_pyshark(session.pcap_storage_path, limit=limit, display_filter=display_filter)
    else:
        from app.capture.dpi_engine import read_pcap_scapy
        packets = []
        for i, pkt in enumerate(read_pcap_scapy(session.pcap_storage_path)):
            if i >= limit:
                break
            if display_filter:
                # Simple display filter: "protocol" matching
                layer = (pkt.get("decoded_layer") or pkt.get("protocol", "")).lower()
                if display_filter.lower() not in layer and display_filter.lower() != pkt.get("protocol", "").lower():
                    continue
            packets.append(pkt)

    return {"engine": engine, "count": len(packets), "packets": packets}


@router.get("/{session_id}/tshark-sessions")
def get_tshark_sessions(
    session_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """
    Use tshark conversation statistics for fast session extraction.
    Returns TCP conversations, DNS queries, TLS SNI, HTTP hosts.
    Requires tshark to be installed.
    """
    session = _get_session_or_404(session_id, db)
    if not os.path.exists(session.pcap_storage_path):
        raise HTTPException(status_code=404, detail="PCAP file missing")

    from app.capture.dpi_engine import get_sessions_pyshark, is_tshark_available
    if not is_tshark_available():
        raise HTTPException(
            status_code=503,
            detail="tshark not installed. Run: sudo apt-get install tshark"
        )
    return get_sessions_pyshark(session.pcap_storage_path)


@router.get("/{session_id}/download")
def download_pcap(
    session_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(require_analyst),
):
    session = _get_session_or_404(session_id, db)
    if not session.pcap_storage_path or not os.path.exists(session.pcap_storage_path):
        raise HTTPException(status_code=404, detail="File missing")
    return FileResponse(
        path=session.pcap_storage_path,
        media_type="application/octet-stream",
        filename=session.pcap_filename or f"session_{session_id}.pcap",
    )


@router.get("/{session_id}/io-graph")
def get_io_graph(
    session_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """Per-second packet/byte throughput over the capture duration (from recon cache)."""
    _get_session_or_404(session_id, db)
    cache_path = os.path.join(settings.pcap_storage_path, f"session_{session_id}_recon.json")
    if os.path.exists(cache_path):
        with open(cache_path) as f:
            data = json.load(f)
        return {"session_id": session_id, "io_graph": data.get("io_graph", [])}
    raise HTTPException(status_code=404, detail="Analysis not complete yet")


@router.get("/{session_id}/endpoints")
def get_endpoints(
    session_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """Wireshark-style Endpoints view: per-IP packet and byte counts, both directions."""
    _get_session_or_404(session_id, db)
    cache_path = os.path.join(settings.pcap_storage_path, f"session_{session_id}_recon.json")
    if not os.path.exists(cache_path):
        raise HTTPException(status_code=404, detail="Analysis not complete yet")

    ip_stats: dict[str, dict] = defaultdict(lambda: {
        "pkts_sent": 0, "pkts_recv": 0, "bytes_sent": 0, "bytes_recv": 0,
        "ports_seen": set(), "protocols": set(),
    })

    session = _get_session_or_404(session_id, db)
    try:
        for pkt in read_pcap_dpkt(session.pcap_storage_path):
            src = pkt.get("src_ip") or ""
            dst = pkt.get("dst_ip") or ""
            length = pkt.get("length", 0)
            proto = pkt.get("protocol") or "OTHER"
            dport = pkt.get("dst_port")

            if src:
                ip_stats[src]["pkts_sent"] += 1
                ip_stats[src]["bytes_sent"] += length
                ip_stats[src]["protocols"].add(proto)
                if dport:
                    ip_stats[src]["ports_seen"].add(dport)
            if dst:
                ip_stats[dst]["pkts_recv"] += 1
                ip_stats[dst]["bytes_recv"] += length
    except Exception as e:
        logger.warning(f"Endpoints scan failed: {e}")

    result = []
    for ip, s in sorted(ip_stats.items(), key=lambda x: -(x[1]["bytes_sent"] + x[1]["bytes_recv"])):
        result.append({
            "ip": ip,
            "pkts_sent": s["pkts_sent"],
            "pkts_recv": s["pkts_recv"],
            "bytes_sent": s["bytes_sent"],
            "bytes_recv": s["bytes_recv"],
            "total_bytes": s["bytes_sent"] + s["bytes_recv"],
            "total_pkts": s["pkts_sent"] + s["pkts_recv"],
            "protocols": list(s["protocols"])[:5],
            "unique_ports": len(s["ports_seen"]),
        })

    return {"session_id": session_id, "endpoints": result[:200]}


@router.get("/{session_id}/protocol-hierarchy")
def get_protocol_hierarchy(
    session_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """Wireshark-style Protocol Hierarchy: nested proto tree with packet/byte percentages."""
    _get_session_or_404(session_id, db)
    cache_path = os.path.join(settings.pcap_storage_path, f"session_{session_id}_recon.json")
    if os.path.exists(cache_path):
        with open(cache_path) as f:
            data = json.load(f)
        proto_counts = data.get("proto_counts", {})
    else:
        raise HTTPException(status_code=404, detail="Analysis not complete yet")

    total = sum(proto_counts.values()) or 1

    # Build hierarchy: Ethernet > IP/IPv6/ARP > TCP/UDP/ICMP > app protocol
    L3 = {"TCP", "UDP", "ICMP", "ICMPv6", "ARP", "IPv6", "OTHER", "GRE", "ESP"}
    L4_APP = {k for k in proto_counts if k not in L3}

    hierarchy = []
    for proto, count in sorted(proto_counts.items(), key=lambda x: -x[1]):
        hierarchy.append({
            "protocol": proto,
            "packets": count,
            "pct": round(count / total * 100, 2),
        })

    # Build tree structure
    tree = {
        "protocol": "Frame",
        "packets": total,
        "pct": 100.0,
        "children": [],
    }

    l3_bucket: dict[str, dict] = {}
    for item in hierarchy:
        proto = item["protocol"]
        if proto in ("ARP",):
            l3_bucket[proto] = {**item, "children": []}
        elif proto in ("TCP", "UDP", "ICMP", "ICMPv6", "OTHER", "IPv6"):
            l3_bucket[proto] = {**item, "children": []}
        else:
            # App protocol — attach to TCP or UDP parent heuristically
            pass

    # Attach app protocols to L4
    tcp_app = {"HTTP", "HTTPS", "TLS", "SSH", "FTP", "SMTP", "SMB", "RDP",
               "MySQL", "MSSQL", "PostgreSQL", "Redis", "MongoDB"}
    udp_app = {"DNS", "DHCP", "NTP", "SNMP", "mDNS", "NetBIOS"}

    for item in hierarchy:
        proto = item["protocol"]
        if proto in l3_bucket:
            continue
        if proto in tcp_app and "TCP" in l3_bucket:
            l3_bucket["TCP"]["children"].append(item)
        elif proto in udp_app and "UDP" in l3_bucket:
            l3_bucket["UDP"]["children"].append(item)
        elif "OTHER" in l3_bucket:
            l3_bucket["OTHER"]["children"].append(item)

    tree["children"] = list(l3_bucket.values())

    return {
        "session_id": session_id,
        "total_packets": total,
        "flat": hierarchy,
        "tree": tree,
    }


@router.delete("/{session_id}")
def delete_session(
    session_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(require_analyst),
):
    """Delete a capture session and all associated data."""
    from app.models.alert import Alert
    from app.models.packet_flow import PacketFlow

    session = db.query(CaptureSession).filter(CaptureSession.id == session_id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")

    # Delete PCAP file
    if session.pcap_storage_path and os.path.exists(session.pcap_storage_path):
        try:
            os.remove(session.pcap_storage_path)
        except OSError:
            pass

    # Delete reconstruction cache
    cache_path = os.path.join(settings.pcap_storage_path, f"session_{session_id}_recon.json")
    if os.path.exists(cache_path):
        try:
            os.remove(cache_path)
        except OSError:
            pass

    # Cascade delete alerts → flows → session
    db.query(Alert).filter(Alert.session_id == session_id).delete(synchronize_session=False)
    db.query(PacketFlow).filter(PacketFlow.session_id == session_id).delete(synchronize_session=False)
    db.delete(session)
    db.commit()

    return {"status": "deleted", "session_id": session_id}


def _get_session_or_404(session_id: int, db: Session) -> CaptureSession:
    session = db.query(CaptureSession).filter(CaptureSession.id == session_id).first()
    if not session or not session.pcap_storage_path:
        raise HTTPException(status_code=404, detail="Session not found")
    return session


def _format_hexdump(data: bytes, width: int = 16) -> list[str]:
    """Format bytes as Wireshark-style hex dump lines."""
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i:i+width]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{i:08x}  {hex_part:<{width*3}}  {ascii_part}")
    return lines
