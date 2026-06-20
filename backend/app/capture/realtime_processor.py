"""
Real-time packet processor for live capture.
Uses Scapy to decode each packet as it arrives from the sniffer thread.
Maintains rolling stats (proto dist, top talkers, IO graph) and
places decoded dicts into a threading.Queue for WebSocket streaming.

Detection pipeline (runs on completed flows):
  - Signature engine (22 rules + threat intel + DGA)
  - ML anomaly ensemble (IF + LOF + Behavioral)
  - ML supervised classifier (RF)
  - Alerts pushed to WebSocket + saved to DB
"""
import threading
import time
import queue
import logging
import math
from collections import defaultdict
from datetime import datetime, timezone
from typing import Optional

# Background thread for DB saves (avoids blocking packet processing)
_db_queue: queue.Queue = queue.Queue(maxsize=5000)

def _db_worker():
    """Persist real-time alerts AND flows to DB — single persistent connection."""
    from app.database import SessionLocal
    from app.models.alert import Alert, AttackCategory, AlertSeverity, DetectionMethod
    from app.models.packet_flow import PacketFlow, Protocol

    sev_map = {"critical": AlertSeverity.critical, "high": AlertSeverity.high,
               "medium": AlertSeverity.medium, "low": AlertSeverity.low}
    cat_map = {c.value: c for c in AttackCategory}
    method_map = {"signature": DetectionMethod.signature,
                  "ml_anomaly": DetectionMethod.ml_anomaly,
                  "ml_supervised": DetectionMethod.ml_supervised}
    proto_map = {p.value: p for p in Protocol}

    db = None
    pending = []          # batch up writes
    BATCH_SIZE = 20       # commit every N items to avoid per-row round-trips

    def _flush(batch):
        nonlocal db
        if not batch:
            return
        if db is None:
            db = SessionLocal()
        try:
            for obj in batch:
                db.add(obj)
            db.commit()
        except Exception as e:
            logger.warning(f"RT DB batch write failed: {e}")
            try:
                db.rollback()
                db.close()
            except Exception:
                pass
            db = None

    while True:
        try:
            item = _db_queue.get(timeout=2)
            if item is None:
                _flush(pending)
                break

            record_type = item.get("_type", "alert")

            if record_type == "flow":
                pf = PacketFlow(
                    session_id=item.get("session_id"),
                    src_ip=item.get("src_ip"),
                    dst_ip=item.get("dst_ip"),
                    src_country=item.get("src_country", ""),
                    dst_country=item.get("dst_country", ""),
                    src_port=item.get("src_port"),
                    dst_port=item.get("dst_port"),
                    protocol=proto_map.get(str(item.get("protocol", "")).upper(), Protocol.OTHER),
                    app_protocol=item.get("app_protocol"),
                    start_time=item.get("start_time"),
                    end_time=item.get("end_time"),
                    duration_ms=item.get("duration_ms"),
                    fwd_packets=item.get("fwd_packets", 0),
                    bwd_packets=item.get("bwd_packets", 0),
                    fwd_bytes=item.get("fwd_bytes", 0),
                    bwd_bytes=item.get("bwd_bytes", 0),
                    pkt_len_mean=item.get("pkt_len_mean"),
                    pkt_len_std=item.get("pkt_len_std"),
                    pkt_len_min=item.get("pkt_len_min"),
                    pkt_len_max=item.get("pkt_len_max"),
                    iat_mean=item.get("iat_mean"),
                    iat_std=item.get("iat_std"),
                    iat_min=item.get("iat_min"),
                    iat_max=item.get("iat_max"),
                    syn_count=item.get("syn_count", 0),
                    ack_count=item.get("ack_count", 0),
                    fin_count=item.get("fin_count", 0),
                    rst_count=item.get("rst_count", 0),
                    psh_count=item.get("psh_count", 0),
                    bytes_per_second=item.get("bytes_per_second"),
                    packets_per_second=item.get("packets_per_second"),
                )
                pending.append(pf)
            else:
                a = Alert(
                    session_id=item.get("session_id"),
                    title=item.get("title", "Real-time Alert"),
                    description=item.get("description"),
                    attack_category=cat_map.get(item.get("attack_category", "unknown"), AttackCategory.unknown),
                    severity=sev_map.get(item.get("severity", "medium"), AlertSeverity.medium),
                    detection_method=method_map.get(item.get("detection_method", "signature"), DetectionMethod.signature),
                    rule_id=item.get("rule_id"),
                    rule_name=item.get("rule_name"),
                    confidence=item.get("confidence"),
                    anomaly_score=item.get("anomaly_score"),
                    ml_model=item.get("ml_model"),
                    src_ip=item.get("src_ip"),
                    dst_ip=item.get("dst_ip"),
                    src_port=item.get("src_port"),
                    dst_port=item.get("dst_port"),
                    protocol=str(item.get("protocol") or ""),
                    mitre_technique=item.get("mitre_technique"),
                    mitre_tactic=item.get("mitre_tactic"),
                    raw_evidence=item.get("raw_evidence"),
                    investigator_summary=item.get("investigator_summary"),
                    recommended_action=item.get("recommended_action"),
                    detected_at=datetime.now(timezone.utc),
                )
                pending.append(a)

            if len(pending) >= BATCH_SIZE:
                _flush(pending)
                pending = []

        except queue.Empty:
            # Flush whatever's pending on idle
            if pending:
                _flush(pending)
                pending = []
            continue

    if db:
        db.close()

_db_thread = threading.Thread(target=_db_worker, daemon=True, name="rt-alert-db")
_db_thread.start()

logger = logging.getLogger(__name__)

# ── Scapy imports ─────────────────────────────────────────────────────────────
try:
    from scapy.all import Packet, IP, IPv6, TCP, UDP, ICMP, Raw
    from scapy.layers.l2 import ARP, Ether
    from scapy.layers.dns import DNS, DNSQR, DNSRR
    SCAPY_OK = True
except Exception as e:
    logger.warning(f"Scapy base import failed: {e}")
    SCAPY_OK = False

try:
    from scapy.layers.http import HTTPRequest, HTTPResponse
    SCAPY_HTTP = True
except Exception:
    SCAPY_HTTP = False

# Port → application name mapping
PORT_APP: dict[int, str] = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet",
    25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    80: "HTTP", 110: "POP3", 143: "IMAP", 161: "SNMP",
    179: "BGP", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 514: "Syslog", 587: "SMTP", 636: "LDAPS",
    993: "IMAPS", 995: "POP3S", 1194: "OpenVPN", 1433: "MSSQL",
    1521: "Oracle", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 8080: "HTTP-alt", 8443: "HTTPS-alt",
    9200: "Elasticsearch", 27017: "MongoDB", 5353: "mDNS",
    137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS-SSN",
    123: "NTP", 500: "IKE", 4500: "IPSec",
}

# Protocol color for frontend
PROTO_COLOR: dict[str, str] = {
    "HTTP": "#f97316", "HTTPS": "#06b6d4", "DNS": "#a855f7",
    "TCP": "#3b82f6", "UDP": "#22c55e", "ICMP": "#eab308",
    "ARP": "#6b7280", "SSH": "#ec4899", "FTP": "#84cc16",
    "SMB": "#ef4444", "TLS": "#06b6d4", "OTHER": "#475569",
}

ICMP_TYPES = {0: "Echo Reply", 3: "Unreachable", 8: "Echo Request", 11: "TTL Exceeded"}


class RealtimeProcessor:
    """
    Decodes Scapy packets and maintains in-memory analytics state.
    Thread-safe — sniffer thread writes, WebSocket async task reads.
    """

    def __init__(self, session_id: int):
        self.session_id = session_id
        self._lock = threading.Lock()

        # Output queue for WebSocket streaming
        self.packet_output_queue: queue.Queue = queue.Queue(maxsize=10000)

        # Rolling counters
        self._packet_count = 0
        self._byte_count = 0
        self._start_time = time.time()

        # Protocol distribution
        self._proto_counts: dict[str, int] = defaultdict(int)

        # Top talkers (IP → bytes)
        self._ip_bytes: dict[str, int] = defaultdict(int)
        self._port_counts: dict[int, int] = defaultdict(int)

        # IO graph: epoch_second → {pkts, bytes, ts}
        self._io_buckets: dict[int, dict] = {}

        # Active flows: 5-tuple → {start, last, pkts, bytes}
        # Pruned every 60s to remove idle entries — prevents unbounded growth
        self._flows: dict[tuple, dict] = {}

        # App-layer logs (capped at 1000 each)
        self._dns_log: list[dict] = []
        self._http_log: list[dict] = []
        self._tls_log: list[dict] = []
        self._arp_log: list[dict] = []

        # Alerts from inline detection
        self._alerts: list[dict] = []

        # ── Flow-level detection state ─────────────────────────────────────
        # 5-tuple → rich flow stats dict
        self._rt_flows: dict[tuple, dict] = {}
        self._last_flow_flush = time.time()
        self._flow_timeout = 10.0   # complete idle flows after 10s (was 30s — faster alerts)

        # Memory management: track last prune time
        self._last_prune_time = time.time()

        # Lazy-loaded detection engines (loaded on first use to avoid startup cost)
        self._sig_engine = None
        self._classifier = None
        self._detector = None

    # ── Main entry point ──────────────────────────────────────────────────────

    def process(self, pkt) -> Optional[dict]:
        """Decode one Scapy packet. Updates state and queues the result."""
        if not SCAPY_OK:
            return None
        try:
            parsed = self._decode(pkt)
            if parsed:
                try:
                    self.packet_output_queue.put_nowait(parsed)
                except queue.Full:
                    # Drop oldest to keep queue healthy
                    try:
                        self.packet_output_queue.get_nowait()
                        self.packet_output_queue.put_nowait(parsed)
                    except Exception:
                        pass
                self._inline_detect(parsed)
            return parsed
        except Exception as e:
            logger.debug(f"RealtimeProcessor decode error: {e}")
            return None

    # ── Packet decoding ───────────────────────────────────────────────────────

    def _decode(self, pkt) -> Optional[dict]:
        now = time.time()
        ts = datetime.fromtimestamp(now, tz=timezone.utc).isoformat()
        length = len(pkt)

        # Layer 2
        src_mac = dst_mac = None
        if pkt.haslayer(Ether):
            src_mac = pkt[Ether].src
            dst_mac = pkt[Ether].dst

        # Layer 3
        src_ip = dst_ip = proto_l3 = None
        ttl = None

        if pkt.haslayer(IP):
            ip = pkt[IP]
            src_ip, dst_ip, ttl = ip.src, ip.dst, ip.ttl
            proto_map = {1: "ICMP", 6: "TCP", 17: "UDP", 41: "IPv6-in-IP",
                         47: "GRE", 50: "ESP", 51: "AH", 89: "OSPF", 132: "SCTP"}
            proto_l3 = proto_map.get(ip.proto, f"IP/{ip.proto}")
        elif pkt.haslayer(IPv6):
            ip6 = pkt[IPv6]
            src_ip, dst_ip, ttl = ip6.src, ip6.dst, ip6.hlim
            proto_l3 = "IPv6"
        elif pkt.haslayer(ARP):
            arp = pkt[ARP]
            src_ip, dst_ip = arp.psrc, arp.pdst
            proto_l3 = "ARP"
        else:
            return None  # Not interesting

        # Layer 4
        src_port = dst_port = flags = icmp_info = None
        proto_l4 = proto_l3

        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            src_port, dst_port = tcp.sport, tcp.dport
            proto_l4 = "TCP"
            f = tcp.flags
            flag_chars = ""
            if f & 0x02: flag_chars += "S"
            if f & 0x10: flag_chars += "A"
            if f & 0x01: flag_chars += "F"
            if f & 0x04: flag_chars += "R"
            if f & 0x08: flag_chars += "P"
            if f & 0x20: flag_chars += "U"
            flags = flag_chars or "."
        elif pkt.haslayer(UDP):
            udp = pkt[UDP]
            src_port, dst_port = udp.sport, udp.dport
            proto_l4 = "UDP"
        elif pkt.haslayer(ICMP):
            icmp = pkt[ICMP]
            proto_l4 = "ICMP"
            icmp_type = ICMP_TYPES.get(icmp.type, f"type={icmp.type}")
            icmp_info = f"{icmp_type} code={icmp.code}"

        # Application protocol detection
        app_proto = self._detect_app(pkt, src_port, dst_port, proto_l4)

        # Payload preview (first 128 bytes of raw payload)
        info = ""
        raw_preview = None
        if pkt.haslayer(Raw):
            payload = bytes(pkt[Raw].load)
            try:
                raw_preview = payload[:128].decode("utf-8", errors="replace")
            except Exception:
                raw_preview = payload[:128].hex()

        # App-layer decoding + info string
        app_data = {}
        if app_proto == "DNS" or pkt.haslayer(DNS):
            app_data, info = self._decode_dns(pkt, ts)
        elif SCAPY_HTTP and pkt.haslayer(HTTPRequest):
            app_data, info = self._decode_http_req(pkt, ts)
        elif SCAPY_HTTP and pkt.haslayer(HTTPResponse):
            app_data, info = self._decode_http_resp(pkt, ts)
        elif app_proto in ("HTTPS", "TLS") and pkt.haslayer(TCP):
            app_data, info = self._decode_tls(pkt, ts)
        elif pkt.haslayer(ARP):
            app_data, info = self._decode_arp(pkt, ts)
        elif icmp_info:
            info = icmp_info
        elif raw_preview:
            # Show a clean payload summary — suppress garbled binary, show printable ASCII only
            printable = "".join(c for c in raw_preview[:80] if c.isprintable() and c not in "\r\n")
            if len(printable) >= 6:
                info = printable[:80]
            else:
                payload_len = len(bytes(pkt[Raw].load)) if pkt.haslayer(Raw) else 0
                proto_label = app_proto or proto_l4 or "TCP"
                info = f"{proto_label} payload ({payload_len} bytes)" if payload_len else ""

        # Update stats
        with self._lock:
            self._packet_count += 1
            self._byte_count += length
            label = app_proto or proto_l4 or "OTHER"
            self._proto_counts[label] += 1

            bucket = int(now)
            if bucket not in self._io_buckets:
                self._io_buckets[bucket] = {"pkts": 0, "bytes": 0, "ts": ts}
            self._io_buckets[bucket]["pkts"] += 1
            self._io_buckets[bucket]["bytes"] += length

            if src_ip:
                self._ip_bytes[src_ip] += length
            if dst_ip:
                self._ip_bytes[dst_ip] += length
            if dst_port:
                self._port_counts[dst_port] += 1

            if src_ip and dst_ip:
                fkey = (src_ip, dst_ip, src_port or 0, dst_port or 0, proto_l4 or "OTHER")
                if fkey not in self._flows:
                    self._flows[fkey] = {"start": now, "last": now, "pkts": 0, "bytes": 0}
                self._flows[fkey]["last"] = now
                self._flows[fkey]["pkts"] += 1
                self._flows[fkey]["bytes"] += length

        return {
            "type": "packet",
            "n": self._packet_count,
            "ts": ts,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "proto": proto_l4 or "OTHER",
            "app_proto": app_proto or proto_l4 or "OTHER",
            "length": length,
            "ttl": ttl,
            "flags": flags,
            "src_mac": src_mac,
            "dst_mac": dst_mac,
            "info": info[:120] if info else "",
            "color": PROTO_COLOR.get(app_proto or proto_l4 or "OTHER", PROTO_COLOR["OTHER"]),
            **app_data,
        }

    # ── Application decoders ─────────────────────────────────────────────────

    def _detect_app(self, pkt, src_port, dst_port, proto_l4) -> Optional[str]:
        if pkt.haslayer(DNS):
            return "DNS"
        if SCAPY_HTTP and (pkt.haslayer(HTTPRequest) or pkt.haslayer(HTTPResponse)):
            return "HTTP"
        port = dst_port or src_port
        if port:
            app = PORT_APP.get(port)
            if app:
                return app
        # TLS detection via port + ClientHello byte pattern
        if proto_l4 == "TCP" and pkt.haslayer(Raw):
            raw = bytes(pkt[Raw].load)
            if len(raw) > 5 and raw[0] == 0x16 and raw[1] == 0x03:
                return "TLS"
        return None

    def _decode_dns(self, pkt, ts: str) -> tuple[dict, str]:
        # Try scapy DNS layer first; fall back to force-parsing raw UDP payload
        if pkt.haslayer(DNS):
            dns = pkt[DNS]
        elif pkt.haslayer(Raw):
            try:
                dns = DNS(bytes(pkt[Raw].load))
            except Exception:
                return {}, ""
        else:
            return {}, ""
        rec = {"ts": ts}
        info = ""
        if dns.qr == 0 and dns.qd:
            qname = dns.qd.qname.decode(errors="replace").rstrip(".")
            qtypes = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR",
                      15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 255: "ANY"}
            qtype = qtypes.get(dns.qd.qtype, str(dns.qd.qtype))
            rec.update({"type": "query", "qname": qname, "qtype": qtype})
            info = f"DNS Query {qtype} {qname}"
        elif dns.qr == 1:
            qname = dns.qd.qname.decode(errors="replace").rstrip(".") if dns.qd else ""
            answers = []
            an = dns.an
            while an and hasattr(an, "type") and an.type != 0:
                try:
                    if hasattr(an, "rdata"):
                        answers.append(str(an.rdata))
                except Exception:
                    pass
                an = an.payload if hasattr(an, "payload") else None
            rcodes = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
                      5: "REFUSED"}
            rcode = rcodes.get(dns.rcode, str(dns.rcode))
            rec.update({"type": "response", "qname": qname, "answers": answers[:5], "rcode": rcode})
            info = f"DNS Response {rcode} {qname} → {', '.join(answers[:3])}"

        with self._lock:
            if len(self._dns_log) < 1000:
                self._dns_log.append(rec)
        return {"dns": rec}, info

    def _decode_http_req(self, pkt, ts: str) -> tuple[dict, str]:
        req = pkt[HTTPRequest]
        method = req.Method.decode(errors="replace") if req.Method else "?"
        host = req.Host.decode(errors="replace") if req.Host else ""
        path = req.Path.decode(errors="replace") if req.Path else "/"
        ua = req.User_Agent.decode(errors="replace") if hasattr(req, "User_Agent") and req.User_Agent else ""
        rec = {"type": "request", "ts": ts, "method": method,
               "host": host, "path": path, "user_agent": ua}
        with self._lock:
            if len(self._http_log) < 1000:
                self._http_log.append(rec)
        return {"http": rec}, f"{method} {host}{path}"

    def _decode_http_resp(self, pkt, ts: str) -> tuple[dict, str]:
        resp = pkt[HTTPResponse]
        code = resp.Status_Code.decode(errors="replace") if resp.Status_Code else "?"
        ct = resp.Content_Type.decode(errors="replace") if hasattr(resp, "Content_Type") and resp.Content_Type else ""
        rec = {"type": "response", "ts": ts, "status_code": code, "content_type": ct}
        return {"http": rec}, f"HTTP {code} {ct}"

    def _decode_tls(self, pkt, ts: str) -> tuple[dict, str]:
        if not pkt.haslayer(Raw):
            return {}, "TLS"
        raw = bytes(pkt[Raw].load)
        sni = None
        tls_ver = None
        try:
            if len(raw) > 9 and raw[0] == 0x16 and raw[5] == 0x01:
                # ClientHello — extract version and SNI
                ver_byte = int.from_bytes(raw[1:3], "big")
                versions = {0x0301: "TLS 1.0", 0x0302: "TLS 1.1",
                            0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
                tls_ver = versions.get(ver_byte, f"0x{ver_byte:04x}")
                sni = self._extract_sni(raw)
        except Exception:
            pass

        rec = {"type": "ClientHello", "ts": ts, "sni": sni, "version": tls_ver}
        if sni:
            with self._lock:
                if len(self._tls_log) < 1000:
                    self._tls_log.append(rec)
        info = f"TLS ClientHello → {sni or 'unknown'} ({tls_ver or '?'})"
        return {"tls": rec}, info

    def _extract_sni(self, data: bytes) -> Optional[str]:
        try:
            pos = 9  # record header (5) + handshake header (4)
            pos += 2 + 32  # client_version + random
            session_len = data[pos]; pos += 1 + session_len
            cipher_len = int.from_bytes(data[pos:pos+2], "big"); pos += 2 + cipher_len
            comp_len = data[pos]; pos += 1 + comp_len
            if pos + 2 > len(data):
                return None
            ext_total = int.from_bytes(data[pos:pos+2], "big"); pos += 2
            end = pos + ext_total
            while pos + 4 <= end and pos + 4 <= len(data):
                ext_type = int.from_bytes(data[pos:pos+2], "big")
                ext_size = int.from_bytes(data[pos+2:pos+4], "big")
                pos += 4
                if ext_type == 0 and pos + 5 <= len(data):
                    name_len = int.from_bytes(data[pos+3:pos+5], "big")
                    return data[pos+5:pos+5+name_len].decode("ascii", errors="replace")
                pos += ext_size
        except Exception:
            pass
        return None

    def _decode_arp(self, pkt, ts: str) -> tuple[dict, str]:
        arp = pkt[ARP]
        ops = {1: "who-has", 2: "is-at"}
        op = ops.get(arp.op, str(arp.op))
        rec = {"ts": ts, "op": op, "hwsrc": arp.hwsrc, "psrc": arp.psrc,
               "hwdst": arp.hwdst, "pdst": arp.pdst}
        with self._lock:
            if len(self._arp_log) < 500:
                self._arp_log.append(rec)
        if op == "who-has":
            info = f"ARP Who has {arp.pdst}? Tell {arp.psrc}"
        else:
            info = f"ARP {arp.psrc} is at {arp.hwsrc}"
        return {"arp": rec}, info

    # ── Inline threat detection ───────────────────────────────────────────────

    def _get_engines(self):
        """Lazy-load detection engines once on first packet."""
        if self._sig_engine is None:
            try:
                from app.detection.signature_engine import SignatureEngine
                self._sig_engine = SignatureEngine()
            except Exception as e:
                logger.warning(f"RT: SignatureEngine load failed: {e}")
        if self._classifier is None:
            try:
                from app.ml.classifier import get_classifier
                self._classifier = get_classifier()
            except Exception:
                pass
        if self._detector is None:
            try:
                from app.ml.anomaly_detector import get_detector
                self._detector = get_detector()
            except Exception:
                pass

    def _inline_detect(self, parsed: dict):
        src = parsed.get("src_ip")
        dst = parsed.get("dst_ip")
        dst_port = parsed.get("dst_port")
        src_port = parsed.get("src_port")
        flags = parsed.get("flags") or ""
        proto = parsed.get("proto", "OTHER")
        length = parsed.get("length", 0)
        now = time.time()

        if not src or not dst:
            return

        self._get_engines()

        # ── Update flow tracking ───────────────────────────────────────────
        # Use (src,dst,sport,dport,proto) as key — directional
        fkey = (src, dst, src_port or 0, dst_port or 0, proto)
        # Also track reverse direction under same key
        rkey = (dst, src, dst_port or 0, src_port or 0, proto)

        with self._lock:
            # Determine direction
            if fkey in self._rt_flows:
                key, is_fwd = fkey, True
            elif rkey in self._rt_flows:
                key, is_fwd = rkey, False
            else:
                key, is_fwd = fkey, True
                self._rt_flows[key] = {
                    "src_ip": src, "dst_ip": dst,
                    "src_port": src_port or 0, "dst_port": dst_port or 0,
                    "protocol": proto,
                    "start": now, "last": now,
                    "fwd_bytes": 0, "bwd_bytes": 0,
                    "fwd_pkts": 0, "bwd_pkts": 0,
                    "syn": 0, "ack": 0, "fin": 0, "rst": 0, "psh": 0, "urg": 0,
                    "pkt_sizes": [], "timestamps": [],
                    "session_id": self.session_id,
                    "done": False,
                }

            f = self._rt_flows[key]
            f["last"] = now
            f["timestamps"].append(now)
            f["pkt_sizes"].append(length)
            if len(f["pkt_sizes"]) > 200:
                f["pkt_sizes"] = f["pkt_sizes"][-200:]
                f["timestamps"] = f["timestamps"][-200:]

            if is_fwd:
                f["fwd_bytes"] += length
                f["fwd_pkts"] += 1
            else:
                f["bwd_bytes"] += length
                f["bwd_pkts"] += 1

            if "S" in flags: f["syn"] += 1
            if "A" in flags: f["ack"] += 1
            if "F" in flags: f["fin"] += 1
            if "R" in flags: f["rst"] += 1
            if "P" in flags: f["psh"] += 1
            if "U" in flags: f["urg"] += 1

            # Complete flow on FIN or RST
            complete_now = ("F" in flags or "R" in flags) and not f["done"]

        if complete_now:
            self._complete_flow(key)

        # ── Periodic flow timeout flush (every 5s) ─────────────────────────
        if now - self._last_flow_flush > 5.0:
            self._flush_timed_out_flows(now)
            self._last_flow_flush = now

        # ── Periodic memory prune (every 60s) ─────────────────────────────
        if now - self._last_prune_time > 60.0:
            self._prune_memory(now)
            self._last_prune_time = now

    def _complete_flow(self, key: tuple):
        """Run full detection on a completed flow and emit alerts."""
        with self._lock:
            f = self._rt_flows.get(key)
            if not f or f["done"]:
                return
            f["done"] = True
            flow_snapshot = dict(f)

        self._run_detection(flow_snapshot)

    def _flush_timed_out_flows(self, now: float):
        """Complete flows that have been idle for >30s."""
        timed_out = []
        with self._lock:
            for key, f in list(self._rt_flows.items()):
                if not f["done"] and (now - f["last"]) > self._flow_timeout:
                    f["done"] = True
                    timed_out.append(dict(f))
            # Prune completed flows older than 60s
            self._rt_flows = {
                k: v for k, v in self._rt_flows.items()
                if not v["done"] or (now - v["last"]) < 60
            }

        for flow_snapshot in timed_out:
            self._run_detection(flow_snapshot)

    def _prune_memory(self, now: float):
        """Evict stale entries from unbounded dicts to prevent OOM on long captures."""
        with self._lock:
            # IO buckets: keep only last 5 minutes (300 buckets). We show 60s on UI.
            cutoff_bucket = int(now) - 300
            stale_buckets = [k for k in self._io_buckets if k < cutoff_bucket]
            for k in stale_buckets:
                del self._io_buckets[k]

            # Stats-shadow flow dict: prune flows idle for >90s
            cutoff_flow = now - 90.0
            stale_flows = [k for k, v in self._flows.items() if v["last"] < cutoff_flow]
            for k in stale_flows:
                del self._flows[k]

            # IP bytes: keep top 5000 by traffic volume to bound memory
            if len(self._ip_bytes) > 10000:
                top = sorted(self._ip_bytes.items(), key=lambda x: -x[1])[:5000]
                self._ip_bytes = defaultdict(int, top)

            # Port counts: keep top 1000
            if len(self._port_counts) > 2000:
                top_ports = sorted(self._port_counts.items(), key=lambda x: -x[1])[:1000]
                self._port_counts = defaultdict(int, top_ports)

        logger.debug(
            f"[Session {self.session_id}] Memory prune: "
            f"io_buckets={len(self._io_buckets)} flows={len(self._flows)} "
            f"ip_bytes={len(self._ip_bytes)}"
        )

    def _run_detection(self, f: dict):
        """Build a flow dict and run signature + ML detection."""
        try:
            dur_ms = (f["last"] - f["start"]) * 1000.0
            total_bytes = f["fwd_bytes"] + f["bwd_bytes"]
            total_pkts = f["fwd_pkts"] + f["bwd_pkts"]
            dur_s = max(dur_ms / 1000.0, 1e-3)

            sizes = f["pkt_sizes"]
            if sizes:
                pkt_mean = sum(sizes) / len(sizes)
                pkt_std = math.sqrt(sum((x - pkt_mean)**2 for x in sizes) / len(sizes)) if len(sizes) > 1 else 0
                pkt_min = min(sizes)
                pkt_max = max(sizes)
            else:
                pkt_mean = pkt_std = pkt_min = pkt_max = 0

            ts = f["timestamps"]
            iats = [ts[i+1] - ts[i] for i in range(len(ts)-1)] if len(ts) > 1 else []
            if iats:
                iat_mean = sum(iats) / len(iats) * 1000  # ms
                iat_std = math.sqrt(sum((x - iat_mean/1000)**2 for x in iats) / len(iats)) * 1000 if len(iats) > 1 else 0
                iat_min = min(iats) * 1000
                iat_max = max(iats) * 1000
            else:
                iat_mean = iat_std = iat_min = iat_max = 0

            flow = {
                "src_ip": f["src_ip"], "dst_ip": f["dst_ip"],
                "src_port": f["src_port"], "dst_port": f["dst_port"],
                "protocol": f["protocol"],
                "fwd_bytes": f["fwd_bytes"], "bwd_bytes": f["bwd_bytes"],
                "fwd_packets": f["fwd_pkts"], "bwd_packets": f["bwd_pkts"],
                "duration_ms": dur_ms,
                "bytes_per_second": total_bytes / dur_s,
                "packets_per_second": total_pkts / dur_s,
                "pkt_len_mean": pkt_mean, "pkt_len_std": pkt_std,
                "pkt_len_min": pkt_min, "pkt_len_max": pkt_max,
                "iat_mean": iat_mean, "iat_std": iat_std,
                "iat_min": iat_min, "iat_max": iat_max,
                "syn_count": f["syn"], "ack_count": f["ack"],
                "fin_count": f["fin"], "rst_count": f["rst"],
                "psh_count": f["psh"], "urg_count": f["urg"],
                "start_time": datetime.fromtimestamp(f["start"], tz=timezone.utc),
            }

            alerts_to_emit = []

            # 1. Signature engine
            if self._sig_engine:
                for a in self._sig_engine.evaluate(flow):
                    alert = {
                        "type": "alert",
                        "session_id": f["session_id"],
                        "severity": a.get("severity", "medium"),
                        "title": f'[{a["rule_id"]}] {a["rule_name"]}',
                        "description": a.get("description"),
                        "attack_category": a.get("attack_category", "unknown"),
                        "detection_method": "signature",
                        "rule_id": a.get("rule_id"),
                        "rule_name": a.get("rule_name"),
                        "mitre_technique": a.get("mitre_technique"),
                        "mitre_tactic": a.get("mitre_tactic"),
                        "src_ip": f["src_ip"], "dst_ip": f["dst_ip"],
                        "src_port": f["src_port"], "dst_port": f["dst_port"],
                        "protocol": f["protocol"],
                        "investigator_summary": a.get("investigator_summary"),
                        "ts": datetime.now(timezone.utc).isoformat(),
                    }
                    alerts_to_emit.append(alert)

            # 2. ML classifier — primary AI detection (RF trained on CIC-IDS2017)
            # RF: primary AI detection for known attack types
            rf_attack_type = None
            if self._classifier and self._classifier.model:
                try:
                    pred = self._classifier.predict(flow)
                    rf_attack_type = pred.get("attack_type")
                    if rf_attack_type != "normal" and pred.get("confidence", 0) > 0.70:
                        conf = pred["confidence"]
                        severity = "critical" if conf > 0.95 else "high" if conf > 0.80 else "medium"
                        alert = {
                            "type": "alert",
                            "session_id": f["session_id"],
                            "severity": severity,
                            "title": f'RF: {rf_attack_type.replace("_"," ").title()} ({conf*100:.0f}% confidence)',
                            "description": f'Random Forest classifier identified this flow as {rf_attack_type} with {conf*100:.1f}% confidence.',
                            "attack_category": rf_attack_type,
                            "detection_method": "ml_supervised",
                            "confidence": conf,
                            "ml_model": "RandomForest",
                            "src_ip": f["src_ip"], "dst_ip": f["dst_ip"],
                            "src_port": f["src_port"], "dst_port": f["dst_port"],
                            "protocol": f["protocol"],
                            "ts": datetime.now(timezone.utc).isoformat(),
                        }
                        alerts_to_emit.append(alert)
                except Exception:
                    pass

            # IF anomaly: only fires when RF says "normal" or is unavailable
            # (IF detects zero-day/unknown attacks; structured attacks like DDoS
            #  look "regular" to IF and would generate false negatives if used alone)
            if self._detector and self._detector.if_model and rf_attack_type in (None, "normal"):
                try:
                    anom = self._detector.predict(flow)
                    # Use behavioral score as primary signal; IF/LOF as secondary
                    bscore = anom.get("behavioral_score", 0)
                    ensemble = anom.get("ensemble_score", 0)
                    # Only fire if behavioral anomaly is strong (not just IF noise)
                    if bscore > 0.60 or (ensemble >= 0.65 and bscore > 0.30):
                        score = ensemble
                        alert = {
                            "type": "alert",
                            "session_id": f["session_id"],
                            "severity": "critical" if score > 0.85 else "high" if score > 0.70 else "medium",
                            "title": f'AI Anomaly (Zero-day?) — Score {score:.2f}',
                            "description": "Behavioral + statistical anomaly detected. Flow deviates significantly from this IP\'s baseline. Possible zero-day or unknown attack.",
                            "attack_category": "anomaly",
                            "detection_method": "ml_anomaly",
                            "anomaly_score": score,
                            "ml_model": "IF+LOF+Behavioral",
                            "investigator_summary": anom.get("anomaly_reason"),
                            "src_ip": f["src_ip"], "dst_ip": f["dst_ip"],
                            "src_port": f["src_port"], "dst_port": f["dst_port"],
                            "protocol": f["protocol"],
                            "ts": datetime.now(timezone.utc).isoformat(),
                        }
                        alerts_to_emit.append(alert)
                except Exception:
                    pass

            # GeoIP enrichment
            try:
                from app.geoip import country_code as _cc
                src_country = _cc(flow["src_ip"]) or ""
                dst_country = _cc(flow["dst_ip"]) or ""
            except Exception:
                src_country = dst_country = ""

            # Persist the completed flow to DB for live history queryability
            try:
                _db_queue.put_nowait({
                    "_type": "flow",
                    "session_id": f["session_id"],
                    "src_ip": flow["src_ip"],
                    "dst_ip": flow["dst_ip"],
                    "src_country": src_country,
                    "dst_country": dst_country,
                    "src_port": flow["src_port"],
                    "dst_port": flow["dst_port"],
                    "protocol": flow["protocol"],
                    "app_protocol": f.get("app_protocol"),
                    "start_time": flow["start_time"],
                    "end_time": datetime.fromtimestamp(f["last"], tz=timezone.utc),
                    "duration_ms": dur_ms,
                    "fwd_packets": f["fwd_pkts"],
                    "bwd_packets": f["bwd_pkts"],
                    "fwd_bytes": f["fwd_bytes"],
                    "bwd_bytes": f["bwd_bytes"],
                    "pkt_len_mean": pkt_mean,
                    "pkt_len_std": pkt_std,
                    "pkt_len_min": pkt_min,
                    "pkt_len_max": pkt_max,
                    "iat_mean": iat_mean,
                    "iat_std": iat_std,
                    "iat_min": iat_min,
                    "iat_max": iat_max,
                    "syn_count": f["syn"],
                    "ack_count": f["ack"],
                    "fin_count": f["fin"],
                    "rst_count": f["rst"],
                    "psh_count": f["psh"],
                    "bytes_per_second": flow["bytes_per_second"],
                    "packets_per_second": flow["packets_per_second"],
                })
            except queue.Full:
                pass

            # Emit alerts to WebSocket queue + DB
            for alert in alerts_to_emit:
                try:
                    self.packet_output_queue.put_nowait(alert)
                except queue.Full:
                    pass
                try:
                    _db_queue.put_nowait(alert)
                except queue.Full:
                    pass
                with self._lock:
                    self._alerts.append(alert)

        except Exception as e:
            logger.debug(f"RT detection error: {e}")

    # ── Snapshots ─────────────────────────────────────────────────────────────

    def get_stats_snapshot(self) -> dict:
        with self._lock:
            elapsed = max(time.time() - self._start_time, 1)
            now_bucket = int(time.time())

            top_ips = sorted(self._ip_bytes.items(), key=lambda x: -x[1])[:10]
            top_ports = sorted(self._port_counts.items(), key=lambda x: -x[1])[:10]
            io_graph = [
                {"ts": v["ts"], "pkts": v["pkts"], "bytes": v["bytes"]}
                for k, v in sorted(self._io_buckets.items())
                if k >= now_bucket - 120
            ]
            active_flows = sum(
                1 for f in self._flows.values() if time.time() - f["last"] < 30
            )

        return {
            "type": "stats",
            "session_id": self.session_id,
            "packet_count": self._packet_count,
            "byte_count": self._byte_count,
            "pps": round(self._packet_count / elapsed, 1),
            "bps": round(self._byte_count * 8 / elapsed, 0),
            "proto_counts": dict(self._proto_counts),
            "top_ips": [{"ip": ip, "bytes": b} for ip, b in top_ips],
            "top_ports": [{"port": p, "app": PORT_APP.get(p, str(p)), "count": c} for p, c in top_ports],
            "io_graph": io_graph,
            "active_flows": active_flows,
            "dns_count": len(self._dns_log),
            "http_count": len(self._http_log),
            "tls_count": len(self._tls_log),
            "alert_count": len(self._alerts),
        }

    def get_dns_log(self) -> list:
        with self._lock:
            return list(self._dns_log)

    def get_http_log(self) -> list:
        with self._lock:
            return list(self._http_log)

    def get_tls_log(self) -> list:
        with self._lock:
            return list(self._tls_log)

    def get_alerts(self) -> list:
        with self._lock:
            return list(self._alerts)

    def get_io_graph(self) -> list:
        with self._lock:
            return [
                {"ts": v["ts"], "pkts": v["pkts"], "bytes": v["bytes"]}
                for k, v in sorted(self._io_buckets.items())
            ]


# ── Global registry ───────────────────────────────────────────────────────────

_processors: dict[int, RealtimeProcessor] = {}
_proc_lock = threading.Lock()


def get_or_create_processor(session_id: int) -> RealtimeProcessor:
    with _proc_lock:
        if session_id not in _processors:
            _processors[session_id] = RealtimeProcessor(session_id)
        return _processors[session_id]


def get_processor(session_id: int) -> Optional[RealtimeProcessor]:
    return _processors.get(session_id)


def remove_processor(session_id: int):
    with _proc_lock:
        _processors.pop(session_id, None)
