"""
Application-layer session reconstruction from raw packet stream.

Reconstructs:
  - HTTP request/response pairs (full transactions with timing)
  - DNS query/response pairs (correlates by transaction ID)
  - TCP streams (raw follow-stream, Wireshark style)
  - TLS sessions (metadata: JA3, SNI, cipher selection)

Usage:
    reconstructor = SessionReconstructor()
    for pkt in read_pcap_dpkt(path):
        reconstructor.feed(pkt)
    results = reconstructor.get_results()
"""
import logging
from collections import defaultdict
from datetime import datetime, timezone
from typing import Optional

logger = logging.getLogger(__name__)

HTTP_METHODS = {b"GET ", b"POST", b"PUT ", b"DELE", b"HEAD", b"OPTI", b"PATC", b"TRAC", b"CONN"}


class HTTPTransaction:
    def __init__(self, src_ip: str, dst_ip: str, src_port: int, dst_port: int, ts: float):
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.started_at = ts
        self.ended_at = ts

        self.request: Optional[dict] = None
        self.response: Optional[dict] = None
        self.duration_ms: Optional[float] = None
        self.host: str = ""
        self.uri: str = ""
        self.method: str = ""
        self.status: Optional[int] = None
        self.server: str = ""
        self.content_type: str = ""
        self.body_bytes: int = 0
        self.tls_sni: Optional[str] = None
        self.ja3: Optional[str] = None

    def complete(self):
        if self.request and self.response:
            self.duration_ms = (self.ended_at - self.started_at) * 1000
            return True
        return False

    def to_dict(self) -> dict:
        return {
            "type": "http",
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "duration_ms": self.duration_ms,
            "method": self.method,
            "host": self.host,
            "uri": self.uri,
            "status": self.status,
            "server": self.server,
            "content_type": self.content_type,
            "body_bytes": self.body_bytes,
            "tls_sni": self.tls_sni,
            "ja3": self.ja3,
            "request": self.request,
            "response": self.response,
        }


class DNSTransaction:
    def __init__(self, dns_id: int, query: dict, src_ip: str, dst_ip: str, ts: float):
        self.dns_id = dns_id
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.query = query
        self.response: Optional[dict] = None
        self.queried_at = ts
        self.answered_at: Optional[float] = None
        self.rtt_ms: Optional[float] = None
        self.query_name = query.get("query_name", "")
        self.nx_domain = False

    def to_dict(self) -> dict:
        return {
            "type": "dns",
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "dns_id": self.dns_id,
            "query_name": self.query_name,
            "query_type": self.query.get("questions", [{}])[0].get("type", "") if self.query.get("questions") else "",
            "answers": self.response.get("answers", []) if self.response else [],
            "answer_count": self.response.get("answer_count", 0) if self.response else 0,
            "rcode": self.response.get("rcode", -1) if self.response else -1,
            "nx_domain": self.nx_domain,
            "entropy": self.query.get("entropy", 0.0),
            "suspicious": self.query.get("suspiciously_long", False) or (self.query.get("entropy", 0) > 3.5),
            "subdomain_depth": self.query.get("subdomain_depth", 0),
            "queried_at": self.queried_at,
            "answered_at": self.answered_at,
            "rtt_ms": self.rtt_ms,
            "resolved": self.response is not None,
        }


class TLSSession:
    def __init__(self, src_ip: str, dst_ip: str, dst_port: int, ts: float):
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.dst_port = dst_port
        self.started_at = ts
        self.sni: Optional[str] = None
        self.ja3: Optional[str] = None
        self.ja3s: Optional[str] = None
        self.tls_version: Optional[str] = None
        self.selected_cipher: Optional[str] = None
        self.client_ciphers: list = []
        self.handshake_complete = False

    def to_dict(self) -> dict:
        return {
            "type": "tls",
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "sni": self.sni,
            "tls_version": self.tls_version,
            "selected_cipher": self.selected_cipher,
            "client_ciphers": self.client_ciphers[:5],
            "ja3": self.ja3,
            "ja3s": self.ja3s,
            "handshake_complete": self.handshake_complete,
            "started_at": self.started_at,
        }


class TCPStream:
    """Reassembles raw TCP payloads for a single connection (follow-stream)."""
    MAX_BYTES = 64 * 1024  # 64KB per direction

    def __init__(self, src_ip, dst_ip, src_port, dst_port):
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.client_data = bytearray()  # src→dst
        self.server_data = bytearray()  # dst→src
        self.packet_count = 0
        self.byte_count = 0
        self.start_ts: Optional[float] = None
        self.end_ts: Optional[float] = None
        self.proto_hint: str = "TCP"

    def add_packet(self, pkt: dict):
        payload = pkt.get("payload") or b""
        if not payload:
            return
        ts = pkt["timestamp"]
        if self.start_ts is None:
            self.start_ts = ts
        self.end_ts = ts
        self.packet_count += 1
        self.byte_count += len(payload)

        is_client = (pkt.get("src_ip") == self.src_ip and pkt.get("src_port") == self.src_port)
        if is_client:
            if len(self.client_data) < self.MAX_BYTES:
                self.client_data.extend(payload[:self.MAX_BYTES - len(self.client_data)])
        else:
            if len(self.server_data) < self.MAX_BYTES:
                self.server_data.extend(payload[:self.MAX_BYTES - len(self.server_data)])

    def to_dict(self) -> dict:
        client_ascii = _bytes_to_printable(bytes(self.client_data[:4096]))
        server_ascii = _bytes_to_printable(bytes(self.server_data[:4096]))
        return {
            "type": "tcp_stream",
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "proto_hint": self.proto_hint,
            "packet_count": self.packet_count,
            "total_bytes": self.byte_count,
            "client_bytes": len(self.client_data),
            "server_bytes": len(self.server_data),
            "client_hex": bytes(self.client_data[:512]).hex(),
            "server_hex": bytes(self.server_data[:512]).hex(),
            "client_ascii": client_ascii[:2048],
            "server_ascii": server_ascii[:2048],
            "start_ts": self.start_ts,
            "end_ts": self.end_ts,
        }


class SessionReconstructor:
    """
    Feed packets via feed(); call get_results() after all packets are processed.
    """

    def __init__(self, max_streams: int = 10000):
        self._max_streams = max_streams
        # HTTP: key = (src_ip, dst_ip, src_port, dst_port)
        self._http_pending: dict[tuple, HTTPTransaction] = {}
        self._http_done: list[HTTPTransaction] = []

        # DNS: key = dns_id (transaction ID)
        self._dns_pending: dict[int, DNSTransaction] = {}
        self._dns_done: list[DNSTransaction] = []

        # TLS: key = (src_ip, dst_ip, dst_port)
        self._tls_sessions: dict[tuple, TLSSession] = {}
        self._tls_done: list[TLSSession] = []

        # TCP streams for follow-stream
        self._tcp_streams: dict[tuple, TCPStream] = {}

        self._packet_count = 0

    def feed(self, pkt: dict):
        self._packet_count += 1
        proto = pkt.get("protocol", "")
        layer = pkt.get("decoded_layer", "")
        fields = pkt.get("decoded_fields") or {}

        if proto == "DNS" or layer == "DNS":
            self._process_dns(pkt, fields)
        elif layer in ("HTTP", "HTTPS") or proto in ("HTTP", "HTTPS"):
            self._process_http(pkt, fields)
        elif layer in ("TLS", "HTTPS") or proto in ("HTTPS", "TLS"):
            self._process_tls(pkt, fields)

        if proto == "TCP" and pkt.get("payload"):
            self._process_tcp_stream(pkt)

    def _process_dns(self, pkt: dict, fields: dict):
        dns_id = fields.get("id")
        if dns_id is None:
            return

        if not fields.get("is_response"):
            # It's a query
            if dns_id not in self._dns_pending:
                self._dns_pending[dns_id] = DNSTransaction(
                    dns_id=dns_id,
                    query=fields,
                    src_ip=pkt.get("src_ip", ""),
                    dst_ip=pkt.get("dst_ip", ""),
                    ts=pkt["timestamp"],
                )
        else:
            # It's a response
            if dns_id in self._dns_pending:
                txn = self._dns_pending.pop(dns_id)
                txn.response = fields
                txn.answered_at = pkt["timestamp"]
                txn.rtt_ms = (txn.answered_at - txn.queried_at) * 1000
                txn.nx_domain = fields.get("rcode") == 3
                self._dns_done.append(txn)
            else:
                # Response without a matching query (partial capture)
                txn = DNSTransaction(
                    dns_id=dns_id, query=fields,
                    src_ip=pkt.get("dst_ip", ""), dst_ip=pkt.get("src_ip", ""),
                    ts=pkt["timestamp"],
                )
                txn.response = fields
                txn.answered_at = pkt["timestamp"]
                self._dns_done.append(txn)

    def _process_http(self, pkt: dict, fields: dict):
        if not fields:
            return

        src_ip = pkt.get("src_ip", "")
        dst_ip = pkt.get("dst_ip", "")
        src_port = pkt.get("src_port", 0)
        dst_port = pkt.get("dst_port", 0)
        ts = pkt["timestamp"]

        direction = fields.get("direction")
        if direction == "request":
            key = (src_ip, dst_ip, src_port, dst_port)
            txn = HTTPTransaction(src_ip, dst_ip, src_port, dst_port, ts)
            txn.method = fields.get("method", "")
            txn.uri = fields.get("uri", "")
            txn.host = fields.get("host", "")
            txn.request = fields
            self._http_pending[key] = txn

        elif direction == "response":
            # Find matching request (reverse direction)
            req_key = (dst_ip, src_ip, dst_port, src_port)
            if req_key in self._http_pending:
                txn = self._http_pending.pop(req_key)
                txn.response = fields
                txn.ended_at = ts
                txn.status = int(fields.get("status", 0)) if fields.get("status") else None
                txn.server = fields.get("server", "")
                txn.content_type = fields.get("content_type", "")
                txn.body_bytes = fields.get("body_length", 0) or 0
                txn.duration_ms = (ts - txn.started_at) * 1000
                self._http_done.append(txn)
            else:
                # Orphan response
                txn = HTTPTransaction(dst_ip, src_ip, dst_port, src_port, ts)
                txn.response = fields
                txn.status = int(fields.get("status", 0)) if fields.get("status") else None
                txn.server = fields.get("server", "")
                txn.ended_at = ts
                self._http_done.append(txn)

    def _process_tls(self, pkt: dict, fields: dict):
        if not fields:
            return
        src_ip = pkt.get("src_ip", "")
        dst_ip = pkt.get("dst_ip", "")
        dst_port = pkt.get("dst_port", 0)
        ts = pkt["timestamp"]

        key = (src_ip, dst_ip, dst_port)
        if key not in self._tls_sessions:
            if len(self._tls_sessions) < self._max_streams:
                self._tls_sessions[key] = TLSSession(src_ip, dst_ip, dst_port, ts)

        session = self._tls_sessions.get(key)
        if not session:
            return

        handshake = fields.get("handshake_type")
        if handshake == "ClientHello":
            session.sni = fields.get("sni")
            session.ja3 = fields.get("ja3")
            session.client_ciphers = fields.get("ciphers", [])
        elif handshake == "ServerHello":
            session.ja3s = fields.get("ja3s")
            session.selected_cipher = fields.get("selected_cipher")
            session.tls_version = fields.get("tls_version")
            session.handshake_complete = True
            self._tls_done.append(session)
            self._tls_sessions.pop(key, None)

        # Also attach SNI to any pending HTTP transaction
        http_key = (src_ip, dst_ip, pkt.get("src_port", 0), dst_port)
        http_txn = self._http_pending.get(http_key)
        if http_txn and session.sni:
            http_txn.tls_sni = session.sni
            http_txn.ja3 = session.ja3

    def _process_tcp_stream(self, pkt: dict):
        if len(self._tcp_streams) >= self._max_streams:
            return
        src = pkt.get("src_ip", "")
        dst = pkt.get("dst_ip", "")
        sp = pkt.get("src_port", 0)
        dp = pkt.get("dst_port", 0)

        key = (src, dst, sp, dp)
        rev = (dst, src, dp, sp)

        if key in self._tcp_streams:
            self._tcp_streams[key].add_packet(pkt)
        elif rev in self._tcp_streams:
            self._tcp_streams[rev].add_packet(pkt)
        else:
            stream = TCPStream(src, dst, sp, dp)
            stream.proto_hint = pkt.get("decoded_layer") or pkt.get("protocol", "TCP")
            self._tcp_streams[key] = stream
            stream.add_packet(pkt)

    def flush(self):
        """Flush pending HTTP transactions (no response seen)."""
        for txn in self._http_pending.values():
            self._http_done.append(txn)
        self._http_pending.clear()

        for txn in self._dns_pending.values():
            self._dns_done.append(txn)
        self._dns_pending.clear()

        for session in self._tls_sessions.values():
            self._tls_done.append(session)
        self._tls_sessions.clear()

    def get_results(self, flush: bool = True) -> dict:
        if flush:
            self.flush()
        return {
            "http": [t.to_dict() for t in self._http_done],
            "dns": [t.to_dict() for t in self._dns_done],
            "tls": [t.to_dict() for t in self._tls_done],
            "tcp_streams": [s.to_dict() for s in self._tcp_streams.values()],
            "summary": {
                "http_transactions": len(self._http_done),
                "dns_queries": len(self._dns_done),
                "tls_sessions": len(self._tls_done),
                "tcp_streams": len(self._tcp_streams),
                "total_packets": self._packet_count,
            },
        }

    def get_follow_stream(self, src_ip: str, dst_ip: str, src_port: int, dst_port: int) -> Optional[dict]:
        key = (src_ip, dst_ip, src_port, dst_port)
        rev = (dst_ip, src_ip, dst_port, src_port)
        stream = self._tcp_streams.get(key) or self._tcp_streams.get(rev)
        return stream.to_dict() if stream else None


def _bytes_to_printable(data: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 or b in (9, 10, 13) else "." for b in data)
