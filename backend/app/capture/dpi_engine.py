"""
Hybrid DPI Engine — three-tier approach:

  Tier 1 (Fast bulk):  dpkt — high-throughput flow aggregation, statistics
  Tier 2 (Deep DPI):   Scapy — native protocol layers (HTTP, DNS, DHCP, ARP, ICMP, NTP, etc.)
  Tier 3 (Wireshark):  pyshark + tshark — 5000+ protocol dissectors, HTTP/2, QUIC, SMTP, FTP

Usage:
    engine = DPIEngine()
    results = engine.analyse_pcap(filepath)     # Tier 1 + 2
    rich = engine.analyse_packet_deep(filepath, index)   # Tier 3 (per packet)
    sessions = engine.get_sessions_pyshark(filepath)     # Tier 3 (full sessions)
"""
import os
import json
import logging
import hashlib
import struct
import socket
import math
from typing import Optional, Generator
from collections import defaultdict, Counter
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────────────────
# Tier 2: Scapy-based deep parsing
# ──────────────────────────────────────────────────────────
try:
    from scapy.all import (
        PcapReader, rdpcap, Ether, IP, IPv6, TCP, UDP, ICMP, ICMPv6Unknown,
        DNS, DNSQR, DNSRR, ARP, Raw
    )
    from scapy.layers.dhcp import DHCP, BOOTP
    from scapy.layers.ntp import NTP
    from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse
    from scapy.layers.smb2 import SMB2_Header
    SCAPY_OK = True
except ImportError as e:
    logger.warning(f"Scapy import partial: {e}")
    SCAPY_OK = False

# ──────────────────────────────────────────────────────────
# Tier 3: pyshark / tshark
# ──────────────────────────────────────────────────────────
PYSHARK_OK = False
try:
    import pyshark
    PYSHARK_OK = True
except ImportError:
    logger.warning("pyshark not available — install tshark for Wireshark-quality DPI")


ICMP_TYPES = {
    0: "Echo Reply", 3: "Destination Unreachable", 4: "Source Quench",
    5: "Redirect", 8: "Echo Request", 9: "Router Advertisement",
    11: "Time Exceeded", 12: "Parameter Problem",
    13: "Timestamp", 14: "Timestamp Reply",
}


# ══════════════════════════════════════════════════════════
# TIER 2: SCAPY READER
# ══════════════════════════════════════════════════════════

def read_pcap_scapy(filepath: str) -> Generator[dict, None, None]:
    """
    Scapy-based packet reader. Richer protocol support than dpkt.
    Yields normalised packet dicts with full layer decoding.
    """
    if not SCAPY_OK:
        from app.capture.pcap_reader import read_pcap_dpkt
        yield from read_pcap_dpkt(filepath)
        return

    try:
        with PcapReader(filepath) as reader:
            for i, raw_pkt in enumerate(reader):
                pkt = _scapy_parse(raw_pkt, i)
                if pkt:
                    yield pkt
    except Exception as e:
        logger.error(f"Scapy reader error on {filepath}: {e}")
        # Fall back to dpkt
        from app.capture.pcap_reader import read_pcap_dpkt
        yield from read_pcap_dpkt(filepath)


def _scapy_parse(pkt, index: int) -> Optional[dict]:
    try:
        ts = float(pkt.time)
        frame_len = len(pkt)

        result = {
            "index": index,
            "timestamp": ts,
            "src_ip": None, "dst_ip": None,
            "src_port": None, "dst_port": None,
            "length": frame_len,
            "ttl": None,
            "ip_version": None,
            "protocol": "OTHER",
            "flags": None,
            "payload": None,
            "payload_hex": "",
            "payload_ascii": "",
            "decoded_layer": None,
            "decoded_fields": {},
            "vlan_id": None,
            "fragment": False,
        }

        # ARP
        if pkt.haslayer(ARP):
            arp = pkt[ARP]
            op = {1: "ARP Request", 2: "ARP Reply"}.get(arp.op, f"Op {arp.op}")
            result.update({
                "src_ip": arp.psrc, "dst_ip": arp.pdst,
                "protocol": "ARP", "decoded_layer": "ARP",
                "decoded_fields": {
                    "operation": op, "sender_mac": arp.hwsrc, "sender_ip": arp.psrc,
                    "target_mac": arp.hwdst, "target_ip": arp.pdst,
                    "is_gratuitous": arp.psrc == arp.pdst,
                },
            })
            return result

        # IP layer
        if pkt.haslayer(IP):
            ip = pkt[IP]
            result["src_ip"] = ip.src
            result["dst_ip"] = ip.dst
            result["ttl"] = ip.ttl
            result["ip_version"] = 4
            result["fragment"] = bool(ip.flags.MF or ip.frag)
        elif pkt.haslayer(IPv6):
            ip6 = pkt[IPv6]
            result["src_ip"] = ip6.src
            result["dst_ip"] = ip6.dst
            result["ttl"] = ip6.hlim
            result["ip_version"] = 6
        else:
            return None

        # TCP
        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            flags = _scapy_tcp_flags(tcp.flags)
            result["protocol"] = "TCP"
            result["src_port"] = tcp.sport
            result["dst_port"] = tcp.dport
            result["flags"] = flags
            result["tcp_seq"] = tcp.seq
            result["tcp_ack"] = tcp.ack
            result["tcp_window"] = tcp.window

            # HTTP via Scapy HTTP layer
            if pkt.haslayer(HTTPRequest):
                req = pkt[HTTPRequest]
                result["decoded_layer"] = "HTTP"
                result["protocol"] = "HTTP"
                fields = {
                    "direction": "request",
                    "method": _safe_decode(req.Method),
                    "uri": _safe_decode(req.Path),
                    "version": _safe_decode(req.Http_Version),
                    "host": _safe_decode(req.Host) if hasattr(req, "Host") else "",
                    "user_agent": _safe_decode(req.User_Agent) if hasattr(req, "User_Agent") else "",
                    "content_type": _safe_decode(req.Content_Type) if hasattr(req, "Content_Type") else "",
                    "content_length": _safe_decode(req.Content_Length) if hasattr(req, "Content_Length") else "",
                    "cookie": (_safe_decode(req.Cookie)[:200] if hasattr(req, "Cookie") else ""),
                    "authorization": hasattr(req, "Authorization") and bool(req.Authorization),
                }
                result["decoded_fields"] = fields

            elif pkt.haslayer(HTTPResponse):
                resp = pkt[HTTPResponse]
                result["decoded_layer"] = "HTTP"
                result["protocol"] = "HTTP"
                result["decoded_fields"] = {
                    "direction": "response",
                    "status": _safe_decode(resp.Status_Code),
                    "reason": _safe_decode(resp.Reason_Phrase) if hasattr(resp, "Reason_Phrase") else "",
                    "server": _safe_decode(resp.Server) if hasattr(resp, "Server") else "",
                    "content_type": _safe_decode(resp.Content_Type) if hasattr(resp, "Content_Type") else "",
                    "content_length": _safe_decode(resp.Content_Length) if hasattr(resp, "Content_Length") else "",
                    "set_cookie": hasattr(resp, "Set_Cookie") and bool(resp.Set_Cookie),
                }

            # Payload
            if pkt.haslayer(Raw):
                raw = bytes(pkt[Raw].load)
                result["payload"] = raw
                result["payload_hex"] = raw[:512].hex()
                result["payload_ascii"] = _to_printable(raw[:2048])

                # TLS fingerprinting if no HTTP layer
                if not result["decoded_layer"]:
                    from app.capture.pcap_reader import _decode_tls, _extract_tls_sni
                    if raw and raw[0] == 0x16:
                        tls = _decode_tls(raw)
                        if tls:
                            result["decoded_layer"] = "TLS" if tcp.dport not in (80, 8080) else result["decoded_layer"]
                            result["decoded_fields"] = tls
                            result["protocol"] = "TLS" if tcp.dport == 443 else "HTTPS"

        # UDP
        elif pkt.haslayer(UDP):
            udp = pkt[UDP]
            result["protocol"] = "UDP"
            result["src_port"] = udp.sport
            result["dst_port"] = udp.dport

            # DNS — Scapy has excellent DNS support
            if pkt.haslayer(DNS):
                dns_pkt = pkt[DNS]
                result["decoded_layer"] = "DNS"
                result["protocol"] = "DNS"
                result["decoded_fields"] = _decode_dns_scapy(dns_pkt)

            # DHCP
            elif pkt.haslayer(DHCP):
                bootp = pkt[BOOTP]
                dhcp = pkt[DHCP]
                result["decoded_layer"] = "DHCP"
                result["protocol"] = "DHCP"
                result["decoded_fields"] = _decode_dhcp_scapy(bootp, dhcp)

            # NTP
            elif pkt.haslayer(NTP):
                ntp = pkt[NTP]
                result["decoded_layer"] = "NTP"
                result["protocol"] = "NTP"
                result["decoded_fields"] = {
                    "version": ntp.version,
                    "mode": {0: "Reserved", 1: "Sym-Active", 2: "Sym-Passive",
                              3: "Client", 4: "Server", 5: "Broadcast"}.get(ntp.mode, f"Mode {ntp.mode}"),
                    "stratum": ntp.stratum,
                    "leap": ntp.leap,
                }

            elif pkt.haslayer(Raw):
                raw = bytes(pkt[Raw].load)
                result["payload"] = raw
                result["payload_hex"] = raw[:512].hex()
                result["payload_ascii"] = _to_printable(raw[:2048])

        # ICMP
        elif pkt.haslayer(ICMP):
            icmp = pkt[ICMP]
            result["protocol"] = "ICMP"
            result["decoded_layer"] = "ICMP"
            type_name = ICMP_TYPES.get(icmp.type, f"Type {icmp.type}")
            payload = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""
            result["payload"] = payload
            result["payload_hex"] = payload[:256].hex() if payload else ""
            result["decoded_fields"] = {
                "type": icmp.type, "type_name": type_name, "code": icmp.code,
                "id": icmp.id if hasattr(icmp, "id") else None,
                "seq": icmp.seq if hasattr(icmp, "seq") else None,
                "payload_len": len(payload),
                "has_covert_payload": len(payload) > 8,
            }

        return result if result["src_ip"] else None

    except Exception as e:
        logger.debug(f"Scapy parse error pkt {index}: {e}")
        return None


def _decode_dns_scapy(dns) -> dict:
    """Rich DNS decode using Scapy's DNS layer."""
    questions = []
    answers = []
    additional = []

    if dns.qdcount:
        qd = dns.qd
        while qd:
            try:
                questions.append({
                    "name": _safe_decode(qd.qname),
                    "type": _dns_type_name(qd.qtype),
                    "type_id": qd.qtype,
                })
            except Exception:
                pass
            qd = qd.payload if hasattr(qd, "payload") and isinstance(qd.payload, DNSQR) else None

    if dns.ancount:
        an = dns.an
        while an:
            try:
                entry = {"name": _safe_decode(an.rrname), "type": _dns_type_name(an.type), "ttl": an.ttl}
                if an.type == 1:   # A
                    entry["data"] = an.rdata
                elif an.type == 28: # AAAA
                    entry["data"] = an.rdata
                elif an.type in (5, 2, 12, 15): # CNAME/NS/PTR/MX
                    entry["data"] = _safe_decode(an.rdata)
                else:
                    entry["data"] = str(an.rdata)
                answers.append(entry)
            except Exception:
                pass
            an = an.payload if hasattr(an, "payload") and isinstance(an.payload, DNSRR) else None

    query_name = questions[0]["name"].rstrip(".") if questions else ""
    entropy = _shannon_entropy(query_name)
    rcode_names = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
                   4: "NOTIMP", 5: "REFUSED"}

    return {
        "id": dns.id,
        "is_response": bool(dns.qr),
        "query_name": query_name,
        "questions": questions,
        "answers": answers,
        "answer_count": dns.ancount,
        "rcode": dns.rcode,
        "rcode_name": rcode_names.get(dns.rcode, f"RCODE{dns.rcode}"),
        "entropy": round(entropy, 3),
        "suspiciously_long": len(query_name) > 50,
        "subdomain_depth": query_name.count("."),
        "is_recursive": bool(dns.rd),
    }


def _decode_dhcp_scapy(bootp, dhcp) -> dict:
    op = {1: "DISCOVER/REQUEST", 2: "OFFER/ACK"}.get(bootp.op, f"Op {bootp.op}")
    options = {}
    for opt in dhcp.options:
        if isinstance(opt, tuple) and len(opt) == 2:
            key, val = opt
            if key == "message-type":
                msg_types = {1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE",
                             5: "ACK", 6: "NAK", 7: "RELEASE", 8: "INFORM"}
                options["message_type"] = msg_types.get(val, f"Type {val}")
            elif key == "hostname":
                options["hostname"] = _safe_decode(val)
            elif key == "router":
                options["router"] = str(val)
            elif key == "subnet_mask":
                options["subnet_mask"] = str(val)
            elif key == "name_server":
                options["dns_servers"] = [str(v) for v in (val if isinstance(val, list) else [val])]
            elif key == "lease_time":
                options["lease_time_s"] = val
    return {
        "op": op,
        "xid": hex(bootp.xid),
        "ciaddr": bootp.ciaddr, "yiaddr": bootp.yiaddr, "siaddr": bootp.siaddr,
        "chaddr": bootp.chaddr.hex()[:12],
        "options": options,
    }


# ══════════════════════════════════════════════════════════
# TIER 3: PYSHARK (TSHARK / WIRESHARK DISSECTORS)
# ══════════════════════════════════════════════════════════

def analyse_packets_pyshark(filepath: str, limit: int = 500, display_filter: str = None) -> list[dict]:
    """
    Use pyshark (tshark backend) for deep Wireshark-quality DPI.
    Returns richly decoded packet dicts.
    Much slower than Scapy/dpkt but gives 5000+ protocol dissectors.
    """
    if not PYSHARK_OK:
        logger.warning("pyshark not available — tshark not installed")
        return []

    packets = []
    try:
        kwargs = {"input_file": filepath, "use_json": True, "include_raw": False}
        if display_filter:
            kwargs["display_filter"] = display_filter

        cap = pyshark.FileCapture(**kwargs)
        for i, pkt in enumerate(cap):
            if i >= limit:
                break
            parsed = _parse_pyshark_packet(pkt, i)
            if parsed:
                packets.append(parsed)
        cap.close()
    except Exception as e:
        logger.error(f"pyshark analysis error: {e}")
    return packets


def _parse_pyshark_packet(pkt, index: int) -> Optional[dict]:
    try:
        result = {
            "index": index,
            "timestamp": float(pkt.sniff_timestamp),
            "src_ip": None, "dst_ip": None,
            "src_port": None, "dst_port": None,
            "length": int(pkt.length),
            "ttl": None, "ip_version": None,
            "protocol": pkt.highest_layer,
            "flags": None,
            "decoded_layer": pkt.highest_layer,
            "decoded_fields": {},
            "layers": [l.layer_name.upper() for l in pkt.layers],
        }

        # IP layer
        if hasattr(pkt, "ip"):
            result["src_ip"] = pkt.ip.src
            result["dst_ip"] = pkt.ip.dst
            result["ttl"] = int(pkt.ip.ttl)
            result["ip_version"] = 4
        elif hasattr(pkt, "ipv6"):
            result["src_ip"] = pkt.ipv6.src
            result["dst_ip"] = pkt.ipv6.dst
            result["ttl"] = int(pkt.ipv6.hlim)
            result["ip_version"] = 6

        # Transport layer
        if hasattr(pkt, "tcp"):
            result["src_port"] = int(pkt.tcp.srcport)
            result["dst_port"] = int(pkt.tcp.dstport)
            flags = []
            if pkt.tcp.flags_syn == "1": flags.append("SYN")
            if pkt.tcp.flags_ack == "1": flags.append("ACK")
            if pkt.tcp.flags_fin == "1": flags.append("FIN")
            if pkt.tcp.flags_reset == "1": flags.append("RST")
            if pkt.tcp.flags_push == "1": flags.append("PSH")
            result["flags"] = "|".join(flags) or "NONE"
        elif hasattr(pkt, "udp"):
            result["src_port"] = int(pkt.udp.srcport)
            result["dst_port"] = int(pkt.udp.dstport)

        # Application layer dissectors
        fields = {}
        layer_name = pkt.highest_layer.lower()

        if hasattr(pkt, "http"):
            http = pkt.http
            if hasattr(http, "request_method"):
                fields = {
                    "direction": "request",
                    "method": http.request_method,
                    "uri": http.request_uri if hasattr(http, "request_uri") else "",
                    "version": http.request_version if hasattr(http, "request_version") else "",
                    "host": http.host if hasattr(http, "host") else "",
                    "user_agent": http.user_agent if hasattr(http, "user_agent") else "",
                    "content_type": http.content_type if hasattr(http, "content_type") else "",
                    "cookie": http.cookie[:200] if hasattr(http, "cookie") else "",
                    "authorization": hasattr(http, "authorization"),
                    "content_length": http.content_length_header if hasattr(http, "content_length_header") else "",
                }
            elif hasattr(http, "response_code"):
                fields = {
                    "direction": "response",
                    "status": http.response_code,
                    "reason": http.response_code_desc if hasattr(http, "response_code_desc") else "",
                    "server": http.server if hasattr(http, "server") else "",
                    "content_type": http.content_type if hasattr(http, "content_type") else "",
                    "set_cookie": hasattr(http, "set_cookie"),
                    "content_length": http.content_length_header if hasattr(http, "content_length_header") else "",
                }
            result["decoded_layer"] = "HTTP"

        elif hasattr(pkt, "dns"):
            dns = pkt.dns
            questions, answers = [], []
            if hasattr(dns, "qry_name"):
                questions.append({"name": dns.qry_name, "type": dns.qry_type if hasattr(dns, "qry_type") else ""})
            if hasattr(dns, "resp_name"):
                answers.append({"name": dns.resp_name, "data": dns.a if hasattr(dns, "a") else ""})
            qname = dns.qry_name if hasattr(dns, "qry_name") else ""
            fields = {
                "id": dns.id,
                "is_response": dns.flags_response == "1" if hasattr(dns, "flags_response") else False,
                "query_name": qname,
                "questions": questions, "answers": answers,
                "rcode": dns.flags_rcode if hasattr(dns, "flags_rcode") else 0,
                "entropy": round(_shannon_entropy(qname), 3),
                "suspiciously_long": len(qname) > 50,
            }
            result["decoded_layer"] = "DNS"

        elif hasattr(pkt, "tls"):
            tls = pkt.tls
            fields = {
                "record_type": tls.record_content_type if hasattr(tls, "record_content_type") else "",
                "tls_version": tls.record_version if hasattr(tls, "record_version") else "",
                "sni": tls.handshake_extensions_server_name if hasattr(tls, "handshake_extensions_server_name") else None,
                "selected_cipher": tls.handshake_ciphersuite if hasattr(tls, "handshake_ciphersuite") else None,
                "handshake_type": tls.handshake_type if hasattr(tls, "handshake_type") else None,
            }
            result["decoded_layer"] = "TLS"

        elif hasattr(pkt, "smtp"):
            smtp = pkt.smtp
            fields = {
                "command": smtp.req if hasattr(smtp, "req") else "",
                "response": smtp.rsp_status if hasattr(smtp, "rsp_status") else "",
                "from": smtp.mail_from if hasattr(smtp, "mail_from") else "",
                "to": smtp.rcpt_to if hasattr(smtp, "rcpt_to") else "",
            }
            result["decoded_layer"] = "SMTP"

        elif hasattr(pkt, "ftp"):
            ftp = pkt.ftp
            fields = {
                "command": ftp.request_command if hasattr(ftp, "request_command") else "",
                "arg": ftp.request_arg if hasattr(ftp, "request_arg") else "",
                "response_code": ftp.response_code if hasattr(ftp, "response_code") else "",
            }
            # Mask credentials
            if fields.get("command", "").upper() == "PASS":
                fields["arg"] = "***"
            result["decoded_layer"] = "FTP"

        elif hasattr(pkt, "smb") or hasattr(pkt, "smb2"):
            smb = pkt.smb2 if hasattr(pkt, "smb2") else pkt.smb
            fields = {
                "version": "SMBv2" if hasattr(pkt, "smb2") else "SMBv1",
                "command": smb.cmd if hasattr(smb, "cmd") else "",
                "nt_status": smb.nt_status if hasattr(smb, "nt_status") else "",
            }
            result["decoded_layer"] = "SMB"

        elif hasattr(pkt, "dhcp"):
            fields = {
                "msg_type": pkt.dhcp.option_dhcp if hasattr(pkt.dhcp, "option_dhcp") else "",
                "client_id": pkt.bootp.hw_addr_padding if hasattr(pkt, "bootp") and hasattr(pkt.bootp, "hw_addr_padding") else "",
                "hostname": pkt.dhcp.option_hostname if hasattr(pkt.dhcp, "option_hostname") else "",
                "requested_ip": pkt.dhcp.option_requested_ip_address if hasattr(pkt.dhcp, "option_requested_ip_address") else "",
            }
            result["decoded_layer"] = "DHCP"

        elif hasattr(pkt, "arp"):
            arp = pkt.arp
            fields = {
                "operation": {"1": "ARP Request", "2": "ARP Reply"}.get(arp.opcode, f"Op {arp.opcode}"),
                "sender_mac": arp.src_hw_mac if hasattr(arp, "src_hw_mac") else "",
                "sender_ip": arp.src_proto_ipv4 if hasattr(arp, "src_proto_ipv4") else "",
                "target_mac": arp.dst_hw_mac if hasattr(arp, "dst_hw_mac") else "",
                "target_ip": arp.dst_proto_ipv4 if hasattr(arp, "dst_proto_ipv4") else "",
            }
            result["decoded_layer"] = "ARP"
            result["src_ip"] = fields.get("sender_ip")
            result["dst_ip"] = fields.get("target_ip")

        elif hasattr(pkt, "icmp"):
            icmp = pkt.icmp
            type_name = ICMP_TYPES.get(int(icmp.type), f"Type {icmp.type}")
            fields = {
                "type": icmp.type, "type_name": type_name, "code": icmp.code,
                "checksum": icmp.checksum if hasattr(icmp, "checksum") else None,
            }
            result["decoded_layer"] = "ICMP"

        elif hasattr(pkt, "ntp"):
            ntp = pkt.ntp
            mode_names = {"1": "Sym-Active", "2": "Sym-Passive", "3": "Client", "4": "Server", "5": "Broadcast"}
            fields = {
                "version": ntp.flags_vn if hasattr(ntp, "flags_vn") else "",
                "mode": mode_names.get(ntp.flags_mode if hasattr(ntp, "flags_mode") else "", "unknown"),
                "stratum": ntp.stratum if hasattr(ntp, "stratum") else "",
                "reference_id": ntp.refid if hasattr(ntp, "refid") else "",
            }
            result["decoded_layer"] = "NTP"

        elif hasattr(pkt, "ssh"):
            fields = {
                "protocol": pkt.ssh.protocol if hasattr(pkt.ssh, "protocol") else "",
                "client_version": pkt.ssh.client_version if hasattr(pkt.ssh, "client_version") else "",
                "server_version": pkt.ssh.server_version if hasattr(pkt.ssh, "server_version") else "",
            }
            result["decoded_layer"] = "SSH"

        elif hasattr(pkt, "rdp"):
            fields = {"encrypted": True, "connection_request": hasattr(pkt.rdp, "rt")}
            result["decoded_layer"] = "RDP"

        elif hasattr(pkt, "quic"):
            quic = pkt.quic
            fields = {
                "version": quic.version if hasattr(quic, "version") else "",
                "packet_type": quic.long_packet_type if hasattr(quic, "long_packet_type") else "short",
            }
            result["decoded_layer"] = "QUIC"

        result["decoded_fields"] = fields
        return result

    except Exception as e:
        logger.debug(f"pyshark parse error pkt {index}: {e}")
        return None


def get_sessions_pyshark(filepath: str, max_sessions: int = 500) -> dict:
    """
    Use tshark conversation statistics for fast session extraction.
    Much faster than per-packet pyshark capture.
    """
    if not PYSHARK_OK:
        return {"error": "pyshark/tshark not available"}

    import subprocess
    results = {"tcp": [], "udp": [], "http_hosts": [], "dns_queries": [], "tls_sni": []}

    try:
        # TCP conversations
        r = subprocess.run(
            ["tshark", "-r", filepath, "-q", "-z", "conv,tcp"],
            capture_output=True, text=True, timeout=30
        )
        if r.returncode == 0:
            for line in r.stdout.split("\n")[5:]:
                parts = line.split()
                if len(parts) >= 9 and "<->" in line:
                    try:
                        src_addr, _, dst_addr = parts[0], parts[1], parts[2]
                        results["tcp"].append({
                            "src": src_addr, "dst": dst_addr,
                            "packets": parts[3], "bytes": parts[4],
                        })
                    except Exception:
                        pass

        # DNS query/response stats
        r = subprocess.run(
            ["tshark", "-r", filepath, "-Y", "dns", "-T", "fields",
             "-e", "dns.qry.name", "-e", "dns.qry.type", "-e", "dns.resp.name", "-e", "dns.a"],
            capture_output=True, text=True, timeout=30
        )
        if r.returncode == 0:
            seen = set()
            for line in r.stdout.strip().split("\n"):
                if line and line not in seen:
                    seen.add(line)
                    parts = line.split("\t")
                    if parts[0]:
                        results["dns_queries"].append({
                            "query": parts[0], "type": parts[1] if len(parts) > 1 else "",
                            "answer": parts[3] if len(parts) > 3 else "",
                        })

        # TLS SNI
        r = subprocess.run(
            ["tshark", "-r", filepath, "-Y", "tls.handshake.type == 1",
             "-T", "fields", "-e", "ip.src", "-e", "ip.dst", "-e", "tls.handshake.extensions_server_name"],
            capture_output=True, text=True, timeout=30
        )
        if r.returncode == 0:
            seen = set()
            for line in r.stdout.strip().split("\n"):
                if line and line not in seen:
                    seen.add(line)
                    parts = line.split("\t")
                    if len(parts) >= 3 and parts[2]:
                        results["tls_sni"].append({"src": parts[0], "dst": parts[1], "sni": parts[2]})

        # HTTP hosts/URIs
        r = subprocess.run(
            ["tshark", "-r", filepath, "-Y", "http.request", "-T", "fields",
             "-e", "ip.src", "-e", "http.host", "-e", "http.request.method", "-e", "http.request.uri"],
            capture_output=True, text=True, timeout=30
        )
        if r.returncode == 0:
            for line in r.stdout.strip().split("\n"):
                if line:
                    parts = line.split("\t")
                    if len(parts) >= 2 and parts[1]:
                        results["http_hosts"].append({
                            "src_ip": parts[0], "host": parts[1],
                            "method": parts[2] if len(parts) > 2 else "",
                            "uri": parts[3] if len(parts) > 3 else "",
                        })

    except FileNotFoundError:
        return {"error": "tshark not found — install: sudo apt-get install tshark"}
    except Exception as e:
        logger.error(f"tshark sessions error: {e}")

    return results


# ══════════════════════════════════════════════════════════
# HELPERS
# ══════════════════════════════════════════════════════════

def _scapy_tcp_flags(flags) -> str:
    names = []
    flag_str = str(flags)
    if "F" in flag_str: names.append("FIN")
    if "S" in flag_str: names.append("SYN")
    if "R" in flag_str: names.append("RST")
    if "P" in flag_str: names.append("PSH")
    if "A" in flag_str: names.append("ACK")
    if "U" in flag_str: names.append("URG")
    if "E" in flag_str: names.append("ECE")
    if "C" in flag_str: names.append("CWR")
    return "|".join(names) if names else "NONE"


def _safe_decode(val) -> str:
    if val is None:
        return ""
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace").rstrip(b"\x00".decode()).strip()
    return str(val).strip()


def _to_printable(data: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 or b in (9, 10, 13) else "." for b in data)


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    return -sum((f / n) * math.log2(f / n) for f in freq.values())


def _dns_type_name(t: int) -> str:
    names = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR",
             15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 255: "ANY"}
    return names.get(t, f"TYPE{t}")


def is_tshark_available() -> bool:
    import shutil
    return shutil.which("tshark") is not None


def get_capabilities() -> dict:
    return {
        "dpkt": True,
        "scapy": SCAPY_OK,
        "pyshark": PYSHARK_OK,
        "tshark": is_tshark_available(),
        "tiers": ["dpkt (bulk)", "scapy (deep)" if SCAPY_OK else None,
                  "tshark/pyshark (Wireshark-quality)" if is_tshark_available() else None],
    }
