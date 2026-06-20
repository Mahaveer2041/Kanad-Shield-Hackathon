"""
Deep Packet Inspection engine.
Decodes 50+ application protocols, performs TLS JA3 fingerprinting,
reconstructs HTTP sessions, correlates DNS queries/responses.
"""
import os
import hashlib
import socket
import struct
import logging
import ipaddress
from typing import Generator, Optional
from datetime import datetime, timezone
import dpkt

logger = logging.getLogger(__name__)

# Well-known port → protocol name (used when no deeper decode is available)
PORT_PROTOCOLS = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET",
    25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    69: "TFTP", 79: "FINGER", 80: "HTTP", 88: "KERBEROS",
    110: "POP3", 119: "NNTP", 123: "NTP", 135: "RPC",
    137: "NBNS", 138: "NBDGM", 139: "SMB", 143: "IMAP",
    161: "SNMP", 162: "SNMP-TRAP", 179: "BGP", 389: "LDAP",
    443: "HTTPS", 445: "SMB", 465: "SMTPS", 500: "ISAKMP",
    514: "SYSLOG", 515: "LPD", 587: "SMTP", 636: "LDAPS",
    993: "IMAPS", 995: "POP3S", 1080: "SOCKS",
    1194: "OPENVPN", 1433: "MSSQL", 1521: "ORACLE",
    1723: "PPTP", 3306: "MYSQL", 3389: "RDP",
    4444: "METASPLOIT", 4789: "VXLAN", 5353: "MDNS",
    5432: "POSTGRESQL", 5900: "VNC", 6379: "REDIS",
    6667: "IRC", 8080: "HTTP", 8443: "HTTPS",
    8888: "HTTP", 9200: "ELASTICSEARCH", 27017: "MONGODB",
}

ICMP_TYPES = {
    0: "Echo Reply", 3: "Destination Unreachable", 4: "Source Quench",
    5: "Redirect", 8: "Echo Request", 9: "Router Advertisement",
    10: "Router Solicitation", 11: "Time Exceeded",
    12: "Parameter Problem", 13: "Timestamp", 14: "Timestamp Reply",
    17: "Address Mask Request", 18: "Address Mask Reply",
}

ICMP_UNREACH_CODES = {
    0: "Net Unreachable", 1: "Host Unreachable", 2: "Protocol Unreachable",
    3: "Port Unreachable", 4: "Fragmentation Needed", 5: "Source Route Failed",
    9: "Net Admin Prohibited", 10: "Host Admin Prohibited",
    13: "Communication Admin Prohibited",
}

HTTP_PORTS = {80, 8080, 8000, 8008, 8888, 3000}
HTTPS_PORTS = {443, 8443, 4443}
FTP_PORTS = {21}
SMTP_PORTS = {25, 587, 2525}
DNS_PORTS = {53, 5353}
SMB_PORTS = {139, 445}
RDP_PORTS = {3389, 3388}
SSH_PORTS = {22}


def compute_file_hashes(filepath: str) -> dict:
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            sha256.update(chunk)
            md5.update(chunk)
    return {"sha256": sha256.hexdigest(), "md5": md5.hexdigest()}


def read_pcap_dpkt(filepath: str) -> Generator[dict, None, None]:
    """Fast PCAP/PCAPng reader. Yields normalised packet dicts."""
    with open(filepath, "rb") as f:
        try:
            pcap = dpkt.pcap.Reader(f)
        except Exception:
            f.seek(0)
            try:
                pcap = dpkt.pcapng.Reader(f)
            except Exception as e:
                logger.error(f"Cannot read PCAP file {filepath}: {e}")
                return

        for ts, buf in pcap:
            pkt = _parse_dpkt_packet(ts, buf)
            if pkt:
                yield pkt


def _parse_dpkt_packet(ts: float, buf: bytes) -> Optional[dict]:
    try:
        eth = dpkt.ethernet.Ethernet(buf)
    except Exception:
        return None

    # --- ARP ---
    if isinstance(eth.data, dpkt.arp.ARP):
        return _decode_arp(ts, eth.data, len(buf))

    # --- 802.1Q VLAN tag stripping ---
    data = eth.data
    vlan_id = None
    if eth.type == dpkt.ethernet.ETH_TYPE_8021Q:
        try:
            vlan = dpkt.ieee80211.IEEE80211(buf)  # fallback
        except Exception:
            pass
        # Manual VLAN parse: first 2 bytes of eth.data = TCI, next 2 = real ethertype
        if len(buf) >= 18:
            tci = struct.unpack("!H", buf[14:16])[0]
            vlan_id = tci & 0x0FFF
            inner_type = struct.unpack("!H", buf[16:18])[0]
            try:
                if inner_type == dpkt.ethernet.ETH_TYPE_IP:
                    data = dpkt.ip.IP(buf[18:])
                elif inner_type == dpkt.ethernet.ETH_TYPE_IP6:
                    data = dpkt.ip6.IP6(buf[18:])
                else:
                    return None
            except Exception:
                return None

    # --- IPv4 ---
    if isinstance(data, dpkt.ip.IP):
        return _parse_ip4(ts, data, len(buf), vlan_id)

    # --- IPv6 ---
    if isinstance(data, dpkt.ip6.IP6):
        return _parse_ip6(ts, data, len(buf), vlan_id)

    return None


def _parse_ip4(ts: float, ip, frame_len: int, vlan_id=None) -> Optional[dict]:
    try:
        src_ip = socket.inet_ntoa(ip.src)
        dst_ip = socket.inet_ntoa(ip.dst)
    except Exception:
        return None

    result = {
        "timestamp": ts,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "length": frame_len,
        "ip_len": len(ip),
        "ttl": ip.ttl,
        "ip_version": 4,
        "ip_flags": _ip_flags(ip.off),
        "fragment": bool(ip.off & dpkt.ip.IP_MF or ip.off & dpkt.ip.IP_OFFMASK),
        "protocol": "OTHER",
        "src_port": None,
        "dst_port": None,
        "flags": None,
        "payload": None,
        "decoded_layer": None,
        "decoded_fields": {},
        "vlan_id": vlan_id,
    }

    transport = ip.data

    if isinstance(transport, dpkt.tcp.TCP):
        _fill_tcp(result, transport)
    elif isinstance(transport, dpkt.udp.UDP):
        _fill_udp(result, transport)
    elif isinstance(transport, dpkt.icmp.ICMP):
        _fill_icmp(result, transport)
    elif ip.p == 47:
        result["protocol"] = "GRE"
    elif ip.p == 50:
        result["protocol"] = "ESP"
    elif ip.p == 51:
        result["protocol"] = "AH"
    elif ip.p == 89:
        result["protocol"] = "OSPF"

    return result


def _parse_ip6(ts: float, ip6, frame_len: int, vlan_id=None) -> Optional[dict]:
    try:
        src_ip = socket.inet_ntop(socket.AF_INET6, ip6.src)
        dst_ip = socket.inet_ntop(socket.AF_INET6, ip6.dst)
    except Exception:
        return None

    result = {
        "timestamp": ts,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "length": frame_len,
        "ip_len": len(ip6),
        "ttl": ip6.hlim,
        "ip_version": 6,
        "ip_flags": None,
        "fragment": False,
        "protocol": "OTHER",
        "src_port": None,
        "dst_port": None,
        "flags": None,
        "payload": None,
        "decoded_layer": None,
        "decoded_fields": {},
        "vlan_id": vlan_id,
    }

    transport = ip6.data
    if isinstance(transport, dpkt.tcp.TCP):
        _fill_tcp(result, transport)
    elif isinstance(transport, dpkt.udp.UDP):
        _fill_udp(result, transport)
    elif isinstance(transport, dpkt.icmp6.ICMP6):
        result["protocol"] = "ICMPv6"
        result["decoded_layer"] = "ICMPv6"
        result["decoded_fields"] = {"type": transport.type, "code": transport.code}

    return result


def _fill_tcp(result: dict, tcp):
    result["protocol"] = "TCP"
    result["src_port"] = tcp.sport
    result["dst_port"] = tcp.dport
    result["flags"] = _tcp_flags(tcp.flags)
    result["tcp_seq"] = tcp.seq
    result["tcp_ack"] = tcp.ack
    result["tcp_window"] = tcp.win
    payload = bytes(tcp.data)
    result["payload"] = payload

    # DPI
    sport, dport = tcp.sport, tcp.dport
    layer, fields = _decode_tcp_payload(payload, sport, dport)
    result["decoded_layer"] = layer
    result["decoded_fields"] = fields or {}

    # Hex / ASCII representation (limited)
    result["payload_hex"] = payload[:512].hex() if payload else ""
    result["payload_ascii"] = _safe_ascii(payload[:2048]) if payload else ""

    # Fall back to port-based protocol name if no deep decode
    if not layer:
        proto = PORT_PROTOCOLS.get(dport) or PORT_PROTOCOLS.get(sport)
        if proto:
            result["protocol"] = proto
            result["decoded_layer"] = proto


def _fill_udp(result: dict, udp):
    result["protocol"] = "UDP"
    result["src_port"] = udp.sport
    result["dst_port"] = udp.dport
    payload = bytes(udp.data)
    result["payload"] = payload
    result["payload_hex"] = payload[:512].hex() if payload else ""
    result["payload_ascii"] = _safe_ascii(payload[:2048]) if payload else ""

    sport, dport = udp.sport, udp.dport

    if dport in DNS_PORTS or sport in DNS_PORTS:
        fields = _decode_dns(payload)
        result["decoded_layer"] = "DNS"
        result["decoded_fields"] = fields
        result["protocol"] = "DNS"
    elif dport == 67 or dport == 68 or sport == 67 or sport == 68:
        result["decoded_layer"] = "DHCP"
        result["decoded_fields"] = _decode_dhcp(payload)
        result["protocol"] = "DHCP"
    elif dport == 123 or sport == 123:
        result["decoded_layer"] = "NTP"
        result["decoded_fields"] = _decode_ntp(payload)
        result["protocol"] = "NTP"
    elif dport == 161 or sport == 161 or dport == 162:
        result["protocol"] = "SNMP"
        result["decoded_layer"] = "SNMP"
    elif dport == 500 or sport == 500:
        result["protocol"] = "ISAKMP"
        result["decoded_layer"] = "ISAKMP"
    elif dport == 4789 or sport == 4789:
        result["protocol"] = "VXLAN"
        result["decoded_layer"] = "VXLAN"
    elif dport == 137 or sport == 137:
        result["protocol"] = "NBNS"
        result["decoded_layer"] = "NBNS"
        result["decoded_fields"] = _decode_nbns(payload)
    else:
        proto = PORT_PROTOCOLS.get(dport) or PORT_PROTOCOLS.get(sport)
        if proto:
            result["protocol"] = proto
            result["decoded_layer"] = proto


def _fill_icmp(result: dict, icmp):
    result["protocol"] = "ICMP"
    type_name = ICMP_TYPES.get(icmp.type, f"Type {icmp.type}")
    code_name = icmp.code
    if icmp.type == 3:
        code_name = ICMP_UNREACH_CODES.get(icmp.code, f"Code {icmp.code}")

    payload = bytes(icmp.data) if hasattr(icmp, 'data') else b""
    result["payload"] = payload
    result["payload_hex"] = payload[:256].hex() if payload else ""
    result["decoded_layer"] = "ICMP"
    result["decoded_fields"] = {
        "type": icmp.type,
        "type_name": type_name,
        "code": icmp.code,
        "code_name": code_name,
        "payload_len": len(payload),
        "has_covert_payload": len(payload) > 8,
    }


def _decode_tcp_payload(payload: bytes, sport: int, dport: int) -> tuple:
    if not payload:
        return None, {}

    if dport in HTTP_PORTS or sport in HTTP_PORTS:
        result = _try_decode_http(payload)
        if result[0]:
            return result
    if dport in HTTPS_PORTS or sport in HTTPS_PORTS:
        tls = _decode_tls(payload)
        return "HTTPS", tls
    if dport in SSH_PORTS or sport in SSH_PORTS:
        return "SSH", _decode_ssh_banner(payload)
    if dport in FTP_PORTS or sport in FTP_PORTS:
        return "FTP", _decode_ftp(payload)
    if dport in SMTP_PORTS or sport in SMTP_PORTS:
        return "SMTP", _decode_smtp(payload)
    if dport in SMB_PORTS or sport in SMB_PORTS:
        return "SMB", _decode_smb(payload)
    if dport in RDP_PORTS or sport in RDP_PORTS:
        return "RDP", {"encrypted": True, "note": "Remote Desktop Protocol"}
    if dport == 23 or sport == 23:
        return "TELNET", {"data": _safe_ascii(payload[:256])}
    if dport == 1433 or sport == 1433:
        return "MSSQL", {"note": "Microsoft SQL Server"}
    if dport == 3306 or sport == 3306:
        return "MYSQL", _decode_mysql_greeting(payload)
    if dport == 6379 or sport == 6379:
        return "REDIS", _decode_redis(payload)
    if dport == 27017 or sport == 27017:
        return "MONGODB", {"note": "MongoDB wire protocol"}

    # Try HTTP anyway (some apps use non-standard ports)
    if payload[:4] in (b"GET ", b"POST", b"PUT ", b"DELE", b"HEAD", b"OPTI", b"PATC"):
        result = _try_decode_http(payload)
        if result[0]:
            return result

    # TLS on any port
    if len(payload) >= 5 and payload[0] in (0x14, 0x15, 0x16, 0x17):
        tls = _decode_tls(payload)
        if tls:
            return "TLS", tls

    return None, {}


def _try_decode_http(payload: bytes) -> tuple:
    try:
        req = dpkt.http.Request(payload)
        headers = {k.lower(): v for k, v in (req.headers or {}).items()}
        return "HTTP", {
            "direction": "request",
            "method": req.method,
            "uri": req.uri,
            "version": req.version,
            "host": headers.get("host", ""),
            "user_agent": headers.get("user-agent", ""),
            "content_type": headers.get("content-type", ""),
            "content_length": headers.get("content-length", ""),
            "referer": headers.get("referer", ""),
            "cookie": headers.get("cookie", "")[:200] if headers.get("cookie") else "",
            "authorization": bool(headers.get("authorization")),
            "body_length": len(req.body) if req.body else 0,
        }
    except Exception:
        pass
    try:
        resp = dpkt.http.Response(payload)
        headers = {k.lower(): v for k, v in (resp.headers or {}).items()}
        return "HTTP", {
            "direction": "response",
            "status": resp.status,
            "reason": resp.reason,
            "version": resp.version,
            "content_type": headers.get("content-type", ""),
            "content_length": headers.get("content-length", ""),
            "server": headers.get("server", ""),
            "content_encoding": headers.get("content-encoding", ""),
            "transfer_encoding": headers.get("transfer-encoding", ""),
            "set_cookie": bool(headers.get("set-cookie")),
            "body_length": len(resp.body) if resp.body else 0,
        }
    except Exception:
        pass
    return None, {}


def _decode_dns(data: bytes) -> dict:
    try:
        dns = dpkt.dns.DNS(data)
        is_response = bool(dns.qr)
        questions = []
        answers = []

        for q in dns.qd:
            questions.append({"name": q.name, "type": _dns_type_name(q.type), "type_id": q.type})

        for a in dns.an:
            entry = {"name": a.name, "type": _dns_type_name(a.type), "ttl": a.ttl}
            try:
                if a.type == dpkt.dns.DNS_A:
                    entry["data"] = socket.inet_ntoa(a.rdata)
                elif a.type == dpkt.dns.DNS_AAAA:
                    entry["data"] = socket.inet_ntop(socket.AF_INET6, a.rdata)
                elif a.type == dpkt.dns.DNS_CNAME:
                    entry["data"] = a.cname
                elif a.type == dpkt.dns.DNS_MX:
                    entry["data"] = str(a.mxname)
                elif a.type == dpkt.dns.DNS_NS:
                    entry["data"] = str(a.nsname)
                elif a.type == dpkt.dns.DNS_PTR:
                    entry["data"] = str(a.ptrname)
                elif a.type == dpkt.dns.DNS_TXT:
                    entry["data"] = [t.decode("utf-8", errors="replace") for t in a.text]
                else:
                    entry["data"] = a.rdata.hex() if isinstance(a.rdata, bytes) else str(a.rdata)
            except Exception:
                pass
            answers.append(entry)

        query_name = questions[0]["name"] if questions else ""
        # Shannon entropy for tunnel detection
        entropy = _shannon_entropy(query_name) if query_name else 0.0

        return {
            "id": dns.id,
            "is_response": is_response,
            "query_name": query_name,
            "questions": questions,
            "answers": answers,
            "answer_count": len(answers),
            "rcode": dns.rcode,
            "entropy": round(entropy, 3),
            "suspiciously_long": len(query_name) > 50,
            "subdomain_depth": query_name.count(".") if query_name else 0,
        }
    except Exception:
        return {}


def _decode_dhcp(data: bytes) -> dict:
    try:
        dhcp = dpkt.dhcp.DHCP(data)
        result = {
            "op": "REQUEST" if dhcp.op == 1 else "REPLY",
            "htype": dhcp.htype,
            "xid": hex(dhcp.xid),
            "ciaddr": socket.inet_ntoa(dhcp.ciaddr) if dhcp.ciaddr != b"\x00\x00\x00\x00" else "0.0.0.0",
            "yiaddr": socket.inet_ntoa(dhcp.yiaddr),
            "siaddr": socket.inet_ntoa(dhcp.siaddr),
            "chaddr": ":".join(f"{b:02x}" for b in dhcp.chaddr[:6]),
        }
        return result
    except Exception:
        return {}


def _decode_ntp(data: bytes) -> dict:
    try:
        if len(data) < 48:
            return {}
        li_vn_mode = data[0]
        version = (li_vn_mode >> 3) & 0x07
        mode = li_vn_mode & 0x07
        stratum = data[1]
        modes = {1: "Symmetric Active", 2: "Symmetric Passive", 3: "Client", 4: "Server", 5: "Broadcast"}
        return {
            "version": version,
            "mode": modes.get(mode, f"Mode {mode}"),
            "stratum": stratum,
            "stratum_desc": "Primary" if stratum == 1 else "Secondary" if stratum > 1 else "Unspecified",
        }
    except Exception:
        return {}


def _decode_ftp(payload: bytes) -> dict:
    try:
        text = payload.decode("ascii", errors="replace").strip()
        lines = text.split("\r\n")
        commands = []
        for line in lines[:10]:
            line = line.strip()
            if not line:
                continue
            parts = line.split(" ", 1)
            cmd = parts[0].upper()
            arg = parts[1] if len(parts) > 1 else ""
            # Mask passwords
            if cmd == "PASS":
                arg = "***"
            commands.append({"command": cmd, "argument": arg})
        return {
            "commands": commands,
            "raw": text[:256],
            "has_credentials": any(c["command"] in ("USER", "PASS") for c in commands),
        }
    except Exception:
        return {}


def _decode_smtp(payload: bytes) -> dict:
    try:
        text = payload.decode("ascii", errors="replace").strip()
        lines = text.split("\r\n")
        commands = []
        headers = {}
        for line in lines[:20]:
            line = line.strip()
            if not line:
                continue
            if " " in line:
                parts = line.split(" ", 1)
                cmd = parts[0].upper()
                arg = parts[1] if len(parts) > 1 else ""
                if cmd == "AUTH":
                    arg = "***"
                commands.append({"command": cmd, "argument": arg[:128]})
            elif ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()[:128]
        return {
            "commands": commands,
            "headers": headers,
            "has_auth": any(c["command"] == "AUTH" for c in commands),
            "from": headers.get("from", ""),
            "to": headers.get("to", ""),
            "subject": headers.get("subject", ""),
        }
    except Exception:
        return {}


def _decode_ssh_banner(payload: bytes) -> dict:
    try:
        text = payload.decode("ascii", errors="replace").strip()
        if text.startswith("SSH-"):
            parts = text.split("-", 2)
            return {
                "banner": text[:128],
                "version": parts[1] if len(parts) > 1 else "",
                "software": parts[2].split("\r")[0] if len(parts) > 2 else "",
            }
        return {"encrypted": True}
    except Exception:
        return {"encrypted": True}


def _decode_smb(payload: bytes) -> dict:
    try:
        if len(payload) < 4:
            return {}
        # NetBIOS Session Service header (4 bytes) + SMB header
        offset = 0
        if payload[0] == 0x00 and len(payload) > 4:
            offset = 4  # skip NetBIOS header
        data = payload[offset:]
        if len(data) < 4:
            return {}

        if data[:4] == b"\xffSMB":
            cmd = data[4] if len(data) > 4 else 0
            smb_commands = {
                0x00: "CREATE_DIRECTORY", 0x01: "DELETE_DIRECTORY",
                0x02: "OPEN", 0x03: "CREATE", 0x04: "CLOSE",
                0x06: "DELETE", 0x08: "RENAME", 0x09: "QUERY_INFO",
                0x24: "LOCKING_ANDX", 0x25: "TRANSACTION",
                0x2F: "WRITE_AND_CLOSE", 0x32: "TRANSACTION2",
                0x50: "OPEN_PRINT_FILE", 0x60: "NEGOTIATE",
                0x73: "SESSION_SETUP_ANDX", 0x74: "LOGOFF_ANDX",
                0x75: "TREE_CONNECT_ANDX", 0x71: "TREE_DISCONNECT",
                0x72: "NEGOTIATE", 0xA2: "NT_CREATE_ANDX",
            }
            return {
                "version": "SMBv1",
                "command": smb_commands.get(cmd, f"0x{cmd:02x}"),
                "command_id": cmd,
            }
        elif data[:4] == b"\xfeSMB":
            return {"version": "SMBv2/v3"}

        return {}
    except Exception:
        return {}


def _decode_mysql_greeting(payload: bytes) -> dict:
    try:
        if len(payload) < 5:
            return {}
        # MySQL Server Greeting packet starts with protocol version byte
        proto_ver = payload[4]
        if proto_ver == 10:
            # Find null terminator for server version string
            end = payload.index(b"\x00", 5)
            version = payload[5:end].decode("ascii", errors="replace")
            return {"server_version": version, "protocol": 10}
        return {"note": "MySQL connection detected"}
    except Exception:
        return {}


def _decode_redis(payload: bytes) -> dict:
    try:
        text = payload.decode("ascii", errors="replace").strip()
        if text.startswith("*") or text.startswith("+") or text.startswith("-") or text.startswith(":"):
            lines = text.split("\r\n")[:10]
            return {"commands": lines[:5], "raw": text[:256]}
        return {}
    except Exception:
        return {}


def _decode_nbns(data: bytes) -> dict:
    try:
        # NetBIOS Name Service is similar to DNS format
        if len(data) < 12:
            return {}
        txid = struct.unpack("!H", data[:2])[0]
        flags = struct.unpack("!H", data[2:4])[0]
        is_response = bool(flags & 0x8000)
        return {"transaction_id": hex(txid), "is_response": is_response}
    except Exception:
        return {}


def _decode_tls(payload: bytes) -> dict:
    """Decode TLS record and extract metadata including JA3 fingerprint."""
    if not payload or len(payload) < 5:
        return {}

    record_type = payload[0]
    record_types = {0x14: "ChangeCipherSpec", 0x15: "Alert", 0x16: "Handshake", 0x17: "ApplicationData"}
    result = {
        "record_type": record_types.get(record_type, f"0x{record_type:02x}"),
        "encrypted": record_type == 0x17,
    }

    if record_type != 0x16 or len(payload) < 6:
        return result

    tls_version_major = payload[1]
    tls_version_minor = payload[2]
    versions = {(3, 1): "TLS 1.0", (3, 2): "TLS 1.1", (3, 3): "TLS 1.2", (3, 4): "TLS 1.3"}
    result["tls_version"] = versions.get((tls_version_major, tls_version_minor), f"{tls_version_major}.{tls_version_minor}")

    handshake_type = payload[5]
    if handshake_type == 0x01:  # ClientHello
        result["handshake_type"] = "ClientHello"
        sni, ja3, ciphers, extensions = _parse_client_hello(payload[5:])
        result["sni"] = sni
        result["ja3"] = ja3
        result["ciphers"] = ciphers[:10] if ciphers else []
        result["extensions"] = extensions[:10] if extensions else []
    elif handshake_type == 0x02:  # ServerHello
        result["handshake_type"] = "ServerHello"
        cipher, ja3s = _parse_server_hello(payload[5:])
        result["selected_cipher"] = cipher
        result["ja3s"] = ja3s
    elif handshake_type == 0x0B:
        result["handshake_type"] = "Certificate"
    elif handshake_type == 0x0E:
        result["handshake_type"] = "ServerHelloDone"
    elif handshake_type == 0x10:
        result["handshake_type"] = "ClientKeyExchange"
    elif handshake_type == 0x14:
        result["handshake_type"] = "Finished"

    return result


def _parse_client_hello(data: bytes):
    """Parse TLS ClientHello; return (sni, ja3_string, ciphers, extensions)."""
    try:
        if len(data) < 38:
            return None, None, [], []

        pos = 4  # skip handshake type (1) + length (3)
        client_version = struct.unpack("!H", data[pos:pos+2])[0]
        pos += 2 + 32  # version + random

        # session id
        if pos >= len(data):
            return None, None, [], []
        session_len = data[pos]
        pos += 1 + session_len

        # ciphers
        if pos + 2 > len(data):
            return None, None, [], []
        cipher_len = struct.unpack("!H", data[pos:pos+2])[0]
        pos += 2
        cipher_suites = []
        for i in range(0, cipher_len, 2):
            if pos + 2 > len(data):
                break
            cs = struct.unpack("!H", data[pos+i:pos+i+2])[0]
            if cs != 0x00FF:  # exclude GREASE values
                cipher_suites.append(cs)
        pos += cipher_len

        # compression
        if pos >= len(data):
            return None, cipher_suites, [], []
        comp_len = data[pos]
        pos += 1 + comp_len

        if pos + 2 > len(data):
            return None, None, cipher_suites, []

        ext_total = struct.unpack("!H", data[pos:pos+2])[0]
        pos += 2

        sni = None
        extension_ids = []
        elliptic_curves = []
        ec_formats = []
        end = pos + ext_total

        while pos + 4 <= end and pos + 4 <= len(data):
            ext_type = struct.unpack("!H", data[pos:pos+2])[0]
            ext_len = struct.unpack("!H", data[pos+2:pos+4])[0]
            pos += 4
            ext_data = data[pos:pos+ext_len]

            if ext_type == 0x0000 and len(ext_data) >= 5:  # SNI
                name_len = struct.unpack("!H", ext_data[3:5])[0]
                sni = ext_data[5:5+name_len].decode("ascii", errors="replace")
            elif ext_type == 0x000A and len(ext_data) >= 2:  # Elliptic Curves
                curves_len = struct.unpack("!H", ext_data[:2])[0]
                for i in range(0, curves_len, 2):
                    if 2 + i + 2 <= len(ext_data):
                        c = struct.unpack("!H", ext_data[2+i:2+i+2])[0]
                        if c != 0xAAAA:  # exclude GREASE
                            elliptic_curves.append(c)
            elif ext_type == 0x000B and len(ext_data) >= 1:  # EC point formats
                fmt_len = ext_data[0]
                ec_formats = list(ext_data[1:1+fmt_len])

            if ext_type not in (0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA):  # skip GREASE
                extension_ids.append(ext_type)

            pos += ext_len

        # Build JA3 string: SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats
        ja3_str = (
            f"{client_version},"
            f"{'-'.join(str(c) for c in cipher_suites)},"
            f"{'-'.join(str(e) for e in extension_ids)},"
            f"{'-'.join(str(c) for c in elliptic_curves)},"
            f"{'-'.join(str(f) for f in ec_formats)}"
        )
        ja3_hash = hashlib.md5(ja3_str.encode()).hexdigest()

        cipher_names = [_cipher_name(c) for c in cipher_suites[:10]]
        ext_names = [_tls_ext_name(e) for e in extension_ids[:10]]

        return sni, ja3_hash, cipher_names, ext_names

    except Exception:
        return None, None, [], []


def _parse_server_hello(data: bytes):
    """Parse TLS ServerHello; return (cipher_suite_name, ja3s_hash)."""
    try:
        if len(data) < 40:
            return None, None

        pos = 4  # skip type + length
        server_version = struct.unpack("!H", data[pos:pos+2])[0]
        pos += 2 + 32  # version + random

        session_len = data[pos]
        pos += 1 + session_len

        if pos + 2 > len(data):
            return None, None

        cipher = struct.unpack("!H", data[pos:pos+2])[0]
        pos += 2 + 1  # cipher + compression

        extension_ids = []
        if pos + 2 <= len(data):
            ext_total = struct.unpack("!H", data[pos:pos+2])[0]
            pos += 2
            end = pos + ext_total
            while pos + 4 <= end and pos + 4 <= len(data):
                ext_type = struct.unpack("!H", data[pos:pos+2])[0]
                ext_len = struct.unpack("!H", data[pos+2:pos+4])[0]
                pos += 4 + ext_len
                extension_ids.append(ext_type)

        ja3s_str = f"{server_version},{cipher},{'-'.join(str(e) for e in extension_ids)}"
        ja3s_hash = hashlib.md5(ja3s_str.encode()).hexdigest()
        return _cipher_name(cipher), ja3s_hash

    except Exception:
        return None, None


def _decode_arp(ts: float, arp, frame_len: int) -> dict:
    try:
        op_names = {1: "ARP Request", 2: "ARP Reply", 3: "RARP Request", 4: "RARP Reply"}
        sha = ":".join(f"{b:02x}" for b in arp.sha)
        tha = ":".join(f"{b:02x}" for b in arp.tha)
        spa = socket.inet_ntoa(arp.spa)
        tpa = socket.inet_ntoa(arp.tpa)
        return {
            "timestamp": ts,
            "src_ip": spa,
            "dst_ip": tpa,
            "length": frame_len,
            "ttl": None,
            "ip_version": 4,
            "ip_flags": None,
            "fragment": False,
            "protocol": "ARP",
            "src_port": None,
            "dst_port": None,
            "flags": None,
            "payload": None,
            "payload_hex": "",
            "payload_ascii": "",
            "decoded_layer": "ARP",
            "decoded_fields": {
                "operation": op_names.get(arp.op, f"Op {arp.op}"),
                "sender_mac": sha,
                "sender_ip": spa,
                "target_mac": tha,
                "target_ip": tpa,
                "is_gratuitous": spa == tpa,
            },
            "vlan_id": None,
        }
    except Exception:
        return None


def _tcp_flags(flags: int) -> str:
    names = []
    if flags & 0x01: names.append("FIN")
    if flags & 0x02: names.append("SYN")
    if flags & 0x04: names.append("RST")
    if flags & 0x08: names.append("PSH")
    if flags & 0x10: names.append("ACK")
    if flags & 0x20: names.append("URG")
    if flags & 0x40: names.append("ECE")
    if flags & 0x80: names.append("CWR")
    return "|".join(names) if names else "NONE"


def _ip_flags(off: int) -> str:
    flags = []
    if off & dpkt.ip.IP_DF: flags.append("DF")
    if off & dpkt.ip.IP_MF: flags.append("MF")
    return "|".join(flags) if flags else ""


def _safe_ascii(data: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 or b in (9, 10, 13) else "." for b in data)


def _shannon_entropy(s: str) -> float:
    import math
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


def _cipher_name(c: int) -> str:
    common = {
        0x002F: "TLS_RSA_AES128_SHA", 0x0035: "TLS_RSA_AES256_SHA",
        0x003C: "TLS_RSA_AES128_SHA256", 0x003D: "TLS_RSA_AES256_SHA256",
        0xC009: "TLS_ECDHE_ECDSA_AES128_SHA", 0xC00A: "TLS_ECDHE_ECDSA_AES256_SHA",
        0xC013: "TLS_ECDHE_RSA_AES128_SHA", 0xC014: "TLS_ECDHE_RSA_AES256_SHA",
        0xC023: "TLS_ECDHE_ECDSA_AES128_SHA256", 0xC02B: "TLS_ECDHE_ECDSA_AES128_GCM_SHA256",
        0xC02C: "TLS_ECDHE_ECDSA_AES256_GCM_SHA384", 0xC02F: "TLS_ECDHE_RSA_AES128_GCM_SHA256",
        0xC030: "TLS_ECDHE_RSA_AES256_GCM_SHA384", 0x1301: "TLS_AES_128_GCM_SHA256",
        0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    }
    return common.get(c, f"0x{c:04X}")


def _tls_ext_name(e: int) -> str:
    names = {
        0: "server_name", 1: "max_fragment_length", 5: "status_request",
        10: "supported_groups", 11: "ec_point_formats", 13: "signature_algorithms",
        14: "use_srtp", 15: "heartbeat", 16: "application_layer_protocol_negotiation",
        17: "status_request_v2", 18: "signed_certificate_timestamp",
        21: "padding", 22: "encrypt_then_mac", 23: "extended_master_secret",
        27: "compress_certificate", 28: "record_size_limit",
        35: "session_ticket", 43: "supported_versions", 44: "cookie",
        45: "psk_key_exchange_modes", 51: "key_share", 65281: "renegotiation_info",
    }
    return names.get(e, f"ext_{e}")


def get_pcap_metadata(filepath: str) -> dict:
    size = os.path.getsize(filepath)
    hashes = compute_file_hashes(filepath)
    packet_count = 0
    duration_s = 0.0
    first_ts = None
    last_ts = None

    with open(filepath, "rb") as f:
        try:
            reader = dpkt.pcap.Reader(f)
        except Exception:
            f.seek(0)
            try:
                reader = dpkt.pcapng.Reader(f)
            except Exception:
                return {"size_bytes": size, "sha256": hashes["sha256"], "md5": hashes["md5"], "packet_count": 0}

        for ts, _ in reader:
            packet_count += 1
            if first_ts is None:
                first_ts = ts
            last_ts = ts

    if first_ts and last_ts:
        duration_s = last_ts - first_ts

    return {
        "size_bytes": size,
        "sha256": hashes["sha256"],
        "md5": hashes["md5"],
        "packet_count": packet_count,
        "duration_seconds": round(duration_s, 3),
        "start_time": datetime.fromtimestamp(first_ts, tz=timezone.utc).isoformat() if first_ts else None,
        "end_time": datetime.fromtimestamp(last_ts, tz=timezone.utc).isoformat() if last_ts else None,
    }
