"""
Converts a flow dict into a fixed-length ML feature vector.
Features align with CIC-IDS2017 format and are extended with:
  - IAT coefficient of variation (beaconing metric)
  - Payload entropy
  - TCP window statistics
  - Time-of-day sin/cos encoding
  - PSH ratio, direction flags, mining port indicator
"""
import math
import re
from typing import Optional


FEATURE_NAMES = [
    # Volume
    "duration_ms",
    "fwd_packets", "bwd_packets",
    "fwd_bytes", "bwd_bytes",
    "bytes_per_second", "packets_per_second",
    # Packet length
    "pkt_len_mean", "pkt_len_std", "pkt_len_min", "pkt_len_max",
    # IAT
    "iat_mean", "iat_std", "iat_min", "iat_max",
    "iat_cv",                   # coefficient of variation: low = periodic beacon
    # TCP flags
    "syn_count", "ack_count", "fin_count", "rst_count", "psh_count", "urg_count",
    "psh_ratio",
    # Derived
    "fwd_bwd_ratio",
    "total_packets", "total_bytes",
    "bytes_per_packet",
    # Protocol one-hot
    "protocol_tcp", "protocol_udp", "protocol_icmp", "protocol_dns",
    # Port indicators
    "dst_port_well_known",
    "dst_port_80", "dst_port_443", "dst_port_53",
    "dst_port_22", "dst_port_21", "dst_port_25",
    "dst_port_445", "dst_port_3389", "dst_port_8080",
    "dst_port_6379",        # Redis
    "dst_port_mining",      # Stratum ports
    # Direction
    "is_upload_heavy",      # fwd >> bwd (exfil)
    "is_download_heavy",
    # Time of day (cyclic)
    "hour_sin", "hour_cos",
    "is_off_hours",         # hour < 7 or >= 21
    # Payload
    "payload_entropy",
    # TCP window
    "tcp_window_min", "tcp_window_max",
    # Connection style
    "is_single_packet",
    "has_payload",
]

NUM_FEATURES = len(FEATURE_NAMES)

_MINING_PORTS = {3333, 4444, 5555, 7777, 8888, 9999, 14444, 45700, 3256}


def extract_features(flow: dict) -> list:
    """Returns a list of floats, one per feature in FEATURE_NAMES."""
    def safe(val, default: float = 0.0) -> float:
        if val is None:
            return float(default)
        try:
            v = float(val)
            return float(default) if (math.isnan(v) or math.isinf(v)) else v
        except (TypeError, ValueError):
            return float(default)

    proto     = (flow.get("protocol") or "OTHER").upper()
    dst_port  = int(flow.get("dst_port") or 0)
    fwd_bytes = safe(flow.get("fwd_bytes"))
    bwd_bytes = safe(flow.get("bwd_bytes"))
    fwd_pkts  = safe(flow.get("fwd_packets"))
    bwd_pkts  = safe(flow.get("bwd_packets"))
    total_pkts  = fwd_pkts + bwd_pkts
    total_bytes = fwd_bytes + bwd_bytes

    psh       = safe(flow.get("psh_count"))
    psh_ratio = psh / max(total_pkts, 1)

    iat_mean = safe(flow.get("iat_mean"))
    iat_std  = safe(flow.get("iat_std"))
    iat_cv   = min(iat_std / max(iat_mean, 1e-6), 10.0) if iat_mean > 0 else 0.0

    is_upload_heavy   = 1.0 if fwd_bytes > 5 * (bwd_bytes + 1) else 0.0
    is_download_heavy = 1.0 if bwd_bytes > 5 * (fwd_bytes + 1) else 0.0

    start    = flow.get("start_time")
    hour     = getattr(start, "hour", 12) if start else 12
    hour_sin = math.sin(2 * math.pi * hour / 24)
    hour_cos = math.cos(2 * math.pi * hour / 24)
    is_off_hours = 1.0 if (hour < 7 or hour >= 21) else 0.0

    app_data = flow.get("app_data") or {}
    payload_entropy = shannon_entropy(str(app_data.get("payload") or ""))

    return [
        safe(flow.get("duration_ms")),
        fwd_pkts, bwd_pkts, fwd_bytes, bwd_bytes,
        safe(flow.get("bytes_per_second")),
        safe(flow.get("packets_per_second")),
        safe(flow.get("pkt_len_mean")),
        safe(flow.get("pkt_len_std")),
        safe(flow.get("pkt_len_min")),
        safe(flow.get("pkt_len_max")),
        iat_mean, iat_std,
        safe(flow.get("iat_min")),
        safe(flow.get("iat_max")),
        iat_cv,
        safe(flow.get("syn_count")),
        safe(flow.get("ack_count")),
        safe(flow.get("fin_count")),
        safe(flow.get("rst_count")),
        psh,
        safe(flow.get("urg_count")),
        psh_ratio,
        fwd_bytes / (bwd_bytes + 1.0),
        total_pkts, total_bytes,
        total_bytes / max(total_pkts, 1),
        1.0 if proto == "TCP"  else 0.0,
        1.0 if proto == "UDP"  else 0.0,
        1.0 if proto == "ICMP" else 0.0,
        1.0 if dst_port == 53  else 0.0,
        1.0 if 0 < dst_port < 1024 else 0.0,
        1.0 if dst_port == 80   else 0.0,
        1.0 if dst_port == 443  else 0.0,
        1.0 if dst_port == 53   else 0.0,
        1.0 if dst_port == 22   else 0.0,
        1.0 if dst_port == 21   else 0.0,
        1.0 if dst_port == 25   else 0.0,
        1.0 if dst_port == 445  else 0.0,
        1.0 if dst_port == 3389 else 0.0,
        1.0 if dst_port == 8080 else 0.0,
        1.0 if dst_port == 6379 else 0.0,
        1.0 if dst_port in _MINING_PORTS else 0.0,
        is_upload_heavy, is_download_heavy,
        hour_sin, hour_cos, is_off_hours,
        payload_entropy,
        safe(flow.get("tcp_window_min")),
        safe(flow.get("tcp_window_max")),
        1.0 if total_pkts == 1 else 0.0,
        1.0 if total_bytes > 0 else 0.0,
    ]


def shannon_entropy(data: str) -> float:
    """Shannon entropy of a string."""
    if not data:
        return 0.0
    freq: dict = {}
    for ch in data:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def extract_dns_features(flow: dict) -> dict:
    """DNS-specific feature dict for DNS tunnel detection."""
    app_data = flow.get("app_data") or {}
    query = app_data.get("query_name", "")
    labels = query.split(".")
    return {
        "query_length": len(query),
        "query_entropy": shannon_entropy(query),
        "label_count": len(labels),
        "longest_label": max((len(l) for l in labels), default=0),
        "numeric_ratio": sum(c.isdigit() for c in query) / max(len(query), 1),
        "has_hex_pattern": 1 if re.search(r'[0-9a-f]{8,}', query, re.I) else 0,
        "subdomain_depth": max(len(labels) - 2, 0),
        "vowel_ratio": sum(1 for c in query.lower() if c in "aeiou") / max(len(query), 1),
    }
