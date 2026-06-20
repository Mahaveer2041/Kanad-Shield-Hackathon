"""
Train the ML classifier + anomaly detector using NSL-KDD.

NSL-KDD has 41 features (columns 0-40) + label (col 41) + difficulty (col 42).
We map them to our 53-feature vector so the model is compatible with live traffic.

Run:  python -m app.ml.kdd_trainer <path/to/KDDTrain+.txt>
"""
import sys
import csv
import math
import logging
from pathlib import Path
from typing import Optional

import numpy as np

logger = logging.getLogger(__name__)

# ── NSL-KDD column names (in order) ──────────────────────────────────────────
KDD_COLS = [
    "duration", "protocol_type", "service", "flag",
    "src_bytes", "dst_bytes", "land", "wrong_fragment", "urgent",
    "hot", "num_failed_logins", "logged_in", "num_compromised",
    "root_shell", "su_attempted", "num_root", "num_file_creations",
    "num_shells", "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login",
    "count", "srv_count",
    "serror_rate", "srv_serror_rate", "rerror_rate", "srv_rerror_rate",
    "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate",
    "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
    "label", "difficulty",
]

# ── Map KDD attack labels → our AttackCategory values ────────────────────────
# NSL-KDD attack families:
#   DoS:   back, land, neptune, pod, smurf, teardrop, apache2, udpstorm, ...
#   Probe: ipsweep, nmap, portsweep, satan, mscan, saint
#   R2L:   ftp_write, guess_passwd, imap, multihop, phf, spy, warezclient,
#          warezmaster, sendmail, named, snmpgetattack, xlock, xsnoop, ...
#   U2R:   buffer_overflow, loadmodule, perl, rootkit, sqlattack, xterm, ps

KDD_LABEL_MAP = {
    "normal": "normal",
    # DoS → ddos
    "back": "ddos", "land": "ddos", "neptune": "ddos", "pod": "ddos",
    "smurf": "ddos", "teardrop": "ddos", "apache2": "ddos",
    "udpstorm": "ddos", "processtable": "ddos", "mailbomb": "ddos",
    # Probe → port_scan
    "ipsweep": "port_scan", "nmap": "port_scan", "portsweep": "port_scan",
    "satan": "port_scan", "mscan": "port_scan", "saint": "port_scan",
    # R2L → brute_force (remote → local, usually auth-based)
    "ftp_write": "brute_force", "guess_passwd": "brute_force",
    "imap": "brute_force", "multihop": "brute_force", "phf": "brute_force",
    "spy": "brute_force", "warezclient": "brute_force",
    "warezmaster": "brute_force", "sendmail": "brute_force",
    "named": "brute_force", "snmpgetattack": "brute_force",
    "xlock": "brute_force", "xsnoop": "brute_force",
    "snmpguess": "brute_force", "httptunnel": "brute_force",
    "worm": "brute_force",
    # U2R → exploit_attempt (local privilege escalation)
    "buffer_overflow": "exploit_attempt", "loadmodule": "exploit_attempt",
    "perl": "exploit_attempt", "rootkit": "exploit_attempt",
    "sqlattack": "exploit_attempt", "xterm": "exploit_attempt",
    "ps": "exploit_attempt",
}

# ── Service → approximate dst_port ───────────────────────────────────────────
SERVICE_PORT = {
    "http": 80, "https": 443, "ftp": 21, "ftp_data": 20,
    "smtp": 25, "pop_3": 110, "imap4": 143,
    "ssh": 22, "telnet": 23, "finger": 79,
    "dns": 53, "domain": 53, "domain_u": 53,
    "ldap": 389, "kerberos": 88, "kerberos_master": 88,
    "pop_2": 109, "netbios_ssn": 445, "netbios_ns": 137,
    "msrpc": 135, "sql_net": 1521, "oracle": 1521,
    "bgp": 179, "nntp": 119, "gopher": 70,
    "IRC": 6667, "irc": 6667,
    "shell": 514, "login": 513, "exec": 512,
    "supdup": 95, "link": 245, "auth": 113,
    "http_443": 443, "http_8001": 8001, "http_2784": 2784,
}


def _safe(val, default=0.0):
    try:
        v = float(val)
        return default if (math.isnan(v) or math.isinf(v)) else v
    except (TypeError, ValueError):
        return default


def kdd_row_to_features(row: dict) -> list:
    """Convert a parsed KDD row dict to our 53-element feature vector."""
    proto   = str(row.get("protocol_type", "tcp")).upper()
    service = str(row.get("service", "")).lower()
    flag    = str(row.get("flag", "SF"))

    dst_port = SERVICE_PORT.get(service, 0)

    duration_ms = _safe(row.get("duration")) * 1000.0
    fwd_bytes   = _safe(row.get("src_bytes"))
    bwd_bytes   = _safe(row.get("dst_bytes"))
    fwd_pkts    = max(1.0, fwd_bytes / 512.0)  # approximate
    bwd_pkts    = max(0.0, bwd_bytes / 512.0)
    total_pkts  = fwd_pkts + bwd_pkts
    total_bytes = fwd_bytes + bwd_bytes

    # Packets/second, bytes/second from duration
    dur_s = max(duration_ms / 1000.0, 1e-3)
    bps   = total_bytes / dur_s
    pps   = total_pkts  / dur_s

    # Packet-length approximations
    pkt_len_mean = total_bytes / max(total_pkts, 1)
    pkt_len_min  = 64.0
    pkt_len_max  = min(1500.0, pkt_len_mean * 2)
    pkt_len_std  = pkt_len_mean * 0.3

    # IAT (inter-arrival time) approximations
    count = _safe(row.get("count"), 1)
    iat_mean = dur_s / max(count, 1)
    iat_std  = iat_mean * 0.5
    iat_min  = iat_mean * 0.1
    iat_max  = iat_mean * 2.0
    iat_cv   = min(iat_std / max(iat_mean, 1e-6), 10.0)

    # TCP flags — KDD flag codes encode state
    # SF=normal, S0=SYN only, REJ=rejected, RSTO=RST origin, RSTR=RST resp
    syn_count = 1.0 if flag in ("S0", "S1", "S2", "S3", "SF") else 0.0
    rst_count = 1.0 if "RST" in flag or flag in ("RSTO", "RSTR", "RSTOS0") else 0.0
    fin_count = 1.0 if flag in ("SF",) else 0.0
    ack_count = fwd_pkts * 0.9
    urg_count = _safe(row.get("urgent"))
    psh_count = fwd_pkts * 0.5
    psh_ratio = psh_count / max(total_pkts, 1)

    fwd_bwd_ratio = fwd_bytes / (bwd_bytes + 1.0)
    bytes_per_pkt = total_bytes / max(total_pkts, 1)

    is_upload   = 1.0 if fwd_bytes > 5 * (bwd_bytes + 1) else 0.0
    is_download = 1.0 if bwd_bytes > 5 * (fwd_bytes + 1) else 0.0

    # Time of day: KDD has no timestamp, assume business hours
    hour_sin = math.sin(2 * math.pi * 10 / 24)
    hour_cos = math.cos(2 * math.pi * 10 / 24)
    is_off_hours = 0.0

    payload_entropy = 0.0

    _MINING_PORTS = {3333, 4444, 5555, 7777, 8888, 9999, 14444, 45700}

    return [
        duration_ms,
        fwd_pkts, bwd_pkts, fwd_bytes, bwd_bytes,
        bps, pps,
        pkt_len_mean, pkt_len_std, pkt_len_min, pkt_len_max,
        iat_mean, iat_std, iat_min, iat_max, iat_cv,
        syn_count, ack_count, fin_count, rst_count, psh_count, urg_count,
        psh_ratio,
        fwd_bwd_ratio,
        total_pkts, total_bytes, bytes_per_pkt,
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
        is_upload, is_download,
        hour_sin, hour_cos, is_off_hours,
        payload_entropy,
        0.0, 1500.0,          # tcp_window_min, tcp_window_max
        1.0 if total_pkts <= 1 else 0.0,
        1.0 if total_bytes > 0 else 0.0,
    ]


def load_kdd(path: str, max_per_class: int = 5000):
    """Load KDDTrain+.txt and return (X, y) with balanced classes."""
    X_by_label: dict = {}

    with open(path, newline="") as f:
        reader = csv.reader(f)
        for row in reader:
            if len(row) < 42:
                continue
            d = dict(zip(KDD_COLS, row))
            raw_label = d.get("label", "normal").strip().lower()
            label = KDD_LABEL_MAP.get(raw_label, None)
            if label is None:
                continue
            feats = kdd_row_to_features(d)
            X_by_label.setdefault(label, []).append(feats)

    # Balance: cap per class, keep all if under limit
    X, y = [], []
    for label, rows in X_by_label.items():
        sample = rows[:max_per_class]
        X.extend(sample)
        y.extend([label] * len(sample))
        print(f"  {label:25s} {len(sample):,} rows")

    return np.array(X, dtype=np.float32), y


def train(kdd_path: str):
    from app.ml.classifier import get_classifier
    from app.ml.anomaly_detector import get_detector

    print(f"\nLoading NSL-KDD from {kdd_path} ...")
    X, y = load_kdd(kdd_path, max_per_class=5000)
    print(f"Total: {len(y):,} samples, {X.shape[1]} features\n")

    # Build flow dicts for compatibility with existing train() interface
    flows = []
    for feat_vec in X:
        flows.append({
            "duration_ms":       feat_vec[0],
            "fwd_packets":       feat_vec[1],
            "bwd_packets":       feat_vec[2],
            "fwd_bytes":         feat_vec[3],
            "bwd_bytes":         feat_vec[4],
            "bytes_per_second":  feat_vec[5],
            "packets_per_second":feat_vec[6],
            "pkt_len_mean":      feat_vec[7],
            "pkt_len_std":       feat_vec[8],
            "pkt_len_min":       feat_vec[9],
            "pkt_len_max":       feat_vec[10],
            "iat_mean":          feat_vec[11],
            "iat_std":           feat_vec[12],
            "iat_min":           feat_vec[13],
            "iat_max":           feat_vec[14],
            "syn_count":         feat_vec[16],
            "ack_count":         feat_vec[17],
            "fin_count":         feat_vec[18],
            "rst_count":         feat_vec[19],
            "psh_count":         feat_vec[20],
            "urg_count":         feat_vec[21],
            "src_port":          0,
            "dst_port":          0,
            "protocol":          "TCP",
            "start_time":        None,
        })

    # ── Train anomaly detector (unsupervised) on normal flows only
    normal_flows = [f for f, lbl in zip(flows, y) if lbl == "normal"]
    print(f"Training anomaly detector on {len(normal_flows):,} normal flows ...")
    result = get_detector().train(normal_flows + [f for f, lbl in zip(flows, y) if lbl != "normal"])
    print(f"  Anomaly detector: {result}")

    # ── Train supervised classifier
    print(f"\nTraining Random Forest classifier ...")
    result2 = get_classifier().train(flows, y)
    print(f"  Classifier: {result2}")

    print("\nAll models saved.")
    return result2


if __name__ == "__main__":
    logging.basicConfig(level=logging.WARNING)
    path = sys.argv[1] if len(sys.argv) > 1 else "ml_datasets/KDDTrain+.txt"
    train(path)
