"""
Train ML models using CIC-IDS2017 pre-extracted CSV files (CICFlowMeter format).

CICFlowMeter features map almost 1:1 to our feature extractor — much better than NSL-KDD.

Usage:
    python -m app.ml.cicids_trainer                        # auto-finds CSVs in ml_datasets/
    python -m app.ml.cicids_trainer path/to/file.csv ...   # specific files
"""
import sys
import csv
import math
import glob
import logging
import time
from pathlib import Path
from typing import List, Tuple

import numpy as np

logger = logging.getLogger(__name__)

# ── CIC-IDS2017 label → our AttackCategory ────────────────────────────────────
LABEL_MAP = {
    "BENIGN":                    "normal",
    "DDoS":                      "ddos",
    "DoS Hulk":                  "ddos",
    "DoS GoldenEye":             "ddos",
    "DoS slowloris":             "ddos",
    "DoS Slowhttptest":          "ddos",
    "PortScan":                  "port_scan",
    "FTP-Patator":               "brute_force",
    "SSH-Patator":               "brute_force",
    "Web Attack Brute Force":    "brute_force",
    "Web Attack XSS":            "exploit_attempt",
    "Web Attack Sql Injection":  "exploit_attempt",
    "Infiltration":              "lateral_movement",
    "Bot":                       "beaconing",
    "Heartbleed":                "data_exfiltration",
}

# ── CICFlowMeter column → our feature index mapping ───────────────────────────
# Our FEATURE_NAMES order (53 features):
# 0  duration_ms
# 1  fwd_packets       2  bwd_packets
# 3  fwd_bytes         4  bwd_bytes
# 5  bytes_per_second  6  packets_per_second
# 7  pkt_len_mean      8  pkt_len_std    9  pkt_len_min   10 pkt_len_max
# 11 iat_mean  12 iat_std  13 iat_min  14 iat_max  15 iat_cv
# 16 syn_count  17 ack_count  18 fin_count  19 rst_count  20 psh_count  21 urg_count
# 22 psh_ratio
# 23 fwd_bwd_ratio
# 24 total_packets  25 total_bytes  26 bytes_per_packet
# 27 protocol_tcp  28 protocol_udp  29 protocol_icmp  30 protocol_dns
# 31 dst_port_well_known
# 32 dst_port_80   33 dst_port_443  34 dst_port_53  35 dst_port_22
# 36 dst_port_21   37 dst_port_25   38 dst_port_445  39 dst_port_3389
# 40 dst_port_8080  41 dst_port_6379  42 dst_port_mining
# 43 is_upload_heavy  44 is_download_heavy
# 45 hour_sin  46 hour_cos  47 is_off_hours
# 48 payload_entropy
# 49 tcp_window_min  50 tcp_window_max
# 51 is_single_packet  52 has_payload

_MINING_PORTS = {3333, 4444, 5555, 7777, 8888, 9999, 14444, 45700, 3256}


def _safe(val, default=0.0):
    try:
        v = float(str(val).replace(",", "."))
        if math.isnan(v) or math.isinf(v):
            return float(default)
        return v
    except (TypeError, ValueError):
        return float(default)


def cicids_row_to_features(row: dict) -> List[float]:
    """Convert a CICFlowMeter CSV row to our 53-element feature vector."""
    # Volume
    duration_ms  = _safe(row.get("Flow Duration", row.get(" Flow Duration", 0))) / 1000.0
    fwd_pkts     = _safe(row.get("Total Fwd Packets",  row.get(" Total Fwd Packets", 0)))
    bwd_pkts     = _safe(row.get("Total Backward Packets", row.get(" Total Backward Packets", 0)))
    fwd_bytes    = _safe(row.get("Total Length of Fwd Packets", row.get(" Total Length of Fwd Packets", 0)))
    bwd_bytes    = _safe(row.get("Total Length of Bwd Packets", row.get(" Total Length of Bwd Packets", 0)))
    bps          = _safe(row.get("Flow Bytes/s",    row.get(" Flow Bytes/s", 0)))
    pps          = _safe(row.get("Flow Packets/s",  row.get(" Flow Packets/s", 0)))

    # Packet length
    pkt_len_mean = _safe(row.get("Packet Length Mean",    row.get(" Packet Length Mean", 0)))
    pkt_len_std  = _safe(row.get("Packet Length Std",     row.get(" Packet Length Std", 0)))
    pkt_len_min  = _safe(row.get("Min Packet Length",     row.get(" Min Packet Length", 0)))
    pkt_len_max  = _safe(row.get("Max Packet Length",     row.get(" Max Packet Length", 0)))

    # IAT
    iat_mean = _safe(row.get("Flow IAT Mean", row.get(" Flow IAT Mean", 0))) / 1000.0
    iat_std  = _safe(row.get("Flow IAT Std",  row.get(" Flow IAT Std",  0))) / 1000.0
    iat_min  = _safe(row.get("Flow IAT Min",  row.get(" Flow IAT Min",  0))) / 1000.0
    iat_max  = _safe(row.get("Flow IAT Max",  row.get(" Flow IAT Max",  0))) / 1000.0
    iat_cv   = min(iat_std / max(iat_mean, 1e-6), 10.0) if iat_mean > 0 else 0.0

    # TCP flags
    syn = _safe(row.get("SYN Flag Count", row.get(" SYN Flag Count", 0)))
    ack = _safe(row.get("ACK Flag Count", row.get(" ACK Flag Count", 0)))
    fin = _safe(row.get("FIN Flag Count", row.get(" FIN Flag Count", 0)))
    rst = _safe(row.get("RST Flag Count", row.get(" RST Flag Count", 0)))
    psh = _safe(row.get("PSH Flag Count", row.get(" PSH Flag Count", 0)))
    urg = _safe(row.get("URG Flag Count", row.get(" URG Flag Count", 0)))

    total_pkts  = fwd_pkts + bwd_pkts
    total_bytes = fwd_bytes + bwd_bytes
    psh_ratio   = psh / max(total_pkts, 1)
    fwd_bwd_r   = fwd_bytes / (bwd_bytes + 1.0)
    bpp         = total_bytes / max(total_pkts, 1)

    # Protocol
    proto = str(row.get("Protocol", row.get(" Protocol", "6"))).strip()
    is_tcp  = 1.0 if proto in ("6", "TCP")  else 0.0
    is_udp  = 1.0 if proto in ("17", "UDP") else 0.0
    is_icmp = 1.0 if proto in ("1", "ICMP") else 0.0

    # Destination port
    dst_port = int(_safe(row.get("Destination Port", row.get(" Destination Port", 0))))
    is_dns = 1.0 if dst_port == 53 else 0.0

    # Direction
    is_upload   = 1.0 if fwd_bytes > 5 * (bwd_bytes + 1) else 0.0
    is_download = 1.0 if bwd_bytes > 5 * (fwd_bytes + 1) else 0.0

    # TCP window (Init_Win_bytes)
    win_fwd = _safe(row.get("Init_Win_bytes_forward",  row.get(" Init_Win_bytes_forward", 0)))
    win_bwd = _safe(row.get("Init_Win_bytes_backward", row.get(" Init_Win_bytes_backward", 0)))
    tcp_win_min = min(win_fwd, win_bwd) if win_fwd > 0 and win_bwd > 0 else 0.0
    tcp_win_max = max(win_fwd, win_bwd)

    # Time of day: CIC-IDS2017 captures are daytime business hours
    hour_sin = math.sin(2 * math.pi * 10 / 24)
    hour_cos = math.cos(2 * math.pi * 10 / 24)
    is_off   = 0.0

    return [
        duration_ms,
        fwd_pkts, bwd_pkts, fwd_bytes, bwd_bytes,
        bps, pps,
        pkt_len_mean, pkt_len_std, pkt_len_min, pkt_len_max,
        iat_mean, iat_std, iat_min, iat_max, iat_cv,
        syn, ack, fin, rst, psh, urg,
        psh_ratio,
        fwd_bwd_r,
        total_pkts, total_bytes, bpp,
        is_tcp, is_udp, is_icmp, is_dns,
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
        hour_sin, hour_cos, is_off,
        0.0,            # payload_entropy (not in CICFlowMeter)
        tcp_win_min, tcp_win_max,
        1.0 if total_pkts <= 1 else 0.0,
        1.0 if total_bytes > 0 else 0.0,
    ]


def load_csvs(
    paths: List[str],
    max_per_class: int = 8000,
    only_label: str = None,
) -> Tuple[List[List[float]], List[str]]:
    """
    Load CIC-IDS2017 CSVs into feature matrix + labels.
    only_label: if set, only return rows with that mapped label (e.g. "normal").
    """
    counts: dict = {}
    X, y = [], []
    skipped = 0

    for path in paths:
        print(f"  Reading {Path(path).name} ...")
        with open(path, newline="", encoding="utf-8-sig", errors="replace") as f:
            reader = csv.DictReader(f)
            for row in reader:
                raw = row.get("Label", row.get(" Label", "")).strip()
                label = LABEL_MAP.get(raw)
                if label is None:
                    skipped += 1
                    continue
                if only_label and label != only_label:
                    continue
                if counts.get(label, 0) >= max_per_class:
                    continue
                try:
                    feats = cicids_row_to_features(row)
                    if len(feats) != 53:
                        continue
                    X.append(feats)
                    y.append(label)
                    counts[label] = counts.get(label, 0) + 1
                except Exception:
                    skipped += 1

    print(f"  Label distribution:")
    for lbl, cnt in sorted(counts.items()):
        print(f"    {lbl:25s} {cnt:,}")
    if skipped:
        print(f"    (skipped {skipped:,} rows with unknown labels)")
    return X, y


def train(csv_paths: List[str]):
    import random
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import classification_report, confusion_matrix
    from app.ml.classifier import get_classifier
    from app.ml.anomaly_detector import get_detector

    all_paths = sorted(set(csv_paths))
    normal_paths = [p for p in all_paths if "Monday" in p or "monday" in p]
    attack_paths = all_paths  # all files for RF (includes normal + attacks)

    # ── Step 1: Train IF + LOF on NORMAL-ONLY data ────────────────────────────
    # Anomaly detectors must learn the normal baseline only.
    # They then flag deviations as anomalies — mixing attack data corrupts the baseline.
    print(f"\n[1/2] Loading NORMAL-ONLY data for anomaly detector (IF + LOF) ...")
    if normal_paths:
        X_norm_list, _ = load_csvs(normal_paths, max_per_class=15000, only_label="normal")
    else:
        # Fallback: extract normal rows from all files
        print("  No Monday file found — extracting BENIGN rows from all files ...")
        X_norm_list, _ = load_csvs(attack_paths, max_per_class=15000, only_label="normal")

    X_norm = np.array(X_norm_list, dtype=np.float32)
    X_norm = np.nan_to_num(X_norm, nan=0.0, posinf=0.0, neginf=0.0)
    print(f"  Normal baseline: {len(X_norm_list):,} flows, {X_norm.shape[1]} features")

    print(f"\n  Training IsolationForest + LOF on {len(X_norm):,} normal flows ...")
    t0 = time.time()
    det_result = get_detector().train_from_array(X_norm)
    print(f"  Done in {time.time()-t0:.1f}s")
    print(f"  Models: {det_result['models']}")

    # ── Step 2: Train RF on ALL labeled data with train/test split ─────────────
    print(f"\n[2/2] Loading ALL labeled data for Random Forest classifier ...")
    X_all_list, y_all = load_csvs(attack_paths, max_per_class=8000)
    X_all = np.array(X_all_list, dtype=np.float32)
    X_all = np.nan_to_num(X_all, nan=0.0, posinf=0.0, neginf=0.0)
    print(f"  Total: {len(y_all):,} samples")

    # Stratified 80/20 split — real held-out test accuracy
    X_train, X_test, y_train, y_test = train_test_split(
        X_all, y_all, test_size=0.20, random_state=42, stratify=y_all
    )
    print(f"  Train: {len(y_train):,}  |  Test (held-out): {len(y_test):,}")

    print(f"\n  Training Random Forest on {len(y_train):,} flows ...")
    t0 = time.time()
    clf_result = get_classifier().train_from_array(X_train, y_train)
    print(f"  Done in {time.time()-t0:.1f}s")
    print(f"  Classes: {clf_result['classes']}")

    # Evaluate on held-out test set
    clf = get_classifier()
    from sklearn.preprocessing import LabelEncoder
    y_test_enc = clf.encoder.transform(y_test)
    X_test_scaled = clf.scaler.transform(X_test)
    y_pred = clf.model.predict(X_test_scaled)
    y_pred_labels = clf.encoder.inverse_transform(y_pred)

    test_accuracy = float(np.mean(y_pred == y_test_enc))
    print(f"\n  ── Held-out Test Results ──────────────────────────────")
    print(f"  Test accuracy (REAL): {test_accuracy*100:.2f}%")
    print(f"\n  Per-class report:")
    print(classification_report(y_test, y_pred_labels, digits=3))

    clf_result["test_accuracy"] = round(test_accuracy, 4)
    clf_result["train_accuracy"] = clf_result.get("accuracy", 0)

    print("\nAll models saved successfully.")
    print(f"  IF+LOF trained on: {len(X_norm):,} normal flows")
    print(f"  RF trained on:     {len(y_train):,} flows, tested on {len(y_test):,}")
    print(f"  Real test accuracy: {test_accuracy*100:.2f}%")
    return clf_result


if __name__ == "__main__":
    logging.basicConfig(level=logging.WARNING)

    if len(sys.argv) > 1:
        paths = sys.argv[1:]
    else:
        paths = glob.glob("ml_datasets/*ISCX*.csv")
        if not paths:
            print("No CIC-IDS2017 CSV files found in ml_datasets/")
            print("Download from https://www.unb.ca/cic/datasets/ids-2017.html")
            print("Place CSV files in backend/ml_datasets/ then rerun.")
            sys.exit(1)

    train(paths)
