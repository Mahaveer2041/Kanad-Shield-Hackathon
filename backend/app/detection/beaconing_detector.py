"""
Beaconing / C2 heartbeat detector.
Tracks per (src_ip, dst_ip, dst_port) connection timestamps and computes
inter-arrival time (IAT) statistics to identify periodic callbacks characteristic
of malware beaconing to C2 servers.

Detection logic:
  - Coefficient of Variation (CV) of IATs: low CV = highly periodic = beacon
  - Minimum 5 connection events within the analysis window
  - Mean IAT between 5s and 7200s (5s–2h — human noise above/below)
  - Jitter-tolerant: slight periodicity even with jitter still detected
  - Also detects "low-and-slow" beacons (long interval, low volume)
"""
import math
import time
import threading
import logging
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# Config
WINDOW_SECONDS = 3600          # 1 hour sliding window
MIN_CONNECTIONS = 5            # minimum events to analyze
MAX_MEAN_IAT = 7200.0          # max inter-arrival time (2h)
MIN_MEAN_IAT = 5.0             # min inter-arrival time
BEACON_CV_THRESHOLD = 0.35     # CV below this = high periodicity
LOW_AND_SLOW_CV_THRESHOLD = 0.50  # slightly looser for low-and-slow

# MITRE mapping
MITRE_TECHNIQUE = "T1071.001"
MITRE_TACTIC = "Command and Control"


def _cv(values: List[float]) -> float:
    """Coefficient of Variation = stddev / mean. Lower = more periodic."""
    if len(values) < 2:
        return float("inf")
    mean = sum(values) / len(values)
    if mean == 0:
        return float("inf")
    variance = sum((v - mean) ** 2 for v in values) / len(values)
    return math.sqrt(variance) / mean


def _autocorrelation(values: List[float], lag: int = 1) -> float:
    """Lag-1 autocorrelation. High autocorrelation suggests periodic signal."""
    n = len(values)
    if n < lag + 2:
        return 0.0
    mean = sum(values) / n
    denom = sum((v - mean) ** 2 for v in values)
    if denom == 0:
        return 0.0
    numer = sum((values[i] - mean) * (values[i - lag] - mean) for i in range(lag, n))
    return numer / denom


def _jitter_score(iats: List[float]) -> float:
    """
    Jitter-tolerant periodicity score [0..1].
    Combines CV (low = periodic) with autocorrelation (high = periodic).
    """
    if len(iats) < 3:
        return 0.0
    cv = _cv(iats)
    ac = max(0.0, _autocorrelation(iats))
    # Convert CV to a 0..1 score: lower CV → higher score
    cv_score = max(0.0, 1.0 - cv / 2.0)
    # Combine
    return 0.6 * cv_score + 0.4 * ac


class BeaconRecord:
    __slots__ = ("src_ip", "dst_ip", "dst_port", "proto", "timestamps", "lock")

    def __init__(self, src_ip: str, dst_ip: str, dst_port: int, proto: str):
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.dst_port = dst_port
        self.proto = proto
        self.timestamps: List[float] = []
        self.lock = threading.Lock()

    def add(self, ts: float, window_s: float = WINDOW_SECONDS):
        with self.lock:
            self.timestamps.append(ts)
            cutoff = ts - window_s
            self.timestamps = [t for t in self.timestamps if t >= cutoff]

    def get_iats(self) -> List[float]:
        with self.lock:
            ts = sorted(self.timestamps)
        return [ts[i] - ts[i - 1] for i in range(1, len(ts))]

    def connection_count(self) -> int:
        with self.lock:
            return len(self.timestamps)


class BeaconAlert:
    def __init__(self, record: BeaconRecord, iats: List[float], score: float, cv: float):
        self.src_ip = record.src_ip
        self.dst_ip = record.dst_ip
        self.dst_port = record.dst_port
        self.proto = record.proto
        self.connection_count = record.connection_count()
        self.mean_iat_s = sum(iats) / len(iats) if iats else 0.0
        self.stddev_iat_s = math.sqrt(sum((x - self.mean_iat_s) ** 2 for x in iats) / max(len(iats), 1))
        self.cv = cv
        self.periodicity_score = score
        self.min_iat_s = min(iats) if iats else 0.0
        self.max_iat_s = max(iats) if iats else 0.0
        self.iat_samples = iats[:10]   # first 10 for evidence
        self.detected_at = datetime.now(timezone.utc)
        self.beacon_type = "low_and_slow" if self.mean_iat_s > 300 else "fast_beacon"

    def to_alert_dict(self) -> dict:
        return {
            "rule_id": "SIG-BEACON-001",
            "rule_name": "C2 Beaconing Detected",
            "attack_category": "beaconing",
            "severity": "high" if self.periodicity_score > 0.7 else "medium",
            "mitre_technique": MITRE_TECHNIQUE,
            "mitre_tactic": MITRE_TACTIC,
            "description": (
                f"Host {self.src_ip} is making highly periodic connections to "
                f"{self.dst_ip}:{self.dst_port} every {self.mean_iat_s:.1f}s "
                f"(±{self.stddev_iat_s:.1f}s). This pattern is characteristic of "
                "malware beaconing to a command-and-control server."
            ),
            "investigator_summary": (
                f"Source {self.src_ip} contacted {self.dst_ip}:{self.dst_port} "
                f"{self.connection_count} times with a mean interval of "
                f"{self.mean_iat_s:.1f}s and coefficient of variation {self.cv:.3f}. "
                f"Periodicity score: {self.periodicity_score:.2f}/1.0."
            ),
            "recommended_action": (
                f"Immediately inspect {self.src_ip} for malware. "
                f"Block outbound traffic to {self.dst_ip}:{self.dst_port}. "
                "Capture memory for forensic analysis."
            ),
            "ioc_fields": ["src_ip", "dst_ip", "dst_port", "mean_iat_s", "periodicity_score"],
            "raw_evidence": {
                "src_ip": self.src_ip,
                "dst_ip": self.dst_ip,
                "dst_port": self.dst_port,
                "proto": self.proto,
                "connection_count": self.connection_count,
                "mean_iat_seconds": round(self.mean_iat_s, 3),
                "stddev_iat_seconds": round(self.stddev_iat_s, 3),
                "coefficient_of_variation": round(self.cv, 4),
                "periodicity_score": round(self.periodicity_score, 4),
                "min_iat_s": round(self.min_iat_s, 3),
                "max_iat_s": round(self.max_iat_s, 3),
                "iat_samples": [round(x, 3) for x in self.iat_samples],
                "beacon_type": self.beacon_type,
            },
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "protocol": self.proto,
            "detected_at": self.detected_at,
        }


class BeaconingDetector:
    """
    Session-level and real-time beaconing detector.
    Thread-safe.
    """

    def __init__(self, window_seconds: float = WINDOW_SECONDS):
        self._records: Dict[Tuple, BeaconRecord] = {}
        self._lock = threading.Lock()
        self._window = window_seconds
        self._fired_alerts: List[BeaconAlert] = []
        self._fired_keys: set = set()   # prevent duplicate alerts per session

    def _key(self, src_ip: str, dst_ip: str, dst_port: int) -> Tuple:
        return (src_ip, dst_ip, dst_port)

    def record_connection(
        self, src_ip: str, dst_ip: str, dst_port: int,
        ts: Optional[float] = None, proto: str = "TCP"
    ) -> Optional[BeaconAlert]:
        """Record a connection event and check if beaconing threshold crossed."""
        ts = ts or time.time()
        key = self._key(src_ip, dst_ip, dst_port)

        with self._lock:
            if key not in self._records:
                self._records[key] = BeaconRecord(src_ip, dst_ip, dst_port, proto)
            record = self._records[key]

        record.add(ts, self._window)

        if record.connection_count() < MIN_CONNECTIONS:
            return None

        iats = record.get_iats()
        if not iats:
            return None

        mean_iat = sum(iats) / len(iats)
        if not (MIN_MEAN_IAT <= mean_iat <= MAX_MEAN_IAT):
            return None

        cv = _cv(iats)
        score = _jitter_score(iats)

        threshold = BEACON_CV_THRESHOLD if mean_iat < 300 else LOW_AND_SLOW_CV_THRESHOLD
        if cv <= threshold:
            # Only fire once per key per session (suppress duplicate alerts)
            if key not in self._fired_keys:
                alert = BeaconAlert(record, iats, score, cv)
                with self._lock:
                    self._fired_keys.add(key)
                    self._fired_alerts.append(alert)
                return alert

        return None

    def analyze_flows(self, flows: List[dict]) -> List[BeaconAlert]:
        """
        Post-hoc beaconing analysis over a list of completed flows.
        Use for PCAP analysis after all flows are extracted.
        """
        # Group flows by (src_ip, dst_ip, dst_port)
        groups: Dict[Tuple, List[float]] = defaultdict(list)
        proto_map: Dict[Tuple, str] = {}

        for flow in flows:
            src = flow.get("src_ip")
            dst = flow.get("dst_ip")
            port = flow.get("dst_port")
            if not (src and dst and port):
                continue
            start = flow.get("start_time")
            if start is None:
                continue
            ts = start.timestamp() if hasattr(start, "timestamp") else float(start)
            key = (src, dst, int(port))
            groups[key].append(ts)
            proto_map[key] = flow.get("protocol", "TCP")

        alerts = []
        for key, timestamps in groups.items():
            if len(timestamps) < MIN_CONNECTIONS:
                continue
            ts_sorted = sorted(timestamps)
            iats = [ts_sorted[i] - ts_sorted[i - 1] for i in range(1, len(ts_sorted))]
            if not iats:
                continue
            mean_iat = sum(iats) / len(iats)
            if not (MIN_MEAN_IAT <= mean_iat <= MAX_MEAN_IAT):
                continue
            cv = _cv(iats)
            score = _jitter_score(iats)
            threshold = BEACON_CV_THRESHOLD if mean_iat < 300 else LOW_AND_SLOW_CV_THRESHOLD
            if cv <= threshold:
                src_ip, dst_ip, dst_port = key
                record = BeaconRecord(src_ip, dst_ip, dst_port, proto_map[key])
                record.timestamps = list(timestamps)
                alert = BeaconAlert(record, iats, score, cv)
                alerts.append(alert)

        return alerts

    def get_all_alerts(self) -> List[BeaconAlert]:
        with self._lock:
            return list(self._fired_alerts)

    def reset(self):
        with self._lock:
            self._records.clear()
            self._fired_alerts.clear()
            self._fired_keys.clear()


# ── Per-session registry for real-time detection ───────────────────────────────
_detectors: Dict[int, BeaconingDetector] = {}
_detectors_lock = threading.Lock()


def get_beacon_detector(session_id: int) -> BeaconingDetector:
    with _detectors_lock:
        if session_id not in _detectors:
            _detectors[session_id] = BeaconingDetector()
        return _detectors[session_id]


def remove_beacon_detector(session_id: int):
    with _detectors_lock:
        _detectors.pop(session_id, None)
