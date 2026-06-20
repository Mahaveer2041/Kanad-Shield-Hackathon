"""
Enterprise-grade AI anomaly detection ensemble.

Three-layer detection:
  1. Isolation Forest — unsupervised anomaly scoring (global outliers)
  2. Local Outlier Factor — density-based anomaly scoring (local outliers)
  3. Statistical Behavioral Profiling — per-IP rolling baseline deviation

Ensemble scoring:
  score = 0.50 * if_score + 0.30 * lof_score + 0.20 * behavioral_score

No pre-training required for behavioral profiling — it adapts online.
Isolation Forest and LOF require training via /api/ml/train.
"""
import math
import logging
import threading
import numpy as np
import joblib
from collections import defaultdict
from pathlib import Path
from typing import Optional, List, Dict

from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler

from app.processing.feature_extractor import extract_features, NUM_FEATURES
from app.config import settings

logger = logging.getLogger(__name__)

MODEL_DIR = Path(settings.ml_models_path)
IF_MODEL_PATH   = MODEL_DIR / "isolation_forest.joblib"
IF_SCALER_PATH  = MODEL_DIR / "if_scaler.joblib"
LOF_MODEL_PATH  = MODEL_DIR / "lof.joblib"
LOF_SCALER_PATH = MODEL_DIR / "lof_scaler.joblib"

W_IF    = 0.50
W_LOF   = 0.30
W_BEHAV = 0.20

PROFILE_MIN_FLOWS = 10


class BehavioralProfile:
    """Per-IP rolling statistics baseline."""
    __slots__ = ("ip", "flow_count", "bps_samples", "pps_samples",
                 "hour_counts", "dst_ports", "last_updated", "_lock")

    def __init__(self, ip: str):
        self.ip = ip
        self.flow_count = 0
        self.bps_samples: List[float] = []
        self.pps_samples: List[float] = []
        self.hour_counts: Dict[int, int] = defaultdict(int)
        self.dst_ports: Dict[int, int] = defaultdict(int)
        self.last_updated: float = 0.0
        self._lock = threading.Lock()

    def update(self, flow: dict):
        import time
        with self._lock:
            self.last_updated = time.time()
            self.flow_count += 1
            bps = flow.get("bytes_per_second") or 0.0
            pps = flow.get("packets_per_second") or 0.0
            if bps > 0:
                self.bps_samples.append(float(bps))
                if len(self.bps_samples) > 500:
                    self.bps_samples = self.bps_samples[-500:]
            if pps > 0:
                self.pps_samples.append(float(pps))
                if len(self.pps_samples) > 500:
                    self.pps_samples = self.pps_samples[-500:]
            start = flow.get("start_time")
            if start and hasattr(start, "hour"):
                self.hour_counts[start.hour] += 1
            port = flow.get("dst_port")
            if port:
                p = int(port)
                self.dst_ports[p] = self.dst_ports.get(p, 0) + 1
                if len(self.dst_ports) > 200:
                    self.dst_ports = defaultdict(int, sorted(self.dst_ports.items(), key=lambda x: -x[1])[:150])

    def _mean_std(self, values: List[float]):
        if not values:
            return 0.0, 0.0
        n = len(values)
        mean = sum(values) / n
        std = math.sqrt(sum((v - mean) ** 2 for v in values) / n)
        return mean, std

    def score_flow(self, flow: dict) -> float:
        if self.flow_count < PROFILE_MIN_FLOWS:
            return 0.0
        with self._lock:
            bps_s = list(self.bps_samples)
            pps_s = list(self.pps_samples)
            hc = dict(self.hour_counts)
            dp = dict(self.dst_ports)

        z_scores: List[float] = []

        bps = flow.get("bytes_per_second") or 0.0
        if bps > 0 and bps_s:
            mean, std = self._mean_std(bps_s)
            if std > 1e-6:
                z_scores.append(abs(bps - mean) / std)

        pps = flow.get("packets_per_second") or 0.0
        if pps > 0 and pps_s:
            mean, std = self._mean_std(pps_s)
            if std > 1e-6:
                z_scores.append(abs(pps - mean) / std)

        start = flow.get("start_time")
        if start and hasattr(start, "hour") and hc:
            total = sum(hc.values())
            freq = hc.get(start.hour, 0) / max(total, 1)
            if freq < 0.02:
                z_scores.append(3.0)
            elif freq < 0.05:
                z_scores.append(1.5)

        dst_port = flow.get("dst_port")
        if dst_port and dp and int(dst_port) not in dp:
            z_scores.append(2.0)

        if not z_scores:
            return 0.0
        return round(min(1.0, sum(z_scores) / len(z_scores) / 5.0), 4)


class BehavioralProfiler:
    def __init__(self):
        self._profiles: Dict[str, BehavioralProfile] = {}
        self._lock = threading.Lock()

    def get_or_create(self, ip: str) -> BehavioralProfile:
        with self._lock:
            if ip not in self._profiles:
                self._profiles[ip] = BehavioralProfile(ip)
            return self._profiles[ip]

    def update(self, flow: dict):
        src = flow.get("src_ip")
        if src:
            self.get_or_create(src).update(flow)

    def score(self, flow: dict) -> float:
        src = flow.get("src_ip")
        if not src:
            return 0.0
        p = self._profiles.get(src)
        return p.score_flow(flow) if p else 0.0

    def profile_count(self) -> int:
        with self._lock:
            return len(self._profiles)

    def export_summary(self) -> List[dict]:
        with self._lock:
            items = list(self._profiles.items())
        out = []
        for ip, p in items[:50]:
            mean_bps = sum(p.bps_samples) / max(len(p.bps_samples), 1)
            mean_pps = sum(p.pps_samples) / max(len(p.pps_samples), 1)
            out.append({
                "ip": ip, "flow_count": p.flow_count,
                "avg_bps": round(mean_bps, 1), "avg_pps": round(mean_pps, 2),
                "active_hours": sorted(p.hour_counts.keys()),
                "top_ports": sorted(p.dst_ports.items(), key=lambda x: -x[1])[:10],
            })
        return out


class AnomalyDetector:

    def __init__(self):
        self.if_model: Optional[IsolationForest] = None
        self.if_scaler: Optional[StandardScaler] = None
        self.lof_model: Optional[LocalOutlierFactor] = None
        self.lof_scaler: Optional[StandardScaler] = None
        self.profiler = BehavioralProfiler()
        self._load()

    def _load(self):
        if IF_MODEL_PATH.exists() and IF_SCALER_PATH.exists():
            try:
                self.if_model = joblib.load(IF_MODEL_PATH)
                self.if_scaler = joblib.load(IF_SCALER_PATH)
                logger.info("Isolation Forest model loaded.")
            except Exception as e:
                logger.warning(f"Failed to load IF: {e}")
        if LOF_MODEL_PATH.exists() and LOF_SCALER_PATH.exists():
            try:
                self.lof_model = joblib.load(LOF_MODEL_PATH)
                self.lof_scaler = joblib.load(LOF_SCALER_PATH)
                logger.info("LOF model loaded.")
            except Exception as e:
                logger.warning(f"Failed to load LOF: {e}")
        if not self.if_model:
            logger.info("No pre-trained anomaly models found. Train via /api/ml/train")

    def train(self, flows: List[dict]) -> dict:
        X = np.array([extract_features(f) for f in flows], dtype=np.float32)
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
        MODEL_DIR.mkdir(parents=True, exist_ok=True)
        contamination = getattr(settings, "anomaly_contamination", 0.05)

        self.if_scaler = StandardScaler()
        X_if = self.if_scaler.fit_transform(X)
        self.if_model = IsolationForest(
            n_estimators=300, contamination=contamination,
            max_samples="auto", random_state=42, n_jobs=-1,
        )
        self.if_model.fit(X_if)
        joblib.dump(self.if_model, IF_MODEL_PATH)
        joblib.dump(self.if_scaler, IF_SCALER_PATH)

        self.lof_scaler = StandardScaler()
        X_lof = self.lof_scaler.fit_transform(X)
        n_neighbors = min(20, max(2, len(flows) - 1))
        self.lof_model = LocalOutlierFactor(
            n_neighbors=n_neighbors, contamination=contamination,
            novelty=True, n_jobs=-1,
        )
        self.lof_model.fit(X_lof)
        joblib.dump(self.lof_model, LOF_MODEL_PATH)
        joblib.dump(self.lof_scaler, LOF_SCALER_PATH)

        logger.info(f"Ensemble anomaly models trained on {len(flows)} flows.")
        return {
            "trained_on": len(flows),
            "models": ["IsolationForest", "LocalOutlierFactor"],
            "contamination": contamination,
        }

    def train_from_array(self, X: np.ndarray) -> dict:
        """Train directly from a pre-computed feature matrix."""
        X = np.nan_to_num(X.astype(np.float32), nan=0.0, posinf=0.0, neginf=0.0)
        MODEL_DIR.mkdir(parents=True, exist_ok=True)
        contamination = getattr(settings, "anomaly_contamination", 0.05)

        self.if_scaler = StandardScaler()
        X_if = self.if_scaler.fit_transform(X)
        self.if_model = IsolationForest(
            n_estimators=300, contamination=contamination,
            max_samples="auto", random_state=42, n_jobs=-1,
        )
        self.if_model.fit(X_if)
        joblib.dump(self.if_model, IF_MODEL_PATH)
        joblib.dump(self.if_scaler, IF_SCALER_PATH)

        self.lof_scaler = StandardScaler()
        X_lof = self.lof_scaler.fit_transform(X)
        n_neighbors = min(20, max(2, len(X) - 1))
        self.lof_model = LocalOutlierFactor(
            n_neighbors=n_neighbors, contamination=contamination,
            novelty=True, n_jobs=-1,
        )
        self.lof_model.fit(X_lof)
        joblib.dump(self.lof_model, LOF_MODEL_PATH)
        joblib.dump(self.lof_scaler, LOF_SCALER_PATH)

        return {
            "trained_on": len(X),
            "models": ["IsolationForest", "LocalOutlierFactor"],
            "contamination": contamination,
        }

    def _if_score(self, X: np.ndarray) -> float:
        if not self.if_model or not self.if_scaler:
            return 0.0
        raw = self.if_model.decision_function(self.if_scaler.transform(X))[0]
        return float(max(0.0, min(1.0, 1.0 - (raw + 0.5))))

    def _lof_score(self, X: np.ndarray) -> float:
        if not self.lof_model or not self.lof_scaler:
            return 0.0
        raw = self.lof_model.decision_function(self.lof_scaler.transform(X))[0]
        return float(max(0.0, min(1.0, 1.0 - (raw + 0.5))))

    def predict(self, flow: dict) -> dict:
        X = np.array([extract_features(flow)], dtype=np.float32)
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)

        if_score = self._if_score(X)
        lof_score = self._lof_score(X)
        bscore = self.profiler.score(flow)
        self.profiler.update(flow)

        ensemble = round(W_IF * if_score + W_LOF * lof_score + W_BEHAV * bscore, 4)
        is_anomaly = ensemble >= 0.65

        reasons = []
        if if_score > 0.65:
            reasons.append(f"IF:{if_score:.2f} globally unusual")
        if lof_score > 0.65:
            reasons.append(f"LOF:{lof_score:.2f} locally unusual")
        if bscore > 0.50:
            reasons.append(f"Behavioral:{bscore:.2f} deviation from {flow.get('src_ip')} baseline")
        reason = "; ".join(reasons) if reasons else "Marginal anomaly"

        return {
            "anomaly_score": ensemble,
            "is_anomaly": is_anomaly,
            "if_score": round(if_score, 4),
            "lof_score": round(lof_score, 4),
            "behavioral_score": round(bscore, 4),
            "ensemble_score": ensemble,
            "anomaly_reason": reason,
            "raw_score": round(if_score, 4),
        }

    def predict_batch(self, flows: List[dict]) -> List[dict]:
        if not flows:
            return []
        X = np.array([extract_features(f) for f in flows], dtype=np.float32)
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)

        if self.if_model and self.if_scaler:
            if_raws = self.if_model.decision_function(self.if_scaler.transform(X))
            if_scores = [float(max(0.0, min(1.0, 1.0 - (r + 0.5)))) for r in if_raws]
        else:
            if_scores = [0.0] * len(flows)

        if self.lof_model and self.lof_scaler:
            lof_raws = self.lof_model.decision_function(self.lof_scaler.transform(X))
            lof_scores = [float(max(0.0, min(1.0, 1.0 - (r + 0.5)))) for r in lof_raws]
        else:
            lof_scores = [0.0] * len(flows)

        results = []
        for i, flow in enumerate(flows):
            bscore = self.profiler.score(flow)
            self.profiler.update(flow)
            ensemble = round(W_IF * if_scores[i] + W_LOF * lof_scores[i] + W_BEHAV * bscore, 4)
            results.append({
                "anomaly_score": ensemble,
                "is_anomaly": ensemble >= 0.65,
                "if_score": round(if_scores[i], 4),
                "lof_score": round(lof_scores[i], 4),
                "behavioral_score": round(bscore, 4),
                "ensemble_score": ensemble,
                "raw_score": round(if_scores[i], 4),
            })
        return results

    def get_behavioral_summary(self) -> dict:
        return {
            "profiled_ips": self.profiler.profile_count(),
            "profiles": self.profiler.export_summary(),
        }


_detector: Optional[AnomalyDetector] = None
_detector_lock = threading.Lock()


def get_detector() -> AnomalyDetector:
    global _detector
    if _detector is None:
        with _detector_lock:
            if _detector is None:
                _detector = AnomalyDetector()
    return _detector
