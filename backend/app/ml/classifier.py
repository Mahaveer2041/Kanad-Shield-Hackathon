"""
Supervised multi-class attack classifier using Random Forest.
Trained on CIC-IDS2017 dataset labels. Classifies flows into known attack categories.
"""
import logging
import numpy as np
import joblib
from pathlib import Path
from typing import Optional, List, Tuple
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.metrics import classification_report
from app.processing.feature_extractor import extract_features
from app.config import settings

logger = logging.getLogger(__name__)

MODEL_PATH = Path(settings.ml_models_path) / "random_forest.joblib"
SCALER_PATH = Path(settings.ml_models_path) / "rf_scaler.joblib"
ENCODER_PATH = Path(settings.ml_models_path) / "label_encoder.joblib"

# CIC-IDS2017 label mapping → our AttackCategory enum values
LABEL_MAP = {
    "BENIGN": "normal",
    "DoS Hulk": "ddos",
    "PortScan": "port_scan",
    "DDoS": "ddos",
    "DoS GoldenEye": "ddos",
    "FTP-Patator": "brute_force",
    "SSH-Patator": "brute_force",
    "DoS slowloris": "ddos",
    "DoS Slowhttptest": "ddos",
    "Bot": "beaconing",
    "Web Attack Brute Force": "brute_force",
    "Web Attack XSS": "malware_callback",
    "Infiltration": "lateral_movement",
    "Web Attack Sql Injection": "malware_callback",
    "Heartbleed": "data_exfiltration",
    # Passthrough — already-mapped labels (NSL-KDD / internal)
    "normal": "normal",
    "ddos": "ddos",
    "port_scan": "port_scan",
    "brute_force": "brute_force",
    "exploit_attempt": "exploit_attempt",
    "lateral_movement": "lateral_movement",
    "data_exfiltration": "data_exfiltration",
    "dns_tunneling": "dns_tunneling",
    "beaconing": "beaconing",
    "malware_callback": "malware_callback",
    "anomaly": "anomaly",
}


class AttackClassifier:
    def __init__(self):
        self.model: Optional[RandomForestClassifier] = None
        self.scaler: Optional[StandardScaler] = None
        self.encoder: Optional[LabelEncoder] = None
        self._load()

    def _load(self):
        if MODEL_PATH.exists() and SCALER_PATH.exists() and ENCODER_PATH.exists():
            self.model = joblib.load(MODEL_PATH)
            self.scaler = joblib.load(SCALER_PATH)
            self.encoder = joblib.load(ENCODER_PATH)
            logger.info(f"Random Forest classifier loaded. Classes: {list(self.encoder.classes_)}")
        else:
            logger.warning("No pre-trained classifier found. Train via /api/ml/train")

    def train(self, flows: List[dict], labels: List[str]) -> dict:
        """Train on flows with string labels (CIC-IDS2017 format)."""
        mapped_labels = [LABEL_MAP.get(l, "unknown") for l in labels]

        X = np.array([extract_features(f) for f in flows], dtype=np.float32)
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)

        self.encoder = LabelEncoder()
        y = self.encoder.fit_transform(mapped_labels)

        self.scaler = StandardScaler()
        X_scaled = self.scaler.fit_transform(X)

        self.model = RandomForestClassifier(
            n_estimators=300,
            max_depth=20,
            min_samples_split=5,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1,
        )
        self.model.fit(X_scaled, y)

        # Quick self-evaluation
        preds = self.model.predict(X_scaled)
        report = classification_report(y, preds, target_names=self.encoder.classes_, output_dict=True)

        Path(settings.ml_models_path).mkdir(parents=True, exist_ok=True)
        joblib.dump(self.model, MODEL_PATH)
        joblib.dump(self.scaler, SCALER_PATH)
        joblib.dump(self.encoder, ENCODER_PATH)

        logger.info(f"Random Forest trained on {len(flows)} samples.")
        return {
            "trained_on": len(flows),
            "classes": list(self.encoder.classes_),
            "accuracy": report.get("accuracy", 0),
        }

    def train_from_array(self, X: np.ndarray, labels: List[str]) -> dict:
        """Train directly from a pre-computed feature matrix — no extract_features() call."""
        X = np.nan_to_num(X.astype(np.float32), nan=0.0, posinf=0.0, neginf=0.0)

        self.encoder = LabelEncoder()
        y = self.encoder.fit_transform(labels)

        self.scaler = StandardScaler()
        X_scaled = self.scaler.fit_transform(X)

        self.model = RandomForestClassifier(
            n_estimators=300,
            max_depth=20,
            min_samples_split=5,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1,
        )
        self.model.fit(X_scaled, y)

        Path(settings.ml_models_path).mkdir(parents=True, exist_ok=True)
        joblib.dump(self.model, MODEL_PATH)
        joblib.dump(self.scaler, SCALER_PATH)
        joblib.dump(self.encoder, ENCODER_PATH)

        logger.info(f"RF trained from array on {len(labels)} samples.")
        return {
            "trained_on": len(labels),
            "classes": list(self.encoder.classes_),
            "accuracy": None,  # caller must evaluate on held-out test set
        }

    def predict(self, flow: dict) -> dict:
        if not self.model or not self.scaler or not self.encoder:
            return {"attack_type": "unknown", "confidence": 0.0, "error": "Model not trained"}

        features = np.array([extract_features(flow)], dtype=np.float32)
        features = np.nan_to_num(features, nan=0.0, posinf=0.0, neginf=0.0)
        scaled = self.scaler.transform(features)

        probabilities = self.model.predict_proba(scaled)[0]
        predicted_class_idx = int(np.argmax(probabilities))
        confidence = float(probabilities[predicted_class_idx])
        attack_type = self.encoder.inverse_transform([predicted_class_idx])[0]

        # Top 3 classes with probabilities
        top3_idx = np.argsort(probabilities)[-3:][::-1]
        top3 = [
            {"class": self.encoder.inverse_transform([i])[0], "probability": round(float(probabilities[i]), 4)}
            for i in top3_idx
        ]

        return {
            "attack_type": attack_type,
            "confidence": round(confidence, 4),
            "top3_predictions": top3,
            "is_attack": attack_type != "normal",
        }

    def predict_batch(self, flows: List[dict]) -> List[dict]:
        if not self.model:
            return [{"attack_type": "unknown", "confidence": 0.0} for _ in flows]
        X = np.array([extract_features(f) for f in flows], dtype=np.float32)
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
        scaled = self.scaler.transform(X)
        proba = self.model.predict_proba(scaled)
        results = []
        for p in proba:
            idx = int(np.argmax(p))
            results.append({
                "attack_type": self.encoder.inverse_transform([idx])[0],
                "confidence": round(float(p[idx]), 4),
            })
        return results


_classifier: Optional[AttackClassifier] = None


def get_classifier() -> AttackClassifier:
    global _classifier
    if _classifier is None:
        _classifier = AttackClassifier()
    return _classifier
