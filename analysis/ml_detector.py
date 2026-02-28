import os
import logging
try:
    import joblib
    import numpy as np
    import pandas as pd
except ImportError:
    joblib = None
    np = None
    pd = None

from typing import Dict, Any

logger = logging.getLogger("MLDetector")

class MLAnomalyDetector:
    def __init__(self, model_dir: str = "models/"):
        self.model_dir = model_dir
        self.model_path = os.path.join(model_dir, "isolation_forest.pkl")
        self.scaler_path = os.path.join(model_dir, "scaler.pkl")
        self.model = None
        self.scaler = None
        self._load_model()

    def _load_model(self):
        if os.path.exists(self.model_path) and os.path.exists(self.scaler_path):
            try:
                self.model = joblib.load(self.model_path)
                self.scaler = joblib.load(self.scaler_path)
                logger.info("ML Anomaly Model loaded")
            except Exception as e:
                logger.error(f"Failed to load ML model: {e}")

    async def analyze(self, event: dict) -> dict:
        if not self.model:
            return {"ml_anomaly_score": 0, "status": "untrained"}
        try:
            ts = event.get("timestamp")
            hour = pd.to_datetime(ts).hour if ts else 0
            severity = int(event.get("severity", 5))
            len_log = len(str(event.get("raw_log", "")))
            features = np.array([[hour, severity, len_log]])
            scaled_features = self.scaler.transform(features)
            score = self.model.decision_function(scaled_features)
            norm_score = max(0, min(100, (1 - score[0]) * 50))
            return {"ml_anomaly_score": round(norm_score, 2), "status": "active"}
        except Exception as e:
            return {"ml_anomaly_score": 0, "error": str(e)}
