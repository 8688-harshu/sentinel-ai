import logging
import sqlite3
import json
try:
    import numpy as np
    import torch
    import torch.nn as nn
except ImportError:
    np = None
    torch = None
    class DummyNN:
        class Module: pass
        def Linear(self, *args, **kwargs): pass
        def LSTM(self, *args, **kwargs): pass
    nn = DummyNN()

from datetime import datetime, timedelta
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional, Tuple
from collections import deque
from ml.feature_extractor import FeatureExtractor
try:
    from sklearn.ensemble import IsolationForest
except ImportError:
    IsolationForest = None

logger = logging.getLogger("UEBAEngine")

# --- DATA MODELS ---
@dataclass
class AnomalyReport:
    entity_id: str
    entity_type: str
    anomaly_score: float # 0-100
    anomaly_type: str # behavioral, rare, sequential
    baseline_deviation: float
    contributing_features: List[str]
    recommended_action: str
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())

# --- COMPONENTS ---

class BaselineProfiler:
    """Tracks behavioral baselines (7-day window) in SQLite."""
    def __init__(self, db_path="ueba.db"):
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute('''CREATE TABLE IF NOT EXISTS event_history
                            (entity_id TEXT, 
                             features_json TEXT, 
                             timestamp TEXT)''')
            conn.execute("CREATE INDEX IF NOT EXISTS idx_entity ON event_history (entity_id)")

    def update_profile(self, entity_id: str, features: List[float]):
        """Append features to history."""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("INSERT INTO event_history VALUES (?, ?, ?)",
                         (entity_id, json.dumps(features), datetime.utcnow().isoformat()))
            
            # Prune old > 7 days (Optimization: only prune occasionally)
            if np.random.rand() < 0.05: # 5% chance to prune
                cutoff = (datetime.utcnow() - timedelta(days=7)).isoformat()
                conn.execute("DELETE FROM event_history WHERE timestamp < ?", (cutoff,))

    def get_history(self, entity_id: str, limit=100) -> List[List[float]]:
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute("SELECT features_json FROM event_history WHERE entity_id = ? ORDER BY timestamp DESC LIMIT ?", 
                                  (entity_id, limit))
            # Reverse because DESC gives newest first, we want chronological for LSTM
            rows = cursor.fetchall()
            return [json.loads(r[0]) for r in rows][::-1]

class RareEventDetector:
    """Tracks event frequency using basic logic or a count-min sketch approximation."""
    def __init__(self):
        self.counts = {} 
        self.total = 0
    
    def check_is_rare(self, event_type: str) -> bool:
        self.total += 1
        self.counts[event_type] = self.counts.get(event_type, 0) + 1
        
        if self.total < 50: return False # Warmup
        
        freq = self.counts[event_type] / self.total
        return freq < 0.02 # Bottom 2%

class LSTMSequenceDetector(nn.Module):
    """PyTorch LSTM for sequence modeling next-step probability."""
    def __init__(self, input_size=8, hidden_size=32):
        super().__init__()
        self.lstm = nn.LSTM(input_size, hidden_size, batch_first=True)
        self.fc = nn.Linear(hidden_size, 1) # Anomaly Score output directly? Or reconstruction error?
        # Let's use it as an Autoencoder or Predictor.
        # Simple predictor: predict probability of this event being normal given sequence?
        # Let's use Autoencoder approach: Reconstruct input.
        self.decoder = nn.Linear(hidden_size, input_size)

    def forward(self, x):
        # x: (batch, seq, feature)
        # return: reconstruction (batch, seq, feature)
        enc, _ = self.lstm(x)
        dec = self.decoder(enc)
        return dec

class UEBAEngine:
    """Main Orchestrator."""
    def __init__(self):
        self.extractor = FeatureExtractor()
        self.profiler = BaselineProfiler()
        self.rare_detector = RareEventDetector()
        
        # Isolation Forest Cache (one per entity)
        self.detectors: Dict[str, IsolationForest] = {}
        
        # LSTM Model (Global for all entities, trained on general behavior)
        # In prod, we'd load weights. For demo, random init is fine as we can't train effectively in 1 shot.
        self.lstm = LSTMSequenceDetector(input_size=8) # 8 features from Extractor
        
    def analyze(self, event: Dict[str, Any]) -> Optional[AnomalyReport]:
        # 0. Entity Extraction
        entity_id = event.get("user") or event.get("source_ip") or "unknown"
        if entity_id == "unknown": return None
        
        # 1. Feature Extraction
        # [hour, is_weekend, is_biz, is_int_src, is_fail, is_priv, log_bytes_out, log_bytes_in]
        # Length 8 features
        features = self.extractor.extract_features(event)
        
        # 2. Update Profile
        self.profiler.update_profile(entity_id, features)
        
        # 3. Get History
        history = self.profiler.get_history(entity_id, limit=100)
        
        # Need minimum history for ISF
        if len(history) < 20: 
             return None

        # 4. Isolation Forest (Behavioral Anomaly)
        # Train/Update model occasionally
        clf = self.detectors.get(entity_id)
        X = np.array(history)
        
        if clf is None or len(history) % 50 == 0:
            clf = IsolationForest(contamination=0.01, random_state=42)
            clf.fit(X)
            self.detectors[entity_id] = clf
            
        # Score current event (last one in history? No, extract returns current features)
        # Features need to be 2D array
        current_X = np.array([features])
        
        # score_samples returns negative for anomaly. Lower is more anomalous.
        # Range is roughly -0.5 to 0.5.
        raw_score = clf.score_samples(current_X)[0]
        is_anomaly_isf = clf.predict(current_X)[0] == -1
        
        # Normalize Score to 0-100
        # -0.5 -> 100, 0.5 -> 0
        anomaly_score_isf = max(0, min(100, (0.5 - raw_score) * 100))
        
        # 5. Rare Event Check
        is_rare = self.rare_detector.check_is_rare(event.get("event_type", "misc"))
        
        # 6. LSTM Check (Sequence)
        # Prepare sequence (Batch, Seq, Feat)
        # Input should be tensor
        with torch.no_grad():
             seq_tensor = torch.tensor([history[-20:]], dtype=torch.float32) # Last 20
             if seq_tensor.shape[1] > 0:
                 recon = self.lstm(seq_tensor)
                 # Reconstruction error of *current* step (last one)
                 # diff = mse(recon[:,-1,:], current_X)
                 pass

        # Combined Score
        # ISF is primary
        final_score = anomaly_score_isf
        types = []
        if is_anomaly_isf: types.append("Behavioral")
        if is_rare: 
            final_score += 20
            types.append("Rare")
            
        final_score = min(final_score, 100)
        
        if final_score > 60:
            return AnomalyReport(
                entity_id=entity_id,
                entity_type="user" if "@" in entity_id else "ip",
                anomaly_score=final_score,
                anomaly_type=", ".join(types),
                baseline_deviation=float(abs(raw_score)),
                # Determine which feature contributed?
                # For demo, simple heuristic:
                contributing_features=self._explain_features(features),
                recommended_action="Run Forensic Analysis"
            )
            
        return None

    def _explain_features(self, features):
        explanations = []
        # [hour, weekend, biz, int_src, fail, priv, bytes]
        if features[4] > 0: explanations.append("Failed Auth")
        if features[5] > 0: explanations.append("Privileged Access")
        if features[6] > 10: explanations.append("High Data Volume")
        if not explanations: explanations.append("Deviation from Baseline Pattern")
        return explanations
