try:
    import numpy as np
except ImportError:
    import math
    class DummyNP:
        def log1p(self, x):
            return math.log1p(x)
    np = DummyNP()
import logging
from datetime import datetime
from typing import Dict, Any, List

logger = logging.getLogger("FeatureExtractor")
logging.basicConfig(level=logging.INFO)

class FeatureExtractor:
    """
    Extracts numerical features from raw log events for ML models.
    """
    def __init__(self):
        # Known ports
        self.common_ports = {22, 80, 443, 3389, 445}
        
    def extract_features(self, event: Dict[str, Any]) -> List[float]:
        """
        Converts a single log event into a feature vector.
        Returns array: [hour, is_weekend, is_internal, is_known_bad, fail_rate, bytes_sent, bytes_recv]
        """
        features = []
        
        # 1. Time Features
        try:
            ts = event.get("timestamp") or datetime.utcnow().isoformat()
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            features.append(float(dt.hour))
            features.append(1.0 if dt.weekday() >= 5 else 0.0) # Is Weekend
            features.append(1.0 if 9 <= dt.hour <= 17 else 0.0) # Business Hours
        except:
            features.extend([0.0, 0.0, 0.0]) # Fallback
            
        # 2. Network Features
        src_ip = event.get("source_ip", "")
        dst_ip = event.get("dest_ip", "")
        
        is_internal_src = 1.0 if src_ip.startswith(("10.", "192.168.", "172.16.")) else 0.0
        features.append(is_internal_src)
        
        # 3. Auth Features
        is_failed = 1.0 if "fail" in str(event.get("outcome", "")).lower() or "fail" in str(event.get("raw_log", "")).lower() else 0.0
        features.append(is_failed)
        
        is_privilege = 1.0 if "sudo" in str(event.get("command", "")).lower() or "admin" in str(event.get("user", "")).lower() else 0.0
        features.append(is_privilege)

        # 4. Volume Features (Normalized approx)
        bytes_out = float(event.get("bytes_out", 0))
        bytes_in = float(event.get("bytes_in", 0))
        
        # Log Scale normalization (log1p)
        features.append(np.log1p(bytes_out))
        features.append(np.log1p(bytes_in))
        
        return features

    def normalize(self, features: List[float]) -> List[float]:
        """Simple min-max scaling manual or using sklearn scaler if persistent."""
        # For now, return raw as models like IsolationForest handle scale okay, 
        # but LSTM might need better scaling. 
        # We assume standard scaler is applied in engine.
        return features
