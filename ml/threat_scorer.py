from dataclasses import dataclass
from typing import Dict, Any, List
from ml.ueba_engine import AnomalyReport

@dataclass
class ThreatScore:
    total_score: float # 0-100
    risk_level: str # Low, Medium, High, Critical
    breakdown: Dict[str, float]

class ThreatScorer:
    """
    Combines Signals into a Unified Threat Score.
    """
    def __init__(self):
        # Weights
        self.w_ueba = 0.30
        self.w_intel = 0.25
        self.w_sigma = 0.25
        self.w_llm = 0.20

    def calculate_score(self, 
                        ueba_report: AnomalyReport = None, 
                        sigma_score: float = 0.0, # 0-100
                        intel_reputation: float = 0.0, # 0-100
                        llm_confidence: float = 0.0 # 0-100
                        ) -> ThreatScore:
        
        # 1. Component Scores
        s_ueba = ueba_report.anomaly_score if ueba_report else 0.0
        s_sigma = float(sigma_score)
        s_intel = float(intel_reputation)
        s_llm = float(llm_confidence)
        
        # 2. Weighted Sum
        score = (s_ueba * self.w_ueba) + \
                (s_sigma * self.w_sigma) + \
                (s_intel * self.w_intel) + \
                (s_llm * self.w_llm)
        
        # 3. Boosters
        # If Sigma + UEBA both high, boost significantly
        if s_sigma > 50 and s_ueba > 50:
            score += 20
            
        score = min(score, 100)
        
        # 4. Level
        if score > 85: level = "CRITICAL"
        elif score > 60: level = "HIGH"
        elif score > 30: level = "MEDIUM"
        else: level = "LOW"
        
        return ThreatScore(
            total_score=round(score, 1),
            risk_level=level,
            breakdown={
                "ueba": round(s_ueba, 1),
                "sigma": round(s_sigma, 1),
                "intel": round(s_intel, 1),
                "llm": round(s_llm, 1)
            }
        )
