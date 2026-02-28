import logging
from typing import Dict, List

logger = logging.getLogger("RiskScorer")

class RiskScorer:
    def __init__(self, threshold: int = 75):
        self.threshold = threshold

    # Minimum scores guaranteed for known attack event types
    KNOWN_ATTACK_FLOOR: Dict[str, int] = {
        "SSH Brute Force":         75,
        "Brute Force":             75,
        "Malware Detected":        90,
        "Ransomware":              95,
        "SQL Injection":           80,
        "XSS Attack":              70,
        "Port Scan":               60,
        "Data Exfiltration":       90,
        "HONEYPOT_TRIGGERED":      95,
        "Honeyport Probe Detected":95,
        "Credential Stuffing":     80,
    }

    def calculate(self, results: Dict, event_type: str = "") -> float:
        score = 0
        if results.get("sigma_matches"): score += 40
        if results.get("waf_risk_score", 0) > 70: score += 35
        if results.get("email_risk_score", 0) > 60: score += 30
        if results.get("dns_risk_score", 0) > 50: score += 25
        score += results.get("ml_anomaly_score", 0) * 0.3
        score += results.get("ueba_anomaly_score", 0) * 0.3
        score += results.get("threat_intel_score", 0) * 0.4
        score = min(100, score)

        # Apply minimum floor for known attack types
        for attack_name, floor in self.KNOWN_ATTACK_FLOOR.items():
            if attack_name.lower() in event_type.lower():
                score = max(score, floor)
                break

        return score

    def get_severity(self, score: float) -> int:
        if score >= 90: return 10
        if score >= 75: return 8
        if score >= 50: return 6
        if score >= 25: return 4
        return 1

    def get_label(self, severity: int) -> str:
        if severity >= 9: return "CRITICAL"
        if severity >= 7: return "HIGH"
        if severity >= 5: return "MEDIUM"
        if severity >= 3: return "LOW"
        return "INFO"
