import math
import logging
from typing import Dict

logger = logging.getLogger("DNSAnalyzer")

class DNSAnalyzer:
    def __init__(self, entropy_threshold: float = 3.8):
        self.entropy_threshold = entropy_threshold

    def calculate_entropy(self, text: str) -> float:
        if not text: return 0
        probs = [float(text.count(c)) / len(text) for c in set(text)]
        return -sum([p * math.log(p) / math.log(2.0) for p in probs])

    async def analyze(self, event: dict) -> dict:
        if "dns" not in event.get("event_type", "").lower():
            return {}
        domain = event.get("domain") or str(event.get("raw_log", "")).split(" ")[-1]
        entropy = self.calculate_entropy(domain)
        score = 0
        if entropy > self.entropy_threshold: score += 60
        return {"dns_risk_score": min(100, score), "entropy": round(entropy, 2)}
