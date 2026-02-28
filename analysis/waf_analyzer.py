import re
import logging
from typing import Dict

logger = logging.getLogger("WAFAnalyzer")

class WAFLogAnalyzer:
    def __init__(self):
        self.signatures = {
            "SQL Injection": [r"UNION SELECT", r"OR '1'='1"],
            "XSS Attack": [r"<script>", r"alert\("],
            "Directory Traversal": [r"\.\./"],
        }

    async def analyze(self, event: dict) -> dict:
        content = str(event.get("raw_log", ""))
        detected = []
        max_score = 0
        for name, patterns in self.signatures.items():
            for p in patterns:
                if re.search(p, content, re.IGNORECASE):
                    detected.append(name)
                    max_score = 85
                    break
        return {"waf_risk_score": max_score, "attack_types": list(set(detected))}
