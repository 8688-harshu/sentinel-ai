import re
import logging
from typing import Dict

logger = logging.getLogger("EmailAnalyzer")

class EmailPhishingAnalyzer:
    def __init__(self):
        self.urgency_keywords = ["urgent", "verify", "suspend", "prize", "security alert"]
        self.link_regex = r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\(\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'

    async def analyze(self, event: dict) -> dict:
        if "email" not in event.get("event_type", "").lower() and "Phishing" not in event.get("event_type", ""):
            return {}
        content = str(event.get("raw_log", "")).lower()
        score = 0
        reasons = []
        found_keywords = [k for k in self.urgency_keywords if k in content]
        if found_keywords:
            score += len(found_keywords) * 15
            reasons.append(f"Urgency keywords: {found_keywords}")
        links = re.findall(self.link_regex, content)
        if links:
            score += 20
            reasons.append(f"Contains {len(links)} links")
        return {"email_risk_score": min(100, score), "reasons": reasons}
