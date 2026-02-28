import os
import yaml
import logging
import re
from typing import List, Dict

logger = logging.getLogger("SigmaAnalyzer")

class SigmaAnalyzer:
    def __init__(self, rules_dir: str = "detection/rules"):
        self.rules_dir = rules_dir
        self.rules = []
        self.load_rules()

    def load_rules(self):
        if not os.path.exists(self.rules_dir):
            os.makedirs(self.rules_dir)
        for root, _, files in os.walk(self.rules_dir):
            for file in files:
                if file.endswith((".yml", ".yaml")):
                    try:
                        with open(os.path.join(root, file), 'r') as f:
                            rule = yaml.safe_load(f)
                            if rule: self.rules.append(rule)
                    except Exception as e:
                        logger.error(f"Error loading Sigma rule {file}: {e}")
        logger.info(f"Loaded {len(self.rules)} Sigma rules")

    async def analyze(self, event: dict) -> List[dict]:
        matches = []
        for rule in self.rules:
            if self._check_rule(rule, event):
                matches.append({
                    "id": rule.get("id"),
                    "title": rule.get("title"),
                    "severity": rule.get("level", "medium"),
                    "tags": rule.get("tags", []),
                    "mitre": [t for t in rule.get("tags", []) if t.startswith("attack.t")]
                })
        return matches

    def _check_rule(self, rule, event) -> bool:
        detection = rule.get("detection", {})
        selectors = [k for k in detection.keys() if k != "condition"]
        if not selectors: return False
        selection = detection.get(selectors[0], {})
        if not isinstance(selection, dict): return False
        for field, value in selection.items():
            event_val = str(event.get(field, "")).lower()
            if isinstance(value, list):
                if not any(str(v).lower() in event_val for v in value): return False
            else:
                if str(value).lower() not in event_val: return False
        return True
