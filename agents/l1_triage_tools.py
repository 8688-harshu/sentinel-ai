import logging
import json
from typing import Dict, Any

# Internal Analysis Imports
from analysis.ueba_analyzer import UEBAAnalyzer
from analysis.sigma_analyzer import SigmaAnalyzer
from analysis.ml_detector import MLAnomalyDetector
from analysis.email_analyzer import EmailPhishingAnalyzer
from analysis.waf_analyzer import WAFLogAnalyzer
from analysis.dns_analyzer import DNSAnalyzer

logger = logging.getLogger("L1Tools")

class SigmaRuleTool:
    def __init__(self):
        self.name = "Sigma_Engine"
        self.description = "Scans logs against MITRE ATT&CK mapped Sigma rules to find known attack patterns."
        self.analyzer = SigmaAnalyzer()

    async def _run(self, log_event: str) -> str:
        # If log_event is stringified JSON, parse it
        try:
            if isinstance(log_event, str) and log_event.strip().startswith("{"):
                event = json.loads(log_event.replace("'", "\""))
            else:
                event = log_event
            results = await self.analyzer.analyze(event)
            return json.dumps(results)
        except Exception as e:
            return f"Error in Sigma Analysis: {str(e)}"

class MLAnomalyTool:
    def __init__(self):
        self.name = "ML_Anomaly_Detector"
        self.description = "Uses machine learning to detect statistical outliers and suspicious behavioral shifts."
        self.analyzer = MLAnomalyDetector()

    async def _run(self, log_event: str) -> str:
        try:
            if isinstance(log_event, str) and log_event.strip().startswith("{"):
                event = json.loads(log_event.replace("'", "\""))
            else:
                event = log_event
            results = await self.analyzer.analyze(event)
            return json.dumps(results)
        except Exception as e:
            return f"Error in ML Detection: {str(e)}"

class UEBATool:
    def __init__(self):
        self.name = "UEBA_Analyzer"
        self.description = "Analyzes user activity context (time, location, resource access) against established baselines."
        self.analyzer = UEBAAnalyzer()

    async def _run(self, log_event: str) -> str:
        try:
            if isinstance(log_event, str) and log_event.strip().startswith("{"):
                event = json.loads(log_event.replace("'", "\""))
            else:
                event = log_event
            results = await self.analyzer.analyze(event)
            return json.dumps(results)
        except Exception as e:
            return f"Error in UEBA Analysis: {str(e)}"

class WAFAnalyzerTool:
    def __init__(self):
        self.name = "WAF_Analyzer"
        self.description = "Detailed inspection of web traffic for SQLi, XSS, and RCE payloads."
        self.analyzer = WAFLogAnalyzer()

    async def _run(self, log_event: str) -> str:
        try:
            if isinstance(log_event, str) and log_event.strip().startswith("{"):
                event = json.loads(log_event.replace("'", "\""))
            else:
                event = log_event
            results = await self.analyzer.analyze(event)
            return json.dumps(results)
        except Exception as e:
            return f"Error in WAF Analysis: {str(e)}"

class DNSAnalyzerTool:
    def __init__(self):
        self.name = "DNS_Analyzer"
        self.description = "Monitors DNS queries for DGA domains, data exfiltration tunnels, and malicious C2 lookups."
        self.analyzer = DNSAnalyzer()

    async def _run(self, log_event: str) -> str:
        try:
            if isinstance(log_event, str) and log_event.strip().startswith("{"):
                event = json.loads(log_event.replace("'", "\""))
            else:
                event = log_event
            results = await self.analyzer.analyze(event)
            return json.dumps(results)
        except Exception as e:
            return f"Error in DNS Analysis: {str(e)}"

class EmailPhishingTool:
    def __init__(self):
        self.name = "Email_Phishing_Analyzer"
        self.description = "Scans emails for phishing markers, punycode links, and malicious credential-harvesting bait."
        self.analyzer = EmailPhishingAnalyzer()

    async def _run(self, log_event: str) -> str:
        try:
            if isinstance(log_event, str) and log_event.strip().startswith("{"):
                event = json.loads(log_event.replace("'", "\""))
            else:
                event = log_event
            results = await self.analyzer.analyze(event)
            return json.dumps(results)
        except Exception as e:
            return f"Error in Email Analysis: {str(e)}"
