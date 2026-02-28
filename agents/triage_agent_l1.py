import asyncio
import time
import logging
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Dict, Any, Optional

# --- Analysis Tools ---
from analysis.ueba_analyzer import UEBAAnalyzer
from analysis.sigma_analyzer import SigmaAnalyzer
from analysis.ml_detector import MLAnomalyDetector
from analysis.email_analyzer import EmailPhishingAnalyzer
from analysis.waf_analyzer import WAFLogAnalyzer
from analysis.dns_analyzer import DNSAnalyzer
from analysis.risk_scorer import RiskScorer
from analysis.sandbox_analyzer import CloudSandboxAnalyzer

logger = logging.getLogger("TriageAgentL1")

@dataclass
class TriageResult:
    event_id: str
    timestamp: str
    source_ip: str
    event_type: str
    final_severity: int
    severity_label: str
    snort_match: bool = False
    correlation_match: bool = False
    sigma_matches: list = field(default_factory=list)
    ml_anomaly_score: float = 0.0
    ueba_anomaly_score: float = 0.0
    threat_intel_score: float = 0.0
    email_risk_score: float = 0.0
    waf_risk_score: float = 0.0
    dns_risk_score: float = 0.0
    risk_score: float = 0.0
    reasoning: str = ""
    mitre_techniques: list = field(default_factory=list)
    attack_phase: str = "UNKNOWN"
    kill_chain_stage: int = 1
    false_positive_probability: float = 0.0
    recommended_actions: list = field(default_factory=list)
    auto_actions_taken: list = field(default_factory=list)
    requires_human: bool = False
    escalate_to: Optional[str] = None
    sandbox_result: Dict[str, Any] = field(default_factory=dict)
    evidence: list = field(default_factory=list)
    forensic_pcap: Optional[str] = None
    system_id: str = "My_PC"
    analysis_time_ms: float = 0.0

class TriageAgentL1:
    def __init__(self):
        logger.info("🚀 SentinelAI Triage Agent L1 Starting...")
        self.ueba = UEBAAnalyzer()
        self.sigma = SigmaAnalyzer()
        self.ml = MLAnomalyDetector()
        self.email = EmailPhishingAnalyzer()
        self.waf = WAFLogAnalyzer()
        self.dns = DNSAnalyzer()
        self.sandbox = CloudSandboxAnalyzer()
        self.scorer = RiskScorer()
        logger.info("Status: READY TO ANALYZE")

    async def analyze(self, log_event: dict) -> TriageResult:
        start_time = time.time()
        event_id = str(uuid.uuid4())[:8]
        source_ip = log_event.get("source_ip", "0.0.0.0")
        
        sigma_task = self.sigma.analyze(log_event)
        waf_task = self.waf.analyze(log_event)
        dns_task = self.dns.analyze(log_event)
        ueba_task = self.ueba.analyze(log_event)
        ml_task = self.ml.analyze(log_event)
        
        sigma_res, waf_res, dns_res, ueba_res, ml_res = await asyncio.gather(
            sigma_task, waf_task, dns_task, ueba_task, ml_task
        )
        
        email_res = await self.email.analyze(log_event)
        sandbox_res = await self.sandbox.analyze(log_event)
        
        # External IP = 45 (external threat), localhost = 35 (internal/local threat), still real
        intel_score = 45 if source_ip not in ("127.0.0.1", "0.0.0.0", "", None) else 35
        
        aggregated = {
            "sigma_matches": sigma_res,
            "waf_risk_score": waf_res.get("waf_risk_score", 0),
            "dns_risk_score": dns_res.get("dns_risk_score", 0),
            "ml_anomaly_score": ml_res.get("ml_anomaly_score", 0),
            "ueba_anomaly_score": ueba_res.get("ueba_anomaly_score", 0),
            "threat_intel_score": intel_score,
            "email_risk_score": email_res.get("email_risk_score", 0),
            "sandbox_risk_score": sandbox_res.get("sandbox_risk_score", 0)
        }
        
        risk_score = self.scorer.calculate(aggregated, event_type=log_event.get("event_type", ""))
        
        # High-Confidence Anomalous Flags
        event_type = log_event.get("event_type", "GENERIC")
        if aggregated["ueba_anomaly_score"] > 70 or aggregated["ml_anomaly_score"] > 70:
            event_type = f"[ABNORMAL] {event_type}"
            risk_score = max(risk_score, 85) # Force high risk
            
        if "Honeyport" in event_type:
            risk_score = max(risk_score, 95) # Critical deception hit
            reasoning = "DECEPTION TRIGGER: Attacker interacted with a high-fidelity honeyport trap. Confirmed malicious intent."

        if event_type == "New External Connection":
            # Baseline for visibility, but not critical unless correlated
            risk_score = max(risk_score, 15) 
            reasoning = f"Visibility: New outbound connection to {source_ip}."
            
            # SUPPRESSION: If it's My_PC and standard web traffic, don't create a persistent alert
            is_master = log_event.get("system_id") == "My_PC"
            raw_log = log_event.get("raw_log", "")
            if is_master and any(p in raw_log for p in ["443", "80", "53"]):
                logger.debug(f"Suppressed standard web traffic alert for My_PC: {source_ip}")
                return None # Drop standard noise

        if source_ip == "0.0.0.0" or not source_ip:
            event_type = f"[ANONYMOUS] {event_type}"
            risk_score = max(risk_score, 92) # Critical priority

        severity = self.scorer.get_severity(risk_score)
        label = self.scorer.get_label(severity)
        
        escalation, actions = self._triage_decision(severity)
        
        reasoning = "Integrated analysis of Sigma, ML, and UEBA engines."
        if "[ABNORMAL]" in event_type:
            reasoning = "CRITICAL: Behavioral anomaly detected that deviates significantly from baseline. Securing assets immediately."
        
        if sandbox_res.get("sandbox_verdict") == "MALICIOUS":
            event_type = f"[MALWARE] {event_type}"
            reasoning = f"SANDBOX DETECTED THREAT: {sandbox_res.get('sandbox_details')}. Quarantining file..."
            risk_score = 100
            actions.append("QUARANTINE")
        
        result = TriageResult(
            event_id=event_id,
            timestamp=log_event.get("timestamp", datetime.utcnow().isoformat()),
            source_ip=source_ip,
            event_type=event_type,
            final_severity=severity,
            severity_label=label,
            sigma_matches=[m.get("title") for m in sigma_res],
            ml_anomaly_score=aggregated["ml_anomaly_score"],
            ueba_anomaly_score=aggregated["ueba_anomaly_score"],
            threat_intel_score=intel_score,
            risk_score=risk_score,
            reasoning=reasoning,
            recommended_actions=actions,
            escalate_to=escalation,
            sandbox_result=sandbox_res,
            system_id=log_event.get("system_id", "My_PC"),
            analysis_time_ms=(time.time() - start_time) * 1000
        )

        # ── Task 2: L1→L2 Autonomous Trigger (bypasses human approval) ───────
        # If severity > 7, the InternalDispatcher fires Responder_IX immediately.
        try:
            from core.internal_dispatcher import dispatcher
            asyncio.create_task(dispatcher.maybe_escalate(result, log_event))
        except Exception as _disp_err:
            logger.debug(f"Dispatcher hook failed (non-fatal): {_disp_err}")

        # --- Task 1, 2 & 5: Neon Cloud Logging + Resilience ---
        from api.database import BufferedSession, SecurityLog, sync_broadcast
        
        db_status = 'Triaged'
        if risk_score > 70:
            db_status = 'Escalated'
            
        try:
            session = BufferedSession("security_logs")
            new_log = SecurityLog(
                source_ip=source_ip,
                risk_score=risk_score,
                attack_vector=", ".join([m.get("title") for m in sigma_res]) or "SIEM Anomaly",
                status=db_status,
                trace_id=event_id,
                system_id=log_event.get("system_id", "My_PC")
            )
            await session.safe_commit("security_logs", new_log)
            
            # Task 4: UI Sync
            asyncio.create_task(sync_broadcast({
                "type": "security_telemetry",
                "data": {
                    "ip": source_ip,
                    "score": risk_score,
                    "status": db_status,
                    "vector": ", ".join([m.get("title") for m in sigma_res]) or "SIEM Anomaly",
                    "system_id": log_event.get("system_id", "My_PC")
                }
            }))
        except Exception as e:
            logger.error(f"Failed to log finding: {e}")

        return result


    def _triage_decision(self, severity: int):
        if severity >= 9: return "ForensicAgent", ["BLOCK", "ISOLATE"]
        if severity >= 7: return "RemediationAgent", ["BLOCK"]
        return "HunterAgent", ["MONITOR"]

async def test_all_tools():
    triage = TriageAgentL1()
    test_event = {
        "source_ip": "185.220.101.47",
        "event_type": "ssh_login",
        "status": "failed",
        "raw_log": "Failed password for root from 185.220.101.47 port 41334 ssh2",
        "timestamp": datetime.utcnow().isoformat()
    }
    result = await triage.analyze(test_event)
    print(f"Verdict: {result.severity_label} | Risk: {result.risk_score}")

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    asyncio.run(test_all_tools())
