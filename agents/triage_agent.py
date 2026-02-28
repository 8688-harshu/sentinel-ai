from agents.base_agent import BaseAgent, AgentThought, ActionResult
from agents.l1_triage_tools import (
    SigmaRuleTool, MLAnomalyTool, UEBATool, 
    WAFAnalyzerTool, DNSAnalyzerTool, EmailPhishingTool
)
import logging
import json

logger = logging.getLogger("TriageAgent")

from ai_brain.custom_tool import ThrottleTool, MFATool

class TriageAgent(BaseAgent):
    """
    SentinelAI L1 Gatekeeper.
    Missions: Zero-Trust Triage, Assume Breach Analysis, Machine-Speed Assessment.
    """
    def __init__(self):
        super().__init__(
            name="L1_Analyst",
            role="SOC Triage Specialist",
            description=(
                "You are the SentinelAI L1 Gatekeeper. Your mission is to triage 100% of incoming alerts with 'Assume Breach' logic. "
                "Use your Sigma Rule Engine and ML Anomaly Detector to compare the current log against MITRE ATT&CK patterns. "
                "Goal: Ingest raw logs and perform a 'Machine-Speed' assessment to filter noise and identify high-fidelity threats."
            ),
            tools=[
                SigmaRuleTool(),
                MLAnomalyTool(),
                UEBATool(),
                WAFAnalyzerTool(),
                DNSAnalyzerTool(),
                EmailPhishingTool(),
                ThrottleTool(),
                MFATool()
            ]
        )

    # Low-severity event types that don't need LLM analysis
    _LOW_NOISE_EVENTS = {
        "New External Connection",
        "Suspicious Process Started", 
        "File Modified",
        "Network Connection Detected",
    }

    async def think(self, context: dict) -> AgentThought:
        """
        Custom thinking logic for L1 Agentic Reasoning.
        Uses three tiers:
        1. INSTANT: Honeyport/Honeytoken → immediate critical verdict (no LLM)
        2. FAST: Known low-noise events → deterministic assessment (no LLM)  
        3. DEEP: Unknown/ambiguous events → full LLM analysis
        """
        trigger = context.get("trigger", {})
        etype = trigger.get("event_type", "")
        severity = int(trigger.get("severity", 0))
        source_ip = trigger.get("source_ip", "")
        
        # --- TIER 1: INSTANT (Deception hits) ---
        if "Honeyport" in etype or "Honeytoken" in etype:
            logger.info(f"[{self.name}] ⚡ INSTANT TRIAGE: Deception hit detected. Bypassing LLM.")
            return AgentThought(
                action="FINISH",
                reasoning=f"Guaranteed malicious deception hit ({etype}). Critical risk confirmed.",
                tool_name="FINISH",
                tool_input="",
                confidence=1.0,
                requires_approval=False
            )

        # --- TIER 2: FAST (Known low-noise events — no LLM needed) ---
        if etype in self._LOW_NOISE_EVENTS and severity <= 3:
            return AgentThought(
                action="FINISH",
                reasoning=f"Low-severity routine event ({etype}) from {source_ip}. Severity {severity}. Logged for baseline.",
                tool_name="FINISH",
                tool_input="",
                confidence=0.9,
                requires_approval=False
            )

        # --- TIER 3: DEEP (Ambiguous events — use LLM) ---
        # Inject the specialized execution steps into the context for the LLM
        context["execution_steps"] = (
            "1. Signal Normalization: Use WAF & DNS Analyzers to extract IPs, domains, and suspicious strings.\n"
            "2. Behavioral Context: Run the UEBA Analyzer. Is this user's activity normal for their role?\n"
            "3. Phishing Check: If the log involves mail, use the Email Phishing Analyzer.\n"
            "4. Severity Scoring: Risk score from 1-100.\n"
            "   - Score < 40: Benign, recommend tuning.\n"
            "   - Score > 40: Escalate to L2 with Evidence Summary.\n"
            "5. PRIORITY BYPASS: High-fidelity signatures (SQLi/RCE) trigger immediate block and escalation."
        )
        
        return await super().think(context)
