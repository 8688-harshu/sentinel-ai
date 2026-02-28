import logging
from typing import Dict, Any, List
from agents.base_agent import AgentOrchestrator
from agents.triage_agent import TriageAgent
from agents.forensic_agent import ForensicAgent
from agents.hunter_agent import HunterAgent
from agents.deception_agent import DeceptionAgent
from agents.remediation_agent import RemediationAgent
from agents.investigator_agent import InvestigatorAgent
from agents.session_guard_agent import SessionGuardAgent

logger = logging.getLogger("Orchestrator")

orchestrator = AgentOrchestrator()

def setup_default_agents():
    """Initialises all standard SOC agents and routes."""
    try:
        # 1. Triage Agent (L1)
        triage = TriageAgent()
        orchestrator.register_agent(triage, ["*"]) # Listens to everything
        
        # 2. Forensic Agent (Deep Dive)
        forensic = ForensicAgent()
        orchestrator.register_agent(forensic, ["alerts.critical", "SSH Brute Force", "Malware Detected"])
        
        # 3. Hunter Agent (Threat Hunting)
        hunter = HunterAgent()
        orchestrator.register_agent(hunter, ["alerts.standard", "alerts.critical"])
        
        # 4. Deception Agent (Traps)
        deception = DeceptionAgent()
        orchestrator.register_agent(deception, ["honeytokens.triggered"])
        
        # 5. Remediation Agent (Response)
        remediation = RemediationAgent()
        # Ensure it receives all critical patterns and specific high-threat alerts
        orchestrator.register_agent(remediation, [
            "alerts.critical", 
            "alerts.persisted",
            "Honeyport Data Probe",
            "Honeyport Probe Detected",
            "SSH Brute Force",
            "Malware Detected",
            "CRITICAL_PATTERN: BruteForce", 
            "CRITICAL_PATTERN: DataExfil",
            "CRITICAL_PATTERN: LateralMovement",
            "PortScan"
        ])

        # 6. Investigator Agent (L2)
        investigator = InvestigatorAgent()
        orchestrator.register_agent(investigator, [
            "alerts.critical",
            "SSH Brute Force",
            "IAM_PRIVILEGE_ESCALATION",
            "CLOUDS_MISCONFIG",
            "DLP_EXFILTRATION",
            "DLP alert",
            "Malware Detected"
        ])
        
        # 7. Session Guard (Zero Trust)
        session_guard = SessionGuardAgent()
        orchestrator.register_agent(session_guard, ["SESSION_HIJACK_ATTEMPT", "ANOMALOUS_TOKEN_REUSE"])
        
        logger.info(f"Agents initialized: {len(orchestrator.agents)} total.")
    except Exception as e:
        logger.error(f"Failed to setup default agents: {e}")

# Run setup
setup_default_agents()
