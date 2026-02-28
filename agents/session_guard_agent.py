from agents.base_agent import BaseAgent, AgentThought, ActionResult
from ai_brain.custom_tool import RemediationTool, MFATool
import logging

class TokenRevocationTool:
    def __init__(self):
        self.name = "Revoke_Token"
        self.description = "Immediately invalidates a user session token. Input: session_id."
    def _run(self, session_id):
        return f"SUCCESS: Session token {session_id} has been revoked across all services."

class SessionGuardAgent(BaseAgent):
    """
    Task 4: Zero-Trust Session Monitoring.
    Detects Session Hijacking, Token Reuse, and Anomalous Cookie activity.
    """
    def __init__(self):
        super().__init__(
            name="Session_Guard",
            role="Zero-Trust Identity Protection",
            description=(
                "You monitor for Session Hijacking and Cookie Theft. "
                "If a user's location, User-Agent, or ASN changes unexpectedly mid-session, you must act. "
                "High-confidence hijackings should lead to 'Revoke_Token'. "
                "Low-confidence anomalies should lead to 'Request_MFA'."
            ),
            tools=[TokenRevocationTool(), MFATool()]
        )

    # Note: BaseAgent.run will handle the confidence < 85% requirement.
