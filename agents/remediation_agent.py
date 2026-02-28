from agents.base_agent import BaseAgent, AgentThought, ActionResult, AgentReport
import logging
import asyncio

logger = logging.getLogger("Responder")

# --- TOOLS ---
from ai_brain.custom_tool import RemediationTool, AlertManagementTool

class IsolationTool:
    def __init__(self): 
        self.name = "Isolate_Endpoint"
        self.description = "Isolates an endpoint from the network to prevent lateral movement (Virtual Airgap)."
    def _run(self, host): return f"Virtual Airgap initiated for {host}"

class NotificationTool:
    def __init__(self): 
        self.name = "Slack_Notify"
        self.description = "Sends an urgent alert to the SOC team via Slack."
    def _run(self, msg): return "Posted to #soc-incidents"

class AccountDisableTool:
    def __init__(self): 
        self.name = "Disable_User"
        self.description = "Disables an Active Directory account."
    def _run(self, user): return f"AD Account {user} Disabled."

class RemediationAgent(BaseAgent):
    """
    Tier 2/3 Incident Responder.
    Goal: Rapid Containment and Eradication. 
    Policy: For Critical threats (Severity > 8) or Honeyport triggers, AUTO-BLOCK is enabled.
    Uses a FULL LLM BYPASS for high-fidelity events — instant firewall block.
    """
    def __init__(self):
        super().__init__(
            name="Responder_IX",
            role="Zero-Touch Autonomous Responder",
            description=(
                "You are the SentinelAI Zero-Touch Responder. MISSION: Neutralize threats without human intervention. "
                "STRATEGY: Block IPs, disable users, isolate hosts IMMEDIATELY for any critical detection. "
                "SAFETY POLICY: "
                "1. If severity is 9 or 10, or if the event is 'Honeyport', act IMMEDIATELY. "
                "2. For ambiguous low-severity noise, you may set requires_approval=True."
            ),
            tools=[RemediationTool(), AlertManagementTool(), IsolationTool(), AccountDisableTool(), NotificationTool()]
        )
        self._blocked_ips = set()  # In-memory cache to avoid duplicate blocks

    async def run(self, trigger: dict) -> AgentReport:
        """
        Override the full run loop for high-fidelity events.
        For Honeyport/critical hits, we skip the entire Think-Act loop
        and go straight to firewall blocking.
        """
        etype = trigger.get("event_type", "")
        severity = int(trigger.get("severity", 0))
        source_ip = trigger.get("source_ip", "Unknown")

        is_deception = "Honeyport" in etype or "Honeytoken" in etype

        if is_deception or severity >= 9:
            # --- INSTANT AUTONOMOUS RESPONSE (No LLM needed) ---
            if source_ip in self._blocked_ips:
                logger.info(f"[{self.name}] IP {source_ip} already blocked. Skipping duplicate.")
                return AgentReport(
                    agent_id=self.id,
                    trigger_event=trigger,
                    thoughts=[],
                    actions=[],
                    final_verdict=f"IP {source_ip} already blocked.",
                    status="COMPLETED"
                )

            logger.info(f"[{self.name}] ⚡ INSTANT RESPONSE: Blocking {source_ip} (Event: {etype}, Severity: {severity})")
            
            # Execute the firewall block directly
            tool = self.tools.get("RemediateThreat")
            try:
                system_id = trigger.get("system_id", "My_PC")
                if asyncio.iscoroutinefunction(tool._run):
                    result_output = await tool._run(source_ip, system_id=system_id)
                else:
                    result_output = tool._run(source_ip, system_id=system_id)
                
                if "SUCCESS" in str(result_output).upper():
                    self._blocked_ips.add(source_ip)
                    logger.info(f"[{self.name}] 🛡️ BLOCK SUCCESS: {source_ip}")
                    status = "COMPLETED"
                else:
                    logger.warning(f"[{self.name}] ⚠️ BLOCK FAILED via Firewall: {result_output}")
                    status = "DEGRADED"

                return AgentReport(
                    agent_id=self.id,
                    trigger_event=trigger,
                    thoughts=[AgentThought(
                        action="ACT",
                        reasoning=f"High-fidelity deception trigger from {source_ip}. Attempted zero-touch containment.",
                        tool_name="RemediateThreat",
                        tool_input=source_ip,
                        confidence=1.0,
                        requires_approval=False
                    )],
                    actions=[ActionResult(success="SUCCESS" in str(result_output).upper(), output=result_output)],
                    final_verdict=f"VERDICT: {result_output}",
                    status=status
                )
            except Exception as e:
                logger.error(f"[{self.name}] Block failed for {source_ip}: {e}")
                return AgentReport(
                    agent_id=self.id,
                    trigger_event=trigger,
                    thoughts=[],
                    actions=[ActionResult(success=False, output=str(e))],
                    final_verdict=f"BLOCK FAILED for {source_ip}: {e}",
                    status="FAILED"
                )
        
        # For non-critical events, use the standard Think-Act loop with LLM
        return await super().run(trigger)
