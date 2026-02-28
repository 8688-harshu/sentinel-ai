from agents.base_agent import BaseAgent, AgentThought, ActionResult
from agents.custom_tools import (
    ForensicImagingTool, SandboxDetonationTool, 
    VulnerabilityScannerTool, IAMCorrelationTool,
    ResponsePlaybookTool, TSharkCaptureTool
)
import logging
import json

from ai_brain.custom_tool import ThrottleTool, MFATool

logger = logging.getLogger("InvestigatorAgent")

class InvestigatorAgent(BaseAgent):
    """
    SentinelAI L2 Investigator (Forensic Hunter).
    Handed escalated cases from L1 to perform deep-dive investigation.
    """
    def __init__(self):
        super().__init__(
            name="L2_Investigator",
            role="Lead Incident Responder",
            description=(
                "You are the SentinelAI L2 Investigator. You have been handed an escalated case from L1. "
                "Your mission is to determine the 'Root Cause' and 'Kill Chain' of the threat. "
                "You use specialized tools to confirm the attack and neutralize it autonomously."
            ),
            tools=[
                ForensicImagingTool(),
                SandboxDetonationTool(),
                VulnerabilityScannerTool(),
                IAMCorrelationTool(),
                ResponsePlaybookTool(),
                TSharkCaptureTool(),
                ThrottleTool(),
                MFATool()
            ]
        )

    async def think(self, context: dict) -> AgentThought:
        """
        Custom thinking logic for L2 'Forensic Hunter' Agentic Reasoning.
        """
        # Inject the specialized investigative workflow into the context
        context["investigative_workflow"] = (
            "1. Identity Correlation: Use IAM_Correlation to map IP to user and verify MFA status.\n"
            "2. Vulnerability Mapping: Run Vulnerability_Lookup on target host for CVE context.\n"
            "3. Dynamic Analysis: Use Sandbox_Detonation for suspicious files (C2 IP, registry changes).\n"
            "4. Traffic Analysis: Trigger Traffic_Analysis (TShark) for forensic flow recording.\n"
            "\nAutonomous Response:\n"
            "- Malicious Intent Confirmed: Execute 'zero_trust_containment' via Trigger_Response_Playbook.\n"
            "- Honeytoken Touched: Flag as 100/100 Critical, skip verification, perform full lockdown.\n"
            "\nFinal Output: Generate a 'Timeline Reconstructor' report (Entry Point -> Lateral Movement -> Neutralization)."
        )
        
        return await super().think(context)

    async def run(self, trigger: dict) -> any:
        # Before deep reasoning, we automatically assess core context
        host_ip = trigger.get("source_ip", "0.0.0.0")
        trace_id = trigger.get("trace_id", "unknown")
        logger.info(f"[{self.name}] Initiating Forensic Hunter investigation for {host_ip}")
        
        # Execute the base agent Think-Act-Loop
        report = await super().run(trigger)
        
        # --- Task 3 & 4: Autonomous Remediation Loop (Friend Node - Fire and Forget) ---
        if host_ip != "0.0.0.0" and host_ip != "127.0.0.1" and trigger.get("severity", 0) >= 4 and trigger.get("system_id") in ("Friend_PC", "Friend_PC"):
            try:
                from real_sources.pipeline import pipeline
                if hasattr(pipeline, 'ssh_puller'):
                    logger.info(f"[{self.name}] Attempting automated remediation on Friend_PC for {host_ip}")
                    if not pipeline.ssh_puller.client or not pipeline.ssh_puller.client.get_transport() or not pipeline.ssh_puller.client.get_transport().is_active():
                        logger.warning(f"[{self.name}] 'No existing session' detected. Re-establishing session...")
                        pipeline.ssh_puller.connect()
                    
                    if pipeline.ssh_puller.client and pipeline.ssh_puller.client.get_transport().is_active():
                        logger.info(f"[{self.name}] Session active. Executing fire-and-forget block...")
                        # Fire-and-forget remote execution
                        pipeline.ssh_puller.client.exec_command(f'netsh advfirewall firewall add rule name="SENTINEL_BLOCK" dir=in action=block remoteip={host_ip}')
                        
                        # Tell Dashboard it was completed
                        from core.event_bus import bus
                        import asyncio
                        asyncio.run_coroutine_threadsafe(
                            bus.publish("system.log", {"level": "WARNING", "source": "TACTICAL_DECISIONS", "message": f"Remote IP Blocked: {host_ip} on Friend_PC"}),
                            asyncio.get_event_loop()
                        )
            except Exception as e:
                logger.error(f"[{self.name}] Friend_PC remediation loop error: {e}")
        
        # --- Task 3 & 5: L2 Forensic Data Persistence + Resilience ---
        from api.database import BufferedSession, SessionLocal, SecurityLog, Forensics, create_neon_snapshot
        
        try:
            session = BufferedSession()
            # We use a standard read to find parent, but safe_commit for the new forensic data
            with SessionLocal() as db:
                parent = db.query(SecurityLog).filter(SecurityLog.trace_id == trace_id).first()
                if not parent:
                    parent = SecurityLog(source_ip=host_ip, trace_id=trace_id, status='Escalated')
                    db.add(parent)
                    db.commit()
                    db.refresh(parent)

            # Search through action results for forensic data
            for action in report.actions:
                f_data = None
                if "Capture saved to" in action.output:
                    # TShark Result
                    f_data = Forensics(
                        log_id=parent.id,
                        evidence_path=action.output.split("Path: ")[-1] if "Path: " in action.output else action.output,
                        metadata_json={"tool": "TShark", "output": action.output}
                    )
                elif "Detonating item" in action.output or "threat_score" in action.output:
                     # Sandbox Result
                     try:
                         res_json = json.loads(action.output)
                         f_data = Forensics(
                             log_id=parent.id,
                             file_hash=res_json.get("hash", "n/a"),
                             evidence_path=res_json.get("report_url", "n/a"),
                             metadata_json=res_json
                         )
                     except: pass
                
                if f_data:
                    # Use the buffered session for each forensic entry
                    session.safe_commit("forensics", f_data)
            
            # Neon Branch Snapshot on Critical Score (90+)
            final_score = trigger.get("risk_score", 0)
            if final_score >= 90:
                logger.info("🔥 CRITICAL THREAT Detected (90+). Triggering Neon Branch Snapshot.")
                asyncio.create_task(create_neon_snapshot(
                    os.getenv("NEON_PROJECT_ID", "p-sentinel"),
                    os.getenv("NEON_BRANCH_ID", "br-investigation")
                ))
        except Exception as e:
            logger.error(f"L2 Persistence Error: {e}")
        
        return report


