from agents.base_agent import BaseAgent, AgentThought, ActionResult

# --- TOOLS ---
from ai_brain.custom_tool import ForensicCaptureTool
# Mocking
class PCAPAnalyzerTool:
    def __init__(self): 
        self.name = "Analyze_PCAP"
        self.description = "Analyzes a PCAP file for suspicious network traffic and payloads."
    def _run(self, file): return "Analyzed PCAP: Cleartext Payload Detected. Source: 10.10.10.5"

class TimelineTool:
    def __init__(self): 
        self.name = "Build_Timeline"
        self.description = "Reconstructs a forensic timeline of events from multiple log sources."
    def _run(self, q): return "Start: 18:00:00, Exploit: 18:00:05, Exfil: 18:01:00"

class ForensicAgent(BaseAgent):
    """
    L2 Digital Forensics Analyst.
    Goal: Capture evidence, build timelines, deeper investigation.
    """
    def __init__(self):
        super().__init__(
            name="L2_Forensic_Analyst",
            role="Incident Responder (DFIR)",
            description="Deep dive investigation. Capture network traffic, reconstruct timelines, identify attack kill chain stages.",
            tools=[ForensicCaptureTool(), PCAPAnalyzerTool(), TimelineTool()]
        )
