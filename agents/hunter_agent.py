from agents.base_agent import BaseAgent, AgentThought, ActionResult

class LogSearchTool:
    def __init__(self): 
        self.name = "Splunk_Search"
        self.description = "Searches Splunk logs for specific patterns or IOCs."
    def _run(self, q): return "Hits: 153 for 'mimikatz.exe'"

class HuntingQueryTool:
    def __init__(self): 
        self.name = "Build_Hunt_Query"
        self.description = "Generates a syntax-correct threat hunting query (SPL/KQL)."
    def _run(self, ioc): return f"Successfully built Query for {ioc}"

class SigmaRuleGeneratorTool:
    def __init__(self): 
        self.name = "Gen_Sigma"
        self.description = "Generates a Sigma rule for a given detection logic."
    def _run(self, logic): return """
    title: Suspicious Process
    status: experimental
    logsource: windows
    detection:
      selection:
         CommandLine|contains: 'mimikatz'
      condition: selection
    """

class HunterAgent(BaseAgent):
    """
    Threat Hunter.
    Goal: Proactive analysis. Finds what rules missed.
    SCHEDULE: Every 30 mins.
    """
    def __init__(self):
        super().__init__(
            name="Threat_Hunter_Zero",
            role="Proactive Threat Hunter",
            description="Use hunting queries to find subtle adversarial behavior (LOLBins, lateral movement).",
            tools=[LogSearchTool(), HuntingQueryTool(), SigmaRuleGeneratorTool()]
        )
