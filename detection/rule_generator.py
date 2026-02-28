import yaml
import os
import asyncio
from datetime import datetime
from typing import List, Dict, Any
from textwrap import dedent
import sys

# Path hack for local imports if run as script
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ai_brain.llm_engine import LLMEngine

class RuleGenerator:
    """
    Auto-generates Sigma rules using LLM analysis of alert patterns.
    """
    def __init__(self, output_dir="detection/rules/generated"):
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)
        self.llm = LLMEngine() # Shared instance

    async def generate_rule_from_alerts(self, alerts: List[Dict[str, Any]]) -> str:
        """
        Analyzes a cluster of alerts and generates a Sigma rule.
        """
        # Simplify alerts for prompt
        alert_summaries = [
            f"{a.get('event_type')} | {a.get('raw_log', '')[:200]}" 
            for a in alerts[:5] # Limit context
        ]
        
        prompt = dedent(f"""
        You are a Sigma Rule Engineer.
        Generate a valid Sigma YAML rule to detect the following attack pattern observed in logs:
        
        LOG SAMPLES:
        {chr(10).join(alert_summaries)}
        
        REQUIREMENTS:
        1. Title: Descriptive and concise.
        2. Detection: Use 'selection' map with field matching. support 'contains', 'endswith'.
        3. Level: critical/high/medium/low.
        4. Status: experimental.
        5. Output ONLY the valid YAML block. No markdown, no conversation.
        6. Use standard fields: CommandLine, Image, ParentImage, etc.
        
        Example Format:
        title: [Title]
        id: [UUID]
        status: experimental
        description: [Desc]
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                CommandLine|contains: 'evil.exe'
            condition: selection
        level: high
        """)
        
        try:
            # Call LLM
            yaml_content = await self.llm._query_ollama(prompt, json_mode=False)
            
            # Cleanup Markdown
            if "```yaml" in yaml_content:
                yaml_content = yaml_content.split("```yaml")[1].split("```")[0].strip()
            elif "```" in yaml_content:
                yaml_content = yaml_content.split("```")[1].split("```")[0].strip()
            
            # Validate
            check = yaml.safe_load(yaml_content)
            if 'detection' not in check or 'title' not in check:
                raise ValueError("Invalid Sigma Generated")
            
            # Save
            filename = f"gen_{datetime.now().strftime('%Y%m%d%H%M%S')}.yml"
            path = os.path.join(self.output_dir, filename)
            with open(path, 'w') as f:
                f.write(yaml_content)
                
            return f"Generated Rule saved to {path}"
            
        except Exception as e:
            return f"Rule Generation Failed: {e}"

# Test Stub
if __name__ == "__main__":
    async def main():
        gen = RuleGenerator()
        alerts = [
            {"event_type": "Suspicious Cmd", "raw_log": "Process Create: cmd.exe /c powershell -enc JAB..."},
            {"event_type": "Suspicious Cmd", "raw_log": "Process Create: powershell.exe -w hidden -ec JAB..."}
        ]
        res = await gen.generate_rule_from_alerts(alerts)
        print(res)

    asyncio.run(main())
