import asyncio
import logging
import json
import uuid
import re
from typing import List, Dict, Any, Callable, Awaitable, Optional
from dataclasses import dataclass, field
from datetime import datetime
from collections import defaultdict, deque

# Sentinel Core
from ai_brain.llm_engine import LLMEngine

# Configure Logging
logger = logging.getLogger("AgentFramework")
logging.basicConfig(level=logging.INFO)

# --- MODELS ---
@dataclass
class AgentThought:
    action: str
    reasoning: str
    tool_name: str
    tool_input: str
    confidence: float
    requires_approval: bool

@dataclass
class ActionResult:
    success: bool
    output: str
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())

@dataclass
class AgentReport:
    agent_id: str
    trigger_event: Dict[str, Any]
    thoughts: List[AgentThought]
    actions: List[ActionResult]
    final_verdict: str
    status: str # "COMPLETED", "FAILED", "AWAITING_APPROVAL"

# --- BASE AGENT ---
class BaseAgent:
    """
    Abstract Base Class for all SentinelAI Agents.
    Implements the Think-Act-Loop.
    """
    def __init__(self, name: str, role: str, description: str, tools: List[Any]):
        self.id = str(uuid.uuid4())[:8]
        self.name = name
        self.role = role
        self.description = description
        self.tools = {t.name: t for t in tools} # Map name -> tool instance
        
        # Memory
        self.short_term_memory = deque(maxlen=50) 
        self.llm = LLMEngine() # Shared Engine
        
        logger.info(f"Agent '{self.name}' Initialized ({self.role})")

    async def run(self, trigger: Dict[str, Any]) -> AgentReport:
        """
        Main execution loop with Governance & Compliance (Task 1, 2, 3).
        """
        trace_id = trigger.get("trace_id", str(uuid.uuid4()))
        logger.info(f"[{self.name}] Tracking Trace: {trace_id} | Event: {trigger.get('event_type')}")
        
        report = AgentReport(
            agent_id=self.id,
            trigger_event=trigger,
            thoughts=[],
            actions=[],
            final_verdict="Pending",
            status="RUNNING"
        )
        
        context = {
            "trace_id": trace_id,
            "trigger": trigger,
            "memory": list(self.short_term_memory),
            "tools_available": [f"{n}: {t.description}" for n, t in self.tools.items()],
            "governance_mode": "STRICT_COMPLIANCE"
        }

        from core.governance_logger import gov_logger

        for step in range(5):
            thought = await self.think(context)
            
            # --- TASK 1: THE CONFIDENCE-BASED GUARDRAIL ---
            # If certainty < 85% and it's a destructive action (BLOCK/ISOLATE), force human approval
            is_high_impact = any(x in thought.tool_name.upper() for x in ["BLOCK", "ISOLATE", "REVOKE", "DELETE"])
            if is_high_impact and thought.confidence < 0.85:
                logger.warning(f"[{self.name}] LOW CONFIDENCE ({thought.confidence:.2f}) - Downgrading to Soft-Containment/Approval.")
                thought.requires_approval = True
                # Hint to the agent to change tool if possible, or just force approval
                if "BLOCK" in thought.tool_name.upper():
                    thought.reasoning += " [GOVERNANCE: Confidence < 85%. Forcing human approval for IP block.]"

            report.thoughts.append(thought)
            
            # --- TASK 2: IMMUTABLE AUDIT LOGGING ---
            gov_logger.log_decision(
                trace_id=trace_id,
                agent_id=self.name,
                action=thought.tool_name,
                confidence=thought.confidence,
                justification={
                    "reasoning": thought.reasoning,
                    "trigger_type": trigger.get("event_type"),
                    "sigma_id": trigger.get("snort_id") or "UEBA_ANOMALY",
                    "ueba_score": trigger.get("ueba_score", 0),
                    "requires_approval": thought.requires_approval
                }
            )
            
            if thought.action == "FINISH":
                report.final_verdict = thought.reasoning
                report.status = "COMPLETED"
                break
                
            if thought.requires_approval:
                logger.warning(f"[{self.name}] PAUSED for Human Oversight: {thought.tool_name}")
                report.status = "AWAITING_APPROVAL"
                return report 

            if thought.tool_name in self.tools:
                result = await self.act(thought)
                report.actions.append(result)
                context["last_action_result"] = result.output
                self.short_term_memory.append({
                    "step": step,
                    "thought": thought.reasoning,
                    "action": thought.tool_name,
                    "result": result.output
                })
            else:
                context["last_action_error"] = f"Tool {thought.tool_name} not available."

        return report

    async def think(self, context: Dict[str, Any]) -> AgentThought:
        """
        Calls LLM with Task 3: Explainable AI (XAI) Summarizer and MITRE mapping.
        Falls back to deterministic verdict if LLM is overloaded or times out.
        """
        prompt = (
            f"You are {self.name}, a {self.role}.\n"
            f"Description: {self.description}\n\n"
            f"GOAL: Analyze the security event and decide the next logical step.\n"
            f"COMPLIANCE REQUIREMENTS:\n"
            f"1. EXPLAINABLE AI (XAI): Your reasoning MUST be natural language that a human can understand.\n"
            f"   Example: 'I blocked IP X because of bypass attempt Y (MITRE T1550.004) instead of just 'IP Blocked'.'\n"
            f"2. MITRE ATT&CK: Map every conclusion to a specific MITRE Technique ID.\n"
            f"3. CONFIDENCE: Set confidence < 0.85 if you are unsure or lack direct evidence.\n"
            f"4. SOFT-CONTAINMENT: If confidence is low, prefer 'Throttle' or 'MFA' tools over 'Block'.\n"
            f"\nTools Available:\n{json.dumps(context.get('tools_available', []), indent=2)}\n\n"
            f"Current Context (Trace: {context.get('trace_id')}):\n{json.dumps(context, default=str)}\n\n"
            "Return ONLY a valid JSON object:\n"
            "{\n"
            "  \"action\": \"THINK\" or \"ACT\" or \"FINISH\",\n"
            "  \"reasoning\": \"Explainable natural language reasoning + MITRE Technique\",\n"
            "  \"tool_name\": \"Name of tool to run\",\n"
            "  \"tool_input\": \"Exact input for the tool\",\n"
            "  \"confidence\": 0.0-1.0,\n"
            "  \"requires_approval\": true/false\n"
            "}"
        )
        
        try:
            response = await self.llm._query_ollama(prompt, json_mode=True)
            if not isinstance(response, dict):
                raise ValueError("LLM returned non-dict response")
            
            tool_name = str(response.get("tool_name", "")).strip("[]'\" ").split(",")[0].split(" ")[0]
            
            # Safe float conversion for confidence
            raw_conf = response.get("confidence", 0.5)
            try:
                conf = float(raw_conf)
            except (ValueError, TypeError):
                conf = 0.5

            return AgentThought(
                action=response.get("action", "FINISH"), 
                reasoning=response.get("reasoning", "Thinking..."), 
                tool_name=tool_name, 
                tool_input=str(response.get("tool_input", "")), 
                confidence=conf, 
                requires_approval=bool(response.get("requires_approval", False))
            )
        except Exception as e:
            # ── Graceful deterministic fallback (never show raw 'AI Error' on dashboard) ──
            trigger = context.get("trigger", {})
            etype   = trigger.get("event_type", "Unknown")
            severity = int(trigger.get("severity", 3))
            source_ip = trigger.get("source_ip", "?")
            system_id = trigger.get("system_id", "My_PC")

            # Build a useful verdict without the LLM
            if severity >= 9:
                reasoning = (
                    f"[AUTO-TRIAGE] CRITICAL event '{etype}' from {source_ip} on {system_id}. "
                    f"Severity {severity}/10. MITRE T1110 (Brute Force) / T1059 (Execution) likely. "
                    f"Immediate containment recommended."
                )
                conf = 0.88
            elif severity >= 7:
                reasoning = (
                    f"[AUTO-TRIAGE] HIGH event '{etype}' from {source_ip} on {system_id}. "
                    f"Severity {severity}/10. Escalating for L2 forensic review."
                )
                conf = 0.78
            else:
                reasoning = (
                    f"[AUTO-TRIAGE] '{etype}' from {source_ip} on {system_id}. "
                    f"Severity {severity}/10. Monitoring — no immediate action required."
                )
                conf = 0.70

            logger.debug(f"[{self.name}] LLM unavailable ({type(e).__name__}), using deterministic fallback.")
            return AgentThought(
                action="FINISH",
                reasoning=reasoning,
                tool_name="FINISH",
                tool_input="",
                confidence=conf,
                requires_approval=(severity >= 9)
            )

    async def act(self, thought: AgentThought) -> ActionResult:
        """
        Executes a tool.
        """
        tool = self.tools.get(thought.tool_name)
        if not tool:
            return ActionResult(False, "Tool Not Found")
        
        try:
            logger.info(f"[{self.name}] Executing Tool: {thought.tool_name}")
            # Support both async and sync tools
            if asyncio.iscoroutinefunction(tool._run):
                output = await tool._run(thought.tool_input)
            else:
                output = tool._run(thought.tool_input)
                
            return ActionResult(True, str(output))
        except Exception as e:
            return ActionResult(False, f"Execution Error: {e}")

# --- ORCHESTRATOR ---
class AgentOrchestrator:
    """
    Manages agent lifecycle and routing.
    """
    def __init__(self):
        self.agents: Dict[str, BaseAgent] = {}
        self.routes: Dict[str, List[str]] = defaultdict(list) # EventType -> [AgentNames]
        self._ip_cooldown: Dict[str, float] = {} # IP:AgentName -> last_processed_at
        self._cooldown_seconds = 10.0

    def register_agent(self, agent: BaseAgent, event_types: List[str]):
        self.agents[agent.name] = agent
        for et in event_types:
            self.routes[et].append(agent.name)
        logger.info(f"Registered Agent: {agent.name} for {event_types}")

    def get_agent_by_id(self, agent_id: str) -> Optional[BaseAgent]:
        for a in self.agents.values():
            if a.id == agent_id: return a
        return None
        
    def get_agent_by_name(self, name: str) -> Optional[BaseAgent]:
        return self.agents.get(name)

    async def process_event(self, event: Dict[str, Any]):
        """
        Routes event to relevant agents and runs them in parallel.
        """
        etype = event.get("event_type", "DEFAULT")
        logger.info(f"DEBUG: Routing Event '{etype}' against {list(self.routes.keys())}")
        targets = self.routes.get(etype, []) + self.routes.get("*", [])
        targets = list(set(targets)) # Unique
        
        if not targets:
            logger.warning(f"No agents registered for event: {etype}")
            return
        
        logger.info(f"Routing Event '{etype}' to: {targets}")
        
        tasks = []
        import time
        now = time.time()
        source_ip = event.get("source_ip", "0.0.0.0")

        for name in targets:
            agent = self.agents.get(name)
            if agent:
                # Deduplication logic: Don't trigger same agent for same IP too fast 
                # (Prevents Nmap hammering)
                lock_key = f"{source_ip}:{name}"
                if source_ip != "0.0.0.0" and source_ip != "127.0.0.1": 
                    last_time = self._ip_cooldown.get(lock_key, 0)
                    if now - last_time < self._cooldown_seconds:
                        continue # Skip duplicate hammer
                
                self._ip_cooldown[lock_key] = now
                tasks.append(agent.run(event))
        
        if not tasks:
            return []

        # Run Parallel
        results = await asyncio.gather(*tasks, return_exceptions=True)
        # Filter out exceptions to avoid breaking downstream
        reports = [r for d_result in results if isinstance(d_result, AgentReport) for r in [d_result]]
        return reports
