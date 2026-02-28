import asyncio
import json
import httpx
import logging
import hashlib
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta
from pydantic import BaseModel, ValidationError

# Import Knowledge Base
from ai_brain.knowledge_base import SecurityKnowledgeBase

# --- CONFIGURATION ---
import os
OLLAMA_URL = os.getenv("OLLAMA_HOST", "http://localhost:11434")
DEFAULT_MODEL = os.getenv("OLLAMA_MODEL", "sentinel-analyst-v1")  # Fine-tuned SOC model
CACHE_SIZE = 100

# Setup Logging
logger = logging.getLogger("LLMEngine")
logging.basicConfig(level=logging.INFO)

# --- MODELS ---
class AnalysisResult(BaseModel):
    severity_score: int
    mitre_tactic: str
    mitre_technique: str
    attack_stage: str
    recommended_actions: List[str]
    executive_summary: str
    confidence: float

class HuntingQuery(BaseModel):
    hypothesis: str
    log_query: str
    indicators: List[str]
    time_window: str

# --- PROMPT TEMPLATE ---
ANALYSIS_PROMPT_TEMPLATE = """
As SentinelAI's Cyber Defense Brain, analyze the following security alert. Use the provided Threat Context to inform your decision.

### ALERT DETAILS
Source IP: {source_ip}
Event: {event_type}
Timestamp: {timestamp}
Raw Data: {raw_log}

### THREAT INTELLIGENCE (RAG)
{threat_context}

### TASK
1. Determine the Kill Chain Stage (Reconnaissance, Exploitation, etc.).
2. Use MITRE ATT&CK framework (ID & Name) for classification.
3. Assess Severity (0-10) based on context (e.g., repeating patterns, critical asset).
4. Recommend immediate Containment and Remediation actions.
5. Provide a brief Executive Summary for non-technical stakeholders.

### FORMAT
Return ONLY valid JSON matching this schema:
{{
    "severity_score": <int 0-10>,
    "mitre_tactic": "<string>",
    "mitre_technique": "<string>",
    "attack_stage": "<string>",
    "recommended_actions": ["<string>", ...],
    "executive_summary": "<string>",
    "confidence": <float 0.0-1.0>
}}
"""

class LLMEngine:
    """
    Core AI Logic Engine powered by local Ollama + RAG.
    Handles Analysis, Hunting, and Q&A.
    """

    def __init__(self, persistence_path="chroma_db"):
        # Pydantic V1 Compatibility Shim
        import pydantic
        from sentence_transformers import SentenceTransformer

        # Try Import Chroma
        try:
            import chromadb
        except Exception:
            chromadb = None
        
        try:
            if chromadb:
                self.client = chromadb.PersistentClient(path=persistence_path)
            else:
                raise ImportError("ChromaDB not available.")
        except Exception:
            class MockCollection:
                def add(self, *args, **kwargs): pass
                def query(self, *args, **kwargs): return {'documents': [], 'metadatas': [], 'distances': []}
                def get_or_create_collection(self, *args, **kwargs): return self
            self.client = MockCollection()
            logger.debug("ChromaDB not available, using mock.")
        self.embedder = SentenceTransformer('all-MiniLM-L6-v2')
        self.kb = SecurityKnowledgeBase(chroma_client=self.client, embedder=self.embedder)
        self.cache = {}
        self.model = DEFAULT_MODEL

    async def _check_ollama(self):
        """Verifies Ollama is running, attempts to start if offline."""
        import subprocess
        try:
            async with httpx.AsyncClient(timeout=2.0) as client:
                resp = await client.get(f"{OLLAMA_URL}/api/tags")
                if resp.status_code == 200:
                    models = [m['name'] for m in resp.json().get('models', [])]
                    if self.model not in models:
                        if models: self.model = models[0]
                    logger.info(f"LLM Engine: Ollama Online ({self.model})")
                    return
        except Exception:
            logger.info("Ollama offline. Attempting to start 'ollama serve'...")
            try:
                subprocess.Popen(["ollama", "serve"], 
                                 stdout=subprocess.DEVNULL, 
                                 stderr=subprocess.DEVNULL,
                                 creationflags=subprocess.CREATE_NEW_CONSOLE if os.name == 'nt' else 0)
                await asyncio.sleep(5) # Wait for boot
            except Exception as e:
                logger.error(f"Could not start Ollama: {e}")

    async def analyze_alert(self, alert: Dict[str, Any]) -> AnalysisResult:
        """
        E2E Analysis: RAG Lookup -> Prompt Construction -> LLM Inference -> JSON Parsing.
        """
        # 1. RAG Context Retrieval
        threat_context = await self.kb.get_threat_context(
            alert.get("source_ip", ""), 
            alert.get("event_type", "")
        )

        # 2. Build Prompt
        prompt = ANALYSIS_PROMPT_TEMPLATE.format(
            source_ip=alert.get("source_ip", "Unknown"),
            event_type=alert.get("event_type", "Unknown"),
            timestamp=alert.get("timestamp", datetime.utcnow().isoformat()),
            raw_log=alert.get("raw_log", "N/A"),
            threat_context=threat_context
        )

        # 3. Check Cache
        prompt_hash = hashlib.md5(prompt.encode()).hexdigest()
        if prompt_hash in self.cache:
            logger.info("Cache Hit for Alert Analysis.")
            return self.cache[prompt_hash]

        # 4. Query LLM (with Retry)
        for attempt in range(3):
            try:
                response_json = await self._query_ollama(prompt, json_mode=True)
                # Validation
                result = AnalysisResult(**response_json)
                
                # Update Cache
                self.cache[prompt_hash] = result
                
                # Feedback Loop (Learn from this alert)
                if result.severity_score >= 7:
                    await self.kb.add_alert_to_history(alert)

                return result

            except ValidationError as ve:
                logger.error(f"JSON Validation Failed (Attempt {attempt+1}): {ve}")
            except Exception as e:
                logger.error(f"LLM Query Failed (Attempt {attempt+1}): {e}")
                await asyncio.sleep(2 ** attempt)  # Backoff

        # Fallback Result
        return AnalysisResult(
            severity_score=5,
            mitre_tactic="Unknown",
            mitre_technique="Unknown",
            attack_stage="Investigation",
            recommended_actions=["Manual Review Required - LLM Failure"],
            executive_summary="Automated analysis failed. Please review raw logs.",
            confidence=0.0
        )

    async def _query_ollama(self, prompt: str, json_mode: bool = False) -> Any:
        """Raw HTTP Query to Ollama."""
        url = f"{OLLAMA_URL}/api/generate"
        payload = {
            "model": self.model,
            "prompt": prompt,
            "stream": False,
            "format": "json" if json_mode else ""
        }
        
        try:
            async with httpx.AsyncClient(timeout=45.0) as client:  # Reduced from 180s to prevent queue buildup
                resp = await client.post(url, json=payload)
                resp.raise_for_status()
                data = resp.json()
                content = data.get("response", "")
                
                if json_mode:
                    # Cleanup potential markdown around JSON (though Ollama 'format:json' should avoid this)
                    cleaned_content = content
                    if "```json" in content:
                        cleaned_content = content.split("```json")[1].split("```")[0].strip()
                    elif "```" in content:
                        cleaned_content = content.replace("```", "").strip()
                    
                    try:
                        return json.loads(cleaned_content)
                    except json.JSONDecodeError as je:
                        # Resilient fallback parsing to salvage imperfect LLM JSON output
                        import re
                        match = re.search(r'\{.*\}', cleaned_content, re.DOTALL)
                        if match:
                            salvaged = match.group(0)
                            # Strip out invalid control characters
                            salvaged = re.sub(r'[\x00-\x1F\x7F]', '', salvaged)
                            # Remove trailing commas
                            salvaged = re.sub(r',\s*([\]}])', r'\1', salvaged)
                            try:
                                return json.loads(salvaged)
                            except Exception:
                                pass
                                
                        logger.error(f"Failed to parse LLM JSON: {cleaned_content[:200]}...")
                        raise je
                
                return content
        except httpx.HTTPStatusError as hse:
            logger.error(f"Ollama API Error ({hse.response.status_code}): {hse.response.text}")
            raise hse
        except Exception as e:
            logger.error(f"Ollama Connection/Unexpected Error: {str(e)}")
            raise e

    async def generate_hunting_query(self, threat_intel: str) -> HuntingQuery:
        """Generates a Hypothesis and Splunk/KQL query from INTEL text."""
        prompt = (
            f"Based on this Threat Intel:\n{threat_intel}\n\n"
            "Generate a specific Threat Hunting Hypothesis and Log Query (pseudo-KQL) to find indicators of this threat.\n"
            "Return JSON: {hypothesis, log_query, indicators, time_window_desc}"
        )
        try:
            res = await self._query_ollama(prompt, json_mode=True)
            return HuntingQuery(**res)
        except:
             return HuntingQuery(
                 hypothesis="Failed to generate.", log_query="*", indicators=[], time_window="N/A"
             )

    async def answer_question(self, question: str) -> str:
        """Ad-hoc Q&A for the Analyst Interface."""
        # Simple RAG
        docs = await self.kb.search(question, "mitre", n_results=3)
        context = "\n".join([d['content'] for d in docs])
        
        prompt = (
            f"Context from Knowledge Base:\n{context}\n\n"
            f"Question: {question}\n"
            "Answer concisely as a Senior Security Engineer."
        )
        return await self._query_ollama(prompt)

# --- TEST (MAIN) ---
if __name__ == "__main__":
    async def main():
        engine = LLMEngine()
        
        # 1. Ingest Data (One-time setup usually)
        logger.info("[Test] Ingesting Knowledge...")
        await engine.kb.ingest_threat_actors() 
        # await engine.kb.ingest_mitre_attack() # Heavy operation

        # 2. Simulate Alert
        alert = {
            "source_ip": "45.33.32.156",
            "event_type": "SSH Brute Force",
            "raw_log": "Failed password for root from 45.33.32.156 port 22 ssh2",
            "timestamp": datetime.utcnow().isoformat()
        }

        logger.info(f"[Test] Analyzing Alert: {alert['event_type']}...")
        result = await engine.analyze_alert(alert)
        
        print("\n--- ANALYSIS RESULT ---")
        print(json.dumps(result.dict(), indent=2))
        
        # 3. Hunting Query
        print("\n--- HUNTING QUERY ---")
        hunt = await engine.generate_hunting_query(
            "New malware 'DarkSide' uses specific registry keys: HKLM\\Software\\DarkSide"
        )
        print(json.dumps(hunt.dict(), indent=2))

    asyncio.run(main())
