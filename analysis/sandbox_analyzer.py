import os
import hashlib
import logging
import httpx
import asyncio
from typing import Dict, Any, Optional

logger = logging.getLogger("SandboxAnalyzer")

class CloudSandboxAnalyzer:
    """
    Integrates with VirusTotal API for remote sandbox analysis and hash reputation.
    """
    def __init__(self):
        self.api_key = os.getenv("VIRUSTOTAL_API_KEY")
        self.base_url = "https://www.virustotal.com/api/v3"
        self.enabled = bool(self.api_key)
        
        if not self.api_key:
            logger.warning("⚠️ VIRUSTOTAL_API_KEY not found in .env. Sandbox analysis disabled.")

    def _calculate_sha256(self, file_path: str) -> str:
        sha256_hash = hashlib.sha256()
        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()

    async def analyze_file(self, file_path: str) -> Dict[str, Any]:
        """
        Performs reputation check and simulated sandbox results for a file.
        """
        if not self.enabled or not os.path.exists(file_path):
            return {"status": "disabled", "risk_score": 0}

        file_hash = self._calculate_sha256(file_path)
        logger.info(f"🚀 Performing Cloud Sandbox Scan for: {os.path.basename(file_path)} ({file_hash})")

        headers = {"x-apikey": self.api_key}
        
        async with httpx.AsyncClient(timeout=10.0) as client:
            try:
                # 1. Check Hash Reputation First
                resp = await client.get(f"{self.base_url}/files/{file_hash}", headers=headers)
                
                if resp.status_code == 200:
                    data = resp.json().get("data", {})
                    stats = data.get("attributes", {}).get("last_analysis_stats", {})
                    malicious_count = stats.get("malicious", 0)
                    
                    # Calculate Risk Score (0-100)
                    # If more than 3 engines flag it, we consider it high risk
                    risk_score = min(100, malicious_count * 20)
                    
                    return {
                        "status": "completed",
                        "hash": file_hash,
                        "malicious_engines": malicious_count,
                        "risk_score": risk_score,
                        "verdict": "MALICIOUS" if risk_score > 50 else "CLEAN",
                        "details": f"Found in VT database. Engines: {malicious_count}"
                    }
                elif resp.status_code == 404:
                    # File never seen before - In a real prod environment we would upload here.
                    # For this implementation, we flag it as 'Unknown/New' which is its own risk.
                    return {
                        "status": "unknown",
                        "hash": file_hash,
                        "risk_score": 10, # Slight risk for unknown files
                        "verdict": "UNKNOWN",
                        "details": "First time this file is seen in the global cloud. High potential for 0-day."
                    }
                else:
                    return {"status": "error", "message": f"VT API Error: {resp.status_code}"}
                    
            except Exception as e:
                logger.error(f"Sandbox Analysis Error: {e}")
                return {"status": "error", "message": str(e)}

    async def analyze(self, event: dict) -> dict:
        """Standard analyzer interface for the pipeline."""
        etype = event.get("event_type", "")
        if "Vault Integrity" not in etype and "File Payload Detected" not in etype:
            return {}
            
        # Extract full file path from raw log
        # Format: "New file added: {filename} at {full_path}"
        log = event.get("raw_log", "")
        if " at " in log:
            file_path = log.split(" at ")[-1].strip()
            if os.path.exists(file_path):
                result = await self.analyze_file(file_path)
                return {
                    "sandbox_risk_score": result.get("risk_score", 0),
                    "sandbox_verdict": result.get("verdict", "N/A"),
                    "sandbox_details": result.get("details", "")
                }
        return {}
