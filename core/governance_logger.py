import hashlib
import json
import time
import os
import hmac
from datetime import datetime, timezone
from typing import Any, Dict

# In a production environment, this would be a HSM or a WORM-drive path
GOVERNANCE_LOG_PATH = "data/governance_audit.log"
SECRET_GOVERNANCE_KEY = os.getenv("FERNET_KEY", "sentinel_governance_default_key").encode()

class GovernanceLogger:
    """
    Implements Task 2: Immutable Audit Logging (The Flight Recorder).
    Records every agent decision as a 'Flight Data' packet in a cryptographically signed format.
    """
    
    @staticmethod
    def log_decision(trace_id: str, agent_id: str, action: str, justification: Dict[str, Any], confidence: float):
        """
        Logs an agent decision with cryptographic integrity.
        """
        os.makedirs(os.path.dirname(GOVERNANCE_LOG_PATH), exist_ok=True)
        
        entry = {
            "trace_id": trace_id,
            "agent_id": agent_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "action": action,
            "justification": justification, # Includes Sigma IDs, UEBA scores, etc.
            "confidence": confidence,
            "version": "1.0",
            "compliance": ["GDPR", "EU-AI-ACT"]
        }
        
        # Create a canonical string for signing
        payload = json.dumps(entry, sort_keys=True)
        signature = hmac.new(SECRET_GOVERNANCE_KEY, payload.encode(), hashlib.sha256).hexdigest()
        
        signed_packet = {
            "packet": entry,
            "signature": signature
        }
        
        with open(GOVERNANCE_LOG_PATH, "a") as f:
            f.write(json.dumps(signed_packet) + "\n")
            
        return signature

gov_logger = GovernanceLogger()
