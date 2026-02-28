import logging
import asyncio
import random
from typing import Dict, Any, List
from datetime import datetime, timedelta
from sensors.honey_factory import HoneyFactory
from ai_brain.llm_engine import LLMEngine

logger = logging.getLogger("AdaptiveDeception")

class AdaptiveDeception:
    """
    Dynamically deploys traps based on attack patterns.
    """
    def __init__(self):
        self.factory = HoneyFactory()
        self.llm = LLMEngine()
        
        # Tracking state
        self.deployed_traps: List[Dict] = []
        self.cooldowns: Dict[str, datetime] = {}
        
    async def adapt_to_attack(self, attack_type: str, attacker_ip: str):
        """
        Decides and deploys new traps based on attack context.
        """
        # 1. Cooldown Check (10 mins per attack type)
        now = datetime.utcnow()
        last_deployed = self.cooldowns.get(attack_type)
        if last_deployed and (now - last_deployed) < timedelta(minutes=10):
            logger.info(f"Cooldown active for {attack_type}. Skipping deployment.")
            return

        # 2. Strategy Selection (Heuristic + LLM)
        strategy = await self._decide_strategy(attack_type)
        
        # 3. Execution
        deployed = None
        if strategy == "DEPLOY_DB":
            path = self.factory.create_honey_db(f"db_trap_{random.randint(1000,9999)}.db")
            deployed = {"type": "HoneyDatabase", "location": path}
            
        elif strategy == "DEPLOY_USER":
            user, pwd = self.factory.create_honey_user(f"svc_backup_{random.randint(100,999)}")
            deployed = {"type": "HoneyUser", "username": user}
            
        elif strategy == "DEPLOY_GIT":
            path = self.factory.create_honey_git(f"repo_ops_{random.randint(100,999)}")
            deployed = {"type": "HoneyGitRepo", "location": path}
            
        elif strategy == "DEPLOY_API":
            # API is usually static, but maybe we enable a new route?
            # For now, just log that we would enable it.
            deployed = {"type": "HoneyAPI", "endpoint": "/api/v2/shadow"}
            
        elif strategy == "DEPLOY_SSH":
            path = self.factory.create_honey_ssh_key(f"id_rsa_root_{random.randint(100,999)}")
            deployed = {"type": "HoneySSHKey", "location": path}

        # 4. Result
        if deployed:
            logger.critical(f"ADAPTIVE DEFENSE: Deployed {deployed['type']} to counter {attack_type} from {attacker_ip}")
            self.deployed_traps.append(deployed)
            self.cooldowns[attack_type] = now
            return deployed
        else:
            logger.warning(f"No strategy found for {attack_type}")

    async def _decide_strategy(self, attack_type: str) -> str:
        """
        Uses LLM (or fallback) to pick best trap.
        """
        # Fast path heuristics
        at = attack_type.lower()
        if "scan" in at or "nmap" in at: return "DEPLOY_API"
        if "brute" in at or "login" in at: return "DEPLOY_USER"
        if "sql" in at or "database" in at: return "DEPLOY_DB"
        if "file" in at or "exfil" in at: return "DEPLOY_GIT"
        
        # LLM Fallback for complex/unknown types
        context = f"Attack Type: {attack_type}. Available Traps: DB, USER, GIT, API, SSH. Pick ONE strategy."
        try:
            # We skip actual LLM call for speed/stability in this loop unless needed
            # response = await self.llm.think("DeceptionStrategy", context)
            pass
        except:
            pass
            
        return "DEPLOY_USER" # Default
