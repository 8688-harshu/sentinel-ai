import os
import json
import logging
import sqlite3
import random
import uuid
import sys
from datetime import datetime
from typing import Dict, Any, List, Optional
from faker import Faker

# Try importing FastAPI/etc, assuming project structure
# But for factory, we generate the structure.
# We will define the FastAPI router here as a class or function that returns it.

try:
    from fastapi import APIRouter, Request, HTTPException
except ImportError:
    APIRouter = object # Mock for factory generation

logger = logging.getLogger("HoneyFactory")
logging.basicConfig(level=logging.INFO)

class HoneyFactory:
    """
    Advanced Deception Factory.
    Generates high-fidelity honeytokens and traps.
    """
    def __init__(self, output_dir="honey_data"):
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)
        self.faker = Faker()
        self.tokens: List[Dict[str, Any]] = []
        self._load_tokens_sync()

    def _load_tokens_sync(self):
        """Loads existing tokens from tracking file if exists."""
        tracking_file = os.path.join(self.output_dir, "deployed_tokens.json")
        if os.path.exists(tracking_file):
            with open(tracking_file, 'r') as f:
                self.tokens = json.load(f)

    def _save_tokens_sync(self):
        tracking_file = os.path.join(self.output_dir, "deployed_tokens.json")
        with open(tracking_file, 'w') as f:
            json.dump(self.tokens, f, indent=4)

    async def list_tokens(self) -> List[Dict[str, Any]]:
        return self.tokens

    async def disarm_token(self, token_id: str) -> bool:
        initial_len = len(self.tokens)
        self.tokens = [t for t in self.tokens if t.get("id") != token_id]
        if len(self.tokens) < initial_len:
            self._save_tokens_sync()
            return True
        return False

    def _add_token(self, token: Dict[str, Any]):
        token["id"] = token.get("id", str(uuid.uuid4())[:12])
        token["created_at"] = datetime.utcnow().isoformat()
        token["triggered"] = False
        self.tokens.append(token)
        self._save_tokens_sync()
        
    # --- A) HoneyDatabase ---
    def create_honey_db(self, db_name="legacy_backup.db") -> str:
        """Creates a SQLite DB with fake PII and access logging triggers."""
        db_path = os.path.join(self.output_dir, db_name)
        
        # If exists, return
        if os.path.exists(db_path):
            return db_path
            
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        
        # 1. Create Trap Table (Audit Log)
        cursor.execute('''CREATE TABLE IF NOT EXISTS _system_audit_log 
                          (id INTEGER PRIMARY KEY, query TEXT, timestamp TEXT)''')
        
        # 2. Fake Table: customers_backup
        cursor.execute('''CREATE TABLE customers_backup 
                          (id INTEGER PRIMARY KEY, name TEXT, email TEXT, credit_card TEXT, dob TEXT)''')
        
        # Populate with Faker
        data = []
        for _ in range(50):
            data.append((self.faker.name(), self.faker.email(), self.faker.credit_card_number(), self.faker.date_of_birth().isoformat()))
        
        cursor.executemany("INSERT INTO customers_backup (name, email, credit_card, dob) VALUES (?, ?, ?, ?)", data)
        
        # 3. Fake Table: user_credentials_old
        cursor.execute('''CREATE TABLE user_credentials_old 
                          (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT, last_login TEXT)''')
        
        creds = []
        for _ in range(20):
            creds.append((self.faker.user_name(), self.faker.sha256(), self.faker.iso8601()))
        cursor.executemany("INSERT INTO user_credentials_old (username, password_hash, last_login) VALUES (?, ?, ?)", creds)

        # 4. Trigger (Simulation)
        # SQLite doesn't support SELECT triggers natively. 
        # But we can add a trap view or just rely on application layer monitoring.
        # For this factory, we just create the file.
        
        conn.commit()
        conn.close()
        logger.info(f"Generated HoneyDB at {db_path}")
        self._add_token({"name": db_name, "type": "db", "path": db_path})
        return db_path

    # --- B) HoneyAPI (Router Generator) ---
    def get_honey_api_router(self):
        """Returns a FastAPI router with fake endpoints."""
        from fastapi import APIRouter, Request, Header
        
        router = APIRouter(prefix="/api/internal", tags=["HoneyAPI"])
        faker = self.faker # Closure capture
        
        @router.middleware("http")
        async def log_requests(request: Request, call_next):
            # Log everything
            logger.warning(f"HONEYAPI TRIGGERED: {request.method} {request.url} | UA: {request.headers.get('user-agent')}")
            response = await call_next(request)
            return response

        @router.get("/admin/users")
        async def list_admin_users(x_api_key: Optional[str] = Header(None)):
            """Fake Admin Endpoint"""
            return [
                {"id": 1, "username": "admin", "role": "superuser", "last_active": datetime.utcnow().isoformat()},
                {"id": 2, "username": "backup_svc", "role": "service", "last_active": datetime.utcnow().isoformat()}
            ]

        @router.get("/financial/transactions")
        async def list_transactions(limit: int = 10):
            """Fake Financial Data"""
            return [
                {"tx_id": faker.uuid4(), "amount": f"${faker.random_int(100, 5000)}", "recipient": faker.company()}
                for _ in range(limit)
            ]
            
        @router.post("/login")
        async def fake_login(creds: Dict[str, str]):
            """Capture credentials"""
            logger.critical(f"HONEYAPI LOGIN ATTEMPT: {creds}")
            return {"error": "Invalid Credentials", "code": 401}

        return router

    # --- C) HoneyUser ---
    def create_honey_user(self, username="sysadmin_backup"):
        """
        Creates a dummy system user (Linux) or registers it in a tracking DB.
        For safety/portability, we just register it in a local 'honey_users.json'.
        """
        user_file = os.path.join(self.output_dir, "honey_users.json")
        
        users = {}
        if os.path.exists(user_file):
            with open(user_file, 'r') as f:
                users = json.load(f)
        
        if username not in users:
            password = self.faker.password()
            users[username] = {
                "password": password,
                "created_at": datetime.utcnow().isoformat(),
                "description": "Honey User - Alert on ANY successful login"
            }
            with open(user_file, 'w') as f:
                json.dump(users, f, indent=4)
            logger.info(f"Generated HoneyUser: {username}")
            self._add_token({"name": username, "type": "user", "path": user_file})
            return username, password
        return username, users[username]["password"]

    # --- D) HoneyGitRepo ---
    def create_honey_git(self, repo_name="internal-tools"):
        """Generates a fake git repo with embedded credentials in history."""
        repo_path = os.path.join(self.output_dir, repo_name)
        os.makedirs(repo_path, exist_ok=True)
        
        # 1. Initialize .git (Simulator)
        git_dir = os.path.join(repo_path, ".git")
        os.makedirs(git_dir, exist_ok=True)
        
        with open(os.path.join(git_dir, "config"), "w") as f:
            f.write(f"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n[remote \"origin\"]\n\turl = https://git.internal.corp/{repo_name}.git")
            
        # 2. Add fake config file with creds
        config_path = os.path.join(repo_path, "config.json")
        fake_config = {
            "database": {
                "host": "db-prod-01.internal",
                "user": "app_read",
                "password": self.faker.password() # Honey Cred
            },
            "aws": {
                "access_key": f"AKIA{self.faker.pystr_format('?'*16)}",
                "secret_key": self.faker.sha256()
            }
        }
        with open(config_path, "w") as f:
            json.dump(fake_config, f, indent=4)
            
        logger.info(f"Generated HoneyGitRepo at {repo_path}")
        self._add_token({"name": repo_name, "type": "git", "path": repo_path})
        return repo_path

    # --- E) HoneyNetworkShare (Concept) ---
    def register_honey_share(self, share_name="Confidential_HR"):
        """Registers a fake SMB share in the monitoring system."""
        # For simulation, just log it.
        logger.info(f"Registered HoneyShare: \\\\HONEYPOT\\{share_name}")
        return share_name

    # --- F) HoneySSHKey ---
    def create_honey_ssh_key(self, key_name="id_rsa_deploy"):
        """Generates a fake SSH private key."""
        key_path = os.path.join(self.output_dir, key_name)
        
        # Fake RSA key format
        content = f"-----BEGIN OPENSSH PRIVATE KEY-----\n" \
                  f"{self.faker.sha256()}\n" \
                  f"{self.faker.sha256()}\n" \
                  f"-----END OPENSSH PRIVATE KEY-----"
                  
        with open(key_path, "w") as f:
            f.write(content)
        
        logger.info(f"Generated HoneySSHKey at {key_path}")
        self._add_token({"name": key_name, "type": "ssh", "path": key_path})
        return key_path

    # --- Utility: Deploy All ---
    async def deploy_all(self):
        db = self.create_honey_db()
        user = self.create_honey_user()
        git = self.create_honey_git()
        key = self.create_honey_ssh_key()
        return [db, user, git, key]
