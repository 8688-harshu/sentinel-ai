from sqlalchemy import create_engine, Column, Integer, String, DateTime, Float, ForeignKey, JSON, text
import asyncio
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session
import os
import logging
import time
from datetime import datetime, timezone
import sqlite3
from dotenv import load_dotenv
from cryptography.fernet import Fernet
from sqlalchemy.types import TypeDecorator, LargeBinary

load_dotenv()

logger = logging.getLogger("DatabaseEngine")

# --- ENCRYPTION (REUSE EXISTING LOGIC) ---
key = os.getenv("FERNET_KEY")
cipher_suite = Fernet(key.encode()) if key else None

class EncryptedString(TypeDecorator):
    impl = LargeBinary
    def process_bind_param(self, value, dialect):
        if value is None: return None
        if not cipher_suite: raise ValueError("Encryption key not found")
        return cipher_suite.encrypt(value.encode('utf-8'))
    def process_result_value(self, value, dialect):
        if value is None: return None
        if not cipher_suite: raise ValueError("Encryption key not found")
        return cipher_suite.decrypt(value).decode('utf-8')

class EncryptedBlob(TypeDecorator):
    impl = LargeBinary
    def process_bind_param(self, value, dialect):
        if value is None: return None
        if not cipher_suite: raise ValueError("Encryption key not found")
        # For binary blobs, we don't decode/encode as utf-8
        return cipher_suite.encrypt(value if isinstance(value, bytes) else value.encode())
    def process_result_value(self, value, dialect):
        if value is None: return None
        if not cipher_suite: raise ValueError("Encryption key not found")
        return cipher_suite.decrypt(value)

# --- CONFIGURATION ---
NEON_URL = os.getenv("NEON_DATABASE_URL")
SQLITE_URL = "sqlite:///./sentinel.db"
BUFFER_DB = "sentinel_buffer.db"

# Task: Split Architecture (Local for Telemetry, Cloud for Vault)
engine = create_engine(SQLITE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

cloud_engine = create_engine(NEON_URL, connect_args={"connect_timeout": 10}) if NEON_URL else None
CloudSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=cloud_engine) if cloud_engine else None

Base = declarative_base()

# --- MODELS ---

class SecurityLog(Base):
    __tablename__ = "security_logs"
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    source_ip = Column(String, index=True)
    risk_score = Column(Float)
    attack_vector = Column(String)
    status = Column(String) # 'Triaged', 'Escalated'
    trace_id = Column(String, unique=True, index=True)
    system_id = Column(String, default="My_PC", index=True)

class Forensics(Base):
    __tablename__ = "forensics"
    id = Column(Integer, primary_key=True, index=True)
    log_id = Column(Integer, ForeignKey("security_logs.id"))
    timestamp = Column(DateTime, default=datetime.utcnow)
    file_hash = Column(String)
    c2_ip = Column(String)
    evidence_path = Column(String)
    metadata_json = Column(JSON) # Store any other info
    system_id = Column(String, default="My_PC")

class SecureVault(Base):
    """Extreme security: Encrypted Files stored directly in Neon Cloud"""
    __tablename__ = "secure_vault"
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    file_name = Column(EncryptedString, nullable=False)
    file_type = Column(String)
    file_blob = Column(EncryptedBlob, nullable=False) # Double encrypted at rest
    owner = Column(String, default="Admin")
    trace_id = Column(String, index=True)
    system_id = Column(String, default="My_PC")

class Alert(Base):
    """Compatibility with existing T1 Alert system"""
    __tablename__ = "alerts"
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    source_ip = Column(EncryptedString, nullable=False)
    event_type = Column(String, nullable=False)
    raw_log = Column(EncryptedString, nullable=True)
    reasoning = Column(String, nullable=True)
    severity = Column(Integer, nullable=False)
    status = Column(String, default="NEW")
    snort_id = Column(String, nullable=True)
    is_real = Column(Integer, default=0)
    source_name = Column(String, nullable=True)
    demo = Column(Integer, default=0)
    system_id = Column(String, default="My_PC", index=True)

# --- DB HELPERS ---

def init_db():
    try:
        # 1. Init Local Tables
        Base.metadata.create_all(bind=engine)
        # Enable WAL mode for better concurrency (READ while WRITE)
        with engine.connect() as conn:
            conn.execute(text("PRAGMA journal_mode=WAL"))
        logger.info("Local Database (SQLite) — OK")
        
        # 2. Init Cloud Tables (Vault only)
        if cloud_engine:
            Base.metadata.create_all(bind=cloud_engine)
            logger.info("Cloud Database (Neon) — OK (Sensitive Storage Only)")
    except Exception as e:
        logger.error(f"Database Initialization Error: {e}")

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def get_cloud_db():
    if not CloudSessionLocal:
        raise RuntimeError("Cloud Database not configured")
    db = CloudSessionLocal()
    try:
        yield db
    finally:
        db.close()

# --- NEON API SNAPSHOT MOCK/UTIL ---
async def create_neon_snapshot(project_id, branch_id):
    """
    Simultaneously trigger a Neon branch snapshot using their API.
    (Requires NEON_API_KEY)
    """
    api_key = os.getenv("NEON_API_KEY")
    if not api_key:
        logger.warning("Neon API Key missing. Skipping branch snapshot.")
        return
    
    # In a real scenario, we'd use 'httpx' here
    import httpx
    url = f"https://console.neon.tech/api/v2/projects/{project_id}/branches/{branch_id}/snapshots"
    headers = {"Authorization": f"Bearer {api_key}", "Accept": "application/json"}
    try:
        async with httpx.AsyncClient() as client:
            resp = await client.post(url, headers=headers)
            if resp.status_code == 201:
                logger.info("🛡️ Neon Forensic Branch Snapshot CREATED.")
    except Exception as e:
        logger.error(f"Neon Snapshot Error: {e}")

# --- TASK 5: RESILIENCE & BUFFERING ---

_buffer_conn = None
def get_buffer_conn():
    global _buffer_conn
    if _buffer_conn is None:
        _buffer_conn = sqlite3.connect(BUFFER_DB, check_same_thread=False)
        _buffer_conn.execute("PRAGMA journal_mode=WAL")
        _buffer_conn.execute("CREATE TABLE IF NOT EXISTS buffer (id INTEGER PRIMARY KEY, table_name TEXT, data TEXT)")
    return _buffer_conn

class BufferedSession:
    """Routes data based on privacy: Vault -> Cloud, Logs -> Local."""
    def __init__(self, table_name=None):
        if table_name == "secure_vault" and CloudSessionLocal:
            self.db = CloudSessionLocal()
            self.is_cloud = True
        else:
            self.db = SessionLocal()
            self.is_cloud = False
        self.buffer = get_buffer_conn()


    async def safe_commit(self, table_name, obj):
        import json
        from sqlalchemy import inspect
        
        # Pre-calculate data for buffer in case of failure
        try:
            data = {c.key: getattr(obj, c.key) for c in inspect(obj).mapper.column_attrs}
            for k, v in data.items():
                if isinstance(v, datetime): data[k] = v.isoformat()
            data_json = json.dumps(data)
        except Exception:
            data_json = "{}"

        # Standard thread-based executor for blocking SQLAlchemy commit
        loop = asyncio.get_event_loop()
        try:
            def commit_sync():
                self.db.add(obj)
                self.db.commit()
                self.db.refresh(obj) # Get the ID
            
            await loop.run_in_executor(None, commit_sync)
            mode = "CLOUD" if self.is_cloud else "LOCAL"
            logger.debug(f"Direct {mode} Commitment: {table_name} saved.")
        except Exception as e:
            try: self.db.rollback()
            except: pass
            
            if self.is_cloud:
                logger.warning(f"Cloud Offline: {e}. Caching sensitive data to {BUFFER_DB}")
                # Use a lock if we were worried about thread safety, but for now:
                self.buffer.execute("INSERT INTO buffer (table_name, data) VALUES (?, ?)", (table_name, data_json))
                self.buffer.commit()
                await sync_broadcast({"type": "cloud_sync_status", "status": "buffering"})
            else:
                logger.error(f"Local Write Error: {e}")
        finally:
            self.db.close()

RUNNING_SYNC_WORKER = True

async def is_internet_available():
    """Quick ping to Google DNS to check for stable internet."""
    import socket
    try:
        socket.setdefaulttimeout(3)
        socket.socket(socket.AF_INET, socket.SOCK_STREAM).connect(("8.8.8.8", 53))
        return True
    except Exception:
        return False

RUNNING_SYNC_WORKER = True

async def sync_buffer_to_neon():
    """Background task to push buffered data to Neon when online with backoff and thresholds."""
    global RUNNING_SYNC_WORKER
    retry_delay = 30
    
    while RUNNING_SYNC_WORKER:
        await asyncio.sleep(retry_delay)
        
        # Task 3: Check Internet Stability
        if not await is_internet_available():
            logger.debug("Internet unavailable. Skipping cloud sync.")
            retry_delay = 60 # Check less frequently when offline
            continue

        buffer = get_buffer_conn()
        try:
            # Check threshold: 50 entries OR a high-severity event (Severity 5+ in 'alerts' data)
            rows = buffer.execute("SELECT id, table_name, data FROM buffer").fetchall()
            if not rows:
                retry_delay = 30
                continue
            
            should_sync = len(rows) >= 50
            if not should_sync:
                import json
                for _, table, data_str in rows:
                    if table == "alerts":
                        alert_data = json.loads(data_str)
                        if alert_data.get("severity", 0) >= 5:
                            should_sync = True
                            break
            
            if not should_sync:
                continue

            logger.info(f"🔄 Syncing {len(rows)} buffered records to Neon...")
            if not CloudSessionLocal: continue
            with CloudSessionLocal() as db:
                import json
                for rid, table, data_str in rows:
                    data = json.loads(data_str)
                    for k, v in data.items():
                         if isinstance(v, str) and "T" in v and "-" in v: 
                             try: data[k] = datetime.fromisoformat(v)
                             except: pass
                    
                    if table == "security_logs":
                        new_obj = SecurityLog(**data)
                    elif table == "forensics":
                        new_obj = Forensics(**data)
                    elif table == "alerts":
                        new_obj = Alert(**data)
                    elif table == "secure_vault":
                        # We don't ideally want to sync blobs via JSON buffer, 
                        # but if forced, we convert back
                        new_obj = SecureVault(**data)
                    else: continue
                    
                    db.add(new_obj)
                db.commit()
                
                buffer.execute("DELETE FROM buffer")
                buffer.commit()
                logger.info("✅ Buffer Sync COMPLETE.")
                retry_delay = 30 # Reset delay on success
                
                # Notify UI of success
                await sync_broadcast({"type": "cloud_sync_status", "status": "synced"})
                
        except Exception as e:
            logger.error(f"Sync attempt failed (Neon error): {e}. Retrying in 5s...")
            await sync_broadcast({"type": "cloud_sync_status", "status": "buffering"})
            retry_delay = 5 # Task 2: Retry with backoff (5s)
        finally:
            pass


# Sync worker is started in api/main.py lifespan

# --- WEBSOCKET SYNC HELPER ---
async def sync_broadcast(payload: dict):
    from api.websocket_manager import ws_manager
    await ws_manager.broadcast(payload)


