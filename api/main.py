import os
import asyncio
import uuid
import warnings
import logging

# ╔══════════════════════════════════════════════════════════════════╗
# ║             SENTINELAI — BOOT CLEANER / NOISE SUPPRESSION        ║
# ╚══════════════════════════════════════════════════════════════════╝

# 1. Block Pydantic V2 config warnings globally if any remain in deps
warnings.filterwarnings("ignore", message=".*Valid config keys have changed in V2.*")
warnings.filterwarnings("ignore", message=".*unauthenticated.*HF Hub.*")
warnings.filterwarnings("ignore")

# 2. Suppress noisy library loggers
NOISY_LOGGERS = [
    "sentence_transformers", "httpx", "httpcore", "transformers",
    "huggingface_hub", "torch", "chromadb", "onnxruntime"
]
for logger_name in NOISY_LOGGERS:
    logging.getLogger(logger_name).setLevel(logging.ERROR)

# 3. Environment flags to stop progress bars and HF noise
os.environ["TOKENIZERS_PARALLELISM"] = "false"
os.environ["TRANSFORMERS_VERBOSITY"] = "error"
os.environ["HF_HUB_DISABLE_PROGRESS_BARS"] = "1"
os.environ["AUTOGLUON_LOG_LEVEL"] = "40" # Error only

import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, HTTPException, Request, BackgroundTasks, File, UploadFile, APIRouter
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

# ── Internal imports ──────────────────────────────────────────────────────────
from api import db, models
from api.db import get_db
from api.websocket_manager import ws_manager
from fastapi import WebSocket

from dotenv import load_dotenv
import os

load_dotenv()

# HARD BLOCK on demo data
DEMO_MODE = os.getenv("DEMO_MODE", "false").lower()
if DEMO_MODE == "true":
    raise RuntimeError(
        "DEMO_MODE is enabled! "
        "Set DEMO_MODE=false in .env "
        "to use real data."
    )

USE_FAKE_DATA = os.getenv("USE_FAKE_DATA", "false").lower()
if USE_FAKE_DATA == "true":
    raise RuntimeError(
        "USE_FAKE_DATA is enabled! "
        "This must be false for real deployment."
    )

print("[OK] Demo mode: DISABLED")
print("[OK] Real data mode: ENABLED")

logger = logging.getLogger("SentinelAPI")
logging.basicConfig(level=logging.INFO,
                    format="%(levelname)-8s %(name)-20s %(message)s")

# ── EventBus handlers ──

async def persist_alert_handler(data: dict):
    """
    Task 4: Events are broadcast to the dashboard the MOMENT they hit the EventBus.
    DB write is deferred (buffered); WS is fired first — zero dashboard latency.
    """
    from api.database import BufferedSession, Alert
    from core.event_bus import bus
    
    try:
        # ── Task 4: IMMEDIATE WebSocket broadcast BEFORE any DB work ──────────
        alert_out = {**data, "id": f"temp_{uuid.uuid4().hex[:8]}"}
        await ws_manager.send_alert(alert_out)    # fires to ALL connected dashboards NOW
        logger.debug(f"[WS-BROADCAST] {data.get('event_type')} from {data.get('system_id')} → dashboard")

        db_alert = Alert(
            timestamp  = datetime.fromisoformat(
                data.get("timestamp", datetime.utcnow().isoformat())
            ),
            source_ip  = data.get("source_ip"),
            event_type = data.get("event_type"),
            severity   = data.get("severity"),
            status     = data.get("status", "NEW"),
            reasoning  = data.get("reasoning"),
            snort_id   = data.get("snort_id"),
            is_real    = data.get("is_real", 1),
            source_name = data.get("source_name", "Unknown"),
            demo       = data.get("demo", 0),
            system_id  = data.get("system_id", "My_PC")
        )
        
        # Use BufferedSession for Resilience (Local Routing for Alerts)
        session = BufferedSession("alerts")
        await session.safe_commit("alerts", db_alert)
        
        # Re-publish to bus as PERSISTED (optional context)
        await bus.publish("alerts.persisted", alert_out)
        logger.info(f"Persistence: Alert ({alert_out['event_type']}) from {data.get('system_id')} processed.")
        
    except Exception as e:
        logger.error(f"Alert persistence handler error: {e}")


# ... (honeytoken_handler and document_threat_handler remain but could be real targets)

async def honeytoken_handler(data: dict):
    """Forward honeytoken events to WebSocket clients and SOAR playbook engine."""
    logger.warning(f"Honeytoken triggered: {data.get('event_type','?')}")
    await ws_manager.send_honeytoken(data)
    # Auto-trigger playbook if engine is ready
    try:
        from core.sentinel_core import core
        if core.playbook_engine:
            await core.playbook_engine.execute(
                "honeytoken_triggered",
                {
                    "source_ip":     data.get("source_ip", "unknown"),
                    "honeytoken_id": data.get("snort_id", "unknown"),
                    "slack_webhook": "PLACEHOLDER",
                },
                analyst="auto-soar",
            )
    except Exception as e:
        logger.error(f"Auto-playbook error: {e}")

async def document_threat_handler(data: dict):
    """Auto-trigger document protection playbook."""
    if "Email Phishing Attempt" not in data.get("event_type", "") and "PDF Exploit Payload" not in data.get("event_type", ""):
        return
    logger.warning(f"Document threat detected: {data.get('event_type','?')}")
    try:
        from core.sentinel_core import core
        if core.playbook_engine:
            await core.playbook_engine.execute(
                "document_protection",
                {
                    "event_type": data.get("event_type", "unknown"),
                    "file_path":  data.get("raw_log", "").split("File: ")[-1].split(" | ")[0] if "File: " in data.get("raw_log","") else "",
                    "source_ip":  data.get("source_ip", "unknown"),
                },
                analyst="auto-soar",
            )
    except Exception as e:
        logger.error(f"Document playbook error: {e}")

# ── Lifespan ──────────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Boot everything, yield, then graceful shutdown."""
    from core.sentinel_core import core
    core.set_ws_manager(ws_manager)
    await core.startup()
    
    # Task 5: Start Neon Sync Worker
    from api.database import sync_buffer_to_neon
    asyncio.create_task(sync_buffer_to_neon())
    
    reload_api_blocklist()
    yield
    import api.database
    api.database.RUNNING_SYNC_WORKER = False
    await core.shutdown()


# ── App factory ───────────────────────────────────────────────────────────────

app = FastAPI(
    title       = "SentinelAI API",
    version     = "3.0.0",
    description = "Autonomous SOC Platform — real-time threat detection, SOAR, and AI analysis",
    docs_url    = "/docs",
    redoc_url   = "/redoc",
    lifespan    = lifespan,
)

db.init_db()

# ── CORS ──────────────────────────────────────────────────────────────────────

app.add_middleware(
    CORSMiddleware,
    allow_origins     = [
        "http://localhost:5173", "http://localhost:5174", "http://localhost:5175",
        "http://127.0.0.1:5173", "http://127.0.0.1:5174", "http://127.0.0.1:5175",
        "http://localhost:3000", "http://127.0.0.1:3000"
    ],
    allow_credentials = True,
    allow_methods     = ["*"],
    allow_headers     = ["*"],
)

# ── Middleware: request ID + timing log ───────────────────────────────────────

# ── Internal Blocklist (Sync with virtual_firewall DB) ───────────────────────
_api_blocklist = set()

def reload_api_blocklist():
    global _api_blocklist
    try:
        session = next(db.get_db())
        res = session.execute(db.text("SELECT ip FROM virtual_firewall")).fetchall()
        _api_blocklist = {row[0] for row in res}
        session.close()
    except Exception:
        _api_blocklist = set()

@app.middleware("http")
async def blocklist_middleware(request: Request, call_next):
    if request.method == "OPTIONS":
        return await call_next(request)
        
    client_ip = request.client.host if request.client else "0.0.0.0"
    
    # Check if IP is in the "Autonomous Kill List"
    if client_ip in _api_blocklist:
        logger.warning(f"🚫 [API BLOCK] Dropped request from blacklisted IP: {client_ip}")
        return JSONResponse(
            status_code=403, 
            content={"error": "Access Denied by SentinelAI Autonomous Defense"},
            headers={"Access-Control-Allow-Origin": "*"}
        )
    return await call_next(request)

# ── Rate limiting (simple in-memory token bucket per IP) ─────────────────────

# ── Rate limiting: 5000 req/min for 127.0.0.1 (Task 4), 1200 for external ──

import collections, asyncio as _asyncio
_rate_buckets: dict = collections.defaultdict(lambda: {"tokens": 60, "last": time.time()})
_RATE_LIMIT       = 1200    # requests per minute per external IP
_LOCAL_RATE_LIMIT = 5000    # Task 4: 5000 req/min for 127.0.0.1 dashboard traffic
_debouncers: dict = collections.defaultdict(float)

@app.middleware("http")
async def rate_limit(request: Request, call_next):
    if request.method == "OPTIONS":
        return await call_next(request)
        
    ip     = request.client.host if request.client else "0.0.0.0"
    if ip in ("127.0.0.1", "localhost", "::1"):
        return await call_next(request)
        
    cors_headers = {"Access-Control-Allow-Origin": "*"}
    
    # Removed frontend debouncer which was breaking React 18 StrictMode double-mounts
        
    bucket = _rate_buckets[ip]
    limit = _LOCAL_RATE_LIMIT if ip in ("127.0.0.1", "localhost", "::1") else _RATE_LIMIT
    now    = time.time()
    # Refill tokens (1 per second up to limit)
    elapsed = now - bucket["last"]
    bucket["tokens"] = min(limit, bucket["tokens"] + elapsed * 5) # Faster refill
    bucket["last"]   = now
    if bucket["tokens"] < 1:
        return JSONResponse(status_code=429, content={"error": "Rate limit exceeded"}, headers=cors_headers)
    bucket["tokens"] -= 1
    return await call_next(request)

# ── Routers ───────────────────────────────────────────────────────────────────

# NL Analyst endpoint (SSE streaming)
from api.nl_endpoint import router as nl_router
app.include_router(nl_router)

# Secure Vault Router
from api.vault_router import router as vault_router
app.include_router(vault_router)

# ── Vault routes (ALREADY REMOVED ABOVE BUT ENSURING NO DUPLICATES) ───────────

# ── Health endpoint ───────────────────────────────────────────────────────────

@app.get("/health", tags=["system"])
async def health():
    from core.sentinel_core import core
    return core.health_report()

@app.get("/health/quick", tags=["system"])
async def health_quick():
    """Lightweight ping used by Docker health checks."""
    return {"status": "OK", "timestamp": datetime.utcnow().isoformat()}

# ── WebSocket endpoint ────────────────────────────────────────────────────────

@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    await ws_manager.connect(ws)
    await ws_manager.listen(ws)   # blocks until disconnect

@app.websocket("/ws/agent/{system_id}")
async def agent_websocket_endpoint(ws: WebSocket, system_id: str, token: str = None):
    # Auth check
    sentinel_token = os.getenv("SENTINEL_TOKEN", "SENTINEL-DEV-TOKEN")
    if token != sentinel_token:
        await ws.close(code=4003) # Forbidden
        return

    await ws_manager.connect_agent(ws, system_id)
    await ws_manager.listen(ws)

# ── Alert routes (/api/alerts) ────────────────────────────────────────────────

@app.post("/api/alerts", response_model=models.AlertResponse,
          status_code=202, tags=["alerts"])
async def ingest_alert(alert: models.AlertCreate,
                       background_tasks: BackgroundTasks,
                       request: Request):
    """Ingest a raw alert — fast-path for critical Snort SIDs."""
    from core.event_bus import bus
    
    # Auth for Remote Agents
    token = request.headers.get("SENTINEL_TOKEN")
    expected = os.getenv("SENTINEL_TOKEN", "SENTINEL-DEV-TOKEN")
    if token and token != expected:
         raise HTTPException(status_code=403, detail="Invalid Sentinel Token")

    # Use model_dump for Pydantic V2, fallback to .dict()
    if hasattr(alert, "model_dump"):
        alert_dict = alert.model_dump()
    else:
        alert_dict = alert.dict()

    # Ensure timestamp is ISO string for JSON serialization in EventBus/Correlation
    if isinstance(alert_dict.get("timestamp"), datetime):
        alert_dict["timestamp"] = alert_dict["timestamp"].isoformat()
    elif not alert_dict.get("timestamp"):
        alert_dict["timestamp"] = datetime.now(timezone.utc).isoformat()
    
    # Ensure Enum values are strings
    if hasattr(alert_dict.get("status"), "value"):
        alert_dict["status"] = alert_dict["status"].value
    
    system_id = alert_dict.get("system_id", "My_PC")

    CRITICAL_SIDS = {
        "1000001", "1000002", "999999", "DOC_ATTACK_99",
        "IAM_EVENT_88", "CLOUD_SEC_77", "DLP_HIGH_PRIORITY"
    }
    
    # High-priority event types that MUST bypass correlation and persist immediately
    HIGH_PRIORITY_TYPES = {"Honeyport Data Probe", "Honeyport Probe Detected", "SSH Brute Force", "Malware Detected"}
    
    etype = alert_dict.get("event_type", "")
    severity = int(alert_dict.get("severity", 0))

    if alert.snort_id in CRITICAL_SIDS:
        # TIER 1: Known critical Snort signatures → straight to critical channel
        logger.info(f"Ingest [CRITICAL SID] from {system_id}: {etype} to alerts.critical (SID: {alert.snort_id})")
        await bus.publish("alerts.critical", alert_dict)
    elif etype in HIGH_PRIORITY_TYPES or severity >= 8:
        # TIER 2: High-severity or known attack types → ALWAYS persist + optionally correlate
        logger.info(f"Ingest [HIGH PRIORITY] from {system_id}: {etype} (sev={severity}) to alerts.standard")
        await bus.publish("alerts.standard", alert_dict)
        # Also feed to correlation engine for pattern tracking (non-blocking)
        from core.sentinel_core import core
        if core.correlation:
            try:
                await core.correlation.add_event(alert_dict)
            except Exception:
                pass  # Don't let correlation failures block critical alerts
    else:
        # TIER 3: Normal events → correlation engine for aggregation
        from core.sentinel_core import core
        if core.correlation:
            await core.correlation.add_event(alert_dict)
        else:
            logger.info(f"Ingest [STANDARD] from {system_id}: {etype} to alerts.standard")
            await bus.publish("alerts.standard", alert_dict)
            
    # Return response (Pydantic will convert dictionary back to model)
    return {**alert_dict, "id": 0}

@app.post("/api/v1/ingest", response_model=models.AlertResponse, status_code=202, tags=["alerts"])
async def ingest_v1(alert: models.AlertCreate, background_tasks: BackgroundTasks, request: Request):
    """Official V1 ingest point for Remote Agents."""
    return await ingest_alert(alert, background_tasks, request)

# Legacy /ingest alias
@app.post("/ingest", response_model=models.AlertResponse,
          status_code=202, tags=["alerts"], include_in_schema=False)
async def ingest_alias(alert: models.AlertCreate, bt: BackgroundTasks, request: Request):
    return await ingest_alert(alert, bt, request)

@app.get("/api/alerts", response_model=list[models.AlertResponse], tags=["alerts"])
def list_alerts(status: str = None, limit: int = 500,
                session: Session = Depends(get_db)):
    if status:
        return session.query(db.Alert).filter(db.Alert.status == status).order_by(db.Alert.timestamp.desc()).limit(limit).all()
        
    # Default list: Mix latest general alerts + top critical alerts so UI gets proper history
    general = session.query(db.Alert).order_by(db.Alert.timestamp.desc()).limit(limit).all()
    critical = session.query(db.Alert).filter(db.Alert.severity >= 8).order_by(db.Alert.timestamp.desc()).limit(150).all()
    
    # Merge and deduplicate by ID, keeping descending order
    items = {a.id: a for a in critical}
    for a in general:
        items[a.id] = a
    return sorted(items.values(), key=lambda x: x.timestamp or datetime.utcnow(), reverse=True)[:max(limit, len(items))]

@app.get("/api/alerts/{alert_id}", response_model=models.AlertResponse, tags=["alerts"])
def get_alert(alert_id: int, session: Session = Depends(get_db)):
    alert = session.query(db.Alert).filter(db.Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(404, "Alert not found")
    return alert

@app.patch("/api/alerts/{alert_id}", response_model=models.AlertResponse, tags=["alerts"])
def update_alert(alert_id: int, upd: models.AlertUpdate,
                 session: Session = Depends(get_db)):
    alert = session.query(db.Alert).filter(db.Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(404, "Alert not found")
    for k, v in upd.dict(exclude_unset=True).items():
        setattr(alert, k, v)
    session.commit()
    session.refresh(alert)
    return alert

@app.delete("/api/alerts", tags=["alerts"])
def clear_alerts(session: Session = Depends(get_db)):
    session.query(db.Alert).delete()
    session.commit()
    return {"status": "success", "message": "All alerts cleared"}

# Legacy /alerts alias
@app.get("/alerts", response_model=list[models.AlertResponse],
         tags=["alerts"], include_in_schema=False)
def alerts_legacy(status: str = None, limit: int = 50,
                  session: Session = Depends(get_db)):
    return list_alerts(status, limit, session)

@app.patch("/alerts/{alert_id}", response_model=models.AlertResponse,
           tags=["alerts"], include_in_schema=False)
def update_alert_legacy(alert_id: int, upd: models.AlertUpdate,
                        session: Session = Depends(get_db)):
    return update_alert(alert_id, upd, session)

# ── Agent routes (/api/agents) ────────────────────────────────────────────────

@app.get("/api/agents", tags=["agents"])
def list_agents():
    from core.sentinel_core import core
    if not core.orchestrator:
        return {"agents": []}
    return {
        "agents": [
            {"name": n, "routes": list(core.orchestrator.routes.keys())[:5]}
            for n, _ in core.orchestrator.agents.items()
        ]
    }

@app.post("/api/agents/dispatch", tags=["agents"])
async def dispatch_event(event: dict):
    from core.sentinel_core import core
    if not core.orchestrator:
        raise HTTPException(503, "Agent orchestrator unavailable")
    reports = await core.orchestrator.process_event(event)
    return {"dispatched": True, "reports": len(reports or [])}

# ── Intel routes (/api/intel) ─────────────────────────────────────────────────

@app.get("/api/intel/iocs", tags=["intel"])
async def list_iocs(limit: int = 50):
    from core.sentinel_core import core
    if not core.tip:
        return {"iocs": [], "note": "TIP not running"}
    try:
        iocs = await core.tip.get_recent_iocs(limit)
        return {"iocs": iocs}
    except Exception as e:
        return {"iocs": [], "error": str(e)}

@app.get("/api/intel/profiles", tags=["intel"])
async def list_attacker_profiles():
    from core.sentinel_core import core
    if not core.attacker_profiler:
        return {"profiles": []}
    profiles = core.attacker_profiler.get_all_profiles()
    return {"profiles": profiles}

@app.get("/api/intel/lookup/{ioc}", tags=["intel"])
async def lookup_ioc(ioc: str):
    from core.sentinel_core import core
    if not core.tip:
        raise HTTPException(503, "TIP not running")
    try:
        from intel.ioc_manager import IOCManager
        result = await IOCManager().lookup(ioc, "ip")
        return result.__dict__ if hasattr(result, "__dict__") else result
    except Exception as e:
        raise HTTPException(500, str(e))


# ── Deception routes (/api/deception) ────────────────────────────────────────

@app.post("/api/deception/deploy", tags=["deception"])
async def deploy_honeytrap():
    from core.sentinel_core import core
    if not core.honey_factory:
        raise HTTPException(503, "HoneyFactory not running")
    # Randomly deploy one type or all
    try:
        traps = await core.honey_factory.deploy_all()
        return {"status": "success", "deployed": traps}
    except Exception as e:
        raise HTTPException(500, str(e))

@app.get("/api/deception/tokens", tags=["deception"])
async def list_honeytokens():
    from core.sentinel_core import core
    if not core.honey_factory:
        return {"tokens": []}
    try:
        tokens = await core.honey_factory.list_tokens() \
                 if hasattr(core.honey_factory, "list_tokens") else []
        return {"tokens": tokens}
    except Exception as e:
        return {"tokens": [], "error": str(e)}

@app.delete("/api/deception/tokens/{token_id}", tags=["deception"])
async def disarm_honeytoken(token_id: str):
    from core.sentinel_core import core
    if not core.honey_factory:
        raise HTTPException(503, "HoneyFactory not running")
    ok = await core.honey_factory.disarm_token(token_id)
    if not ok:
        raise HTTPException(404, "Token not found")
    return {"status": "success", "message": f"Token {token_id} disarmed"}

@app.get("/api/deception/trigger/{token_id}", tags=["deception"])
async def trigger_honeytoken(token_id: str, request: Request,
                              background_tasks: BackgroundTasks,
                              session: Session = Depends(get_db)):
    """Honeytoken hit endpoint — returns 404 to confuse attacker."""
    client_ip  = request.client.host if request.client else "unknown"
    event_type = f"HONEYPOT_TRIGGERED: {token_id}"
    reasoning  = f"Attacker {client_ip} accessed decoy '{token_id}'"

    db_alert = db.Alert(
        timestamp  = datetime.utcnow(),
        source_ip  = client_ip,
        event_type = event_type,
        severity   = 10,
        status     = db.AlertStatus.NEW,
        reasoning  = reasoning,
        snort_id   = "HONEY_101",
    )
    session.add(db_alert)
    session.commit()

    from core.event_bus import bus
    await bus.publish("honeytokens.triggered", {
        "timestamp":  datetime.utcnow().isoformat(),
        "source_ip":  client_ip,
        "event_type": event_type,
        "severity":   10,
        "status":     "NEW",
        "reasoning":  reasoning,
        "snort_id":   "HONEY_101",
    })
    raise HTTPException(404, "File not found")

# Legacy /honey/trigger alias
@app.get("/honey/trigger/{token_id}", tags=["deception"], include_in_schema=False)
async def honey_legacy(token_id: str, request: Request, bt: BackgroundTasks,
                       session: Session = Depends(get_db)):
    return await trigger_honeytoken(token_id, request, bt, session)

# ── Playbook routes (/api/playbooks) ──────────────────────────────────────────

@app.get("/api/playbooks", tags=["playbooks"])
def list_playbooks():
    from core.sentinel_core import core
    if not core.playbook_engine:
        return {"playbooks": []}
    return {"playbooks": core.playbook_engine.list_playbooks()}

@app.post("/api/playbooks/{playbook_id}/execute", tags=["playbooks"])
async def execute_playbook(playbook_id: str, context: dict = None,
                           analyst: str = "api"):
    from core.sentinel_core import core
    if not core.playbook_engine:
        raise HTTPException(503, "PlaybookEngine not running")
    result = await core.playbook_engine.execute(
        playbook_id, context or {}, analyst=analyst
    )
    return {
        "execution_id": result.execution_id,
        "status":        result.status.value,
        "steps":         len(result.step_results),
    }

@app.post("/api/playbooks/{playbook_id}/dry-run", tags=["playbooks"])
async def dry_run_playbook(playbook_id: str, context: dict = None):
    from core.sentinel_core import core
    if not core.playbook_engine:
        raise HTTPException(503, "PlaybookEngine not running")
    lines = await core.playbook_engine.dry_run(playbook_id, context or {})
    return {"playbook_id": playbook_id, "preview": lines}

@app.get("/api/playbooks/history", tags=["playbooks"])
def playbook_history(limit: int = 20):
    from core.sentinel_core import core
    if not core.playbook_engine:
        return {"history": []}
    return {"history": core.playbook_engine.get_execution_history(limit)}

@app.post("/api/playbooks/approve/{execution_id}", tags=["playbooks"])
async def approve_playbook(execution_id: str, approved: bool = True,
                            analyst: str = "api", comment: str = ""):
    from core.sentinel_core import core
    if not core.playbook_engine:
        raise HTTPException(503, "PlaybookEngine not running")
    ok = await core.playbook_engine.approval_queue.respond(
        execution_id, approved, analyst=analyst, comment=comment
    )
    return {"accepted": ok, "decision": "APPROVED" if approved else "REJECTED"}

@app.get("/api/playbooks/approvals/pending", tags=["playbooks"])
async def pending_approvals():
    from core.sentinel_core import core
    if not core.playbook_engine:
        return {"pending": []}
    items = await core.playbook_engine.approval_queue.list_pending()
    return {"pending": items}

@app.post("/api/system/scan", tags=["system"])
async def trigger_scan(background_tasks: BackgroundTasks):
    """Trigger a global system scan across all agents."""
    from core.event_bus import bus
    await bus.publish("alerts.standard", {
        "timestamp": datetime.utcnow().isoformat(),
        "source_ip": "127.0.0.1",
        "event_type": "SYSTEM_SCAN_REQUEST",
        "severity": 1,
        "status": "INFO",
        "reasoning": "Global autonomy scan initiated by analyst.",
        "source_name": "Autonom_AI"
    })
    return {"status": "success", "message": "Scan dispatched to orchestrator"}

# ── WebSocket stats ───────────────────────────────────────────────────────────

@app.get("/api/v1/systems", tags=["system"])
async def list_systems(session: Session = Depends(db.get_db)):
    """List all systems and agentless connection states."""
    from api.websocket_manager import ws_manager
    from core.sentinel_core import core_instance
    from sqlalchemy import text
    
    # Get unique system IDs from security logs
    res = session.execute(text("SELECT DISTINCT system_id FROM security_logs")).fetchall()
    system_ids = {row[0] for row in res}
    
    # Add currently connected WS agents
    for sid in ws_manager._agent_connections.keys():
        system_ids.add(sid)
    
    # Add Friend_PC explicitly if configured
    if os.getenv("FRIEND_IP"):
        system_ids.add("Friend_PC")
        
    systems = []
    for sid in system_ids:
        try:
            latest = session.execute(text(
                "SELECT attack_vector, timestamp FROM security_logs WHERE system_id = :sid ORDER BY timestamp DESC LIMIT 1"
            ), {"sid": sid}).fetchone()
            
            # Use core_instance.pipeline directly from core
            is_online = sid in ws_manager._agent_connections or sid == "My_PC"
            
            details = {}
            if sid == "Friend_PC" and hasattr(core_instance, 'pipeline'):
                pipe = core_instance.pipeline
                if pipe:
                    details["ssh_status"] = "CONNECTED" if hasattr(pipe, 'ssh_puller') and pipe.ssh_puller and pipe.ssh_puller.client else "DISCONNECTED"
                    details["email_status"] = "ACTIVE" if hasattr(pipe, 'remote_email') and pipe.remote_email and pipe.remote_email.running else "INACTIVE"
                    if details["ssh_status"] == "CONNECTED": is_online = True

            systems.append({
                "id": sid,
                "status": "ONLINE" if is_online else "OFFLINE",
                "last_seen": latest[1] if latest and len(latest) > 1 else datetime.utcnow().isoformat(),
                "last_event": latest[0] if latest and len(latest) > 0 else "No events",
                "is_master": sid == "My_PC",
                "details": details
            })
        except Exception as e:
            logger.error(f"Error processing system {sid}: {e}")
            systems.append({"id": sid, "status": "UNKNOWN", "details": {"error": str(e)}})
            
    return {"systems": systems}

@app.get("/api/v1/nodes", tags=["system"])
async def list_nodes(session: Session = Depends(db.get_db)):
    """
    Asset Inventory — list all known nodes (endpoints + remote systems).
    Mirrors /api/v1/systems for PowerShell Invoke-RestMethod compatibility.
    Used by remote agents to discover the node topology.
    """
    from api.websocket_manager import ws_manager as _ws
    from sqlalchemy import text as _text

    nodes = []
    try:
        # Collect unique system IDs from security log events
        res = session.execute(_text("SELECT DISTINCT system_id FROM security_logs")).fetchall()
        system_ids = {row[0] for row in res if row[0]}
    except Exception:
        system_ids = set()

    # Add WebSocket-connected agents
    for sid in _ws._agent_connections.keys():
        system_ids.add(sid)

    # Always include the master node
    system_ids.add("My_PC")

    # Add Friend_PC if configured
    if os.getenv("FRIEND_IP"):
        system_ids.add("Friend_PC")

    for sid in sorted(system_ids):
        try:
            latest = session.execute(_text(
                "SELECT attack_vector, timestamp, source_ip FROM security_logs "
                "WHERE system_id = :sid ORDER BY timestamp DESC LIMIT 1"
            ), {"sid": sid}).fetchone()

            is_online = (sid in _ws._agent_connections) or (sid == "My_PC")

            node = {
                "id":           sid,
                "name":         sid,
                "status":       "ONLINE" if is_online else "OFFLINE",
                "is_master":    sid == "My_PC",
                "last_seen":    latest[1] if latest and len(latest) > 1 else datetime.utcnow().isoformat(),
                "last_event":   latest[0] if latest else "No events",
                "source_ip":    latest[2] if latest and len(latest) > 2 else None,
                "agent_type":   "remote" if sid == "Friend_PC" else "local",
            }

            # Enrich Friend_PC with SSH/email transport info
            if sid == "Friend_PC":
                try:
                    from core.sentinel_core import core_instance
                    pipe = getattr(core_instance, "pipeline", None)
                    if pipe:
                        node["ssh_status"]   = "CONNECTED" if (hasattr(pipe, "ssh_puller") and pipe.ssh_puller and pipe.ssh_puller.client) else "DISCONNECTED"
                        node["email_status"] = "ACTIVE"    if (hasattr(pipe, "remote_email") and pipe.remote_email and pipe.remote_email.running) else "INACTIVE"
                        if node.get("ssh_status") == "CONNECTED":
                            is_online = True
                            node["status"] = "ONLINE"
                except Exception:
                    pass

            nodes.append(node)
        except Exception as e:
            logger.error(f"[nodes] Error processing {sid}: {e}")
            nodes.append({"id": sid, "name": sid, "status": "UNKNOWN", "error": str(e)})

    return {
        "nodes":  nodes,
        "total":  len(nodes),
        "online": sum(1 for n in nodes if n.get("status") == "ONLINE"),
    }


@app.get("/api/ws/stats", tags=["system"])
def ws_stats():
    return {"connected_clients": ws_manager.connection_count}
