"""
SOAR Playbook Engine
====================
Core orchestration engine that executes security response playbooks
with full audit trail, rollback support, and approval workflows.
"""
import asyncio
import json
import logging
import sqlite3
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Coroutine, Dict, List, Optional

logger = logging.getLogger("SOAR.Engine")

# ── Enums ────────────────────────────────────────────────────────────────────

class StepStatus(str, Enum):
    PENDING   = "PENDING"
    RUNNING   = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED    = "FAILED"
    SKIPPED   = "SKIPPED"
    ROLLED_BACK = "ROLLED_BACK"

class ExecutionStatus(str, Enum):
    PENDING           = "PENDING"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    RUNNING           = "RUNNING"
    COMPLETED         = "COMPLETED"
    FAILED            = "FAILED"
    ROLLED_BACK       = "ROLLED_BACK"
    REJECTED          = "REJECTED"
    TIMED_OUT         = "TIMED_OUT"

# ── Data Classes ─────────────────────────────────────────────────────────────

@dataclass
class PlaybookStep:
    """A single step within a playbook."""
    name: str
    action: Callable[..., Coroutine]          # async function to call
    args_builder: Callable[[dict], dict]       # builds kwargs from context
    description: str = ""
    requires_approval: bool = False
    timeout_seconds: int = 60
    rollback_action: Optional[Callable[..., Coroutine]] = None
    rollback_args_builder: Optional[Callable[[dict], dict]] = None
    critical: bool = True                      # if True, failure aborts playbook

@dataclass
class Playbook:
    """A complete response playbook definition."""
    id: str
    name: str
    description: str
    trigger_conditions: List[str]              # event types that trigger this
    steps: List[PlaybookStep]
    rollback_steps: List[PlaybookStep] = field(default_factory=list)
    requires_approval: bool = False
    timeout_seconds: int = 600
    severity: str = "HIGH"
    tags: List[str] = field(default_factory=list)

@dataclass
class StepResult:
    step_name: str
    status: StepStatus
    output: Any = None
    error: str = ""
    duration_ms: int = 0
    timestamp: str = ""

@dataclass
class PlaybookResult:
    execution_id: str
    playbook_id: str
    playbook_name: str
    status: ExecutionStatus
    context: Dict[str, Any]
    step_results: List[StepResult]
    started_at: str
    completed_at: str = ""
    error: str = ""
    analyst: str = "auto"

# ── Approval Queue (in-memory + Redis if available) ──────────────────────────

class ApprovalQueue:
    """
    Manages pending approvals.
    Checks Redis if available; falls back to in-memory dict.
    """
    def __init__(self):
        self._queue: Dict[str, dict] = {}
        self._redis = None

    async def connect_redis(self, url="redis://localhost:6379"):
        try:
            import redis.asyncio as aioredis
            self._redis = aioredis.from_url(
                url, 
                decode_responses=True,
                socket_connect_timeout=1,
                socket_timeout=1
            )
            await asyncio.wait_for(self._redis.ping(), timeout=1.0)
            logger.info("ApprovalQueue: Redis connected")
        except Exception:
            self._redis = None
            # Task 4: Silent In-Memory Mode
            logger.info("ApprovalQueue: Silent In-Memory Mode active (Redis unavailable)")

    async def enqueue(self, execution_id: str, playbook_name: str, step_name: str,
                       context: dict, dry_run_preview: List[str]) -> str:
        token = str(uuid.uuid4())[:8]
        record = {
            "execution_id": execution_id,
            "token":        token,
            "playbook":     playbook_name,
            "step":         step_name,
            "context":      json.dumps(context),
            "dry_run":      json.dumps(dry_run_preview),
            "status":       "PENDING",
            "created_at":   _now(),
            "expires_at":   _now(),  # we add 30min below
        }
        if self._redis:
            key = f"approval:{execution_id}"
            await self._redis.hset(key, mapping=record)
            await self._redis.expire(key, 1800)  # 30 min TTL
        else:
            self._queue[execution_id] = record
        return token

    async def respond(self, execution_id: str, approved: bool,
                       analyst: str = "unknown", comment: str = "") -> bool:
        record = await self._get(execution_id)
        if not record:
            return False
        record["status"]   = "APPROVED" if approved else "REJECTED"
        record["analyst"]  = analyst
        record["comment"]  = comment
        record["responded_at"] = _now()
        if self._redis:
            await self._redis.hset(f"approval:{execution_id}", mapping={
                "status": record["status"], "analyst": analyst,
                "comment": comment, "responded_at": record["responded_at"]
            })
        else:
            self._queue[execution_id] = record
        return True

    async def wait_for_approval(self, execution_id: str,
                                 timeout_s: int = 1800) -> Optional[bool]:
        """Polls until approved/rejected or timeout."""
        deadline = asyncio.get_event_loop().time() + timeout_s
        while asyncio.get_event_loop().time() < deadline:
            record = await self._get(execution_id)
            if record:
                if record.get("status") == "APPROVED": return True
                if record.get("status") == "REJECTED": return False
            await asyncio.sleep(2)
        return None  # timed out

    async def _get(self, execution_id: str) -> Optional[dict]:
        if self._redis:
            return await self._redis.hgetall(f"approval:{execution_id}")
        return self._queue.get(execution_id)

    async def list_pending(self) -> List[dict]:
        if self._redis:
            keys = await self._redis.keys("approval:*")
            result = []
            for k in keys:
                r = await self._redis.hgetall(k)
                if r.get("status") == "PENDING":
                    result.append(r)
            return result
        return [v for v in self._queue.values() if v.get("status") == "PENDING"]


# ── Audit DB ─────────────────────────────────────────────────────────────────

def _init_audit_db(db_path: str):
    with sqlite3.connect(db_path) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS playbook_executions (
                execution_id  TEXT PRIMARY KEY,
                playbook_id   TEXT,
                playbook_name TEXT,
                status        TEXT,
                context       TEXT,
                step_results  TEXT,
                started_at    TEXT,
                completed_at  TEXT,
                analyst       TEXT,
                error         TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS approval_log (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                execution_id TEXT,
                step_name    TEXT,
                decision     TEXT,
                analyst      TEXT,
                comment      TEXT,
                ts           TEXT
            )
        """)

def _save_execution(db_path: str, result: PlaybookResult):
    with sqlite3.connect(db_path) as conn:
        conn.execute("""
            INSERT OR REPLACE INTO playbook_executions
            VALUES (?,?,?,?,?,?,?,?,?,?)
        """, (
            result.execution_id, result.playbook_id, result.playbook_name,
            result.status.value,
            json.dumps(result.context),
            json.dumps([{
                "step": r.step_name, "status": r.status.value,
                "output": str(r.output)[:500], "error": r.error,
                "duration_ms": r.duration_ms, "ts": r.timestamp
            } for r in result.step_results]),
            result.started_at, result.completed_at,
            result.analyst, result.error
        ))

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()

# ── Playbook Engine ───────────────────────────────────────────────────────────

class PlaybookEngine:
    """
    Core SOAR engine — executes playbooks with full audit trail,
    rollback, approval workflow, and EventBus integration.
    """

    def __init__(self, db_path: str = "soar_audit.db"):
        self.db_path = db_path
        self.playbooks: Dict[str, Playbook] = {}
        self.approval_queue = ApprovalQueue()
        self._event_bus = None
        _init_audit_db(db_path)
        logger.info("PlaybookEngine initialized")

    def register(self, playbook: Playbook):
        """Register a playbook with the engine."""
        self.playbooks[playbook.id] = playbook
        logger.info(f"Registered playbook: {playbook.id} ({playbook.name})")

    def set_event_bus(self, bus):
        """Attach an EventBus for progress notifications."""
        self._event_bus = bus

    async def _publish(self, topic: str, msg: dict):
        if self._event_bus:
            try:
                await self._event_bus.publish(topic, msg)
            except Exception:
                pass
        logger.debug(f"[EventBus] {topic}: {msg}")

    # ── Dry Run ──────────────────────────────────────────────────────────────

    async def dry_run(self, playbook_id: str, context: dict) -> List[str]:
        """Returns what the playbook would do — without executing."""
        pb = self.playbooks.get(playbook_id)
        if not pb:
            return [f"ERROR: Playbook '{playbook_id}' not found"]

        lines = [
            f"DRY RUN: {pb.name}",
            f"Description: {pb.description}",
            f"Requires approval: {pb.requires_approval}",
            f"Timeout: {pb.timeout_seconds}s",
            "─" * 50,
        ]
        for i, step in enumerate(pb.steps, 1):
            approval = " [🔐 NEEDS APPROVAL]" if step.requires_approval else ""
            try:
                kwargs = step.args_builder(context)
                args_str = ", ".join(f"{k}={v!r}" for k, v in kwargs.items())
            except Exception as e:
                args_str = f"<arg-build error: {e}>"
            lines.append(f"  Step {i}: {step.name}{approval}")
            lines.append(f"    ↳ {step.description}")
            lines.append(f"    ↳ Args: {args_str}")
            if step.rollback_action:
                lines.append(f"    ↳ Rollback available: ✓")
        if pb.rollback_steps:
            lines.append("─" * 50)
            lines.append("Rollback Steps:")
            for rs in pb.rollback_steps:
                lines.append(f"  ↩ {rs.name}: {rs.description}")
        return lines

    # ── Execute ──────────────────────────────────────────────────────────────

    async def execute(self, playbook_id: str, context: dict,
                       analyst: str = "auto") -> PlaybookResult:
        pb = self.playbooks.get(playbook_id)
        if not pb:
            raise ValueError(f"Playbook '{playbook_id}' not registered")

        exec_id = str(uuid.uuid4())
        started  = _now()

        result = PlaybookResult(
            execution_id  = exec_id,
            playbook_id   = playbook_id,
            playbook_name = pb.name,
            status        = ExecutionStatus.RUNNING,
            context       = context,
            step_results  = [],
            started_at    = started,
            analyst       = analyst,
        )

        logger.info(f"[{exec_id}] Starting playbook: {pb.name}")
        await self._publish("soar.playbook.started", {
            "execution_id": exec_id, "playbook": pb.name, "context": context
        })

        # ── Global approval gate ─────────────────────────────────────────────
        if pb.requires_approval:
            dry = await self.dry_run(playbook_id, context)
            result.status = ExecutionStatus.AWAITING_APPROVAL
            _save_execution(self.db_path, result)

            token = await self.approval_queue.enqueue(
                exec_id, pb.name, "(all steps)", context, dry
            )
            logger.warning(f"[{exec_id}] Waiting for approval (token: {token})")
            await self._publish("soar.approval.required", {
                "execution_id": exec_id, "playbook": pb.name,
                "token": token, "dry_run": dry
            })

            decision = await self.approval_queue.wait_for_approval(exec_id, pb.timeout_seconds)
            if decision is None:
                result.status = ExecutionStatus.TIMED_OUT
                result.completed_at = _now()
                _save_execution(self.db_path, result)
                return result
            if not decision:
                result.status = ExecutionStatus.REJECTED
                result.completed_at = _now()
                _save_execution(self.db_path, result)
                return result

        # ── Execute steps ────────────────────────────────────────────────────
        completed_steps: List[tuple] = []  # (step, kwargs) for rollback

        try:
            async with asyncio.timeout(pb.timeout_seconds):
                for step in pb.steps:
                    sr = await self._execute_step(
                        step, context, exec_id,
                        completed_steps, pb.name
                    )
                    result.step_results.append(sr)
                    context[f"step_{step.name}_output"] = sr.output  # pass forward

                    if sr.status == StepStatus.FAILED and step.critical:
                        logger.error(f"[{exec_id}] Critical step '{step.name}' failed — rolling back")
                        await self._rollback(completed_steps, result, exec_id)
                        result.status = ExecutionStatus.ROLLED_BACK
                        result.error  = f"Critical step failed: {step.name} — {sr.error}"
                        result.completed_at = _now()
                        _save_execution(self.db_path, result)
                        return result

                    if sr.status == StepStatus.COMPLETED:
                        completed_steps.append((step, context.copy()))

        except asyncio.TimeoutError:
            result.status = ExecutionStatus.TIMED_OUT
            result.error  = f"Playbook exceeded timeout of {pb.timeout_seconds}s"
            await self._rollback(completed_steps, result, exec_id)

        else:
            result.status = ExecutionStatus.COMPLETED

        result.completed_at = _now()
        _save_execution(self.db_path, result)

        await self._publish("soar.playbook.completed", {
            "execution_id": exec_id, "playbook": pb.name,
            "status": result.status.value
        })
        logger.info(f"[{exec_id}] Playbook complete: {result.status.value}")
        return result

    async def _execute_step(self, step: PlaybookStep, context: dict,
                             exec_id: str, completed: list,
                             pb_name: str) -> StepResult:
        """Run one step with timeout, per-step approval, and timing."""
        t0 = asyncio.get_event_loop().time()

        # Per-step approval gate
        if step.requires_approval:
            await self._publish("soar.approval.required", {
                "execution_id": exec_id, "step": step.name, "playbook": pb_name
            })
            decision = await self.approval_queue.wait_for_approval(
                f"{exec_id}:{step.name}", step.timeout_seconds
            )
            if not decision:
                return StepResult(
                    step_name = step.name,
                    status    = StepStatus.SKIPPED,
                    error     = "Rejected or timed out",
                    timestamp = _now(),
                )

        logger.info(f"  → [{exec_id}] Executing: {step.name}")
        await self._publish("soar.step.started", {
            "execution_id": exec_id, "step": step.name
        })

        try:
            kwargs = step.args_builder(context)
            async with asyncio.timeout(step.timeout_seconds):
                output = await step.action(**kwargs)

            duration = int((asyncio.get_event_loop().time() - t0) * 1000)
            sr = StepResult(
                step_name   = step.name,
                status      = StepStatus.COMPLETED,
                output      = output,
                duration_ms = duration,
                timestamp   = _now(),
            )
            logger.info(f"  ✓ [{exec_id}] {step.name} ({duration}ms)")
            await self._publish("soar.step.completed", {
                "execution_id": exec_id, "step": step.name,
                "output": str(output)[:200]
            })
        except Exception as e:
            duration = int((asyncio.get_event_loop().time() - t0) * 1000)
            sr = StepResult(
                step_name   = step.name,
                status      = StepStatus.FAILED,
                error       = str(e),
                duration_ms = duration,
                timestamp   = _now(),
            )
            logger.error(f"  ✗ [{exec_id}] {step.name}: {e}")
            await self._publish("soar.step.failed", {
                "execution_id": exec_id, "step": step.name, "error": str(e)
            })
        return sr

    async def _rollback(self, completed: list, result: PlaybookResult, exec_id: str):
        """Rolls back completed steps in reverse order."""
        if not completed:
            return
        logger.warning(f"[{exec_id}] Rolling back {len(completed)} steps…")
        for step, ctx in reversed(completed):
            if step.rollback_action:
                try:
                    kwargs = step.rollback_args_builder(ctx) if step.rollback_args_builder else {}
                    await step.rollback_action(**kwargs)
                    result.step_results.append(StepResult(
                        step_name=f"ROLLBACK:{step.name}",
                        status=StepStatus.ROLLED_BACK,
                        timestamp=_now()
                    ))
                    logger.info(f"  ↩ [{exec_id}] Rolled back: {step.name}")
                except Exception as e:
                    logger.error(f"  ✗ [{exec_id}] Rollback failed for {step.name}: {e}")

    # ── List / Status ────────────────────────────────────────────────────────

    def list_playbooks(self) -> List[dict]:
        return [{
            "id": pb.id, "name": pb.name, "description": pb.description,
            "triggers": pb.trigger_conditions, "severity": pb.severity,
            "requires_approval": pb.requires_approval, "tags": pb.tags,
            "steps": [s.name for s in pb.steps]
        } for pb in self.playbooks.values()]

    def get_execution_history(self, limit: int = 20) -> List[dict]:
        with sqlite3.connect(self.db_path) as conn:
            rows = conn.execute(
                "SELECT * FROM playbook_executions ORDER BY started_at DESC LIMIT ?", (limit,)
            ).fetchall()
        cols = ["execution_id","playbook_id","playbook_name","status","context",
                "step_results","started_at","completed_at","analyst","error"]
        return [dict(zip(cols, r)) for r in rows]
