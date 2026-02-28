"""
Natural Language Analyst Endpoint
===================================
POST /api/analyst/query   — RAG-augmented SOC query with SSE streaming
GET  /api/analyst/suggestions — 5 smart suggestions based on active threats
"""

import asyncio
import json
import logging
from datetime import datetime, timezone
from typing import AsyncIterator, List

from fastapi import APIRouter, Depends, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from api.db import get_db, Alert

logger = logging.getLogger("NLEndpoint")
router = APIRouter(prefix="/api/analyst", tags=["analyst"])

# ── Pydantic models ───────────────────────────────────────────────────────────

class NLQueryRequest(BaseModel):
    question:       str  = Field(..., min_length=3, max_length=2000)
    context_window: int  = Field(default=100, ge=1, le=500)

class SuggestionResponse(BaseModel):
    suggestions: List[str]

# ── Helpers ───────────────────────────────────────────────────────────────────

def _get_llm():
    """Lazy-import LLMEngine from the running core singleton."""
    try:
        from core.sentinel_core import core
        if core.llm_engine:
            return core.llm_engine
    except Exception:
        pass
    # Fallback: direct instantiation
    from ai_brain.llm_engine import LLMEngine
    return LLMEngine()

def _recent_alerts(session: Session, limit: int) -> List[dict]:
    """Pull the last `limit` alerts from SQLite."""
    rows = (
        session.query(Alert)
        .order_by(Alert.timestamp.desc())
        .limit(limit)
        .all()
    )
    return [
        {
            "id":         r.id,
            "timestamp":  r.timestamp.isoformat() if r.timestamp else "",
            "source_ip":  r.source_ip or "",
            "event_type": r.event_type or "",
            "severity":   r.severity,
            "status":     r.status,
            "reasoning":  r.reasoning or "",
        }
        for r in rows
    ]

def _build_rag_prompt(question: str, alerts: List[dict]) -> str:
    alert_block = "\n".join(
        f"[{a['timestamp'][:19]}] {a['event_type']} from {a['source_ip']} "
        f"(severity={a['severity']}, status={a['status']})"
        for a in alerts[:50]
    )
    return (
        "You are SentinelAI, an expert SOC analyst AI assistant.\n\n"
        f"### Recent Alert Context ({len(alerts)} alerts)\n"
        f"{alert_block}\n\n"
        f"### Analyst Question\n{question}\n\n"
        "Answer concisely and technically. Cite specific IPs, event types, "
        "severity scores, and MITRE ATT&CK techniques where relevant. "
        "If recommending actions, format them as numbered steps."
    )

async def _token_stream(llm, prompt: str) -> AsyncIterator[str]:
    """
    Simulates streaming by breaking the LLM response into chunks.
    When Ollama streaming is enabled, swap this for a real streaming call.
    """
    # Try real Ollama streaming first
    import httpx
    from ai_brain.llm_engine import OLLAMA_URL

    url     = f"{OLLAMA_URL}/api/generate"
    payload = {"model": llm.model, "prompt": prompt, "stream": True}

    try:
        async with httpx.AsyncClient(timeout=90.0) as client:
            async with client.stream("POST", url, json=payload) as resp:
                resp.raise_for_status()
                async for line in resp.aiter_lines():
                    if line:
                        try:
                            chunk = json.loads(line)
                            token = chunk.get("response", "")
                            if token:
                                yield token
                            if chunk.get("done"):
                                break
                        except json.JSONDecodeError:
                            pass
    except Exception:
        # Offline fallback — batch response split into tokens
        try:
            full = await llm.answer_question(prompt)
        except Exception:
            full = (
                "⚠️ AI analysis unavailable (Ollama offline). "
                "Based on the alert context, please review the events manually."
            )
        words = full.split()
        for i, word in enumerate(words):
            yield word + (" " if i < len(words) - 1 else "")
            await asyncio.sleep(0.02)

# ── SSE helpers ───────────────────────────────────────────────────────────────

def _sse(event: str, data: str) -> str:
    return f"event: {event}\ndata: {data}\n\n"

async def _stream_response(question: str, alerts: List[dict]) -> AsyncIterator[str]:
    llm    = _get_llm()
    prompt = _build_rag_prompt(question, alerts)

    yield _sse("start", json.dumps({
        "question": question,
        "context_alerts": len(alerts),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }))

    buffer = ""
    async for token in _token_stream(llm, prompt):
        buffer += token
        yield _sse("token", json.dumps({"text": token}))

    # Generate follow-up suggestions from the completed answer
    follow_ups = _derive_followups(question, buffer)
    yield _sse("complete", json.dumps({
        "full_response": buffer,
        "follow_up_suggestions": follow_ups,
    }))

def _derive_followups(question: str, answer: str) -> List[str]:
    """Heuristic follow-up suggestions — in production replace with LLM call."""
    q = question.lower()
    followups = []

    if any(w in q for w in ["ip", "source", "attacker"]):
        followups.append("Show me all events from this IP in the last 24 hours")
        followups.append("What MITRE techniques has this attacker used?")
    if "brute" in q or "login" in q or "auth" in q:
        followups.append("Which accounts were successfully compromised?")
        followups.append("Run credential stuffing playbook on this IP")
    if "ransom" in q or "encr" in q:
        followups.append("Which hosts show lateral movement from this infection?")
        followups.append("Show disk snapshot and PCAP evidence")
    if "honey" in q:
        followups.append("Show the attacker's full profile and geolocation")
        followups.append("What honeytokens were accessed in the last 7 days?")
    if not followups:
        followups = [
            "Summarize the top 5 threats from the last hour",
            "Show me all critical alerts from today",
            "Which source IP has the highest severity score?",
        ]
    return followups[:3]

# ── Routes ────────────────────────────────────────────────────────────────────

@router.post("/query")
async def analyst_query(
    request: NLQueryRequest,
    session: Session = Depends(get_db),
):
    """
    Stream an AI-powered SOC answer via Server-Sent Events.

    Response format:
    - event: start   — query metadata
    - event: token   — incremental text
    - event: complete — full_response + follow-up suggestions
    """
    alerts = _recent_alerts(session, request.context_window)

    return StreamingResponse(
        _stream_response(request.question, alerts),
        media_type="text/event-stream",
        headers={
            "Cache-Control":               "no-cache",
            "X-Accel-Buffering":           "no",
            "Access-Control-Allow-Origin": "*",
        },
    )


@router.get("/suggestions", response_model=SuggestionResponse)
async def analyst_suggestions(session: Session = Depends(get_db)):
    """
    Returns 5 context-aware query suggestions based on current active threats.
    """
    alerts = _recent_alerts(session, 50)

    # Count by event type
    type_counts: dict = {}
    for a in alerts:
        et = a["event_type"]
        type_counts[et] = type_counts.get(et, 0) + 1

    top_types = sorted(type_counts, key=type_counts.get, reverse=True)[:3]

    # Build threat-specific suggestions
    suggestions = []
    for et in top_types:
        suggestions.append(f"Analyze all '{et}' events from the last 6 hours")

    # High severity
    high = [a for a in alerts if (a.get("severity") or 0) >= 7]
    if high:
        suggestions.append(
            f"Which of the {len(high)} high-severity alerts need immediate action?"
        )

    # New / unacknowledged
    new_count = sum(1 for a in alerts if a.get("status") == "NEW")
    if new_count:
        suggestions.append(f"Summarise the {new_count} unacknowledged alerts")

    # Fallback defaults
    defaults = [
        "What are the top attacker IPs in the last 24 hours?",
        "Show me the current MITRE ATT&CK kill chain coverage",
        "Which honeytokens were triggered today?",
        "Are there any signs of lateral movement?",
        "Give me an executive summary of today's security posture",
    ]
    for d in defaults:
        if len(suggestions) >= 5:
            break
        if d not in suggestions:
            suggestions.append(d)

    return SuggestionResponse(suggestions=suggestions[:5])
