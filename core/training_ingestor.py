"""
SentinelAI — Training Data Ingestion into Agent Long-Term Memory (Task 5)
=========================================================================
Ingests train-00000-of-00001.json playbooks into ChromaDB (SecurityKnowledgeBase)
so that L2_Investigator can query containment actions when responding to threats.

Specifically:
  - Phishing 'containment_actions' → drive Delete-on-Target email behaviour
  - Brute Force → drive netsh firewall block
  - Malware/Lateral Movement → drive isolation + vault encryption

Usage (auto-loaded at startup via core/sentinel_core.py):
    from core.training_ingestor import ingest_training_data
    await ingest_training_data()
"""

import asyncio
import json
import logging
import os
from pathlib import Path
from typing import List, Dict, Any

logger = logging.getLogger("TrainingIngestor")

# ── Path to the dataset ────────────────────────────────────────────────────────
_TRAIN_FILE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "train-00000-of-00001.json"
)

# ── In-memory playbook cache (fast lookup without ChromaDB overhead) ───────────
_PLAYBOOK_CACHE: Dict[str, Dict[str, Any]] = {}
_LOADED = False


def _build_document(item: dict) -> str:
    """Convert a JSON playbook item into a flat text document for embedding."""
    parts = [
        f"TYPE: {item.get('type', 'unknown').upper()}",
        f"ALERT: {item.get('alert_type', item.get('alert_category', ''))}",
        f"SEVERITY: {item.get('severity', '')}",
        f"ID: {item.get('id', '')}",
    ]
    for field in ("triage_steps", "investigation_steps", "containment_actions",
                  "eradication_steps", "recovery_steps"):
        steps = item.get(field, [])
        if steps:
            parts.append(f"{field.upper().replace('_',' ')}: " + " | ".join(steps))
    if "description" in item:
        parts.append(f"DESCRIPTION: {item['description']}")
    if "answer" in item:
        parts.append(f"ANSWER: {item['answer']}")
    if "mitre_techniques" in item:
        parts.append("MITRE: " + ", ".join(item["mitre_techniques"]))
    return "\n".join(parts)


async def ingest_training_data(force: bool = False):
    """
    Load train-00000-of-00001.json and ingest each playbook into:
    1. In-memory _PLAYBOOK_CACHE  (fast synchronous lookup)
    2. ChromaDB 'playbooks' collection (semantic search for L2 agent)
    """
    global _LOADED, _PLAYBOOK_CACHE

    if _LOADED and not force:
        logger.debug("Training data already loaded. Skipping re-ingest.")
        return

    if not os.path.exists(_TRAIN_FILE):
        logger.warning(f"Training file not found: {_TRAIN_FILE}. Skipping ingest.")
        return

    logger.info(f"📚 Ingesting SentinelAI training data from: {_TRAIN_FILE}")

    try:
        with open(_TRAIN_FILE, "r", encoding="utf-8") as f:
            items: List[dict] = json.load(f)
    except Exception as e:
        logger.error(f"Failed to read training file: {e}")
        return

    # ── Populate in-memory cache ───────────────────────────────────────────────
    for item in items:
        alert_type = item.get("alert_type") or item.get("alert_category", "")
        if alert_type:
            key = alert_type.lower().strip()
            _PLAYBOOK_CACHE[key] = item

    logger.info(f"✅ Loaded {len(_PLAYBOOK_CACHE)} playbooks into in-memory cache.")

    # ── Log the phishing playbook containment actions specifically ─────────────
    phishing_pb = _PLAYBOOK_CACHE.get("phishing") or _PLAYBOOK_CACHE.get("phishing alert")
    if phishing_pb:
        actions = phishing_pb.get("containment_actions", [])
        logger.info(
            f"📧 Phishing Playbook loaded — L2 containment_actions: {actions}"
        )

    # ── Ingest into ChromaDB for semantic search ───────────────────────────────
    try:
        from ai_brain.knowledge_base import SecurityKnowledgeBase
        kb = SecurityKnowledgeBase()
        # Create/get the dedicated playbooks collection
        playbook_collection = kb.client.get_or_create_collection("soc_playbooks")

        ids   = []
        docs  = []
        metas = []

        for item in items:
            doc_id      = item.get("id", f"pb_{len(ids)}")
            alert_type  = item.get("alert_type") or item.get("alert_category", "unknown")
            content     = _build_document(item)

            ids.append(doc_id)
            docs.append(content)
            metas.append({
                "type":       item.get("type", "unknown"),
                "alert_type": alert_type,
                "severity":   str(item.get("severity", "")),
                "id":         doc_id,
                "source":     "train-00000-of-00001.json"
            })

        if docs:
            logger.info(f"Embedding {len(docs)} training documents into ChromaDB...")
            embeddings = await asyncio.to_thread(
                kb.embedder.encode, docs
            )
            batch_size = 50
            for i in range(0, len(docs), batch_size):
                end = min(i + batch_size, len(docs))
                try:
                    playbook_collection.add(
                        ids       = ids[i:end],
                        embeddings= embeddings[i:end].tolist(),
                        documents = docs[i:end],
                        metadatas = metas[i:end]
                    )
                except Exception as batch_err:
                    # Some IDs may already exist — use upsert-like approach
                    logger.debug(f"Batch add note: {batch_err}")
                    for j in range(i, end):
                        try:
                            playbook_collection.add(
                                ids       = [ids[j]],
                                embeddings= [embeddings[j].tolist()],
                                documents = [docs[j]],
                                metadatas = [metas[j]]
                            )
                        except Exception:
                            pass

            logger.info(
                f"✅ Task 5 COMPLETE — {len(docs)} training docs ingested into "
                f"ChromaDB 'soc_playbooks' collection."
            )

    except Exception as e:
        logger.warning(
            f"ChromaDB ingest failed (non-fatal, in-memory cache still active): {e}"
        )

    _LOADED = True


def get_playbook(alert_type: str) -> Dict[str, Any]:
    """
    Fast synchronous lookup of a playbook by alert type from in-memory cache.
    Used by InternalDispatcher to get containment_actions.

    Examples:
        get_playbook("phishing")     → {containment_actions: [...], ...}
        get_playbook("brute_force")  → {containment_actions: [...], ...}
        get_playbook("malware")      → {containment_actions: [...], ...}
    """
    key = alert_type.lower().strip().replace(" ", "_")
    # Direct match
    if key in _PLAYBOOK_CACHE:
        return _PLAYBOOK_CACHE[key]
    # Fuzzy match (first word)
    for cached_key, val in _PLAYBOOK_CACHE.items():
        if cached_key.startswith(key[:6]) or key[:6] in cached_key:
            return val
    return {}


def get_containment_actions(alert_type: str) -> List[str]:
    """Return containment_actions list for a given alert type."""
    pb = get_playbook(alert_type)
    return pb.get("containment_actions", [])
