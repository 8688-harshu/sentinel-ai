import asyncio
import logging
import json
import httpx
import os
import time
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta
from pydantic import BaseModel, Field

# ChromaDB & Embeddings
try:
    import chromadb
except Exception:
    chromadb = None
try:
    from sentence_transformers import SentenceTransformer
except ImportError:
    SentenceTransformer = None


# Redis (for caching prompts if needed, though RAG implies direct lookup)
# We won't use Redis strictly here for simplicity unless requested, 
# but will use in-memory caching for now as fall-back.

logger = logging.getLogger("KnowledgeBase")
logging.basicConfig(level=logging.INFO)

# --- MODELS ---
class ThreatProfile(BaseModel):
    name: str
    description: str
    country: str
    targets: List[str]
    tools: List[str]

class KnowledgeItem(BaseModel):
    content: str
    metadata: Dict[str, Any]
    score: float = 0.0

# --- DATA: Hardcoded Threat Actors (Top 20 Placeholder) ---
THREAT_ACTORS = [
    {
        "name": "APT28 (Fancy Bear)",
        "description": "Russian cyber espionage group targeting government, military, and security organizations.",
        "country": "Russia",
        "targets": ["Government", "Military", "NATO"],
        "tools": ["X-Agent", "X-Tunnel", "WinIDS", "Foozer"]
    },
    {
        "name": "Lazarus Group",
        "description": "North Korean state-sponsored cyber threat group known for financial theft and espionage.",
        "country": "North Korea",
        "targets": ["Banks", "Cryptocurrency", "Media", "Defense"],
        "tools": ["Manuscrypt", "Bankshot", "Fallchill"]
    },
    {
        "name": "Scattered Spider",
        "description": "Cybercriminal group targeting telecommunications and BPO organizations for SIM swapping and ransomware.",
        "country": "Unknown",
        "targets": ["Telecom", "BPO", "Technology"],
        "tools": ["BlackCat/ALPHV", "AveMaria", "Raccoon Stealer"]
    },
    # ... (17 more would go here in prod) ...
]

class SecurityKnowledgeBase:
    """
    RAG Knowledge Base using ChromaDB.
    Stores MITRE ATT&CK, Threat Actors, CVEs, Sigma Rules, and Sentinel History.
    """
    def __init__(self, persistence_path="chroma_db", chroma_client=None, embedder=None):
        chromadb = None
        try:
             import chromadb
        except Exception:
             pass

        try:
            from sentence_transformers import SentenceTransformer
        except ImportError:
            SentenceTransformer = None

        
        # MOCK CLASS DEFS
        class MockCollection:
            def add(self, *args, **kwargs): pass
            def query(self, *args, **kwargs): return {'documents': [], 'metadatas': [], 'distances': []}
            def get_or_create_collection(self, *args, **kwargs): return self
        class MockClient:
            def get_or_create_collection(self, *args, **kwargs):
                return MockCollection()

        if chroma_client:
            self.client = chroma_client
        else:
            if chromadb:
                try:
                    self.client = chromadb.PersistentClient(path=persistence_path)
                except Exception:
                    logger.warning("ChromaDB Client Init Failed. Using Mock.")
                    self.client = MockClient()
            else:
                logger.warning("ChromaDB Import Failed/Missing. Using Mock.")
                self.client = MockClient()

        if embedder:
            self.embedder = embedder
        else:
            self.embedder = SentenceTransformer('all-MiniLM-L6-v2')
        
        # Collections
        self.mitre_collection = self.client.get_or_create_collection("mitre_attack")
        self.actor_collection = self.client.get_or_create_collection("threat_actors")
        self.cve_collection = self.client.get_or_create_collection("cve_database")
        self.sigma_collection = self.client.get_or_create_collection("sigma_rules")
        self.history_collection = self.client.get_or_create_collection("sentinel_history")
        
        logger.info("Knowledge Base Initialized (ChromaDB).")

    async def ingest_mitre_attack(self):
        """Fetches MITRE Enterprise ATT&CK JSON and ingests Techniques."""
        url = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
        logger.info(f"Fetching MITRE ATT&CK data from {url}...")
        
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(url, timeout=30)
                if resp.status_code != 200:
                    logger.error(f"Failed to fetch MITRE data: {resp.status_code}")
                    return

                data = resp.json()
                objects = data.get("objects", [])
                
                techniques = []
                ids = []
                metadatas = []
                embeddings = []

                logger.info(f"Processing {len(objects)} STIX objects...")
                
                for obj in objects:
                    if obj.get("type") == "attack-pattern" and not obj.get("revoked"):
                        name = obj.get("name", "Unknown")
                        desc = obj.get("description", "")
                        mitre_id = ""
                        # Find external ID (e.g., T1059)
                        for ref in obj.get("external_references", []):
                            if ref.get("source_name") == "mitre-attack":
                                mitre_id = ref.get("external_id")
                                break
                        
                        if not mitre_id: continue

                        # Prepare for Vector DB
                        content = f"{mitre_id}: {name}\n{desc}"
                        techniques.append(content)
                        ids.append(mitre_id)
                        metadatas.append({
                            "source": "MITRE",
                            "type": "Technique",
                            "name": name,
                            "id": mitre_id
                        })
                        
                        # Batch embedding to avoid timeout? 
                        # For now, simplistic
                
                if techniques:
                    logger.info(f"Embedding {len(techniques)} MITRE Techniques... (This may take a moment)")
                    # Generate Embeddings locally
                    embeddings = self.embedder.encode(techniques).tolist()
                    
                    # Add to Chroma
                    # Batching is better for large sets
                    batch_size = 100
                    for i in range(0, len(techniques), batch_size):
                        end = min(i + batch_size, len(techniques))
                        self.mitre_collection.add(
                            ids=ids[i:end],
                            embeddings=embeddings[i:end],
                            documents=techniques[i:end],
                            metadatas=metadatas[i:end]
                        )
                    logger.info("MITRE ATT&CK Ingestion Complete.")

        except Exception as e:
            logger.error(f"MITRE Ingestion Error: {e}")

    async def ingest_threat_actors(self):
        """Ingests hardcoded Threat Actor profiles."""
        logger.info("Ingesting Threat Actor Profiles...")
        ids = []
        docs = []
        metas = []
        embeddings = []

        for actor in THREAT_ACTORS:
            content = f"Actor: {actor['name']}\nOrigin: {actor['country']}\nTargets: {', '.join(actor['targets'])}\nTools: {', '.join(actor['tools'])}\nDescription: {actor['description']}"
            
            ids.append(actor["name"].replace(" ", "_"))
            docs.append(content)
            metas.append({"type": "APT", "name": actor["name"]})
        
        if docs:
            embeddings = self.embedder.encode(docs).tolist()
            self.actor_collection.add(
                ids=ids,
                embeddings=embeddings,
                documents=docs,
                metadatas=metas
            )
            logger.info(f"Ingested {len(docs)} Threat Actors.")

    async def search(self, query: str, collection_name: str = "mitre_attack", n_results: int = 5) -> List[Dict[str, Any]]:
        """Generic Semantic Search."""
        try:
            coll = getattr(self, f"{collection_name}_collection", None)
            if not coll:
                # Fallback mapping
                if collection_name == "mitre": coll = self.mitre_collection
                elif collection_name == "actors": coll = self.actor_collection
                elif collection_name == "history": coll = self.history_collection
                else: return []

            query_vec = self.embedder.encode(query).tolist()
            results = coll.query(
                query_embeddings=[query_vec],
                n_results=n_results
            )
            
            output = []
            if results['documents']:
                for i, doc in enumerate(results['documents'][0]):
                    output.append({
                        "content": doc,
                        "metadata": results['metadatas'][0][i],
                        "score": results['distances'][0][i] if 'distances' in results else 0
                    })
            return output

        except Exception as e:
            logger.error(f"Search Error ({collection_name}): {e}")
            return []

    async def add_alert_to_history(self, alert: dict):
        """Learns from alerts."""
        try:
            alert_id = str(alert.get("id", datetime.utcnow().timestamp()))
            content = json.dumps(alert, default=str)
            vec = self.embedder.encode(content).tolist()
            
            self.history_collection.add(
                ids=[alert_id],
                embeddings=[vec],
                documents=[content],
                metadatas=[{"type": "alert", "timestamp": alert.get("timestamp", "")}]
            )
            logger.info(f"Learned from Alert {alert_id}")
        except Exception as e:
            logger.error(f"History Add Error: {e}")

    async def get_threat_context(self, ip: str, event_type: str) -> str:
        """
        Retrieves comprehensive context for creating an LLM Prompt.
        """
        # 1. Search MITRE for Event Type
        mitre_hits = await self.search(event_type, "mitre", n_results=3)
        mitre_ctx = "\n".join([f"- {h['content'][:300]}..." for h in mitre_hits])

        # 2. Search Threat Actors known for this logic
        actor_hits = await self.search(event_type, "actors", n_results=2)
        actor_ctx = "\n".join([f"- {h['content']}" for h in actor_hits])

        # 3. Search Historical Alerts
        history_hits = await self.search(f"{ip} {event_type}", "history", n_results=2)
        history_ctx = "\n".join([f"- {h['content'][:200]}..." for h in history_hits])

        context = (
            f"--- THREAT CONTEXT ---\n"
            f"RELEVANT MITRE ATT&CK TECHNIQUES:\n{mitre_ctx}\n\n"
            f"POTENTIAL THREAT ACTORS:\n{actor_ctx}\n\n"
            f"HISTORICAL SENTINEL ALERTS:\n{history_ctx}\n"
        )
        return context

# Test Stub
if __name__ == "__main__":
    async def main():
        kb = SecurityKnowledgeBase()
        await kb.ingest_threat_actors()
        # await kb.ingest_mitre_attack() # Uncomment to run full ingest (takes time)
        
        ctx = await kb.get_threat_context("10.10.10.5", "Brute Force SSH")
        print(ctx)

    asyncio.run(main())
