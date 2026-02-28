"""
╔══════════════════════════════════════════════════════════════════╗
║          SentinelAI — Universal Dataset Ingestion Tool           ║
║  Supports: CSV logs, HuggingFace datasets, JSON IOC lists,       ║
║            PCAP files, Sigma YAML rules, CVE JSON feeds          ║
╚══════════════════════════════════════════════════════════════════╝

Usage:
    python ingest_dataset.py --type csv       --file path/to/dataset.csv  --target ml
    python ingest_dataset.py --type huggingface --name AYI-NEDJIMI/soc-analyst-en --target rag
    python ingest_dataset.py --type json_ioc  --file path/to/iocs.json    --target threatintel
    python ingest_dataset.py --type sigma     --folder path/to/rules/      --target sigma
    python ingest_dataset.py --type kaggle    --file path/to/dataset.csv  --target both
"""

import argparse
import asyncio
import csv
import json
import logging
import os
import sqlite3
import sys
from datetime import datetime
from pathlib import Path

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("DatasetIngestion")

# ─────────────────────────────────────────────────────────────────────────────
# TARGET 1: ML Training — IsolationForest via UEBA Engine
# ─────────────────────────────────────────────────────────────────────────────

class MLDatasetIngester:
    """
    Ingests CSV log datasets INTO the UEBA behavioral baseline (ueba.db).
    Supports Kaggle Cyber_Security_Analyst format and KDD99-style CSVs.
    """
    REQUIRED_COLS_MAP = {
        # Kaggle Cyber_Security_Analyst typical columns
        "timestamp": ["timestamp", "time", "datetime", "date"],
        "source_ip": ["source_ip", "src_ip", "ip", "source", "SrcIP", "src"],
        "event_type": ["event_type", "type", "attack_type", "label", "class", "category"],
        "outcome":    ["outcome", "result", "status", "label"],
    }

    def __init__(self, db_path="ueba.db"):
        self.db_path = db_path

    def _find_col(self, headers, col_type):
        """Find column name from headers using aliases."""
        for alias in self.REQUIRED_COLS_MAP.get(col_type, []):
            for h in headers:
                if alias.lower() in h.lower():
                    return h
        return None

    def ingest_csv(self, filepath: str, label_col: str = None, max_rows: int = 50000):
        """
        Reads a CSV file and stores events into ueba.db event_history table.
        This gives the IsolationForest real training data to learn from.
        """
        logger.info(f"📊 Ingesting CSV for ML training: {filepath}")

        try:
            from ml.feature_extractor import FeatureExtractor
            extractor = FeatureExtractor()
        except ImportError:
            logger.error("Cannot import FeatureExtractor. Run from sentinel_ai/ root.")
            return

        conn = sqlite3.connect(self.db_path)
        conn.execute('''CREATE TABLE IF NOT EXISTS event_history
                        (entity_id TEXT, features_json TEXT, timestamp TEXT, label TEXT)''')
        conn.execute("CREATE INDEX IF NOT EXISTS idx_entity ON event_history (entity_id)")

        inserted = 0
        skipped  = 0

        with open(filepath, newline='', encoding='utf-8', errors='replace') as f:
            reader = csv.DictReader(f)
            headers = reader.fieldnames or []

            # Auto-detect columns
            ts_col   = self._find_col(headers, "timestamp")
            ip_col   = self._find_col(headers, "source_ip")
            evt_col  = self._find_col(headers, "event_type")
            out_col  = self._find_col(headers, "outcome")

            logger.info(f"  Columns detected: timestamp={ts_col}, ip={ip_col}, event={evt_col}, outcome={out_col}")

            rows_to_insert = []
            for i, row in enumerate(reader):
                if i >= max_rows:
                    logger.info(f"  Max rows ({max_rows}) reached, stopping.")
                    break

                # Build a normalized event dict
                event = {
                    "timestamp":  row.get(ts_col,  datetime.utcnow().isoformat()) if ts_col  else datetime.utcnow().isoformat(),
                    "source_ip":  row.get(ip_col,  "0.0.0.0")                    if ip_col  else "0.0.0.0",
                    "event_type": row.get(evt_col, "UNKNOWN")                    if evt_col else "UNKNOWN",
                    "outcome":    row.get(out_col, "")                            if out_col else "",
                    "raw_log":    json.dumps(row),
                }

                entity_id = event["source_ip"] or "unknown"
                if entity_id in ("0.0.0.0", "", None):
                    skipped += 1
                    continue

                try:
                    features = extractor.extract_features(event)
                    label    = row.get(label_col, "unknown") if label_col else event.get("event_type", "unknown")
                    rows_to_insert.append((entity_id, json.dumps(features), event["timestamp"], label))
                    inserted += 1
                except Exception as e:
                    skipped += 1
                    continue

                # Batch commit every 1000 rows
                if len(rows_to_insert) >= 1000:
                    conn.executemany(
                        "INSERT INTO event_history (entity_id, features_json, timestamp, label) VALUES (?, ?, ?, ?)",
                        rows_to_insert
                    )
                    conn.commit()
                    rows_to_insert = []
                    logger.info(f"  Progress: {inserted} rows inserted...")

            if rows_to_insert:
                conn.executemany(
                    "INSERT INTO event_history (entity_id, features_json, timestamp, label) VALUES (?, ?, ?, ?)",
                    rows_to_insert
                )
                conn.commit()

        conn.close()
        logger.info(f"✅ ML Ingestion complete: {inserted} events inserted, {skipped} skipped → ueba.db")
        logger.info(f"   IsolationForest will use this data on next re-train (every 50 events per entity).")


# ─────────────────────────────────────────────────────────────────────────────
# TARGET 2: RAG Knowledge Base — ChromaDB
# ─────────────────────────────────────────────────────────────────────────────

class RAGDatasetIngester:
    """
    Ingests text-based datasets INTO ChromaDB for RAG context.
    Supports: HuggingFace datasets, plain text, JSON, CSV.
    """

    def __init__(self):
        self.client   = None
        self.embedder = None
        self._init_chroma()

    def _init_chroma(self):
        try:
            import chromadb
            from sentence_transformers import SentenceTransformer
            self.client   = chromadb.PersistentClient(path="chroma_db")
            self.embedder = SentenceTransformer("all-MiniLM-L6-v2")
            logger.info("✅ ChromaDB + SentenceTransformer ready")
        except ImportError as e:
            logger.error(f"ChromaDB/SentenceTransformer not installed: {e}")

    def ingest_huggingface(self, dataset_name: str, split: str = "train",
                            text_col: str = None, max_rows: int = 10000,
                            collection_name: str = "custom_knowledge"):
        """
        Pulls a HuggingFace dataset and adds it to ChromaDB.
        Example: ingest_huggingface('AYI-NEDJIMI/soc-analyst-en')
        """
        if not self.client:
            logger.error("ChromaDB not initialized.")
            return

        try:
            from datasets import load_dataset
        except ImportError:
            logger.error("Install datasets: pip install datasets")
            return

        logger.info(f"📥 Loading HuggingFace dataset: {dataset_name} (split={split})...")
        try:
            ds = load_dataset(dataset_name, split=split, trust_remote_code=True)
        except Exception as e:
            logger.error(f"Failed to load dataset: {e}")
            return

        # Auto-detect text column
        cols = ds.column_names
        logger.info(f"  Available columns: {cols}")

        if not text_col:
            # Try common column names
            for candidate in ["text", "content", "description", "question", "answer", "instruction", "input", "output"]:
                if candidate in cols:
                    text_col = candidate
                    break
            if not text_col:
                text_col = cols[0]  # fallback to first column

        logger.info(f"  Using text column: '{text_col}'")

        collection = self.client.get_or_create_collection(collection_name)

        batch_docs  = []
        batch_ids   = []
        batch_metas = []
        inserted = 0

        for i, row in enumerate(ds):
            if i >= max_rows:
                break

            text = str(row.get(text_col, "")).strip()
            if not text or len(text) < 10:
                continue

            # If there are multiple meaningful cols, combine them
            for extra_col in cols:
                if extra_col != text_col and extra_col in ["answer", "output", "response", "explanation"]:
                    extra = str(row.get(extra_col, "")).strip()
                    if extra:
                        text = f"{text}\n→ {extra}"

            batch_docs.append(text[:2000])  # ChromaDB doc size limit
            batch_ids.append(f"{dataset_name}_{i}")
            batch_metas.append({
                "source": dataset_name,
                "type": "custom_dataset",
                "row_index": i
            })
            inserted += 1

            # Batch embed and insert every 100
            if len(batch_docs) >= 100:
                self._flush_batch(collection, batch_docs, batch_ids, batch_metas)
                batch_docs, batch_ids, batch_metas = [], [], []
                logger.info(f"  Progress: {inserted} rows embedded...")

        if batch_docs:
            self._flush_batch(collection, batch_docs, batch_ids, batch_metas)

        logger.info(f"✅ RAG Ingestion complete: {inserted} entries → ChromaDB collection '{collection_name}'")
        logger.info(f"   LLM will now use this knowledge when analyzing alerts.")

    def ingest_csv_as_knowledge(self, filepath: str, text_cols: list = None,
                                 collection_name: str = "custom_knowledge", max_rows: int = 5000):
        """Ingests a CSV file into ChromaDB RAG."""
        if not self.client:
            return

        logger.info(f"📊 Ingesting CSV into RAG: {filepath}")
        collection = self.client.get_or_create_collection(collection_name)

        batch_docs, batch_ids, batch_metas = [], [], []
        inserted = 0

        with open(filepath, newline='', encoding='utf-8', errors='replace') as f:
            reader = csv.DictReader(f)
            headers = reader.fieldnames or []
            if not text_cols:
                text_cols = headers  # use all columns

            for i, row in enumerate(reader):
                if i >= max_rows:
                    break
                text = " | ".join(f"{k}: {v}" for k, v in row.items() if k in text_cols and v)
                if len(text) < 10:
                    continue

                batch_docs.append(text[:2000])
                batch_ids.append(f"csv_{Path(filepath).stem}_{i}")
                batch_metas.append({"source": filepath, "type": "csv_knowledge", "row": i})
                inserted += 1

                if len(batch_docs) >= 100:
                    self._flush_batch(collection, batch_docs, batch_ids, batch_metas)
                    batch_docs, batch_ids, batch_metas = [], [], []

        if batch_docs:
            self._flush_batch(collection, batch_docs, batch_ids, batch_metas)

        logger.info(f"✅ CSV RAG Ingestion: {inserted} rows → collection '{collection_name}'")

    def ingest_json_knowledge(self, filepath: str, text_key: str = "description",
                               collection_name: str = "custom_knowledge"):
        """Ingests a JSON array of objects into ChromaDB."""
        if not self.client:
            return

        with open(filepath, encoding='utf-8') as f:
            data = json.load(f)

        if isinstance(data, dict):
            data = data.get("data", data.get("results", [data]))

        collection = self.client.get_or_create_collection(collection_name)
        batch_docs, batch_ids, batch_metas = [], [], []

        for i, item in enumerate(data):
            text = item.get(text_key, str(item))[:2000]
            batch_docs.append(text)
            batch_ids.append(f"json_{i}")
            batch_metas.append({"source": filepath, "type": "json_knowledge"})

            if len(batch_docs) >= 100:
                self._flush_batch(collection, batch_docs, batch_ids, batch_metas)
                batch_docs, batch_ids, batch_metas = [], [], []

        if batch_docs:
            self._flush_batch(collection, batch_docs, batch_ids, batch_metas)
        logger.info(f"✅ JSON RAG Ingestion: {len(data)} items → '{collection_name}'")

    def _flush_batch(self, collection, docs, ids, metas):
        embeddings = self.embedder.encode(docs).tolist()
        collection.add(ids=ids, embeddings=embeddings, documents=docs, metadatas=metas)


# ─────────────────────────────────────────────────────────────────────────────
# TARGET 3: Threat Intel DB — IOC Lists
# ─────────────────────────────────────────────────────────────────────────────

class ThreatIntelIngester:
    """
    Ingests IOC lists (IPs, hashes, URLs, domains) into threat_intel.db.
    Supports: plain text lists, JSON arrays, CSV.
    """

    def __init__(self, db_path="threat_intel.db"):
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute('''CREATE TABLE IF NOT EXISTS iocs
                            (value TEXT PRIMARY KEY, ioc_type TEXT, malicious BOOLEAN,
                             confidence REAL, tags TEXT, threat_actors TEXT,
                             first_seen TEXT, last_seen TEXT, sources TEXT,
                             raw_data TEXT, last_updated TEXT)''')
            conn.execute("CREATE INDEX IF NOT EXISTS idx_type ON iocs (ioc_type)")

    def ingest_ip_list(self, filepath: str, source_name: str = "Custom Dataset",
                        confidence: float = 80.0, tags: list = None):
        """Ingests a plain text file of IPs (one per line) into threat_intel.db."""
        tags = tags or ["custom", "blocklist"]
        logger.info(f"🌐 Ingesting IP blocklist: {filepath}")

        with open(filepath, encoding='utf-8') as f:
            lines = [l.strip() for l in f if l.strip() and not l.startswith('#')]

        now = datetime.utcnow().isoformat()
        rows = []
        for ip in lines:
            # Basic IP validation
            parts = ip.split('.')
            if len(parts) == 4:
                rows.append((ip, "ip", True, confidence, json.dumps(tags),
                             json.dumps([]), now, now, json.dumps([source_name]),
                             json.dumps({}), now))

        with sqlite3.connect(self.db_path) as conn:
            conn.executemany('''INSERT INTO iocs VALUES (?,?,?,?,?,?,?,?,?,?,?)
                                ON CONFLICT(value) DO UPDATE SET
                                last_seen=excluded.last_seen,
                                confidence=MAX(iocs.confidence, excluded.confidence)''', rows)

        logger.info(f"✅ Threat Intel: {len(rows)} IPs ingested from '{source_name}'")

    def ingest_ioc_csv(self, filepath: str, ip_col: str = "ip",
                        type_col: str = None, source_name: str = "Custom CSV"):
        """Ingests a CSV file with IOCs into threat_intel.db."""
        logger.info(f"📋 Ingesting IOC CSV: {filepath}")
        now = datetime.utcnow().isoformat()
        rows = []

        with open(filepath, newline='', encoding='utf-8', errors='replace') as f:
            reader = csv.DictReader(f)
            for row in reader:
                value    = row.get(ip_col, "").strip()
                ioc_type = row.get(type_col, "ip").strip() if type_col else "ip"
                if not value:
                    continue
                rows.append((value, ioc_type, True, 75.0, json.dumps(["custom"]),
                             json.dumps([]), now, now, json.dumps([source_name]),
                             json.dumps(dict(row)), now))

        with sqlite3.connect(self.db_path) as conn:
            conn.executemany('''INSERT INTO iocs VALUES (?,?,?,?,?,?,?,?,?,?,?)
                                ON CONFLICT(value) DO UPDATE SET last_seen=excluded.last_seen''', rows)

        logger.info(f"✅ IOC CSV Ingestion: {len(rows)} IOCs → threat_intel.db")

    def ingest_ioc_json(self, filepath: str, source_name: str = "Custom JSON"):
        """Ingests a JSON array of IOC objects."""
        logger.info(f"🔍 Ingesting IOC JSON: {filepath}")
        with open(filepath, encoding='utf-8') as f:
            data = json.load(f)

        if isinstance(data, dict):
            data = data.get("iocs", data.get("data", data.get("results", [data])))

        now  = datetime.utcnow().isoformat()
        rows = []
        for item in data:
            value    = item.get("value") or item.get("ip") or item.get("indicator", "")
            ioc_type = item.get("type", "ip")
            conf     = float(item.get("confidence", 75.0))
            tags     = item.get("tags", [])
            if not value:
                continue
            rows.append((value, ioc_type, True, conf, json.dumps(tags),
                         json.dumps([]), now, now, json.dumps([source_name]),
                         json.dumps(item), now))

        with sqlite3.connect(self.db_path) as conn:
            conn.executemany('''INSERT INTO iocs VALUES (?,?,?,?,?,?,?,?,?,?,?)
                                ON CONFLICT(value) DO UPDATE SET last_seen=excluded.last_seen''', rows)
        logger.info(f"✅ IOC JSON Ingestion: {len(rows)} IOCs → threat_intel.db")


# ─────────────────────────────────────────────────────────────────────────────
# TARGET 4: Sigma Rules — Detection Engine
# ─────────────────────────────────────────────────────────────────────────────

class SigmaRuleIngester:
    """
    Copies new Sigma YAML rule files into detection/rules/ directory
    so the SigmaEngine picks them up on next reload.
    """

    RULES_DIR = Path("detection/rules")

    def ingest_folder(self, source_folder: str):
        """Copies all .yml files from source_folder into detection/rules/."""
        src = Path(source_folder)
        if not src.exists():
            logger.error(f"Folder not found: {source_folder}")
            return

        self.RULES_DIR.mkdir(parents=True, exist_ok=True)
        copied = 0
        for yml_file in src.glob("**/*.yml"):
            dest = self.RULES_DIR / yml_file.name
            dest.write_text(yml_file.read_text(encoding='utf-8'), encoding='utf-8')
            copied += 1
            logger.info(f"  Copied: {yml_file.name}")

        logger.info(f"✅ Sigma Ingestion: {copied} rules → detection/rules/")
        logger.info(f"   Restart the backend to reload all rules.")


# ─────────────────────────────────────────────────────────────────────────────
# CLI Interface
# ─────────────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="SentinelAI Universal Dataset Ingestion Tool",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("--type", required=True,
                        choices=["csv", "huggingface", "json_ioc", "ip_list", "sigma", "json_knowledge"],
                        help="Type of dataset to ingest")
    parser.add_argument("--file",   help="Path to CSV/JSON/TXT file")
    parser.add_argument("--folder", help="Path to folder (for Sigma rules)")
    parser.add_argument("--name",   help="HuggingFace dataset name (e.g. AYI-NEDJIMI/soc-analyst-en)")
    parser.add_argument("--target", default="both",
                        choices=["ml", "rag", "threatintel", "sigma", "both"],
                        help="Where to store: ml (ueba.db), rag (ChromaDB), threatintel (threat_intel.db)")
    parser.add_argument("--collection", default="custom_knowledge",
                        help="ChromaDB collection name (for RAG target)")
    parser.add_argument("--source",  default="Custom Dataset", help="Source label for threat intel")
    parser.add_argument("--max-rows", type=int, default=50000, help="Max rows to process")
    parser.add_argument("--text-col", help="Column to use as text for RAG ingestion")
    parser.add_argument("--ip-col",   default="ip", help="Column name for IP in CSV IOC files")
    parser.add_argument("--split",    default="train", help="HuggingFace dataset split")

    args = parser.parse_args()

    print("\n" + "═"*60)
    print("  🛡️  SentinelAI Dataset Ingestion Tool")
    print("═"*60 + "\n")

    # ── HUGGINGFACE ──────────────────────────────────────────────
    if args.type == "huggingface":
        if not args.name:
            logger.error("Provide --name for HuggingFace dataset")
            return
        ingester = RAGDatasetIngester()
        ingester.ingest_huggingface(args.name, split=args.split,
                                     text_col=args.text_col,
                                     max_rows=args.max_rows,
                                     collection_name=args.collection)

    # ── CSV → ML ─────────────────────────────────────────────────
    elif args.type == "csv" and args.target in ("ml", "both"):
        if not args.file:
            logger.error("Provide --file for CSV ingestion")
            return
        ml = MLDatasetIngester()
        ml.ingest_csv(args.file, max_rows=args.max_rows)
        if args.target == "both":
            rag = RAGDatasetIngester()
            rag.ingest_csv_as_knowledge(args.file, collection_name=args.collection,
                                         max_rows=min(args.max_rows, 5000))

    # ── CSV → RAG ────────────────────────────────────────────────
    elif args.type == "csv" and args.target == "rag":
        if not args.file:
            logger.error("Provide --file")
            return
        rag = RAGDatasetIngester()
        rag.ingest_csv_as_knowledge(args.file, collection_name=args.collection,
                                     max_rows=args.max_rows)

    # ── JSON IOC ─────────────────────────────────────────────────
    elif args.type == "json_ioc":
        if not args.file:
            logger.error("Provide --file for JSON IOC ingestion")
            return
        ti = ThreatIntelIngester()
        ti.ingest_ioc_json(args.file, source_name=args.source)

    # ── JSON KNOWLEDGE ───────────────────────────────────────────
    elif args.type == "json_knowledge":
        if not args.file:
            logger.error("Provide --file for JSON knowledge ingestion")
            return
        rag = RAGDatasetIngester()
        rag.ingest_json_knowledge(args.file, collection_name=args.collection)

    # ── IP LIST ──────────────────────────────────────────────────
    elif args.type == "ip_list":
        if not args.file:
            logger.error("Provide --file for IP list ingestion")
            return
        ti = ThreatIntelIngester()
        ti.ingest_ip_list(args.file, source_name=args.source)

    # ── SIGMA RULES ──────────────────────────────────────────────
    elif args.type == "sigma":
        folder = args.folder or args.file
        if not folder:
            logger.error("Provide --folder for Sigma rules ingestion")
            return
        s = SigmaRuleIngester()
        s.ingest_folder(folder)

    print("\n" + "═"*60)
    print("  ✅  Ingestion complete! Restart the backend to apply.")
    print("═"*60 + "\n")


if __name__ == "__main__":
    # Change to project root
    os.chdir(Path(__file__).parent)
    sys.path.insert(0, str(Path(__file__).parent))
    main()
