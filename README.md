# SentinelAI — Autonomous SOC Platform

> **AI-powered Security Operations Center** that autonomously detects, investigates, and responds to threats in real-time — available 24/7, at a fraction of the cost of a traditional SOC team.

---

## Architecture

```
┌──────────────────────────────────────────────────────────────────────────────┐
│                          SentinelAI Platform                                 │
├────────────────┬──────────────────────────────┬─────────────────────────────┤
│   DATA INGEST  │       DETECTION LAYER        │       RESPONSE LAYER        │
│                │                              │                             │
│  ┌──────────┐  │  ┌───────────────────────┐  │  ┌──────────────────────┐   │
│  │  Snort   │  │  │  Sigma Rule Engine    │  │  │  SOAR Playbook Engine │   │
│  │  Sensor  │  │  │  (native YAML parser) │  │  │  5 built-in playbooks │   │
│  └────┬─────┘  │  └───────────┬───────────┘  │  │  Approval workflows  │   │
│       │        │              │              │  │  SQLite audit trail  │   │
│  ┌────▼─────┐  │  ┌───────────▼───────────┐  │  └──────────┬───────────┘   │
│  │  FastAPI │  │  │  Redis Correlation    │  │             │                │
│  │  /ingest │──┼─▶│  Engine (sliding      │  │  ┌──────────▼───────────┐   │
│  └──────────┘  │  │  windows, consumer    │  │  │   Agent Orchestrator  │   │
│                │  │  groups)              │  │  │  ┌────────────────┐  │   │
│  ┌──────────┐  │  └───────────┬───────────┘  │  │  │ TriageAgent    │  │   │
│  │  Honey   │  │              │              │  │  │ ForensicAgent  │  │   │
│  │  Factory │  │  ┌───────────▼───────────┐  │  │  │ HunterAgent    │  │   │
│  │  (traps) │  │  │  UEBA Anomaly Engine  │  │  │  │ DeceptionAgent │  │   │
│  └────┬─────┘  │  │  (ML baseline model)  │  │  │  │ RemediateAgent │  │   │
│       │        │  └───────────┬───────────┘  │  │  └────────────────┘  │   │
│  ┌────▼─────┐  │              │              │  └──────────────────────┘   │
│  │ EventBus │  │  ┌───────────▼───────────┐  │                             │
│  │ (pub/sub)│◀─┼──│  LLM Engine (Ollama)  │  │  ┌──────────────────────┐  │
│  └────┬─────┘  │  │  RAG + ChromaDB       │  │  │  Threat Intel Platform│  │
│       │        │  │  MITRE ATT&CK         │  │  │  VirusTotal / OTX    │  │
│       │        │  └───────────────────────┘  │  │  AbuseIPDB / Shodan  │  │
│       │        │                              │  └──────────────────────┘  │
└───────┼────────┴──────────────────────────────┴─────────────────────────────┘
        │
        ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│                        PRESENTATION LAYER                                    │
│                                                                              │
│   React Dashboard  ◀──  WebSocket /ws (real-time)                           │
│   ┌────────────┐  ┌────────────┐  ┌────────────┐  ┌────────────────────┐   │
│   │ Alert Feed │  │Agent Panel │  │ SOARStatus │  │ NL Analyst (SSE)   │   │
│   │ (live)     │  │(thoughts)  │  │(playbooks) │  │ "Which IP is worst?"│  │
│   └────────────┘  └────────────┘  └────────────┘  └────────────────────┘   │
└──────────────────────────────────────────────────────────────────────────────┘
```

---

## Quick Start

### Option 1 — Docker Compose (Recommended)

```bash
# 1. Clone
git clone https://github.com/your-org/sentinel-ai.git
cd sentinel-ai

# 2. Configure secrets
cp .env.example .env
# Edit .env — at minimum set FERNET_KEY (generate below)
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"

# 3. Start everything (Redis + Ollama + API + Frontend)
docker compose up -d

# 4. Pull an LLM model (first run only, ~4GB)
docker exec sentinel_ollama ollama pull mistral

# 5. Open the dashboard
open http://localhost:5173

# 6. Run system verification
python tests/verify_all.py
```

### Option 2 — Local Development

```bash
# Prerequisites: Python 3.11+, Redis, Ollama
pip install -r requirements.txt
cp .env.example .env && nano .env   # fill FERNET_KEY + REDIS_URL

# Start API
uvicorn api.main:app --reload --port 8000

# Start Frontend (new terminal)
cd frontend && npm install && npm run dev

# Verify
python tests/verify_all.py
```

> **Expected startup time:** < 30 seconds (all subsystems initialised in dependency order by `SentinelCore`).

---

## Feature Comparison — SentinelAI vs Microsoft Security Copilot

| Feature | SentinelAI | Microsoft Security Copilot |
|---|---|---|
| **Cost** | Open source / self-hosted | ~$4/hr per SCU (≈$2,880/mo) |
| **LLM** | Local Ollama (Mistral, LLaMA 3, Phi-3) | Azure OpenAI GPT-4 |
| **Data privacy** | 100% on-prem, encrypted at rest | Cloud (Microsoft's data boundary) |
| **SOAR automation** | Built-in playbook engine, 5 playbooks | Requires Sentinel/Logic Apps |
| **Deception tech** | HoneyDB, HoneyTokens, HoneySSH keys | Not included |
| **UEBA** | ML baseline anomaly engine | Extra license (Microsoft Entra) |
| **Sigma support** | Native YAML parser, hot-reload | Via Log Analytics workspace |
| **NL query** | SSE streaming analyst, RAG + MITRE | Copilot chat (cloud only) |
| **Correlation** | Redis sliding-window engine | Sentinel Analytics Rules |
| **Custom playbooks** | Python dataclasses, git-driven | Logic Apps designer |
| **API** | Full REST + WebSocket | Partial (Power Platform) |
| **Offline** | Fully functional | Requires Azure connectivity |

---

## API Reference

### Core Endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/health` | Full subsystem health report (JSON) |
| `GET` | `/health/quick` | Lightweight liveness probe |
| `WS` | `/ws` | Real-time event stream (JSON frames) |

### Alerts

| Method | Path | Description |
|---|---|---|
| `POST` | `/api/alerts` | Ingest a log alert |
| `GET` | `/api/alerts?status=NEW&limit=50` | List / filter alerts |
| `GET` | `/api/alerts/{id}` | Get single alert |
| `PATCH` | `/api/alerts/{id}` | Update status / reasoning |

**Alert payload:**
```json
{
  "source_ip": "192.168.1.5",
  "event_type": "SSH Brute Force",
  "severity": 8,
  "snort_id": "2001219",
  "raw_log": "Failed password for root from 192.168.1.5 port 56789 ssh2"
}
```
Critical Snort IDs (`1000001`, `1000002`, `999999`) are fast-pathed directly to the EventBus.

### NL Analyst

| Method | Path | Description |
|---|---|---|
| `POST` | `/api/analyst/query` | Stream AI answer (Server-Sent Events) |
| `GET` | `/api/analyst/suggestions` | 5 context-aware query suggestions |

**Query request:**
```json
{ "question": "Which source IP is most aggressive today?", "context_window": 30 }
```
**SSE stream format:**
```
event: token
data: {"token": "The "}
event: token
data: {"token": "most "}
...
event: complete
data: {"suggestions": ["Check MITRE technique?", ...]}
```

### Playbooks (SOAR)

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/playbooks` | List registered playbooks |
| `POST` | `/api/playbooks/{id}/execute` | Execute a playbook |
| `POST` | `/api/playbooks/{id}/dry-run` | Preview without executing |
| `GET` | `/api/playbooks/history` | Execution history |
| `GET` | `/api/playbooks/approvals/pending` | Approvals awaiting human review |
| `POST` | `/api/playbooks/approve/{exec_id}` | Approve or reject |

**Execute ransomware playbook:**
```bash
curl -X POST http://localhost:8000/api/playbooks/ransomware_response/execute \
  -H 'Content-Type: application/json' \
  -d '{"source_ip": "10.0.2.55", "slack_webhook": "https://hooks.slack.com/..."}'
```

### Deception

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/deception/tokens` | List active honeytokens |
| `GET` | `/api/deception/trigger/{token_id}` | Honeytoken hit endpoint (returns 404) |

### Threat Intel

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/intel/iocs?limit=50` | List recent IOCs |
| `GET` | `/api/intel/lookup/{ioc}` | Enrich an IP / hash / domain |

---

## Adding Custom Sigma Rules

1. **Create a YAML file** in `detection/rules/`:

```yaml
# detection/rules/custom/detect_bitcoin_mining.yml
title: Cryptocurrency Mining Traffic
status: experimental
description: Detects outbound connections to known mining pools
logsource:
    category: network_connection
    product: any
detection:
    selection:
        dst_port:
            - 3333
            - 4444
            - 14444
            - 45560
    condition: selection
level: medium
tags:
    - attack.impact
    - attack.t1496
```

2. **Hot-reload** without restarting:
```bash
curl -X POST http://localhost:8000/api/sigma/reload
```

3. **Test a rule** against a sample event:
```bash
curl -X POST http://localhost:8000/api/sigma/test \
  -H 'Content-Type: application/json' \
  -d '{"rule": "...", "event": {"dst_port": 3333, "dst_ip": "pool.minexmr.com"}}'
```

### Rule Field Reference

| Field | Values | Notes |
|---|---|---|
| `level` | `low`, `medium`, `high`, `critical` | Maps to severity 2,5,8,10 |
| `logsource.category` | `network_connection`, `process_creation`, `dns_query` | Filter by log type |
| `detection.selection.\|contains` | string or list | Substring match |
| `detection.selection.\|startswith` | string | Prefix match |
| `detection.selection.\|re` | regex | Full regex (slower) |
| `condition` | `selection`, `selection and not filter`, `1 of *` | Boolean logic |

---

## Adding Custom Playbooks

1. **Create the playbook file** in `soar/playbooks/`:

```python
# soar/playbooks/my_custom.py
from dataclasses import dataclass, field
from soar.playbook_engine import Playbook, PlaybookStep

MY_PLAYBOOK = Playbook(
    id          = "custom_response",
    name        = "My Custom Response",
    description = "Block attacker + notify Slack",
    trigger     = "custom_event_type",
    severity    = 8,
    steps       = [
        PlaybookStep(
            id          = "block",
            name        = "Block IP",
            description = "Block attacker at firewall",
            action      = "firewall.block_ip",
            params      = {"ip": "{{source_ip}}", "duration_hours": 24},
            rollback    = "firewall.unblock_ip",
        ),
        PlaybookStep(
            id          = "notify",
            name        = "Slack Alert",
            description = "Notify SOC channel",
            action      = "notification.slack",
            params      = {
                "webhook": "{{slack_webhook}}",
                "message": "Threat blocked: {{source_ip}}",
            },
        ),
    ],
)
```

2. **Register it** in `soar/__init__.py`:

```python
from soar.playbooks.my_custom import MY_PLAYBOOK

def create_engine(db_path=...):
    engine = PlaybookEngine(db_path)
    engine.register(MY_PLAYBOOK)
    # ... other playbooks
    return engine
```

3. **Available actions:**

| Module | Action | Params |
|---|---|---|
| `firewall` | `block_ip` | `ip`, `duration_hours` |
| `firewall` | `isolate_host` | `host_ip` |
| `firewall` | `waf_rule` | `pattern`, `rule_id` |
| `notification` | `slack` | `webhook`, `message` |
| `notification` | `email` | `to`, `subject`, `body` |
| `notification` | `pagerduty` | `routing_key`, `summary` |
| `notification` | `jira_ticket` | `summary`, `description`, `priority` |
| `forensics` | `capture_pcap` | `interface`, `duration_s`, `filter` |
| `forensics` | `collect_logs` | `host`, `paths` |
| `forensics` | `hash_file` | `path` |
| `account` | `disable_user` | `username` |
| `account` | `reset_password` | `username` |
| `account` | `enforce_mfa` | `username` |

4. **Template variables** (`{{...}}`) are resolved from the execution context at runtime.

---

## Running the Test Suite

```bash
# Verify all subsystems (no API needed for most checks)
python tests/verify_all.py

# Run attack simulations against live API
python tests/attack_simulator.py --all --report results.json

# Individual scenario
python tests/attack_simulator.py --scenario apt

# Performance benchmarks (API must be running)
python tests/performance_test.py --duration 30 --concurrency 100

# Skip slow benchmarks
python tests/performance_test.py --skip-llm --skip-ws
```

### Performance Targets

| Metric | Target | Notes |
|---|---|---|
| Throughput | > 1,000 logs/sec | Measured against `/api/alerts` |
| Alert latency p95 | < 500ms | Ingest to DB write |
| Agent response | < 5 seconds | Dispatch to report |
| Sigma matching | > 10,000 events/sec | In-process, all rules |
| WS delivery p95 | < 200ms | EventBus → client |

---

## Directory Structure

```
sentinel_ai/
├── api/                    # FastAPI application
│   ├── main.py             # Entry point, all routers
│   ├── models.py           # Pydantic models
│   ├── db.py               # SQLAlchemy + SQLite
│   ├── websocket_manager.py# WS connection pool
│   └── nl_endpoint.py      # NL analyst (SSE)
├── core/                   # Core infrastructure
│   ├── sentinel_core.py    # Master orchestrator (12-step boot)
│   ├── event_bus.py        # Pub/Sub (Redis + in-memory fallback)
│   └── correlation_engine.py # Sliding-window correlation
├── agents/                 # Autonomous AI agents
│   ├── base_agent.py       # Think-Act-Loop + AgentOrchestrator
│   ├── triage_agent.py
│   ├── forensic_agent.py
│   ├── hunter_agent.py
│   ├── deception_agent.py
│   └── remediation_agent.py
├── detection/              # Detection engines
│   ├── sigma_engine.py     # Native Sigma YAML parser
│   └── rules/              # Sigma rule files (.yml)
├── ml/                     # Machine learning
│   └── ueba_engine.py      # User/Entity Behaviour Analytics
├── ai_brain/               # LLM integration
│   ├── llm_engine.py       # Ollama + RAG + ChromaDB
│   └── security_kb.py      # MITRE ATT&CK knowledge base
├── intel/                  # Threat intelligence
│   ├── tip.py              # Threat Intel Platform
│   └── ioc_manager.py      # IOC lookup + enrichment
├── sensors/                # Data collection
│   ├── honey_factory.py    # Honeytoken/HoneyDB generator
│   └── snort_sensor.py     # Snort log ingestion
├── soar/                   # SOAR engine
│   ├── playbook_engine.py  # Core executor + approval queue
│   ├── actions/            # Action modules
│   │   ├── firewall.py
│   │   ├── forensics.py
│   │   ├── notification.py
│   │   └── account.py
│   └── playbooks/          # Built-in playbooks
│       ├── ransomware_response.py
│       ├── credential_stuffing.py
│       ├── honeytoken_triggered.py
│       ├── insider_threat.py
│       └── critical_vulnerability.py
├── frontend/               # React dashboard
├── tests/                  # Test suite
│   ├── attack_simulator.py # 3 attack scenarios + TTD/TTR
│   ├── performance_test.py # Throughput + latency benchmarks
│   └── verify_all.py       # Master system verifier
├── docker-compose.yml
├── .env.example
└── README.md
```

---

## Configuration

Copy `.env.example` to `.env` and set the required variables:

| Variable | Required | Default | Description |
|---|---|---|---|
| `FERNET_KEY` | **Yes** | — | Encryption key for PII at rest |
| `REDIS_URL` | No | `redis://localhost:6379` | Redis connection string |
| `OLLAMA_URL` | No | `http://localhost:11434` | Ollama API endpoint |
| `OLLAMA_MODEL` | No | `mistral` | LLM model to use |
| `VIRUSTOTAL_API_KEY` | No | — | VirusTotal enrichment |
| `ABUSEIPDB_API_KEY` | No | — | AbuseIPDB lookups |
| `SLACK_WEBHOOK_URL` | No | — | SOAR Slack notifications |
| `SMTP_*` | No | — | Email notifications |
| `PAGERDUTY_ROUTING_KEY` | No | — | PagerDuty escalation |
| `JIRA_*` | No | — | Jira ticket creation |
| `SECRET_KEY` | No | — | JWT session secret |

> Generate a Fernet key: `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`

---

## WebSocket Event Types

Connect to `ws://localhost:8000/ws` to receive real-time events:

```jsonc
// Alert detected
{ "type": "alert", "timestamp": "...", "payload": { "source_ip": "...", "severity": 9 } }

// Agent reasoning step
{ "type": "agent_thought", "timestamp": "...", "payload": { "agent": "TriageAgent", "thought": "..." } }

// Playbook progress
{ "type": "playbook_progress", "timestamp": "...", "payload": { "step": "block_ip", "status": "OK" } }

// Honeytoken triggered
{ "type": "honeytoken", "timestamp": "...", "payload": { "token_id": "credentials.env", "attacker": "..." } }

// System health (broadcast every 30s)
{ "type": "health_update", "timestamp": "...", "payload": { "status": "OK", "subsystems": [...] } }
```

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `FERNET_KEY not found` | Missing env var | Generate key, add to `.env` |
| API starts but agents inactive | EventBus not connected | Check Redis / `REDIS_URL` |
| LLM answers are cached/offline | Ollama not running | `ollama serve` or `docker compose up ollama` |
| Sigma rules: 0 loaded | Empty `detection/rules/` | Add `.yml` rule files |
| ChromaDB Pydantic warning | Python 3.14 incompatibility | Use Python 3.11/3.12 or disable warnings |
| WS not receiving events | Alert handlers not wired | Ensure `SentinelCore.startup()` ran |
| `pool_size` SQLite error | SQLite doesn't support connection pools | Comment out `pool_size` in `api/db.py` |

---

## Contributing

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-playbook`
3. Add tests in `tests/`
4. Run `python tests/verify_all.py` — all checks must pass
5. Submit a pull request

---

## License

MIT — see `LICENSE` file.

---

*SentinelAI is a research/demonstration platform. Do not deploy to production without a dedicated security review.*
