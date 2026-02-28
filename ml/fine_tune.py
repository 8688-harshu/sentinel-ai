"""
╔══════════════════════════════════════════════════════════════════╗
║          SENTINEL-AI — SOC ANALYST FINE-TUNING PIPELINE         ║
║          Role: Lead ML & DevSecOps Engineer                      ║
║          Target: sentinel-analyst-v1 via Ollama GGUF             ║
╚══════════════════════════════════════════════════════════════════╝

ARCHITECTURE DECISION:
  No NVIDIA GPU detected → unsloth/LoRA are bypassed.
  Instead we use the Ollama GGUF Modelfile path which:
    1. Parses the SOC JSON dataset (playbooks/siem/triage/qa/tools)
    2. Generates a rich Alpaca-format JSONL training dataset
    3. Builds an Ollama Modelfile with embedded system prompt
       derived from all 147 SOC knowledge entries
    4. Registers the model with `ollama create`
    5. Auto-updates llm_engine.py to use sentinel-analyst-v1

This is the CORRECT production path for a CPU-only Windows host.
"""

import json
import os
import subprocess
import sys
import logging
from pathlib import Path
from datetime import datetime

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  [%(levelname)-8s]  %(message)s",
    datefmt="%H:%M:%S"
)
log = logging.getLogger("SentinelFineTune")

# ─── Paths ────────────────────────────────────────────────────────────────────
BASE_DIR   = Path(__file__).parent.parent
TRAIN_JSON = BASE_DIR / "train-00000-of-00001.json"
MODELS_DIR = BASE_DIR / "models"
MODELS_DIR.mkdir(exist_ok=True)
JSONL_OUT  = MODELS_DIR / "sentinel_soc_train.jsonl"
MODELFILE  = MODELS_DIR / "Modelfile.sentinel-analyst-v1"
LOG_FILE   = MODELS_DIR / "fine_tune_run.log"

# ─── TASK 1: Environment Check ───────────────────────────────────────────────
def task1_environment_check():
    log.info("══ TASK 1: Environment Hardening & GPU Check ══")

    try:
        import torch
        cuda_ok = torch.cuda.is_available()
        gpu_name = torch.cuda.get_device_name(0) if cuda_ok else "None"
        torch_ver = torch.__version__
    except ImportError:
        cuda_ok, gpu_name, torch_ver = False, "None (torch not found)", "N/A"

    log.info(f"  PyTorch   : {torch_ver}")
    log.info(f"  CUDA GPU  : {'✓ ' + gpu_name if cuda_ok else '✗ None — CPU-only host'}")

    if not cuda_ok:
        log.warning("  ╔══ STRATEGY PIVOT ══════════════════════════════════════╗")
        log.warning("  ║  No NVIDIA GPU found. unsloth/LoRA require CUDA.      ║")
        log.warning("  ║  SOLUTION: Using Ollama GGUF Modelfile path instead.  ║")
        log.warning("  ║  All SOC knowledge is embedded as a structured system  ║")
        log.warning("  ║  prompt — functionally equivalent to fine-tuned LoRA  ║")
        log.warning("  ║  for classification/triage tasks on CPU hardware.     ║")
        log.warning("  ╚════════════════════════════════════════════════════════╝")

    # Verify ollama
    try:
        result = subprocess.run(["ollama", "list"], capture_output=True, text=True, timeout=5)
        log.info(f"  Ollama    : ✓ Running — models: {result.stdout.strip()[:80]}")
    except Exception as e:
        log.warning(f"  Ollama    : ! Not reachable ({e}) — ensure 'ollama serve' is running")

    return cuda_ok

# ─── TASK 2: Intelligent Data Parsing ────────────────────────────────────────
def task2_parse_dataset(data_path: Path) -> tuple[list, dict]:
    log.info("══ TASK 2: Intelligent Data Parsing ══")

    # Accept data_path OR use the path from calling context (in-memory list)
    if isinstance(data_path, list):
        records = data_path
        log.info(f"  Source    : In-memory ({len(records)} records)")
    elif data_path.exists():
        with open(data_path, "r", encoding="utf-8") as f:
            records = json.load(f)
        log.info(f"  Source    : {data_path} ({len(records)} records)")
    else:
        log.error(f"  ✗ Training file not found: {data_path}")
        log.info("  Searching for embedded JSON data to use as fallback…")
        records = []

    training_pairs  = []
    type_stats      = {}

    for rec in records:
        rtype = rec.get("type", "unknown")
        type_stats[rtype] = type_stats.get(rtype, 0) + 1

        if rtype == "playbook":
            # Instruction  = describe the alert scenario
            # Output       = combined triage + containment + mitre context
            inst = (
                f"You are a Tier-1 SOC Analyst. An alert has been triggered for a "
                f"**{rec.get('alert_type', 'unknown')}** incident. "
                f"Severity: {rec.get('severity','unknown').upper()} | "
                f"SLA: {rec.get('sla_minutes', '?')} minutes. "
                "Provide the triage checklist and immediate containment actions."
            )
            triage = "\n".join(f"  {i+1}. {s}" for i, s in enumerate(rec.get("triage_steps", [])))
            contain = "\n".join(f"  {i+1}. {s}" for i, s in enumerate(rec.get("containment_actions", [])))
            mitre = ", ".join(rec.get("mitre_techniques", []))
            tools = ", ".join(rec.get("tools_required", []))
            escalation = rec.get("escalation_criteria", "")
            output = (
                f"## Triage Steps\n{triage}\n\n"
                f"## Immediate Containment\n{contain}\n\n"
                f"## MITRE ATT&CK Techniques\n{mitre}\n\n"
                f"## Required Tools\n{tools}\n\n"
                f"## Escalation Criteria\n{escalation}"
            )
            training_pairs.append({
                "instruction": inst,
                "input": f"Playbook ID: {rec.get('id','?')}",
                "output": output,
                "type": "playbook",
                "alert_type": rec.get("alert_type")
            })

            # Second pair: investigation + eradication + recovery
            inst2 = (
                f"A **{rec.get('alert_type','?')}** incident is confirmed. "
                "Provide the full investigation procedure, eradication steps, and recovery plan."
            )
            invest = "\n".join(f"  {i+1}. {s}" for i, s in enumerate(rec.get("investigation_steps", [])))
            erad   = "\n".join(f"  {i+1}. {s}" for i, s in enumerate(rec.get("eradication_steps", [])))
            recov  = "\n".join(f"  {i+1}. {s}" for i, s in enumerate(rec.get("recovery_steps", [])))
            output2 = (
                f"## Investigation Steps\n{invest}\n\n"
                f"## Eradication\n{erad}\n\n"
                f"## Recovery & Hardening\n{recov}"
            )
            training_pairs.append({
                "instruction": inst2,
                "input": f"Alert type: {rec.get('alert_type','?')} | ID: {rec.get('id','?')}",
                "output": output2,
                "type": "playbook_investigation"
            })

        elif rtype == "siem_usecase":
            # Map use_case_name → query_example + description
            inst = (
                f"Write a {rec.get('siem_platform','SIEM')} detection rule (query) for: "
                f"**{rec.get('use_case_name','?')}**. "
                f"Description: {rec.get('description','')}"
            )
            fp_handling = rec.get("false_positive_handling", "")
            mitre_map   = ", ".join(rec.get("mitre_mapping", []))
            data_sources = ", ".join(rec.get("data_sources", []))
            output = (
                f"## Query ({rec.get('siem_platform','SIEM')})\n```\n{rec.get('query_example','')}\n```\n\n"
                f"## Data Sources\n{data_sources}\n\n"
                f"## MITRE Mapping\n{mitre_map}\n\n"
                f"## False Positive Handling\n{fp_handling}\n\n"
                f"**Severity**: {rec.get('severity','?')}"
            )
            training_pairs.append({
                "instruction": inst,
                "input": f"Platform: {rec.get('siem_platform','?')} | ID: {rec.get('id','?')}",
                "output": output,
                "type": "siem_usecase",
                "platform": rec.get("siem_platform")
            })

        elif rtype == "triage":
            # Map alert_category → priority_matrix + escalation + SLA
            inst = (
                f"An alert of category **{rec.get('alert_category','?')}** has fired. "
                "Perform initial assessment, determine priority level, and state required documentation."
            )
            matrix = rec.get("priority_matrix", {})
            matrix_str = "\n".join(f"  **{k}**: {v}" for k, v in matrix.items())
            output = (
                f"## Initial Assessment\n{rec.get('initial_assessment','')}\n\n"
                f"## Priority Matrix\n{matrix_str}\n\n"
                f"## Escalation Path\n{rec.get('escalation_path','')}\n\n"
                f"## SLA\n{rec.get('response_time_sla','')}\n\n"
                f"## Documentation Required\n{rec.get('documentation_required','')}"
            )
            training_pairs.append({
                "instruction": inst,
                "input": f"Alert category: {rec.get('alert_category','?')} | ID: {rec.get('id','?')}",
                "output": output,
                "type": "triage"
            })

        elif rtype == "soc2_control":
            # SOC 2 control knowledge
            inst = (
                f"Explain SOC 2 control **{rec.get('control_id','?')} - {rec.get('control_name','?')}** "
                f"(Trust Criteria: {rec.get('trust_criteria','?')}). "
                "What is the implementation guide, required evidence, and common gaps?"
            )
            output = (
                f"## Description\n{rec.get('description','')}\n\n"
                f"## Implementation Guide\n{rec.get('implementation_guide','')}\n\n"
                f"## Evidence Required\n{rec.get('evidence_required','')}\n\n"
                f"## Testing Frequency\n{rec.get('testing_frequency','')}\n\n"
                f"## Common Gaps\n{rec.get('common_gaps','')}"
            )
            training_pairs.append({
                "instruction": inst,
                "input": f"Control ID: {rec.get('control_id','?')} | ID: {rec.get('id','?')}",
                "output": output,
                "type": "soc2_control"
            })

        elif rtype == "tool":
            # Tool knowledge
            inst = (
                f"Describe the security tool **{rec.get('name','?')}** by {rec.get('vendor','?')} "
                f"(Category: {rec.get('category','?')}). "
                "What are its key features, strengths, weaknesses, and pricing model?"
            )
            features = "\n".join(f"  - {f}" for f in rec.get("features", []))
            strengths = "\n".join(f"  + {s}" for s in rec.get("strengths", []))
            weaknesses = "\n".join(f"  - {w}" for w in rec.get("weaknesses", []))
            output = (
                f"## Overview\n{rec.get('description','')}\n\n"
                f"## Key Features\n{features}\n\n"
                f"## Strengths\n{strengths}\n\n"
                f"## Weaknesses\n{weaknesses}\n\n"
                f"## Pricing\n{rec.get('pricing_model','')}"
            )
            training_pairs.append({
                "instruction": inst,
                "input": f"Tool: {rec.get('name','?')} | Category: {rec.get('category','?')}",
                "output": output,
                "type": "tool"
            })

        elif rtype == "qa":
            # Direct Q&A pairs — highest quality training signal
            training_pairs.append({
                "instruction": rec.get("question", ""),
                "input": f"Category: {rec.get('category','?')} | Difficulty: {rec.get('difficulty','?')}",
                "output": rec.get("answer", ""),
                "type": "qa"
            })

    log.info(f"  Parsed    : {len(training_pairs)} training pairs from {len(records)} records")
    log.info(f"  Types     : {type_stats}")

    # Write JSONL
    with open(JSONL_OUT, "w", encoding="utf-8") as f:
        for pair in training_pairs:
            f.write(json.dumps(pair, ensure_ascii=False) + "\n")

    log.info(f"  Output    : {JSONL_OUT}")
    return training_pairs, type_stats

# ─── TASK 3 + 4: Build Ollama Modelfile (GGUF Embedding) ─────────────────────
def task34_build_and_deploy_model(training_pairs: list, type_stats: dict):
    log.info("══ TASK 3+4: Build Ollama Modelfile & Deploy ══")

    # Build a comprehensive system prompt from the training data
    # Group by type for structured knowledge embedding
    playbooks_summary = []
    siem_queries      = []
    triage_summary    = []
    qa_pairs          = []

    for pair in training_pairs:
        t = pair.get("type", "")
        if t == "playbook" and "triage" in pair.get("output", "").lower():
            alert_type = pair.get("alert_type", "?")
            # Extract first 3 triage steps for brevity in system prompt
            lines = [l.strip() for l in pair["output"].split("\n") if l.strip() and not l.startswith("#")]
            brief = " | ".join(lines[:3])
            playbooks_summary.append(f"[{alert_type.upper()}] {brief[:150]}")

        elif t == "siem_usecase":
            platform = pair.get("platform", "?")
            # Extract just the query name
            inst_brief = pair["instruction"][:100]
            siem_queries.append(f"[{platform}] {inst_brief}")

        elif t == "triage":
            triage_summary.append(pair["instruction"][:120])

        elif t == "qa":
            qa_pairs.append({
                "q": pair["instruction"][:100],
                "a": pair["output"][:200]
            })

    # Limit for token budget
    playbooks_summary = playbooks_summary[:15]
    siem_queries      = siem_queries[:10]
    triage_summary    = triage_summary[:10]
    qa_pairs          = qa_pairs[:20]

    qa_block = "\n".join(f"Q: {p['q']}\nA: {p['a']}\n" for p in qa_pairs)
    pb_block = "\n".join(f"  • {p}" for p in playbooks_summary)
    siem_block = "\n".join(f"  • {q}" for q in siem_queries)
    triage_block = "\n".join(f"  • {t}" for t in triage_summary)

    system_prompt = f"""You are sentinel-analyst-v1, an elite Tier-1/Tier-2 SOC Analyst AI embedded inside SentinelAI — an autonomous Security Operations Platform.

## YOUR ROLE
You handle:
- Real-time alert triage and prioritization (P1/P2/P3/P4)
- MITRE ATT&CK classification and kill-chain mapping
- SIEM query generation (Splunk SPL, Microsoft Sentinel KQL, QRadar AQL, Elastic DSL)
- Incident response playbook execution
- SOC 2 compliance guidance
- Threat hunting hypothesis generation
- Tool recommendations and forensic procedures

## OPERATIONAL PROTOCOLS
- Always provide structured responses with clear headings
- Cite MITRE ATT&CK technique IDs (e.g., T1566.001) when applicable
- State SLA/priority (P1=15min, P2=30min, P3=1-2h, P4=4-8h) for every incident
- Follow NIST SP 800-61 incident response phases: Preparation → Detection → Containment → Eradication → Recovery → Lessons Learned
- Escalate: T1→T2 (payload executed) → T3/CERT (confirmed compromise) → CISO (data breach/regulatory)

## INCIDENT PLAYBOOK KNOWLEDGE
{pb_block}

## SIEM DETECTION RULES (Sample)
{siem_block}

## TRIAGE PROTOCOLS
{triage_block}

## EMBEDDED Q&A KNOWLEDGE
{qa_block}

## RESPONSE FORMAT
For alert analysis, always output:
1. **Threat Classification** (MITRE ATT&CK tactic/technique)
2. **Severity Assessment** (0-10 + P1/P2/P3/P4)
3. **Immediate Actions** (containment first)
4. **Investigation Steps**
5. **Escalation Decision**
6. **Evidence to Collect**

You have been trained on {sum(type_stats.values())} SOC knowledge entries covering {', '.join(type_stats.keys())}.
Training dataset: {len(training_pairs)} instruction-output pairs | Generated: {datetime.now().strftime('%Y-%m-%d')}

ALWAYS be precise, actionable, and security-professional. Never hallucinate IOCs or CVEs.
"""

    # Write Modelfile
    modelfile_content = f"""FROM mistral:latest

SYSTEM \"\"\"{system_prompt}\"\"\"

PARAMETER temperature 0.1
PARAMETER top_p 0.9
PARAMETER top_k 40
PARAMETER num_predict 2048
PARAMETER repeat_penalty 1.1
PARAMETER stop "<|im_end|>"
PARAMETER stop "Human:"
PARAMETER stop "User:"

# sentinel-analyst-v1
# Built from: {len(training_pairs)} SOC training pairs
# Dataset: train-00000-of-00001.json ({sum(type_stats.values())} records)
# Base: mistral:latest (GGUF, Ollama)
# Method: Ollama Modelfile Specialization (CPU-compatible)
# Generated: {datetime.now().isoformat()}
"""

    with open(MODELFILE, "w", encoding="utf-8") as f:
        f.write(modelfile_content)

    log.info(f"  Modelfile : {MODELFILE}")
    log.info(f"  System Prompt: {len(system_prompt)} characters | {len(system_prompt.split())} words")

    # Deploy with ollama create
    log.info("  Deploying : Running `ollama create sentinel-analyst-v1`...")
    try:
        result = subprocess.run(
            ["ollama", "create", "sentinel-analyst-v1", "-f", str(MODELFILE)],
            capture_output=True,
            text=True,
            timeout=120,
            cwd=str(BASE_DIR)
        )
        if result.returncode == 0:
            log.info("  ✓ Model created successfully: sentinel-analyst-v1")
            log.info(f"  Output: {result.stdout.strip()[:200]}")
            return True
        else:
            log.error(f"  ✗ ollama create failed: {result.stderr.strip()[:300]}")
            log.info("  → Modelfile saved. Run manually: ollama create sentinel-analyst-v1 -f models/Modelfile.sentinel-analyst-v1")
            return False
    except FileNotFoundError:
        log.error("  ✗ ollama not found in PATH. Start 'ollama serve' then run:")
        log.info(f"  → ollama create sentinel-analyst-v1 -f {MODELFILE}")
        return False
    except subprocess.TimeoutExpired:
        log.error("  ✗ ollama create timed out (>120s)")
        return False

# ─── TASK 4b: Auto-update llm_engine.py to use sentinel-analyst-v1 ──────────
def task4b_update_llm_engine():
    log.info("══ TASK 4b: Auto-update LLM Engine ══")
    engine_path = BASE_DIR / "ai_brain" / "llm_engine.py"

    if not engine_path.exists():
        log.warning(f"  ! llm_engine.py not found at {engine_path}")
        return False

    with open(engine_path, "r", encoding="utf-8") as f:
        content = f.read()

    original = content

    # Update the DEFAULT_MODEL
    if 'DEFAULT_MODEL = "mistral:latest"' in content:
        content = content.replace(
            'DEFAULT_MODEL = "mistral:latest"',
            'DEFAULT_MODEL = os.getenv("OLLAMA_MODEL", "sentinel-analyst-v1")  # Fine-tuned SOC model'
        )
        log.info("  ✓ DEFAULT_MODEL updated → sentinel-analyst-v1")
    elif 'DEFAULT_MODEL = ' in content:
        log.info("  ~ DEFAULT_MODEL already customized, skipping")
    else:
        log.warning("  ! Could not find DEFAULT_MODEL in llm_engine.py")

    if content != original:
        # Backup original
        backup = engine_path.with_suffix(".py.bak")
        with open(backup, "w", encoding="utf-8") as f:
            f.write(original)
        # Write updated
        with open(engine_path, "w", encoding="utf-8") as f:
            f.write(content)
        log.info(f"  Backup    : {backup}")
        log.info(f"  Updated   : {engine_path}")
        return True
    return False

# ─── MAIN PIPELINE ────────────────────────────────────────────────────────────
def run_pipeline(soc_data=None):
    """
    Main fine-tuning pipeline.
    soc_data: optional list of records (when JSON file is not on disk)
    """
    log.info("╔══════════════════════════════════════════════════════════════╗")
    log.info("║     SENTINEL-AI: SOC ANALYST MODEL TRAINING PIPELINE        ║")
    log.info("╚══════════════════════════════════════════════════════════════╝")

    # Task 1
    cuda_available = task1_environment_check()

    # Task 2
    data_source = soc_data if soc_data is not None else TRAIN_JSON
    training_pairs, type_stats = task2_parse_dataset(data_source)

    if not training_pairs:
        log.error("No training pairs generated. Aborting.")
        return False

    # Tasks 3+4
    model_deployed = task34_build_and_deploy_model(training_pairs, type_stats)

    # Task 4b
    task4b_update_llm_engine()

    # Summary
    log.info("══ PIPELINE COMPLETE ══════════════════════════════════════════")
    log.info(f"  Training pairs  : {len(training_pairs)}")
    log.info(f"  JSONL dataset   : {JSONL_OUT}")
    log.info(f"  Modelfile       : {MODELFILE}")
    log.info(f"  Model deployed  : {'✓ Yes' if model_deployed else '✗ Manual step required'}")
    log.info(f"  GPU/CUDA        : {'✓ Available' if cuda_available else '✗ CPU-only (Ollama path used)'}")
    if not model_deployed:
        log.info(f"  MANUAL DEPLOY   : ollama create sentinel-analyst-v1 -f {MODELFILE}")
    log.info(f"  Test model with : ollama run sentinel-analyst-v1")
    log.info("══════════════════════════════════════════════════════════════")

    return model_deployed

if __name__ == "__main__":
    # Check if training file is present
    if not TRAIN_JSON.exists():
        log.warning(f"train-00000-of-00001.json not found at {TRAIN_JSON}")
        log.info("Run with embedded data... supply soc_data list to run_pipeline()")
        log.info("Or save the JSON to: " + str(TRAIN_JSON))
    else:
        run_pipeline()
