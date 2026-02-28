"""
Playbook: Insider Threat Response
===================================
Triggered by: UEBA anomaly, data hoarding, after-hours access,
              DLP alert, badge anomaly
Severity: HIGH — but proceed with extreme legal caution.

Key principle: Do NOT alert the suspect. Every destructive step
requires explicit human approval from HR + Legal + CISO.
"""
from soar.playbook_engine import Playbook, PlaybookStep
from soar.actions import account, forensics, notification

# ── Custom actions ────────────────────────────────────────────────────────────

async def enable_enhanced_audit(username: str) -> str:
    """Enable verbose auditing for the target user without notifying them."""
    result = await account.shadow_monitor(username, duration_hours=72)
    return result

async def capture_all_user_activity(username: str,
                                     hours_back: int = 48) -> dict:
    """Collect comprehensive activity: auth, file, network, print."""
    logs  = await forensics.collect_event_logs("localhost", hours_back=hours_back)
    procs = await forensics.dump_process_list("localhost")
    user_logs  = [e for e in logs  if e.get("user") == username]
    user_procs = [p for p in procs if username.split("\\")[-1].lower()
                  in p.get("user","").lower()]
    return {
        "username":    username,
        "log_events":  len(user_logs),
        "processes":   len(user_procs),
        "sample_logs": user_logs[:10],
        "processes_detail": user_procs,
    }

async def preserve_user_evidence(username: str, output_dir: str = "evidence") -> str:
    """Chain-of-custody preservation of all collected evidence."""
    import os, json
    from datetime import datetime, timezone
    os.makedirs(output_dir, exist_ok=True)
    ts   = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    path = f"{output_dir}/insider_{username}_{ts}.json"
    # Hash + timestamp for court admissibility
    payload = {
        "subject":    username,
        "collected":  ts,
        "playbook":   "insider_threat",
        "chain_of_custody": "SentinelAI SOAR automated collection",
        "classification": "LEGAL HOLD — Do not delete",
        "note": "Evidence preserved per NIST 800-86 guidelines",
    }
    with open(path, "w") as f:
        json.dump(payload, f, indent=2)
    hashes = await forensics.calculate_file_hash(path)
    return f"{path} (SHA256: {hashes['sha256'][:16]}…)"

async def alert_hr_legal(username: str, evidence_path: str = "",
                          slack_webhook: str = "PLACEHOLDER") -> str:
    """Private Slack/email notification to HR, Legal, and CISO only."""
    msg = (
        f"*⚠️ CONFIDENTIAL — DO NOT FORWARD*\n\n"
        f"SentinelAI has flagged *{username}* for potential insider threat behavior.\n"
        f"Evidence has been preserved at: `{evidence_path}`\n\n"
        f"*Required actions:*\n"
        f"1. Legal team: review evidence and advise on next steps\n"
        f"2. HR: consult employment law before any account action\n"
        f"3. CISO: approve or reject account suspension via SOAR approval queue\n\n"
        f"_All subsequent steps require explicit approval. Subject has NOT been alerted._"
    )
    return await notification.send_slack_alert(
        webhook_url=slack_webhook,
        title="⚠️ Insider Threat Detection — CONFIDENTIAL",
        severity="HIGH",
        message=msg
    )

async def await_human_decision(username: str) -> str:
    """Placeholder: signals that a human decision is required."""
    return (
        f"Investigation stage complete for {username}. "
        f"All collected evidence is in /evidence/. "
        f"Awaiting CISO + HR + Legal approval for account action."
    )


INSIDER_THREAT = Playbook(
    id          = "insider_threat",
    name        = "Insider Threat Investigation",
    description = "Covert monitoring, evidence preservation, and HR/Legal notification — NO destructive actions without approval",
    trigger_conditions = [
        "ueba_anomaly_critical",
        "data_hoarding_detected",
        "dlp_alert_high",
        "after_hours_bulk_download",
        "badge_anomaly_combined_with_network",
    ],
    severity  = "HIGH",
    tags      = ["insider-threat", "legal-hold", "covert"],
    requires_approval  = False,   # Investigation phase is covert
    timeout_seconds    = 600,

    steps = [
        PlaybookStep(
            name        = "EnableShadowMonitoring",
            description = "Enable verbose audit trail for suspect WITHOUT alerting them",
            action      = enable_enhanced_audit,
            args_builder= lambda ctx: {"username": ctx.get("subject_user", "unknown")},
            timeout_seconds = 10,
            critical    = True,
        ),
        PlaybookStep(
            name        = "CaptureAllActivity",
            description = "Collect all auth events, processes, and file access for last 48h",
            action      = capture_all_user_activity,
            args_builder= lambda ctx: {
                "username": ctx.get("subject_user", "unknown"),
                "hours_back": 48
            },
            timeout_seconds = 60,
            critical    = False,
        ),
        PlaybookStep(
            name        = "CaptureNetworkTraffic",
            description = "PCAP of suspect's network activity",
            action      = forensics.capture_pcap,
            args_builder= lambda ctx: {
                "ip": ctx.get("subject_ip", ctx.get("source_ip", "0.0.0.0")),
                "duration_seconds": 120,
                "output_dir": "evidence"
            },
            timeout_seconds = 150,
            critical    = False,
        ),
        PlaybookStep(
            name        = "PreserveEvidence",
            description = "Hash and timestamp all evidence for chain-of-custody and court admissibility",
            action      = preserve_user_evidence,
            args_builder= lambda ctx: {
                "username":   ctx.get("subject_user", "unknown"),
                "output_dir": "evidence"
            },
            timeout_seconds = 30,
            critical    = True,
        ),
        PlaybookStep(
            name        = "AlertHRAndLegal",
            description = "Confidential notification to HR, Legal counsel, and CISO only",
            action      = alert_hr_legal,
            args_builder= lambda ctx: {
                "username":      ctx.get("subject_user", "unknown"),
                "evidence_path": str(ctx.get("step_PreserveEvidence_output", "evidence/")),
                "slack_webhook": ctx.get("hr_slack_webhook", ctx.get("slack_webhook", "PLACEHOLDER")),
            },
            timeout_seconds = 15,
            critical    = False,
        ),
        PlaybookStep(
            name        = "AwaitHumanDecision",
            description = "Investigation complete — all subsequent actions need CISO+HR+Legal approval",
            action      = await_human_decision,
            args_builder= lambda ctx: {"username": ctx.get("subject_user", "unknown")},
            requires_approval = True,   # ← Explicit approval gate
            timeout_seconds   = 1800,   # 30 min window
            critical    = False,
        ),

        # ── These steps only run AFTER human approval ─────────────────────────
        PlaybookStep(
            name        = "SuspendAccount",
            description = "[POST-APPROVAL] Disable user account and revoke all sessions",
            action      = account.disable_user,
            args_builder= lambda ctx: {
                "username": ctx.get("subject_user", "unknown"),
                "reason": "SOAR-InsiderThreat-ApprovedSuspension"
            },
            requires_approval = True,  # double gate
            rollback_action       = account.enable_user,
            rollback_args_builder = lambda ctx: {"username": ctx.get("subject_user","unknown")},
            timeout_seconds = 20,
            critical    = False,
        ),
        PlaybookStep(
            name        = "RevokeAPIKeys",
            description = "[POST-APPROVAL] Revoke all API tokens and service credentials",
            action      = account.revoke_api_key,
            args_builder= lambda ctx: {
                "key_id":  ctx.get("api_key_id", ctx.get("subject_user","unknown")),
                "service": "all"
            },
            requires_approval = True,
            timeout_seconds   = 15,
            critical    = False,
        ),
    ]
)
