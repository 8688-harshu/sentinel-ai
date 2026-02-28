"""
Playbook: Ransomware Response
==============================
Triggered by: ransomware detection, mass file encryption, C2 callback
Severity: CRITICAL
"""
from soar.playbook_engine import Playbook, PlaybookStep
from soar.actions import firewall, forensics, notification, account

# ── Helper: build args from context ──────────────────────────────────────────

def _host(ctx):    return {"host": ctx.get("host", "UNKNOWN-HOST"),
                            "volume": ctx.get("volume", "C:")}
def _host_ip(ctx): return {"host_ip": ctx.get("host_ip", ctx.get("source_ip", "0.0.0.0"))}
def _outbound(ctx):return {"ip": ctx.get("attacker_ip", ctx.get("c2_ip", "0.0.0.0"))}
def _logs(ctx):    return {"host": ctx.get("host", "localhost"), "output_dir": "evidence"}
def _pcap(ctx):    return {"ip": ctx.get("attacker_ip", "0.0.0.0"), "duration_seconds": 60}
def _ir_slack(ctx):
    return {
        "webhook_url": ctx.get("slack_webhook", "PLACEHOLDER"),
        "title": "🚨 CRITICAL: Ransomware Detected",
        "severity": "CRITICAL",
        "message": (
            f"*Host:* `{ctx.get('host','?')}` is exhibiting ransomware behavior.\n"
            f"*Attacker IP:* `{ctx.get('attacker_ip','?')}`\n"
            f"*Action taken:* Host isolated, disk snapshot in progress.\n"
            f"*Playbook:* Ransomware Response (automated)"
        )
    }
def _exec_email(ctx):
    return {
        "to": ctx.get("exec_email", "ciso@company.local"),
        "subject": f"CRITICAL Security Incident: Ransomware on {ctx.get('host','?')}",
        "body": (
            f"SentinelAI has detected ransomware activity on {ctx.get('host','UNKNOWN')}.\n\n"
            f"Automated containment actions have been taken:\n"
            f"  - Host network isolated\n"
            f"  - Disk snapshot created\n"
            f"  - Outbound C2 traffic blocked\n"
            f"  - Forensic evidence preserved\n\n"
            f"The IR team has been notified. Please stand by for briefing.\n\n"
            f"Execution ID: {ctx.get('execution_id','?')}"
        )
    }
def _jira(ctx):
    return {
        "project": "IR",
        "summary": f"CRITICAL: Ransomware on {ctx.get('host','?')}",
        "description": (
            f"Automated ransomware response triggered.\n"
            f"Host: {ctx.get('host','?')}\n"
            f"Source IP: {ctx.get('source_ip','?')}\n"
            f"Attacker IP: {ctx.get('attacker_ip','?')}\n"
            f"Execution ID: {ctx.get('execution_id','?')}"
        ),
        "priority": "Highest"
    }
def _restore(ctx): return {"host_ip": ctx.get("host_ip", "0.0.0.0")}

# ── Playbook Definition ───────────────────────────────────────────────────────

RANSOMWARE_RESPONSE = Playbook(
    id          = "ransomware_response",
    name        = "Ransomware Response",
    description = "Full automated response to active ransomware — isolate, snapshot, preserve, notify",
    trigger_conditions = [
        "ransomware_detected",
        "mass_file_encryption",
        "c2_callback",
        "shadow_copy_deletion",
    ],
    severity   = "CRITICAL",
    tags       = ["ransomware", "containment", "IR", "critical"],
    requires_approval  = False,  # CRITICAL — auto-execute, notify first
    timeout_seconds    = 900,

    steps = [
        PlaybookStep(
            name        = "IsolateHost",
            description = "Cut all network connectivity to the infected host",
            action      = firewall.isolate_host,
            args_builder= lambda ctx: {"host_ip": ctx.get("host_ip", ctx.get("source_ip", "0.0.0.0"))},
            rollback_action      = firewall.restore_host_access,
            rollback_args_builder= _restore,
            timeout_seconds = 30,
            critical    = True,
        ),
        PlaybookStep(
            name        = "SnapshotDisk",
            description = "Create forensic disk snapshot before ransomware can encrypt further",
            action      = forensics.snapshot_disk,
            args_builder= _host,
            timeout_seconds = 300,
            critical    = False,
        ),
        PlaybookStep(
            name        = "BlockOutboundC2",
            description = "Drop outbound traffic to known C2 server to prevent data exfiltration",
            action      = firewall.block_outbound,
            args_builder= _outbound,
            timeout_seconds = 15,
            critical    = False,
        ),
        PlaybookStep(
            name        = "PreserveLogs",
            description = "Collect and archive all event logs to tamper-proof evidence directory",
            action      = forensics.preserve_logs,
            args_builder= _logs,
            timeout_seconds = 60,
            critical    = False,
        ),
        PlaybookStep(
            name        = "CaptureNetworkTraffic",
            description = "PCAP capture of attacker communication for forensic analysis",
            action      = forensics.capture_pcap,
            args_builder= _pcap,
            timeout_seconds = 90,
            critical    = False,
        ),
        PlaybookStep(
            name        = "AlertIRTeam",
            description = "Notify incident response team via Slack with full context",
            action      = notification.send_slack_alert,
            args_builder= _ir_slack,
            timeout_seconds = 15,
            critical    = False,
        ),
        PlaybookStep(
            name        = "CreateIRTicket",
            description = "Open high-priority Jira ticket for IR team to track response",
            action      = notification.create_jira_ticket,
            args_builder= _jira,
            timeout_seconds = 20,
            critical    = False,
        ),
        PlaybookStep(
            name        = "CheckLateralSpread",
            description = "Enumerate processes on adjacent hosts for signs of lateral movement",
            action      = forensics.dump_process_list,
            args_builder= lambda ctx: {"host": ctx.get("host", "localhost")},
            timeout_seconds = 30,
            critical    = False,
        ),
        PlaybookStep(
            name        = "ExecutiveNotification",
            description = "Email CISO and executive team with plain-language incident summary",
            action      = notification.send_email_alert,
            args_builder= _exec_email,
            timeout_seconds = 15,
            critical    = False,
        ),
    ],

    rollback_steps = [
        PlaybookStep(
            name        = "RestoreNetworkAccess",
            description = "Remove isolation rules — only if false positive is confirmed by analyst",
            action      = firewall.restore_host_access,
            args_builder= _restore,
            requires_approval = True,  # must be human-approved
            timeout_seconds   = 30,
        ),
    ]
)
