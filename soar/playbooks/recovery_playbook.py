from soar.playbook_engine import Playbook, PlaybookStep
from soar.actions import data_protection, notification

# ── Helper: build args from context ──────────────────────────────────────────

def _recovery_args(ctx):
    return {
        "params": {
            "source_ip": ctx.get("source_ip", "0.0.0.0"),
            "volume": ctx.get("volume", "critical_data")
        }
    }

def _slack_args(ctx):
    return {
        "webhook_url": ctx.get("slack_webhook", "PLACEHOLDER"),
        "title": "🚨 CRITICAL: Data Exfiltration Detected",
        "severity": "CRITICAL",
        "message": (
            f"*Source IP:* `{ctx.get('source_ip','?')}`\n"
            f"*Event:* Data Exfiltration / Ransomware activity detected.\n"
            f"*Action taken:* Recovery initiated, IR team notified."
        )
    }

def _jira_args(ctx):
    return {
        "summary": f"Incident [{ctx.get('event_id','?')}]: Data Exfiltration on {ctx.get('source_ip','?')}",
        "description": (
            f"Automated recovery playbook triggered.\n"
            f"Source IP: {ctx.get('source_ip','?')}\n"
            f"Reasoning: {ctx.get('reasoning','?')}\n"
            f"Evidence: Forensic captures initiated."
        ),
        "priority": "Highest"
    }

# ── Playbook Definition ───────────────────────────────────────────────────────

RECOVERY_PLAYBOOK = Playbook(
    id          = "recovery_and_notification",
    name        = "Automated Recovery & Escalation",
    description = "Triggers backup recovery, notifies Slack/Teams, and creates a Jira ticket with evidence.",
    trigger_conditions = [
        "DataExfil",
        "DLP_EXFILTRATION",
        "DLP alert"
    ],
    severity    = "CRITICAL",
    tags        = ["recovery", "containment", "IR"],
    steps       = [
        PlaybookStep(
            name        = "TriggerBackupRestoration",
            description = "Initiates immediate restoration of affected files from the last known good backup.",
            action      = data_protection.trigger_recovery,
            args_builder= _recovery_args,
        ),
        PlaybookStep(
            name        = "NotifyIncidentLead",
            description = "Send high-priority notification to Slack/Teams channel.",
            action      = notification.send_slack_alert,
            args_builder= _slack_args,
        ),
        PlaybookStep(
            name        = "OpenJiraIncident",
            description = "Creates a Jira ticket with forensic evidence and correlation data.",
            action      = notification.create_jira_ticket,
            args_builder= _jira_args,
        ),
    ],
)
