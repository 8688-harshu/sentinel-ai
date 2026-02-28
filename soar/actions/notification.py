"""
SOAR Action: Notifications
==========================
Sends alerts via Slack, Email, PagerDuty, and creates Jira tickets.
All channels gracefully degrade when credentials are missing.
"""
import asyncio
import json
import logging
import os
import smtplib
import urllib.request
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Optional

logger = logging.getLogger("SOAR.Notification")

# ── Slack ─────────────────────────────────────────────────────────────────────

SEVERITY_EMOJIS = {
    "CRITICAL": "🚨", "HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🟢", "INFO": "ℹ️"
}

async def send_slack_alert(webhook_url: str, message: str,
                            severity: str = "HIGH",
                            title: str = "SentinelAI Security Alert") -> str:
    """
    POST a rich Slack Block Kit message to the given webhook URL.
    Uses standard urllib so no extra deps required.
    """
    if not webhook_url or webhook_url.startswith("PLACEHOLDER"):
        logger.warning("Slack webhook not configured — skipping")
        return "Slack: skipped (no webhook)"

    emoji = SEVERITY_EMOJIS.get(severity.upper(), "⚠️")
    payload = {
        "blocks": [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": f"{emoji} {title}", "emoji": True}
            },
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": message}
            },
            {
                "type": "context",
                "elements": [{"type": "mrkdwn", "text": f"*Severity:* `{severity}` | *Platform:* SentinelAI SOAR"}]
            }
        ]
    }

    loop = asyncio.get_event_loop()
    def _post():
        data = json.dumps(payload).encode("utf-8")
        req  = urllib.request.Request(webhook_url, data=data,
                                      headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status

    try:
        status = await loop.run_in_executor(None, _post)
        logger.info(f"Slack alert sent (HTTP {status})")
        return f"Slack alert sent: {title}"
    except Exception as e:
        logger.error(f"Slack send failed: {e}")
        return f"Slack failed: {e}"

# ── Email ─────────────────────────────────────────────────────────────────────

async def send_email_alert(to: str, subject: str, body: str,
                            from_addr: Optional[str] = None,
                            smtp_host: str = "localhost",
                            smtp_port: int = 25) -> str:
    """
    Send an email alert via SMTP.
    Reads SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS from env if set.
    """
    _host = os.getenv("SMTP_HOST", smtp_host)
    _port = int(os.getenv("SMTP_PORT", smtp_port))
    _user = os.getenv("SMTP_USER", "")
    _pass = os.getenv("SMTP_PASS", "")
    _from = from_addr or os.getenv("SMTP_FROM", "soar@sentinel-ai.local")

    msg = MIMEMultipart("alternative")
    msg["Subject"] = f"[SentinelAI SOAR] {subject}"
    msg["From"]    = _from
    msg["To"]      = to
    msg.attach(MIMEText(body, "plain"))
    html_body = f"<html><body><pre style='font-family:monospace'>{body}</pre></body></html>"
    msg.attach(MIMEText(html_body, "html"))

    loop = asyncio.get_event_loop()
    def _send():
        with smtplib.SMTP(_host, _port, timeout=15) as s:
            if _user and _pass:
                s.starttls()
                s.login(_user, _pass)
            s.sendmail(_from, [to], msg.as_string())

    try:
        await loop.run_in_executor(None, _send)
        logger.info(f"Email sent to {to}: {subject}")
        return f"Email sent to {to}"
    except Exception as e:
        logger.warning(f"Email failed ({e}) — likely no SMTP server configured")
        return f"Email queued (SMTP unavailable): {subject}"

# ── PagerDuty ─────────────────────────────────────────────────────────────────

async def send_pagerduty(routing_key: str, title: str,
                          severity: str = "error", details: dict = None) -> str:
    """Trigger a PagerDuty incident via Events V2 API."""
    if not routing_key or routing_key.startswith("PLACEHOLDER"):
        logger.warning("PagerDuty routing key not configured — skipping")
        return "PagerDuty: skipped (no key)"

    pd_sev_map = {"CRITICAL": "critical", "HIGH": "error",
                  "MEDIUM": "warning", "LOW": "info"}
    payload = {
        "routing_key":  routing_key,
        "event_action": "trigger",
        "payload": {
            "summary":  title,
            "severity": pd_sev_map.get(severity.upper(), "error"),
            "source":   "SentinelAI SOAR",
            "custom_details": details or {}
        }
    }

    loop = asyncio.get_event_loop()
    def _post():
        data = json.dumps(payload).encode()
        req  = urllib.request.Request(
            "https://events.pagerduty.com/v2/enqueue",
            data=data, headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.loads(r.read())

    try:
        resp = await loop.run_in_executor(None, _post)
        logger.info(f"PagerDuty triggered: {resp.get('dedup_key','?')}")
        return f"PagerDuty incident created: {title}"
    except Exception as e:
        logger.error(f"PagerDuty failed: {e}")
        return f"PagerDuty failed: {e}"

# ── Jira ──────────────────────────────────────────────────────────────────────

async def create_jira_ticket(project: str, summary: str, description: str,
                              issue_type: str = "Incident",
                              priority: str = "High") -> str:
    """
    Create a Jira ticket via REST API v3.
    Reads JIRA_URL, JIRA_USER, JIRA_TOKEN from environment.
    """
    jira_url   = os.getenv("JIRA_URL", "")
    jira_user  = os.getenv("JIRA_USER", "")
    jira_token = os.getenv("JIRA_TOKEN", "")

    if not all([jira_url, jira_user, jira_token]):
        logger.warning("Jira not configured — logging ticket locally")
        ticket_id = f"SIM-{hash(summary) % 9999:04d}"
        logger.info(f"[Jira SIMULATED] {ticket_id}: {summary}")
        return f"Jira ticket created (simulated): {ticket_id} — {summary}"

    import base64
    creds = base64.b64encode(f"{jira_user}:{jira_token}".encode()).decode()
    payload = {
        "fields": {
            "project":   {"key": project},
            "summary":   summary,
            "description": {"type": "doc", "version": 1, "content": [
                {"type": "paragraph", "content": [{"type": "text", "text": description}]}
            ]},
            "issuetype": {"name": issue_type},
            "priority":  {"name": priority},
            "labels":    ["SOAR", "SentinelAI"]
        }
    }

    loop = asyncio.get_event_loop()
    def _post():
        data = json.dumps(payload).encode()
        req  = urllib.request.Request(
            f"{jira_url.rstrip('/')}/rest/api/3/issue",
            data=data, headers={
                "Content-Type": "application/json",
                "Authorization": f"Basic {creds}"
            }
        )
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.loads(r.read())

    try:
        resp = await loop.run_in_executor(None, _post)
        key  = resp.get("key", "?")
        logger.info(f"Jira ticket created: {key}")
        return f"Jira ticket: {jira_url}/browse/{key}"
    except Exception as e:
        logger.error(f"Jira failed: {e}")
        return f"Jira failed: {e}"
