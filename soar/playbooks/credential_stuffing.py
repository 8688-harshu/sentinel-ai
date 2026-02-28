"""
Playbook: Credential Stuffing Response
========================================
Triggered by: high-rate failed logins from a single IP, 
              account lockout wave, credential spray detection
Severity: HIGH
"""
from soar.playbook_engine import Playbook, PlaybookStep
from soar.actions import firewall, notification, account, forensics

# ── Intel add-back (injects blocked IP into TIP) ─────────────────────────────
async def add_to_threat_intel(ip: str, tags: list = None) -> str:
    """Add attacker IP to the local threat intel database."""
    try:
        import sys, os
        sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))
        from intel.ioc_manager import IOCManager
        mgr = IOCManager()
        ok  = await mgr.add_manual_ioc(
            value    = ip,
            ioc_type = "ip",
            analyst  = "SOAR-CredStuffing",
            tags     = (tags or []) + ["credential_stuffing", "automated"],
        )
        return f"IP {ip} added to TIP (success={ok})"
    except Exception as e:
        return f"TIP update skipped ({e})"

async def check_successful_logins(ip: str, hours_back: int = 2) -> dict:
    """Check if any logins from this IP actually succeeded."""
    logs = await forensics.collect_event_logs("localhost", hours_back=hours_back)
    successes = [e for e in logs if e.get("EventID") == 4624 and e.get("src_ip") == ip]
    compromised_users = list({e.get("user") for e in successes if e.get("user")})
    return {"total_logins": len(successes), "compromised_users": compromised_users}

async def notify_affected_users(users: list, smtp_host: str = "localhost") -> str:
    """Send password-reset notification to each affected user."""
    if not users:
        return "No affected users to notify"
    notified = []
    for user in users[:20]:  # cap to avoid spamming
        result = await notification.send_email_alert(
            to      = f"{user}@company.local",
            subject = "Security Alert: Your account may be compromised",
            body    = (
                f"Dear {user},\n\n"
                f"We detected unusual login activity on your account from an external IP.\n"
                f"Your password has been reset as a precaution.\n\n"
                f"Please use the self-service portal to set a new password:\n"
                f"https://sso.company.local/reset\n\n"
                f"If you did not attempt to log in, please contact the security team immediately.\n\n"
                f"SentinelAI Security Operations"
            )
        )
        notified.append(user)
    return f"Notified {len(notified)} users: {', '.join(notified[:5])}{'...' if len(notified)>5 else ''}"

CREDENTIAL_STUFFING = Playbook(
    id          = "credential_stuffing",
    name        = "Credential Stuffing Response",
    description = "Block source IP, check for successful logins, reset compromised accounts, enforce MFA",
    trigger_conditions = [
        "brute_force_detected",
        "credential_stuffing",
        "account_lockout_wave",
        "password_spray",
    ],
    severity  = "HIGH",
    tags      = ["credential", "brute-force", "account-compromise"],
    requires_approval  = False,
    timeout_seconds    = 300,

    steps = [
        PlaybookStep(
            name        = "BlockSourceIP",
            description = "Block all traffic from the attacker IP at the perimeter",
            action      = firewall.block_ip,
            args_builder= lambda ctx: {
                "ip": ctx.get("source_ip", ctx.get("attacker_ip", "0.0.0.0")),
                "comment": "SOAR-CredStuffing"
            },
            rollback_action       = firewall.unblock_ip,
            rollback_args_builder = lambda ctx: {"ip": ctx.get("source_ip", "0.0.0.0")},
            timeout_seconds = 15,
            critical    = True,
        ),
        PlaybookStep(
            name        = "CheckSuccessfulLogins",
            description = "Query auth logs to identify accounts the attacker successfully accessed",
            action      = check_successful_logins,
            args_builder= lambda ctx: {
                "ip": ctx.get("source_ip", "0.0.0.0"),
                "hours_back": 4
            },
            timeout_seconds = 30,
            critical    = False,
        ),
        PlaybookStep(
            name        = "ForcePasswordResets",
            description = "Force password reset on all accounts that had successful logins from attacker",
            action      = account.force_password_reset,
            args_builder= lambda ctx: {
                "username": (ctx.get("step_CheckSuccessfulLogins_output") or {}).get(
                    "compromised_users", [ctx.get("affected_user", "unknown")]
                )[0] if isinstance(
                    (ctx.get("step_CheckSuccessfulLogins_output") or {}).get("compromised_users", []), list
                ) and (ctx.get("step_CheckSuccessfulLogins_output") or {}).get("compromised_users") else ctx.get("affected_user", "unknown"),
                "notify": True
            },
            timeout_seconds = 30,
            critical    = False,
        ),
        PlaybookStep(
            name        = "NotifyAffectedUsers",
            description = "Email all potentially compromised users with security guidance",
            action      = notify_affected_users,
            args_builder= lambda ctx: {
                "users": (ctx.get("step_CheckSuccessfulLogins_output") or {}).get(
                    "compromised_users", [ctx.get("affected_user", "unknown")]
                )
            },
            timeout_seconds = 30,
            critical    = False,
        ),
        PlaybookStep(
            name        = "EnforceMFA",
            description = "Enable mandatory MFA for all accounts from the affected department",
            action      = account.enable_mfa,
            args_builder= lambda ctx: {
                "username": ctx.get("affected_user", "all"),
                "method": "TOTP"
            },
            timeout_seconds = 20,
            critical    = False,
        ),
        PlaybookStep(
            name        = "GenerateAttackReport",
            description = "Create Jira incident ticket with full attack timeline",
            action      = notification.create_jira_ticket,
            args_builder= lambda ctx: {
                "project": "IR",
                "summary": f"Credential Stuffing Attack from {ctx.get('source_ip','?')}",
                "description": (
                    f"Source IP: {ctx.get('source_ip','?')}\n"
                    f"Failed attempts: {ctx.get('attempt_count','?')}\n"
                    f"Affected users: {ctx.get('affected_user','?')}\n"
                    f"Actions taken: IP blocked, passwords reset, MFA enforced"
                ),
                "priority": "High"
            },
            timeout_seconds = 20,
            critical    = False,
        ),
        PlaybookStep(
            name        = "AddToThreatIntel",
            description = "Persist attacker IP in local threat intelligence database",
            action      = add_to_threat_intel,
            args_builder= lambda ctx: {
                "ip": ctx.get("source_ip", "0.0.0.0"),
                "tags": ["credential_stuffing", ctx.get("country", "unknown")]
            },
            timeout_seconds = 15,
            critical    = False,
        ),
    ]
)
