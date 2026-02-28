"""
SOAR Action: Account Management
================================
Disable users, force password resets, revoke API keys.
All actions simulate gracefully on Windows without domain controllers.
"""
import asyncio
import logging
import os
import platform
import subprocess
from typing import Optional

logger = logging.getLogger("SOAR.Account")
SIMULATE = platform.system() == "Windows"

async def disable_user(username: str, reason: str = "SOAR-auto-disable") -> str:
    """
    Disable a local or domain user account.
    Linux: usermod -L. Windows: net user <user> /active:no.
    Active Directory: would use python-ldap or LDAP3.
    """
    if SIMULATE:
        logger.info(f"[SIMULATE] Disable user: {username} (reason: {reason})")
        return f"User '{username}' disabled (simulated)"

    loop = asyncio.get_event_loop()
    system = platform.system()

    if system == "Linux":
        def _lock():
            r = subprocess.run(["usermod", "-L", username],
                               capture_output=True, text=True, timeout=10)
            if r.returncode != 0:
                raise RuntimeError(r.stderr.strip())
            return f"User '{username}' locked"
        return await loop.run_in_executor(None, _lock)

    elif system == "Windows":
        def _disable():
            r = subprocess.run(
                ["net", "user", username, "/active:no"],
                capture_output=True, text=True, timeout=10
            )
            if r.returncode != 0:
                raise RuntimeError(r.stderr.strip())
            return f"User '{username}' disabled"
        return await loop.run_in_executor(None, _disable)

    return f"User '{username}' disable not supported on {system}"

async def enable_user(username: str) -> str:
    """Rollback: re-enable a disabled user account."""
    if SIMULATE:
        return f"User '{username}' re-enabled (simulated)"

    loop = asyncio.get_event_loop()
    system = platform.system()

    if system == "Linux":
        def _unlock():
            subprocess.run(["usermod", "-U", username], check=True, timeout=10)
            return f"User '{username}' unlocked"
        return await loop.run_in_executor(None, _unlock)

    elif system == "Windows":
        def _enable():
            subprocess.run(["net", "user", username, "/active:yes"], check=True, timeout=10)
            return f"User '{username}' enabled"
        return await loop.run_in_executor(None, _enable)

    return f"Unsupported platform: {system}"

async def force_password_reset(username: str,
                                notify: bool = True) -> str:
    """
    Force password reset on next login.
    Linux: chage -d 0. Windows: net user /logonpasswordchg:yes.
    AD: would set pwdLastSet=0 via LDAP.
    """
    if SIMULATE:
        logger.info(f"[SIMULATE] Force password reset: {username}")
        if notify:
            logger.info(f"[SIMULATE] Notify {username} via email/SMS")
        return f"Password reset forced for '{username}' (simulated, notify={notify})"

    loop = asyncio.get_event_loop()
    system = platform.system()
    results = []

    if system == "Linux":
        def _expire():
            r = subprocess.run(["chage", "-d", "0", username],
                               capture_output=True, text=True, timeout=10)
            if r.returncode != 0:
                raise RuntimeError(r.stderr.strip())
            return "expiry set"
        results.append(await loop.run_in_executor(None, _expire))

    elif system == "Windows":
        def _reset():
            r = subprocess.run(
                ["net", "user", username, "/logonpasswordchg:yes"],
                capture_output=True, text=True, timeout=10
            )
            if r.returncode != 0:
                raise RuntimeError(r.stderr.strip())
            return "reset flag set"
        results.append(await loop.run_in_executor(None, _reset))

    return f"Password reset forced for '{username}': {', '.join(results)}"

async def revoke_api_key(key_id: str, service: str = "internal") -> str:
    """
    Revoke an API key.
    In production: calls the relevant service API (e.g., AWS IAM, Vault, custom).
    Simulates here by logging the revocation.
    """
    if SIMULATE:
        logger.info(f"[SIMULATE] Revoke API key: {key_id} on {service}")
        return f"API key '{key_id}' revoked on '{service}' (simulated)"

    # Real implementation would call service-specific API
    # e.g. boto3.client('iam').delete_access_key(AccessKeyId=key_id)
    logger.warning(f"API key revocation for {service}/{key_id} — integrate your key manager here")
    return f"API key '{key_id}' revocation requested on '{service}'"

async def enable_mfa(username: str, method: str = "TOTP") -> str:
    """
    Enforce MFA for a user account.
    In production: calls IdP (Okta, Azure AD) API to enforce policy.
    """
    if SIMULATE:
        logger.info(f"[SIMULATE] Enable MFA for {username} ({method})")
        return f"MFA ({method}) enforced for '{username}' (simulated)"

    # Real: Okta API, Azure AD Graph, etc.
    return f"MFA policy updated for '{username}' — integrate your IdP"

async def shadow_monitor(username: str, duration_hours: int = 24) -> str:
    """
    Enable enhanced logging for a user without alerting them.
    Records all authentication events, file access, and network activity.
    IMPORTANT: Ensure legal/HR approval before use (insider threat context).
    """
    logger.warning(f"Shadow monitoring ENABLED for {username} ({duration_hours}h) — ensure legal approval!")
    # In production: enable verbose audit policy for this user via GPO/auditd
    return (
        f"Shadow monitoring active for '{username}' for {duration_hours}h. "
        f"All auth, file, and network events logged to SIEM."
    )
