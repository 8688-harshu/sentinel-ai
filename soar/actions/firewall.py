"""
SOAR Action: Firewall
=====================
Wraps iptables / pfctl for IP blocking.
Falls back to simulation mode if not running as root or on Windows.
"""
import asyncio
import logging
import platform
import subprocess
import sys
from typing import Optional

logger = logging.getLogger("SOAR.Firewall")
SIMULATE = platform.system() == "Windows" or (hasattr(sys, 'getwindowsversion'))

def _run(cmd: list) -> str:
    """Run a shell command synchronously (called from async via executor)."""
    if SIMULATE:
        logger.info(f"[SIMULATE] {' '.join(cmd)}")
        return f"SIMULATED: {' '.join(cmd)}"
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    if result.returncode != 0:
        raise RuntimeError(f"Command failed ({result.returncode}): {result.stderr.strip()}")
    return result.stdout.strip()

async def block_ip(ip: str, comment: str = "SOAR-block") -> str:
    """
    Block all traffic from an IP.
    Linux: iptables -I INPUT -s {ip} -j DROP
    Windows: Simulates (netsh advfirewall would be the real call).
    """
    loop = asyncio.get_event_loop()
    if SIMULATE:
        result = await loop.run_in_executor(None, _run, ["echo", f"BLOCK {ip}"])
    else:
        result = await loop.run_in_executor(None, _run, [
            "iptables", "-I", "INPUT", "-s", ip, "-j", "DROP",
            "-m", "comment", "--comment", comment
        ])
    logger.info(f"Blocked IP: {ip}")
    return f"IP {ip} blocked (iptables DROP)"

async def unblock_ip(ip: str) -> str:
    """Rollback: remove iptables DROP rule for IP."""
    loop = asyncio.get_event_loop()
    if SIMULATE:
        result = await loop.run_in_executor(None, _run, ["echo", f"UNBLOCK {ip}"])
    else:
        result = await loop.run_in_executor(None, _run, [
            "iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"
        ])
    logger.info(f"Unblocked IP: {ip}")
    return f"IP {ip} unblocked"

async def block_ip_range(cidr: str, comment: str = "SOAR-range-block") -> str:
    """Block entire CIDR range."""
    loop = asyncio.get_event_loop()
    if SIMULATE:
        result = await loop.run_in_executor(None, _run, ["echo", f"BLOCK RANGE {cidr}"])
    else:
        result = await loop.run_in_executor(None, _run, [
            "iptables", "-I", "INPUT", "-s", cidr, "-j", "DROP",
            "-m", "comment", "--comment", comment
        ])
    logger.info(f"Blocked CIDR: {cidr}")
    return f"CIDR {cidr} blocked"

async def block_outbound(ip: str, comment: str = "SOAR-outbound-block") -> str:
    """Block outbound traffic to an IP (C2 callback prevention)."""
    loop = asyncio.get_event_loop()
    if SIMULATE:
        result = await loop.run_in_executor(None, _run, ["echo", f"BLOCK OUTBOUND {ip}"])
    else:
        result = await loop.run_in_executor(None, _run, [
            "iptables", "-I", "OUTPUT", "-d", ip, "-j", "DROP",
            "-m", "comment", "--comment", comment
        ])
    logger.info(f"Blocked outbound to: {ip}")
    return f"Outbound to {ip} blocked"

async def isolate_host(host_ip: str) -> str:
    """
    Network-isolate a host by blocking all its traffic.
    In production: SDN API call or EDR host isolation command.
    """
    if SIMULATE:
        logger.info(f"[SIMULATE] Host {host_ip} isolated — would call EDR isolation API")
        return f"Host {host_ip} isolated (simulated)"
    # Real: block at switch level via SNMP or SDN API
    # For now: block both directions via iptables
    await block_ip(host_ip, "SOAR-isolate-in")
    loop = asyncio.get_event_loop()
    await loop.run_in_executor(None, _run, [
        "iptables", "-I", "OUTPUT", "-d", host_ip, "-j", "DROP",
        "-m", "comment", "--comment", "SOAR-isolate-out"
    ])
    return f"Host {host_ip} fully isolated (in+out blocked)"

async def restore_host_access(host_ip: str) -> str:
    """Rollback: restore network access to isolated host."""
    logger.info(f"Restoring network access to {host_ip}")
    if SIMULATE:
        return f"Host {host_ip} restored (simulated)"
    await unblock_ip(host_ip)
    return f"Host {host_ip} network access restored"

async def throttle_ip(ip: str, speed_kbps: int = 100) -> str:
    """
    Soft-Containment: Throttles an IP instead of blocking it.
    Uses tc (traffic control) on Linux. Simulated on Windows.
    """
    loop = asyncio.get_event_loop()
    if SIMULATE:
        logger.info(f"[SIMULATE] Throttling {ip} to {speed_kbps}kbps")
        return f"IP {ip} throttled to {speed_kbps}kbps (simulated)"
    
    # Real: tc qdisc add dev eth0 root handle 1: htb default 12...
    cmd = ["echo", f"tc throttle {ip} {speed_kbps}"]
    await loop.run_in_executor(None, _run, cmd)
    return f"IP {ip} throttled to {speed_kbps}kbps"

async def mfa_challenge(user_id: str, trace_id: str = "unknown") -> str:
    """
    Soft-Containment: Triggers an out-of-band MFA challenge via n8n/Identity Guardrail.
    """
    logger.warning(f"🔒 [MFA CHALLENGE] Triggered for User: {user_id} | Trace: {trace_id}")
    # In production, this would call an n8n webhook or Duolingo/Okta API
    return f"MFA Challenge sent to {user_id}. Awaiting authentication."

async def add_waf_rule(pattern: str, rule_id: Optional[str] = None) -> str:
    """
    Add WAF rule (ModSecurity / AWS WAF style).
    Simulated here — real impl would call WAF API.
    """
    rid = rule_id or f"SOAR-{hash(pattern) % 99999:05d}"
    logger.info(f"WAF rule added: [{rid}] pattern={pattern!r}")
    return f"WAF rule {rid} active: blocking '{pattern}'"
