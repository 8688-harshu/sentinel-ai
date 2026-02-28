import asyncio
import aiofiles
import os
import re
import logging
from datetime import datetime

logger = logging.getLogger("SSHWatcher")

import platform

# Detect OS and set appropriate SSH log path
if platform.system() == "Windows":
    # Default OpenSSH for Windows path
    default_auth_log = r"C:\ProgramData\ssh\logs\sshd.log"
    # Fallback to project-local mock log if ProgramData doesn't exist
    if not os.path.exists(default_auth_log):
        # Use absolute path relative to this file
        base_dir = os.path.dirname(os.path.abspath(__file__))
        default_auth_log = os.path.join(base_dir, "auth.log")
        if not os.path.exists(default_auth_log):
            os.makedirs(base_dir, exist_ok=True)
            with open(default_auth_log, "w") as f:
                f.write("# SentinelAI Mock SSH Log - Created for Windows compatibility\n")
else:
    default_auth_log = "/var/log/auth.log"

AUTH_LOG = os.getenv("AUTH_LOG", default_auth_log)

# Regex patterns for SSH logs (Updated to support both Linux and Windows OpenSSH formats)
PATTERNS = [
    (r"Failed password for (invalid user )?(\S+) from (\S+) port", "SSH Brute Force Attempt"),
    (r"Invalid user (\S+) from (\S+) port", "SSH User Enumeration"),
    (r"Accepted password for (\S+) from (\S+) port", "SSH Successful Login"),
    (r"Did not receive identification string from (\S+)", "SSH Scanner Detected"),
    (r"error: Maximum authentication attempts exceeded for (\S+) from (\S+) port", "SSH Brute Force (Max Attempts)"),
]

async def monitor_ssh_logs(pipeline):
    """Watch SSH logs for real attacks. Fallback to local mock on Windows."""
    if not os.path.exists(AUTH_LOG):
        logger.warning(f"⚠️ {AUTH_LOG} not found. Creating empty log for monitoring stability.")
        parent_dir = os.path.dirname(AUTH_LOG)
        if parent_dir and not os.path.exists(parent_dir):
            os.makedirs(parent_dir, exist_ok=True)
        with open(AUTH_LOG, "w") as f:
            f.write(f"# Log created at {datetime.now()}\n")

    logger.info(f"🟢 Monitoring SSH logs: {AUTH_LOG}")
    
    async with aiofiles.open(AUTH_LOG, mode='r') as f:
        # Go to end of file
        await f.seek(0, 2)
        
        while True:
            line = await f.readline()
            if not line:
                await asyncio.sleep(0.1)
                continue

            for pattern, event_type in PATTERNS:
                match = re.search(pattern, line)
                if match:
                    groups = match.groups()
                    user = groups[-2] if len(groups) >= 2 else "unknown"
                    ip = groups[-1]
                    
                    await pipeline.process_real_event({
                        "source_ip": ip,
                        "user": user,
                        "event_type": event_type,
                        "raw_log": line.strip(),
                        "source_name": "auth.log",
                        "severity": 8 if "Failed" in event_type or "Invalid" in event_type else 3
                    })
                    break
