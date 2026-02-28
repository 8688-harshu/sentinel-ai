import asyncio
import psutil
import logging
from collections import deque

logger = logging.getLogger("ProcessWatcher")

# Must match the EXACT process name (not a substring of a path).
# Use word-boundary style matching — name must equal one of these exactly.
SUSPICIOUS_EXACT_NAMES = {
    "nc.exe", "nc", "netcat", "netcat.exe",
    "nmap.exe", "nmap",
    "mimikatz.exe", "mimikatz",
    "psexec.exe", "psexec",
    "meterpreter",
    "cobaltstrike.exe",
    "cobalt.exe",
    "empire.exe",
    "havoc.exe",
}

# These tokens must appear as whole words in the cmdline, not substrings.
# e.g. "whoami" matches "cmd /c whoami" but NOT "company" or "newcommand"
SUSPICIOUS_CMD_TOKENS = {
    "whoami", "mimikatz", "psexec", "netcat",
    "nmap", "meterpreter", "invoke-mimikatz",
    "invoke-shellcode", "powersploit",
    "amsibypass", "downloadstring",
    "net user /add", "net localgroup administrators",
}

# Whitelisted process names — never alert on these regardless
WHITELIST = {
    "antigravity.exe", "msedge.exe", "msedgewebview2.exe",
    "chrome.exe", "firefox.exe", "code.exe", "node.exe",
    "python.exe", "pythonw.exe", "explorer.exe", "svchost.exe",
    "lsass.exe", "services.exe", "wininit.exe", "dwm.exe",
    "taskhostw.exe", "RuntimeBroker.exe", "SearchHost.exe",
    "SecurityHealthSystray.exe", "OneDrive.exe", "Teams.exe",
    "Discord.exe", "Slack.exe", "devenv.exe", "git.exe",
}


def _is_suspicious(name: str, cmdline: list) -> bool:
    """
    Strict matching — avoids substring false positives.
    """
    name_lower = name.lower()

    # Skip whitelisted processes entirely
    if name_lower in {w.lower() for w in WHITELIST}:
        return False

    # Check exact process name match
    if name_lower in SUSPICIOUS_EXACT_NAMES:
        return True

    # Check cmdline for whole-word token matches
    cmd_lower = " ".join(cmdline).lower()
    for token in SUSPICIOUS_CMD_TOKENS:
        # Whole-word boundary check: token must be preceded/followed by
        # a space, start/end of string, or common delimiters
        import re
        if re.search(r'(?<![a-z0-9])' + re.escape(token) + r'(?![a-z0-9])', cmd_lower):
            return True

    return False


async def monitor_processes(pipeline):
    """Monitor real running processes for threats — strict matching only."""
    logger.info("🟢 Monitoring Running Processes")
    seen_pids = set(p.pid for p in psutil.process_iter())
    alerted_cmds = deque(maxlen=200)  # dedup window

    while True:
        try:
            curr_pids = set(p.pid for p in psutil.process_iter())
            new_pids = curr_pids - seen_pids

            for pid in new_pids:
                try:
                    p = psutil.Process(pid)
                    name = p.name()
                    cmdline = p.cmdline()

                    if not _is_suspicious(name, cmdline):
                        continue

                    cmd_key = name + " ".join(cmdline)
                    if cmd_key in alerted_cmds:
                        continue
                    alerted_cmds.append(cmd_key)

                    # Determine actual user for the process
                    try:
                        user = p.username()
                    except Exception:
                        user = "unknown"

                    logger.warning(f"🚨 Suspicious process detected: {name} | user={user}")

                    await pipeline.process_real_event({
                        "source_ip": "127.0.0.1",
                        "event_type": "Suspicious Process Started",
                        "raw_log": f"Process: {name} | Cmd: {' '.join(cmdline)[:200]} | User: {user}",
                        "severity": 7,
                        "source_name": "Process Monitor",
                        "system_id": "My_PC"
                    })

                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue

            seen_pids = curr_pids

        except Exception as e:
            logger.error(f"Process monitoring error: {e}")

        await asyncio.sleep(10)  # Check every 10s (was 5s — reduces CPU overhead)
