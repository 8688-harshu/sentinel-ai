"""
SOAR Action: Forensics
======================
Network capture, process enumeration, event log collection, and hashing.
Simulates gracefully on Windows when tshark/ps isn't available.
"""
import asyncio
import hashlib
import json
import logging
import os
import platform
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from typing import List, Optional

logger = logging.getLogger("SOAR.Forensics")
TSHARK_PATH = "tshark"
if platform.system() == "Windows":
    wifi_path = r"C:\Program Files\Wireshark\tshark.exe"
    if os.path.exists(wifi_path):
        TSHARK_PATH = wifi_path
        SIMULATE = False
    else:
        SIMULATE = True
else:
    SIMULATE = False

async def capture_pcap(ip: str, duration_seconds: int = 30,
                        output_dir: str = "evidence") -> str:
    """
    Capture network traffic to/from an IP using tshark.
    Returns the path to the .pcap file.
    """
    os.makedirs(output_dir, exist_ok=True)
    ts  = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    out = os.path.abspath(os.path.join(output_dir, f"pcap_{ip.replace('.','_')}_{ts}.pcap"))

    if SIMULATE:
        # Create a minimal placeholder file so downstream steps have a real path
        with open(out, "wb") as f:
            f.write(b"\xd4\xc3\xb2\xa1")  # PCAP magic bytes for realism
        logger.info(f"[SIMULATE] PCAP capture: {out} (would capture {duration_seconds}s of {ip})")
        return out

    cmd = [
        TSHARK_PATH, "-i", "any",
        "-f", f"host {ip}",
        "-a", f"duration:{duration_seconds}",
        "-w", out
    ]
    loop = asyncio.get_event_loop()
    def _capture():
        proc = subprocess.run(cmd, capture_output=True, timeout=duration_seconds + 10)
        if proc.returncode not in (0, 2):  # 2 = normal tshark exit
            raise RuntimeError(proc.stderr.decode()[:300])
        return out

    result = await loop.run_in_executor(None, _capture)
    logger.info(f"PCAP saved: {result}")
    return result

async def dump_process_list(host: str = "localhost") -> List[dict]:
    """
    Dump running processes on the target host.
    Local: uses psutil. Remote: would use WMI/SSH.
    """
    if host not in ("localhost", "127.0.0.1"):
        logger.warning(f"Remote process dump for {host} — simulating")
        return _sim_processes(host)

    try:
        import psutil
        procs = []
        for p in psutil.process_iter(["pid", "name", "exe", "cmdline", "username", "create_time"]):
            try:
                info = p.info
                procs.append({
                    "pid":       info["pid"],
                    "name":      info["name"],
                    "exe":       info.get("exe", ""),
                    "cmdline":   " ".join(info.get("cmdline") or [])[:200],
                    "user":      info.get("username", ""),
                    "started":   datetime.fromtimestamp(
                        info["create_time"], tz=timezone.utc).isoformat()
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        logger.info(f"Process list: {len(procs)} processes on {host}")
        return procs
    except ImportError:
        logger.warning("psutil not installed — simulating process list")
        return _sim_processes(host)

def _sim_processes(host: str) -> List[dict]:
    return [
        {"pid": 4,    "name": "System",          "exe": "", "cmdline": "", "user": "SYSTEM", "started": ""},
        {"pid": 892,  "name": "lsass.exe",        "exe": "C:\\Windows\\System32\\lsass.exe", "cmdline": "", "user": "SYSTEM", "started": ""},
        {"pid": 3412, "name": "powershell.exe",   "exe": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
         "cmdline": "powershell -enc SQBFAFgA...", "user": "CORP\\alice", "started": ""},
        {"pid": 5100, "name": "mimikatz.exe",     "exe": "C:\\Temp\\m64.exe",
         "cmdline": "mimikatz sekurlsa::logonpasswords", "user": "CORP\\alice", "started": ""},
    ]

async def collect_event_logs(host: str = "localhost",
                              hours_back: int = 24) -> List[dict]:
    """
    Collect Windows Security Event Log entries.
    Local Windows: uses wevtutil (if available). Otherwise simulates.
    """
    since = (datetime.now(timezone.utc) - timedelta(hours=hours_back)).isoformat()

    if SIMULATE or host != "localhost":
        logger.info(f"[SIMULATE] Event log collection: {host}, last {hours_back}h")
        return _sim_event_logs(since, host)

    cmd = [
        "wevtutil", "qe", "Security",
        f"/q:*[System[TimeCreated[@SystemTime>='{since}']]]",
        "/f:xml", "/c:200"
    ]
    loop = asyncio.get_event_loop()
    def _collect():
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        # Parse XML minimally — return raw string for now
        return [{"raw": r.stdout[:5000]}]

    try:
        return await loop.run_in_executor(None, _collect)
    except Exception as e:
        logger.warning(f"wevtutil failed ({e}) — simulating")
        return _sim_event_logs(since, host)

def _sim_event_logs(since: str, host: str) -> List[dict]:
    return [
        {"EventID": 4625, "host": host, "user": "alice",        "src_ip": "45.33.22.11", "ts": since, "desc": "Failed logon"},
        {"EventID": 4648, "host": host, "user": "sysadm_backup","src_ip": "10.0.5.21",   "ts": since, "desc": "Explicit credential logon"},
        {"EventID": 4688, "host": host, "user": "SYSTEM",       "process": "mimikatz.exe","ts": since, "desc": "Process created"},
        {"EventID": 4697, "host": host, "user": "SYSTEM",       "service": "MalSvc",      "ts": since, "desc": "Service installed"},
    ]

async def calculate_file_hash(filepath: str) -> dict:
    """Compute SHA-256 and MD5 of a file. Returns dict with both hashes."""
    if not os.path.exists(filepath):
        logger.warning(f"File not found: {filepath} — returning empty hashes")
        return {"sha256": "", "md5": "", "filepath": filepath, "size_bytes": 0}

    loop = asyncio.get_event_loop()
    def _hash():
        sha256 = hashlib.sha256()
        md5    = hashlib.md5()
        size   = 0
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                sha256.update(chunk)
                md5.update(chunk)
                size += len(chunk)
        return {"sha256": sha256.hexdigest(), "md5": md5.hexdigest(),
                "filepath": filepath, "size_bytes": size}

    result = await loop.run_in_executor(None, _hash)
    logger.info(f"Hash computed: {filepath} → SHA256={result['sha256'][:16]}…")
    return result

async def snapshot_disk(host: str, volume: str = "C:") -> str:
    """
    Create a disk snapshot for evidence preservation.
    Windows: calls vssadmin. Linux: uses lvm/dd. Simulates on Windows in SOAR context.
    """
    ts  = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    name = f"SOAR_snapshot_{host}_{ts}"
    if SIMULATE:
        logger.info(f"[SIMULATE] Disk snapshot: {name} of {volume} on {host}")
        return f"Snapshot created: {name} (simulated)"

    loop = asyncio.get_event_loop()
    def _snap():
        r = subprocess.run(
            ["vssadmin", "create", "shadow", f"/for={volume}"],
            capture_output=True, text=True, timeout=120
        )
        if r.returncode != 0:
            raise RuntimeError(r.stderr[:300])
        return r.stdout

    try:
        out = await loop.run_in_executor(None, _snap)
        logger.info(f"Snapshot complete: {name}")
        return f"Snapshot {name}: {out[:200]}"
    except Exception as e:
        logger.error(f"Snapshot failed: {e}")
        return f"Snapshot failed: {e}"

async def preserve_logs(host: str, output_dir: str = "evidence") -> str:
    """Copy critical log files to the evidence directory."""
    os.makedirs(output_dir, exist_ok=True)
    ts   = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    dest = os.path.join(output_dir, f"logs_{host}_{ts}.json")
    logs = await collect_event_logs(host, hours_back=72)
    with open(dest, "w") as f:
        json.dump({"host": host, "collected_at": ts, "events": logs[:500]}, f, indent=2)
    logger.info(f"Logs preserved: {dest} ({len(logs)} events)")
    return dest
