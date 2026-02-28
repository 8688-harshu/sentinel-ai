import paramiko
import time
import os
import re
import base64
import logging
import threading
import asyncio
import json
from datetime import datetime

logger = logging.getLogger("RemoteSSHPuller")

class RemoteSSHPuller:
    def __init__(self, host, user, password, pipeline):
        self.host     = host
        self.user     = user
        self.password = password
        self.pipeline = pipeline
        self.client   = None
        self.running  = False
        self.os_type  = None   # 'Windows' or 'Linux'

    # ─────────────────────────────────────────────────────────────────────────
    # CONNECTION
    # ─────────────────────────────────────────────────────────────────────────
    def connect(self):
        try:
            import socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)
            result = sock.connect_ex((self.host, 22))
            sock.close()
            if result != 0:
                logger.debug(f"sshd not responding on {self.host}:22")
                return False

            self.client = paramiko.SSHClient()
            self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            self.client.connect(self.host, username=self.user, password=self.password,
                                timeout=60, banner_timeout=30)
            transport = self.client.get_transport()
            if transport:
                transport.set_keepalive(30)

            logger.info(f"✅ Connected to remote system: {self.host} (Handshake OK | Keep-Alive Active)")

            # Detect OS
            _, stdout, _ = self.client.exec_command('ver')
            out = stdout.read().decode().lower()
            self.os_type = 'Windows' if 'microsoft windows' in out else 'Linux'
            logger.info(f"Remote OS: {self.os_type}")
            return True
        except Exception as e:
            logger.error(f"❌ SSH Connection failed to {self.host}: {e}")
            return False

    # ─────────────────────────────────────────────────────────────────────────
    # ENFORCER — Two-Phase Hard Block
    # ─────────────────────────────────────────────────────────────────────────
    def block_ip(self, target_ip):
        if not self.client or not self.client.get_transport() or not self.client.get_transport().is_active():
            if not self.connect():
                logger.error(f"Failed to connect for blocking {target_ip}")
                return False
        try:
            if self.os_type == 'Windows':
                # Phase 1: firewall rule
                fw_cmd = (f"netsh advfirewall firewall add rule "
                          f"name='SENTINEL_BLOCK_{target_ip}' dir=in action=block remoteip={target_ip}")
                logger.warning(f"🛡️ [ENFORCER Phase 1] Firewall rule for {target_ip}")
                self.client.exec_command(fw_cmd)

                # Phase 2: kill live sessions
                kill_cmd = (
                    f'powershell -NoProfile -Command "'
                    f'Get-NetTCPConnection -RemoteAddress {target_ip} -EA SilentlyContinue '
                    f'| ForEach-Object {{$_.OwningProcess}} | Sort-Object -Unique '
                    f'| Where-Object {{$_ -ne 0}} '
                    f'| ForEach-Object {{Try{{Stop-Process -Id $_ -Force; Write-Output KILLED_$_}}Catch{{Write-Output SKIP_$_}}}}"'
                )
                logger.warning(f"🔪 [ENFORCER Phase 2] Killing sessions from {target_ip}")
                _, stdout, _ = self.client.exec_command(kill_cmd)
                result = stdout.read().decode().strip()
                for line in result.splitlines():
                    if 'KILLED' in line:
                        logger.warning(f"   ✅ Session terminated: {line}")
                logger.warning(f"🚫 [ENFORCER COMPLETE] {target_ip} blocked + evicted from {self.host}")
                return True
            else:
                self.client.exec_command(f"sudo iptables -I INPUT 1 -s {target_ip} -j DROP")
                self.client.exec_command(f"sudo ss -Knp src {target_ip}; sudo ss -Knp dst {target_ip}")
                logger.warning(f"🚫 [ENFORCER COMPLETE] {target_ip} blocked on Linux {self.host}")
                return True
        except Exception as e:
            logger.error(f"Enforcer failed: {e}")
            return False

    # ─────────────────────────────────────────────────────────────────────────
    # START MONITORING — all threads
    # ─────────────────────────────────────────────────────────────────────────
    def start_monitoring(self):
        self.running = True
        if self.os_type == 'Linux':
            threading.Thread(target=self._tail_linux_auth,    daemon=True).start()
        elif self.os_type == 'Windows':
            threading.Thread(target=self._poll_windows_events,  daemon=True).start()
            threading.Thread(target=self._poll_network_conns,   daemon=True).start()
            threading.Thread(target=self._poll_processes,       daemon=True).start()
        logger.info(f"🟢 Full monitoring active on Friend_PC {self.host} (SSH+Network+Process)")

    def _send(self, event: dict):
        """Thread-safe send to async pipeline."""
        loop = getattr(self.pipeline, 'loop', None)
        if loop and loop.is_running():
            asyncio.run_coroutine_threadsafe(
                self.pipeline.process_real_event(event), loop
            )

    # ─────────────────────────────────────────────────────────────────────────
    # THREAD 1 — Windows SSH/Security Events (OpenSSH operational log)
    # ─────────────────────────────────────────────────────────────────────────
    def _poll_windows_events(self):
        """
        Task 1/2 — PERSISTENT Push stream pipeline with exponential backoff.
        Executes a long-running streaming PowerShell command to push Security events without reconnecting.
        """
        logger.info(f"🔐 [Friend_PC] Initiating PERSISTENT EVENT STREAM on {self.host}")
        
        # The Push Stream command (executes continuously, pushing JSON output back through the Paramiko buffer)
        ps = r"""
$ErrorActionPreference = 'SilentlyContinue'
$last = (Get-Date).AddSeconds(-10)

while ($true) {
    # Send Heartbeat pulse every loop
    Write-Output "SENTINEL_HEARTBEAT"
    
    $evts = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625; StartTime=$last} -MaxEvents 10
    if ($evts) {
        $evts | Sort-Object TimeCreated | ForEach-Object {
            $msg = $_.Message
            $ip = '0.0.0.0'
            if ($msg -match 'Source Network Address:\s+([0-9a-fA-F.:]+)') { $ip = $Matches[1] }
            if ($ip -ne '-' -and $ip -ne '0.0.0.0' -and $ip -ne '127.0.0.1' -and $ip -ne '::1') {
                $status = if ($_.Id -eq 4625) { "Failed" } else { "Successful" }
                Write-Output "[$($_.TimeCreated.ToString('O'))] ID:$($_.Id) IP:$ip MSG:$status login from $ip"
            }
        }
        $last = ($evts | Sort-Object TimeCreated -Descending | Select-Object -First 1).TimeCreated.AddMilliseconds(1)
    }
    Start-Sleep -Seconds 1
}
"""
        import base64
        enc = base64.b64encode(ps.encode('utf-16le')).decode()
        
        backoff = 1
        last_heartbeat = datetime.utcnow()
        
        while self.running:
            try:
                if not self.client or not self.client.get_transport() or not self.client.get_transport().is_active():
                    logger.warning(f"Connection dropped to {self.host}! Task 4: Exponential Backoff Reconnect in {backoff}s...")
                    logger.warning(f"Task 3: If this persists, run on {self.host}: Enable-PSRemoting -Force ; netsh advfirewall firewall add rule name='Open Port 22' dir=in action=allow protocol=TCP localport=22")
                    time.sleep(backoff)
                    backoff = min(backoff * 2, 60)
                    if not self.connect():
                        # Heartbeat alert to dashboard when offline for > 60s
                        if (datetime.utcnow() - last_heartbeat).total_seconds() > 60:
                            self._send({
                                "source_ip": self.host, "event_type": "Node Offline", 
                                "raw_log": f"Friend_PC at {self.host} connection lost or unreachable.",
                                "severity": 9, "source_name": "Sentinel Hub", "system_id": "Friend_PC"
                            })
                            last_heartbeat = datetime.utcnow() # Reset timer to avoid spam
                        continue
                
                # Connection restored
                backoff = 1 
                
                # Execute long-running stream (timeout=None leaves pipe open)
                logger.info(f"📡 [Friend_PC] Tail-EventLog Push stream OPEN on {self.host}")
                _, stdout, stderr = self.client.exec_command(
                    f'powershell.exe -NoProfile -NonInteractive -EncodedCommand {enc}',
                    timeout=None
                )
                
                # Read line-by-line continuously
                for line in iter(lambda: stdout.readline(4096), ""):
                    if not self.running:
                        break
                        
                    line = line.strip()
                    if not line:
                        continue
                        
                    if "SENTINEL_HEARTBEAT" in line:
                         last_heartbeat = datetime.utcnow()
                         continue
                         
                    # Process actual log payload
                    clean = line.split("MSG:")[-1].strip() if "MSG:" in line else line
                    ip_match = re.search(r'IP:([0-9a-fA-F.:]+)', line)
                    attacker_ip = ip_match.group(1) if ip_match else None
                    if not attacker_ip: continue
                    
                    is_failed = "Failed" in clean
                    severity = 8 if is_failed else 4
                    event_type = "SSH Brute Force" if is_failed else "Authorized Remote Logon"
                    
                    # Task 1: Side-by-side terminal output
                    color = "\033[91m" if is_failed else "\033[92m"
                    print(f"  [Friend_PC] {color}\u25cf {event_type.upper()}\033[0m {attacker_ip} | {clean[:80]}")
                    
                    self._send({
                        "source_ip":   attacker_ip,
                        "event_type":  event_type,
                        "raw_log":     f"[{datetime.utcnow().isoformat()}] {clean}",
                        "severity":    severity,
                        "source_name": "Security EventLog",
                        "system_id":   "Friend_PC"
                    })
                    
            except Exception as e:
                logger.error(f"Push stream severed: {e}")
                self.client = None # Force reconnect
                time.sleep(2)                    clean = line.split("MSG:")[-1].strip() if "MSG:" in line else line
                    ip_match = re.search(r'IP:([0-9a-fA-F.:]+)', line)
                    if not ip_match:
                        ip_match = re.search(r'from\s+([0-9a-fA-F.:]+)\s+port', clean)
                    attacker_ip = ip_match.group(1) if ip_match else None
                    if not attacker_ip or attacker_ip in ("0.0.0.0", "127.0.0.1", "::1"):
                        continue
                    # Task 1: side-by-side terminal output
                    print(f"  [Friend_PC] \033[91m\u25cf BRUTE FORCE\033[0m {attacker_ip} | {clean[:80]}")
                    self._send({
                        "source_ip":   attacker_ip,
                        "event_type":  "SSH Brute Force",
                        "raw_log":     f"[{datetime.utcnow().isoformat()}] {clean}",
                        "severity":    8,
                        "source_name": "SSH_PULLER_TAIL",
                        "system_id":   "Friend_PC"
                    })
            except Exception as e:
                logger.error(f"[Friend_PC] Tail-EventLog pipe dropped: {e}. Reconnecting in 10s...")
                time.sleep(10)
                if not self.running:
                    break
                if not self.connect():
                    logger.error("[Friend_PC] Reconnect failed. Retrying in 30s.")
                    time.sleep(30)


    # ─────────────────────────────────────────────────────────────────────────
    # THREAD 2 — Network connections on Friend PC (active + new)
    # ─────────────────────────────────────────────────────────────────────────
    def _poll_network_conns(self):
        logger.info(f"🌐 Network connection polling started on {self.host}")
        seen_conns = set()
        ps = """
while ($true) {
    $conns = Get-NetTCPConnection -State Established -EA SilentlyContinue |
             Where-Object {$_.RemoteAddress -notmatch '^(127\.|::1|0\.0\.0\.0)'}
    foreach ($c in $conns) {
        Write-Output "$($c.RemoteAddress)|$($c.RemotePort)|$($c.LocalPort)|$($c.OwningProcess)"
    }
    Write-Output "---TICK---"
    Start-Sleep -Seconds 10
}
"""
        enc = base64.b64encode(ps.encode('utf-16le')).decode()
        while self.running:
            try:
                _, stdout, _ = self.client.exec_command(f'powershell.exe -NoProfile -NonInteractive -EncodedCommand {enc}')
                for line in iter(lambda: stdout.readline(2048), ""):
                    if not self.running: break
                    line = line.strip()
                    if not line or line == "---TICK---": continue
                    parts = line.split("|")
                    if len(parts) < 3: continue
                    remote_ip, remote_port, local_port = parts[0], parts[1], parts[2]
                    conn_key = f"{remote_ip}:{remote_port}"
                    if conn_key in seen_conns: continue
                    seen_conns.add(conn_key)
                    # Keep seen_conns bounded
                    if len(seen_conns) > 500:
                        seen_conns = set(list(seen_conns)[-300:])
                    logger.info(f"🌐 Friend_PC new connection → {remote_ip}:{remote_port}")
                    self._send({
                        "source_ip":   remote_ip,
                        "event_type":  "New External Connection",
                        "raw_log":     f"Friend_PC established connection to {remote_ip}:{remote_port} (local:{local_port})",
                        "severity":    2,
                        "source_name": "SSH_PULLER_NET",
                        "system_id":   "Friend_PC"
                    })
            except Exception as e:
                logger.error(f"Network poll error: {e}")
                time.sleep(15)
                if not self.connect(): break

    # ─────────────────────────────────────────────────────────────────────────
    # THREAD 3 — Running processes on Friend PC (new suspicious ones)
    # ─────────────────────────────────────────────────────────────────────────
    def _poll_processes(self):
        logger.info(f"⚙️ Process polling started on {self.host}")
        SUSPICIOUS = {
            'nc.exe', 'nmap.exe', 'mimikatz.exe', 'psexec.exe',
            'meterpreter.exe', 'cobaltstrike.exe', 'netcat.exe',
            'pwdump.exe', 'procdump.exe', 'wce.exe'
        }
        seen_pids = set()
        ps = """
while ($true) {
    Get-Process -EA SilentlyContinue | ForEach-Object {
        Write-Output "$($_.Id)|$($_.Name)|$($_.Path)"
    }
    Write-Output "---TICK---"
    Start-Sleep -Seconds 15
}
"""
        enc = base64.b64encode(ps.encode('utf-16le')).decode()
        while self.running:
            try:
                _, stdout, _ = self.client.exec_command(f'powershell.exe -NoProfile -NonInteractive -EncodedCommand {enc}')
                for line in iter(lambda: stdout.readline(2048), ""):
                    if not self.running: break
                    line = line.strip()
                    if not line or line == "---TICK---": continue
                    parts = line.split("|")
                    if len(parts) < 2: continue
                    pid_str, pname = parts[0], parts[1].lower()
                    try: pid = int(pid_str)
                    except: continue
                    if pid in seen_pids: continue
                    seen_pids.add(pid)
                    if len(seen_pids) > 2000:
                        seen_pids = set(list(seen_pids)[-1000:])
                    if pname + ".exe" in SUSPICIOUS or pname in SUSPICIOUS:
                        logger.warning(f"🚨 Suspicious process on Friend_PC: {pname} (PID:{pid})")
                        self._send({
                            "source_ip":   self.host,
                            "event_type":  "Suspicious Process Started",
                            "raw_log":     f"Friend_PC process: {pname} PID:{pid}",
                            "severity":    8,
                            "source_name": "SSH_PULLER_PROC",
                            "system_id":   "Friend_PC"
                        })
            except Exception as e:
                logger.error(f"Process poll error: {e}")
                time.sleep(20)
                if not self.connect(): break

    # ─────────────────────────────────────────────────────────────────────────
    # THREAD 4 — Linux auth.log tail
    # ─────────────────────────────────────────────────────────────────────────
    def _tail_linux_auth(self):
        logger.info(f"📄 Tailing /var/log/auth.log on {self.host}")
        _, stdout, _ = self.client.exec_command('tail -n 0 -f /var/log/auth.log')
        for line in stdout:
            if not self.running: break
            line = line.strip()
            if line:
                self._send({
                    "source_ip":   self.host,
                    "event_type":  "Remote_Linux_Auth_Event",
                    "raw_log":     line,
                    "source_name": f"SSH_PULLER_{self.host}",
                    "system_id":   "Friend_PC"
                })

    def stop(self):
        self.running = False
        if self.client:
            self.client.close()
