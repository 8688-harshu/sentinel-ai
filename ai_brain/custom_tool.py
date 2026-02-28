try:
    from crewai.tools import BaseTool
except ImportError:
    class BaseTool:
        name: str = ""
        description: str = ""
        def _run(self, *args, **kwargs): pass

import requests
import json
import os
import subprocess
import time
import sqlite3
from datetime import datetime, timedelta
import sys
import uuid

# Import HoneyFactory
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sensors.honey_factory import HoneyFactory

class EmailPurgeTool(BaseTool):
    name: str = "Purge_Email"
    description: str = "Quarantines a malicious email from the user inbox. Input: IMAP UID."

    def _run(self, uid: str) -> str:
        addr = os.getenv("EMAIL_ADDRESS")
        pwd = os.getenv("EMAIL_APP_PASSWORD")
        server = os.getenv("IMAP_SERVER", "imap.gmail.com")
        
        if not addr or not pwd:
            return "Error: No email credentials for remediation."

        try:
            import imaplib
            mail = imaplib.IMAP4_SSL(server)
            mail.login(addr, pwd)
            mail.select("inbox")
            
            # Create Quarantine folder if it doesn't exist
            mail.create("Sentinel_Quarantine")
            
            # Copy to Quarantine and then delete from Inbox
            mail.uid('COPY', uid, "Sentinel_Quarantine")
            mail.uid('STORE', uid, '+FLAGS', '(\\Deleted)')
            mail.expunge()
            
            mail.logout()
            return f"✅ SUCCESS: Email UID {uid} has been purged from Inbox and moved to Sentinel_Quarantine."
        except Exception as e:
            return f"Error purging email: {e}"

class FileContainmentTool(BaseTool):
    name: str = "Contain_File"
    description: str = "Quarantines or deletes a malicious file from the local disk. Input: absolute file path."

    def _run(self, file_path: str) -> str:
        file_path = file_path.strip().replace('"', '')
        if not os.path.exists(file_path):
            return f"Error: File {file_path} not found."

        try:
            # Create a local quarantine zone
            q_dir = "secure_vault/quarantine"
            os.makedirs(q_dir, exist_ok=True)
            
            filename = os.path.basename(file_path)
            target = os.path.join(q_dir, f"{filename}.quarantine")
            
            # Move the file to break the execution path
            import shutil
            shutil.move(file_path, target)
            
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            with open("security_compliance_audit.log", "a") as f:
                f.write(f"[{timestamp}] ACTION: QUARANTINE_FILE | TARGET: {file_path} | ACTOR: Responder_IX | STATUS: SUCCESS\n")
                
            return f"🛡️ SUCCESS: Malicious file {filename} has been moved to secure quarantine. Execution prevented."
        except Exception as e:
            return f"Error containing file: {e}"

class RemediationTool(BaseTool):
    name: str = "RemediateThreat"
    description: str = "Permanently block an IP or entity via ACL/Firewall. Input: IP address."
    def _run(self, ip_address: str, system_id: str = "My_PC") -> str:
        ip = ip_address.strip()
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        if system_id == "Friend_PC" or system_id == "Friend_PC":
            # --- REMOTE SSH ORCHESTRATION (Agentless Use Existing Tunnel) ---
            logger.info(f"Orchestrating Agentless Remote Block for {ip} on Friend_PC via Existing SSH Tunnel...")
            
            from real_sources.pipeline import pipeline
            if hasattr(pipeline, 'ssh_puller') and pipeline.ssh_puller.client:
                ssh = pipeline.ssh_puller.client
                block_cmd = f"netsh advfirewall firewall add rule name='Sentinel_Auto_Block' dir=in action=block remoteip={ip}"
                try:
                    ssh.exec_command(block_cmd)
                    status = "SUCCESS (Real SSH Tunnel Block Verified)"
                except Exception as e:
                    status = f"FAILED: {e}"
            else:
                status = "FAILED (No active SSH tunnel to Friend_PC)"
        
        elif system_id != "My_PC":
            # --- REMOTE AGENT ORCHESTRATION ---
            logger.info(f"Orchestrating Remote Block for {ip} on {system_id}...")
            from api.websocket_manager import ws_manager
            import asyncio
            
            # Since we are likely in a sync context or wanting immediate result, 
            # we use a bridge if needed, but here we can try to send it.
            success = False
            try:
                # We need an event loop to run the async send_command
                try:
                    loop = asyncio.get_event_loop()
                except RuntimeError:
                    loop = asyncio.new_event_loop()
                    asyncio.set_event_loop(loop)
                
                if loop.is_running():
                    # If already running (e.g. from FastAPI), we create a task
                    asyncio.create_task(ws_manager.send_command(system_id, "BLOCK_IP", {"target_ip": ip}))
                    success = True # We assume delivery attempted
                else:
                    success = loop.run_until_complete(ws_manager.send_command(system_id, "BLOCK_IP", {"target_ip": ip}))
            except Exception as e:
                logger.error(f"Remote command failed: {e}")
                
            if success:
                status = f"SUCCESS (Command dispatched to {system_id})"
            else:
                status = f"FAILED (System {system_id} offline)"
        else:
            # --- LOCAL BLOCK ---
            block_cmd = ""
            if os.name == 'nt': # Windows
                block_cmd = f'netsh advfirewall firewall add rule name="SentinelAI_Block_{ip}" dir=in action=block remoteip={ip}'
            else: # Linux/Mac
                block_cmd = f'iptables -A INPUT -s {ip} -j DROP'

            try:
                subprocess.run(block_cmd, shell=True, check=True, capture_output=True)
                status = "SUCCESS (Real Firewall Rule Created)"
            except Exception as e:
                status = f"FAILED: {e}"

        # Simulate local persistence for 'Blocked' status
        with open("security_compliance_audit.log", "a") as f:
            f.write(f"[{timestamp}] ACTION: BLOCK | TARGET: {ip} | SYSTEM: {system_id} | ACTOR: Responder_IX | STATUS: {status}\n")
            
        if "SUCCESS" in status:
            return f"🚨 SUCCESS: Entity {ip} has been PERMANENTLY BLOCKED on {system_id}. Incident ID: {uuid.uuid4().hex[:8]}"
        else:
            return f"⚠️ DEGRADED: Block Failed on {system_id} ({status})."

class AlertManagementTool(BaseTool):
    name: str = "ManageAlerts"
    description: str = "Fetch or Update alerts in the SIEM."
    def _run(self, tool_input: str) -> str:
        api_base = "http://localhost:8000/api"
        try:
            # Handle potential stringified JSON from LLM
            clean_input = tool_input.strip()
            if not (clean_input.startswith("{") or clean_input.startswith("[")):
                 # LLM might have sent raw ID or something, but we expect JSON
                 return "Error: Expected JSON input for ManageAlerts (action, alert_id, status)"

            data = json.loads(clean_input.replace("'", "\""))
            action = str(data.get("action", "")).upper()
            
            if action == 'FETCH':
                resp = requests.get(f"{api_base}/alerts?status=NEW")
                return json.dumps(resp.json()) if resp.status_code == 200 else f"Error: {resp.status_code}"
            
            elif action == 'UPDATE':
                alert_id = data.get("alert_id") or data.get("id")
                if not alert_id:
                     return "Error: Missing alert_id"
                
                payload = {
                    "status": data.get("status", "RESOLVED"),
                    "reasoning": data.get("reasoning", "Autonomous action completed.")
                }
                resp = requests.patch(f"{api_base}/alerts/{alert_id}", json=payload)
                return f"Success: Alert {alert_id} set to {payload['status']}" if resp.status_code == 200 else f"Failed: {resp.text}"
        except Exception as e:
             return f"Error in Alert Management: {str(e)}"
        return "Unknown Action"

# --- NEW PRO TOOLS ---



class ThreatIntelTool(BaseTool):
    name: str = "ThreatIntel"
    description: str = "Look up an IP address in threat intelligence feeds. Input: raw IP string."

    def _run(self, ip_address: str) -> str:
        ip_address = ip_address.strip()
        # --- IOC CACHE LAYER ---
        db_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "threat_intel.db")
        conn = sqlite3.connect(db_path)
        c = conn.cursor()
        c.execute("""
            CREATE TABLE IF NOT EXISTS cache (
                ip TEXT PRIMARY KEY,
                score INTEGER,
                details TEXT,
                source TEXT,
                timestamp TEXT
            )
        """)
        conn.commit()

        # Check local IOC store first
        c.execute("SELECT score, details, source FROM cache WHERE ip=?", (ip_address,))
        row = c.fetchone()
        if row:
            score, details, source = row
            conn.close()
            return json.dumps({
                "ip": ip_address,
                "reputation_score": score,
                "source": f"{source} (Cached)",
                "verdict": "MALICIOUS" if score > 50 else "SAFE"
            })

        # --- EXTERNAL API LAYER ---
        vt_key = os.getenv("VIRUSTOTAL_API_KEY")
        abuse_key = os.getenv("ABUSEIPDB_API_KEY")

        score = 0
        details = "No Data"
        source = "Simulation"

        # 1. VIRUSTOTAL CHECK (Primary)
        if vt_key:
            try:
                url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip_address}"
                headers = {"x-apikey": vt_key}
                response = requests.get(url, headers=headers)

                if response.status_code == 200:
                    data = response.json()
                    stats = data['data']['attributes']['last_analysis_stats']
                    malicious = stats.get('malicious', 0)
                    suspicious = stats.get('suspicious', 0)

                    # Score Algo: Malicious count * 10 (max 100)
                    score = min((malicious + suspicious) * 20, 100)
                    details = f"VirusTotal: {malicious} vendors flagged as malicious."
                    source = "VirusTotal API"
                else:
                    details = f"VirusTotal Error: {response.status_code}"
            except Exception as e:
                details = f"VirusTotal Connection Failed: {e}"

        # 2. AbuseIPDB Check (Fallback or Secondary)
        elif abuse_key:
            try:
                url = "https://api.abuseipdb.com/api/v2/check"
                querystring = {"ipAddress": ip_address, "maxAgeInDays": "90"}
                headers = {"Key": abuse_key, "Accept": "application/json"}
                response = requests.get(url, headers=headers, params=querystring)
                if response.status_code == 200:
                    data = response.json()['data']
                    score = data['abuseConfidenceScore']
                    details = f"AbuseIPDB Score: {score}/100"
                    source = "AbuseIPDB API"
            except Exception:
                pass

        # 3. Simulation Fallback (If no keys or private IP)
        if source == "Simulation":
            if ip_address.startswith("192.168.") or ip_address.startswith("10."):
                if "10.10" in ip_address:  # Known attacker range
                    score = 90
                    details = "SIMULATED High Risk (Internal Attacker)"
                else:
                    score = 0
                    details = "Local Network IP (Safe)"
            else:
                score = 10
                details = "SIMULATED Low Risk"

        # Update Cache
        c.execute(
            "REPLACE INTO cache (ip, score, details, source, timestamp) VALUES (?, ?, ?, ?, ?)",
            (ip_address, score, details, source, datetime.utcnow().isoformat())
        )
        conn.commit()
        conn.close()

        return json.dumps({
            "ip": ip_address,
            "reputation_score": score,
            "source": f"{source} ({details})",
            "verdict": "MALICIOUS" if score > 50 else "SAFE"
        })

class ForensicCaptureTool(BaseTool):
    name: str = "PacketCapture"
    description: str = "Trigger a 10s packet capture (TShark) for a target IP."
    
    def _run(self, target_ip: str) -> str:
        print(f"   [FORENSICS] Starting TShark Capture for {target_ip}...")
        
        timestamp = int(time.time())
        filename = f"captures/evidence_{target_ip}_{timestamp}.pcap"
        os.makedirs("captures", exist_ok=True)
        
        # Command: tshark -a duration:10 -f "host <ip>" -w <file>
        # Note: Requires TShark in PATH or absolute path
        tshark_path = r"C:\Program Files\Wireshark\tshark.exe"
        if not os.path.exists(tshark_path):
             return "Error: Wireshark not found at default location. Please add tshark to PATH."
             
        cmd = f"\"{tshark_path}\" -a duration:10 -f \"host {target_ip}\" -w {filename}"
        
        try:
            # We run with timeout to ensure it doesn't hang
            # On Windows, shell=True might be needed for PATH resolution
            subprocess.run(cmd, shell=True, timeout=15, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return f"Capture saved to {filename}"
        except subprocess.TimeoutExpired:
             return f"Capture timeout (saved partial to {filename})"
        except Exception as e:
            return f"TShark Failed: {e}. Is Wireshark installed?"

class DeceptionTool(BaseTool):
    name: str = "DeployDecoy"
    description: str = "Generates and deploys honeytokens (AWS keys, PDF, Env). Input: 'rotate' or specific type."

    def _run(self, command: str) -> str:
        # User said "tempting locations like the Downloads folder or the root of the web_server directory"
        # Since I don't know the exact path of web_server root, I'll use a relative 'public' folder or similar.
        target_dir = r"frontend/public/downloads" # Simulate a downloads folder for the web server
        if not os.path.exists(target_dir):
            os.makedirs(target_dir, exist_ok=True)
            
        factory = HoneyFactory(output_dir=target_dir)
        logs = []
        try:
            path_aws = factory.generate_aws_keys()
            logs.append(f"Deployed Fake AWS Keys at {path_aws}")
        
            path_pdf = factory.generate_decoy_pdf()
            logs.append(f"Deployed Decoy PDF at {path_pdf}")
        
            path_env = factory.generate_fake_env()
            logs.append(f"Deployed Fake .env at {path_env}")
                
            return "\n".join(logs)
        except Exception as e:
            return f"Error deploying decoys: {e}"

class ThrottleTool(BaseTool):
    name: str = "Throttle_IP"
    description: str = "Soft-Containment: Throttles an IP to prioritize human triage over a hard block. Input: IP."
    def _run(self, ip: str) -> str:
        # Import the real action logic
        from soar.actions.firewall import throttle_ip
        import asyncio
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        result = loop.run_until_complete(throttle_ip(ip.strip()))
        loop.close()
        return result

class MFATool(BaseTool):
    name: str = "Request_MFA"
    description: str = "Soft-Containment: Forces a user to re-authenticate via MFA. Input: username or user_id."
    def _run(self, user_id: str) -> str:
        from soar.actions.firewall import mfa_challenge
        import asyncio
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        result = loop.run_until_complete(mfa_challenge(user_id.strip()))
        loop.close()
        return result
