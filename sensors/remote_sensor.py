import asyncio
import json
import logging
import os
import platform
import random
import requests
import socketz
import subprocess
import threading
import time
from datetime import datetime
import websockets

# Configure logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("SentinelRemoteSensor")

# Configuration
MASTER_URL = os.getenv("SENTINEL_MASTER_URL", "http://localhost:8000")
MASTER_WS_URL = MASTER_URL.replace("http", "ws") + "/ws/agent"
SENTINEL_TOKEN = os.getenv("SENTINEL_TOKEN", "SENTINEL-DEV-TOKEN")
SYSTEM_ID = os.getenv("SYSTEM_ID", f"Friend_PC_{socket.gethostname()}")

class RemoteSensor:
    def __init__(self):
        self.running = True
        self.system_id = SYSTEM_ID
        self.ws = None
        
    def get_headers(self):
        return {
            "SENTINEL_TOKEN": SENTINEL_TOKEN,
            "Content-Type": "application/json"
        }

    async def send_telemetry(self, event):
        """Send a security event to the Master SOC."""
        event["system_id"] = self.system_id
        event["timestamp"] = event.get("timestamp", datetime.utcnow().isoformat())
        
        try:
            url = f"{MASTER_URL}/api/v1/ingest"
            resp = requests.post(url, json=event, headers=self.get_headers(), timeout=5)
            if resp.status_code == 202:
                logger.info(f"Telemetry sent: {event['event_type']} from {event.get('source_ip')}")
            else:
                logger.error(f"Failed to send telemetry: {resp.status_code} - {resp.text}")
        except Exception as e:
            logger.error(f"Error sending telemetry: {e}")

    def execute_block(self, target_ip):
        """Execute system-level firewall command."""
        logger.info(f"🛡️ RECEIVED BLOCK COMMAND for {target_ip}")
        
        status = "FAILED"
        if platform.system() == "Windows":
            cmd = f'netsh advfirewall firewall add rule name="Sentinel_Block_{target_ip}" dir=in action=block remoteip={target_ip}'
        else:
            cmd = f'iptables -A INPUT -s {target_ip} -j DROP'
            
        try:
            subprocess.run(cmd, shell=True, check=True, capture_output=True)
            status = "SUCCESS"
            logger.info(f"✅ Blocked {target_ip} successfully.")
        except Exception as e:
            logger.error(f"Failed to block {target_ip}: {e}")
            
        # Send verification back
        asyncio.run_coroutine_threadsafe(
            self.send_telemetry({
                "source_ip": target_ip,
                "event_type": "Remediation_Success" if status == "SUCCESS" else "Remediation_Failure",
                "severity": 0,
                "reasoning": f"Remote sensor block execution status: {status}",
                "source_name": "Remote_Enforcer"
            }),
            asyncio.get_event_loop()
        )

    async def command_listener(self):
        """Listen for commands from the Master SOC via WebSocket."""
        uri = f"{MASTER_WS_URL}/{self.system_id}?token={SENTINEL_TOKEN}"
        
        while self.running:
            try:
                logger.info(f"Connecting to Master SOC at {uri}...")
                async with websockets.connect(uri) as websocket:
                    self.ws = websocket
                    logger.info("Connected to Master SOC command channel.")
                    
                    while self.running:
                        message = await websocket.recv()
                        data = json.loads(message)
                        
                        if data.get("type") == "command":
                            action = data.get("action")
                            params = data.get("params", {})
                            
                            if action == "BLOCK_IP":
                                target_ip = params.get("target_ip")
                                if target_ip:
                                    # Run blocking in a separate thread to avoid blocking the WS loop
                                    threading.Thread(target=self.execute_block, args=(target_ip,)).start()
                                    
            except Exception as e:
                logger.error(f"WebSocket connection error: {e}. Retrying in 5s...")
                await asyncio.sleep(5)

    async def monitor_health(self):
        """Periodically send health status (CPU, etc.)."""
        import psutil
        while self.running:
            cpu = psutil.cpu_percent()
            await self.send_telemetry({
                "event_type": "System_Health",
                "severity": 1,
                "status": "INFO",
                "reasoning": f"CPU Usage: {cpu}%",
                "cpu_usage": cpu,
                "source_name": "Health_Monitor"
            })
            await asyncio.sleep(60)

    async def start(self):
        logger.info(f"Sentinel Remote Sensor {self.system_id} starting...")
        
        # Start command listener and health monitor
        tasks = [
            asyncio.create_task(self.command_listener()),
            asyncio.create_task(self.monitor_health()),
        ]
        
        # Now start the actual watchers
        # We need to provide a mock pipeline that redirects process_real_event to send_telemetry
        class MockPipeline:
            def __init__(self, sensor):
                self.sensor = sensor
            async def process_real_event(self, event):
                await self.sensor.send_telemetry(event)
        
        pipeline = MockPipeline(self)
        
        # Import and start watchers
        try:
            from real_sources.ssh_watcher import monitor_ssh_logs
            from real_sources.network_watcher import monitor_network
            from real_sources.file_watcher import monitor_files
            
            tasks.append(asyncio.create_task(monitor_ssh_logs(pipeline)))
            tasks.append(asyncio.create_task(monitor_network(pipeline)))
            tasks.append(asyncio.create_task(monitor_files(pipeline)))
        except ImportError as e:
            logger.error(f"Failed to load watchers: {e}")

        await asyncio.gather(*tasks)

if __name__ == "__main__":
    sensor = RemoteSensor()
    try:
        asyncio.run(sensor.start())
    except KeyboardInterrupt:
        sensor.running = False
        logger.info("Sensor stopping...")
