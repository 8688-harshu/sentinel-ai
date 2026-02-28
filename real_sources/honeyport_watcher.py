import asyncio
import socket
import logging

logger = logging.getLogger("HoneyportWatcher")

# Common ports monitored by attackers/scanners
TRAP_PORTS = [21, 23, 445, 1433, 3306, 3389, 4444, 5900, 8888]

async def start_honeyport(pipeline):
    """Starts listeners on low-interaction trap ports."""
    logger.info(f"🟢 Deploying Honeyports on: {TRAP_PORTS}")
    
    tasks = []
    for port in TRAP_PORTS:
        tasks.append(run_trap_on_port(port, pipeline))
    
    await asyncio.gather(*tasks)

async def run_trap_on_port(port, pipeline):
    """Listens for any connection attempt on a specific port with dynamic fallback."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setblocking(False)
    
    bind_port = port
    try:
        # Check Availability first
        server.bind(('0.0.0.0', bind_port))
    except Exception:
        # Dynamic Relocation logic
        bind_port = port + 10000 if port < 1000 else port + 30000
        try:
            server.bind(('0.0.0.0', bind_port))
            logger.info(f"   [Honeyport Redirected] {port} -> {bind_port}")
        except Exception as e:
            # Just skip if even fallback fails, no loud warnings
            return

    try:
        server.listen(5)
        # Suppress noise, only log success silently
    except Exception:
        return

    loop = asyncio.get_event_loop()
    while True:
        try:
            client, addr = await loop.sock_accept(server)
            client_ip = addr[0]
            
            # --- HARD VIRTUAL BLOCK ---
            if client_ip in pipeline._virtual_blocklist:
                logger.warning(f"🚫 [HARD BLOCK] Instantly rejecting connection from {client_ip}")
                client.close()
                continue

            logger.warning(f"🚨 HONEYPORT HIT on port {port} from {client_ip}")
            
            # Read a bit of data to see if it's a probe or a payload
            try:
                data = await asyncio.wait_for(loop.sock_recv(client, 1024), timeout=1.0)
                payload = data.decode('utf-8', errors='ignore').strip()
                logger.critical(f"🔥 PAYLOAD CAPTURED on port {port} from {client_ip}: {payload}")
            except:
                payload = "No Payload (Silent Connection)"

            client.close()
            
            await pipeline.process_real_event({
                "source_ip": client_ip,
                "event_type": "Honeyport Data Probe" if payload != "No Payload (Silent Connection)" else "Honeyport Probe Detected",
                "raw_log": f"Attacker sent payload to port {port}: {payload}" if payload != "No Payload (Silent Connection)" else f"Attacker probed decoy dst_port: {port}",
                "severity": 10 if payload != "No Payload (Silent Connection)" else 9,
                "source_name": "Deception Node",
                "metadata": {"payload": payload}
            })
        except Exception as e:
            logger.error(f"   [TRAP] Error on port {port}: {e}")
            await asyncio.sleep(1)
