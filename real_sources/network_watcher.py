import asyncio
import psutil
import logging

logger = logging.getLogger("NetworkWatcher")

# Ports considered suspicious C2 channels
C2_PORTS = {4444, 1337, 31337, 8888, 9001, 6667, 6666}

# Private/link-local IP ranges — never alert on these
def _is_private(ip: str) -> bool:
    return (
        ip.startswith("127.") or
        ip.startswith("10.")  or
        ip.startswith("192.168.") or
        ip.startswith("172.") or
        ip.startswith("169.254.") or
        ip.startswith("fc") or ip.startswith("fd") or
        ip in ("::1", "0.0.0.0")
    )

async def monitor_network(pipeline):
    """Monitor real external network connections — new ones only, throttled."""
    logger.info("🟢 Monitoring Network Connections")

    # Track connections we've already reported (never repeat the same remote IP:port)
    known_conns: set = set()

    while True:
        try:
            conns = psutil.net_connections(kind='tcp')
            for c in conns:
                try:
                    if not c.raddr:
                        continue
                    rip   = c.raddr.ip
                    rport = c.raddr.port

                    # Skip private/loopback
                    if _is_private(rip):
                        continue

                    conn_id = (rip, rport)
                    if conn_id in known_conns:
                        continue
                    known_conns.add(conn_id)

                    # Bounded memory
                    if len(known_conns) > 1000:
                        known_conns = set(list(known_conns)[-600:])

                    is_c2    = rport in C2_PORTS
                    severity = 7 if is_c2 else 2
                    etype    = "Suspicious C2 Port Connection" if is_c2 else "New External Connection"

                    # Task 1: side-by-side terminal output (My_PC column)
                    if is_c2:
                        print(f"  [My_PC    ] \033[93m\u25cf C2 ALERT\033[0m  {rip}:{rport}")

                    await pipeline.process_real_event({
                        "source_ip":   rip,
                        "event_type":  etype,
                        "raw_log":     f"TCP connection -> {rip}:{rport}",
                        "severity":    severity,
                        "source_name": "Network Stack",
                        "system_id":   "My_PC"
                    })
                except Exception:
                    continue

        except Exception as e:
            logger.error(f"Network monitoring error: {e}")

        # 5-second poll — was 0.5s (10× reduction in load)
        await asyncio.sleep(5)
