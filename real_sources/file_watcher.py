import asyncio
import logging
import os
import time
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

logger = logging.getLogger("FileWatcher")

WATCH_DIRS = os.getenv("WATCH_DIRS", "secure_vault,C:/Users/SRI RAM/Documents,C:/Users/SRI RAM/Downloads").split(",")

class ChangeHandler(FileSystemEventHandler):
    def __init__(self, pipeline, loop):
        self.pipeline = pipeline
        self.loop = loop
        self.mod_count = 0
        self.last_reset = time.time()

    def on_modified(self, event):
        if event.is_directory: return
        self.mod_count += 1
        
        # Ransomware detection logic
        now = time.time()
        if now - self.last_reset > 60:
            if self.mod_count > 50:
                asyncio.run_coroutine_threadsafe(
                    self.pipeline.process_real_event({
                        "event_type": "Potential Ransomware Activity",
                        "source_ip": "127.0.0.1",
                        "raw_log": f"Excessive file modifications: {self.mod_count} in 60s",
                        "severity": 10,
                        "source_name": "File System"
                    }), self.loop)
            self.mod_count = 0
            self.last_reset = now

    def on_created(self, event):
        if event.is_directory: return
        
        # 1. Honeytoken check
        if "passwords.txt" in event.src_path or "aws_keys" in event.src_path:
            asyncio.run_coroutine_threadsafe(
                self.pipeline.process_real_event({
                    "event_type": "Honeytoken File Accessed",
                    "source_ip": "127.0.0.1",
                    "raw_log": f"Decoy file accessed: {event.src_path}",
                    "severity": 10,
                    "source_name": "Deception"
                }), self.loop)
            return

        # 2. Vault/Download Payload Check
        is_vault = "secure_vault" in event.src_path
        is_download = "Downloads" in event.src_path
        
        if is_vault or (is_download and event.src_path.lower().endswith(('.pdf', '.exe', '.zip', '.bat', '.ps1'))):
            filename = os.path.basename(event.src_path)
            etype = "Vault Integrity: New File" if is_vault else "File Payload Detected (Downloads)"
            severity = 1 if is_vault else 4 # Downloads are more suspicious
            
            asyncio.run_coroutine_threadsafe(
                self.pipeline.process_real_event({
                    "event_type": etype,
                    "source_ip": "127.0.0.1",
                    "raw_log": f"New file added: {filename} at {event.src_path}",
                    "severity": severity,
                    "source_name": "File System"
                }), self.loop)

async def monitor_files(pipeline):
    """Monitor file system for suspicious changes."""
    loop = asyncio.get_event_loop()
    observer = Observer()
    handler = ChangeHandler(pipeline, loop)
    
    for d in WATCH_DIRS:
        if os.path.exists(d.strip()):
            observer.schedule(handler, d.strip(), recursive=True)
            logger.info(f"🟢 Monitoring directory: {d}")
        else:
            logger.warning(f"⚠️ Directory not found: {d}")

    observer.start()
    try:
        while True:
            await asyncio.sleep(1)
    finally:
        observer.stop()
        observer.join()
