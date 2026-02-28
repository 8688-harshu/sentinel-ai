import asyncio
import logging
import os
from dotenv import load_dotenv

# Suppress logs
logging.basicConfig(level=logging.ERROR)

async def check_connectivity():
    from real_sources.pipeline import pipeline
    
    # Wait for the initialization that happens at the end of pipeline.py
    # or manually trigger it if needed. 
    # But pipeline is a singleton created at the end of the file.
    
    print(f"FRIEND_IP: {os.getenv('FRIEND_IP')}")
    print(f"FRIEND_USER: {os.getenv('FRIEND_USER')}")
    
    if not pipeline.ssh_puller:
        print("SSH Puller not initialized.")
    else:
        connected = bool(pipeline.ssh_puller.client)
        print(f"SSH Connected: {connected}")
        if not connected:
            # Try connecting manually to see the error
            print("Attempting manual connection...")
            success = pipeline.ssh_puller.connect()
            print(f"Manual connection success: {success}")

    if not pipeline.remote_email:
        print("Remote Email Watcher not initialized.")
    else:
        print(f"Email Watcher Running: {pipeline.remote_email.running}")

if __name__ == "__main__":
    load_dotenv()
    # The pipeline starts stuff in start_all_sources which is called by core.py
    # For this test, we just want to see the objects.
    asyncio.run(check_connectivity())
