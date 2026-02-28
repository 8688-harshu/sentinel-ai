import os
import logging
from cryptography.fernet import Fernet
from dotenv import load_dotenv

load_dotenv()
logger = logging.getLogger("DataProtection")

# Get key from environment
FERNET_KEY = os.getenv("FERNET_KEY")

async def encrypt_file(file_path: str) -> str:
    """Encrypts a file and adds '.sealed' extension."""
    if not FERNET_KEY:
        return "ERROR: FERNET_KEY not found in environment"
    
    if not os.path.exists(file_path):
        return f"ERROR: File {file_path} not found"

    try:
        cipher = Fernet(FERNET_KEY.encode())
        with open(file_path, "rb") as f:
            data = f.read()
        
        encrypted_data = cipher.encrypt(data)
        sealed_path = file_path + ".sealed"
        
        with open(sealed_path, "wb") as f:
            f.write(encrypted_data)
        
        # Original file can be shredded/removed, but for demo we leave it
        # os.remove(file_path) 
        
        logger.info(f"File protected and sealed: {sealed_path}")
        return f"SUCCESS: File sealed at {sealed_path}"
    except Exception as e:
        logger.error(f"Encryption failed: {e}")
        return f"ERROR: {str(e)}"

async def decrypt_file(sealed_path: str) -> str:
    """Decrypts a '.sealed' file."""
    if not FERNET_KEY:
        return "ERROR: FERNET_KEY not found"
    
    if not sealed_path.endswith(".sealed"):
        return "ERROR: Not a .sealed file"

    try:
        cipher = Fernet(FERNET_KEY.encode())
        with open(sealed_path, "rb") as f:
            encrypted_data = f.read()
        
        decrypted_data = cipher.decrypt(encrypted_data)
        original_path = sealed_path.replace(".sealed", "")
        
        with open(original_path, "wb") as f:
            f.write(decrypted_data)
            
        logger.info(f"File decrypted: {original_path}")
        return f"SUCCESS: File decrypted to {original_path}"
    except Exception as e:
        logger.error(f"Decryption failed: {e}")
        return f"ERROR: {str(e)}"

async def quarantine_file(file_path: str) -> str:
    """Moves a file to the quarantine directory."""
    quarantine_dir = "evidence/quarantine"
    os.makedirs(quarantine_dir, exist_ok=True)
    
    if not os.path.exists(file_path):
        return f"ERROR: File {file_path} not found"
        
    try:
        filename = os.path.basename(file_path)
        dest_path = os.path.join(quarantine_dir, filename)
        
        import shutil
        shutil.move(file_path, dest_path)
        
        logger.warning(f"⚠️ FILE QUARANTINED: {file_path} -> {dest_path}")
        return f"SUCCESS: File moved to {dest_path}"
    except Exception as e:
        logger.error(f"Quarantine failed: {e}")
        return f"ERROR: {str(e)}"

async def trigger_recovery(params: dict) -> str:
    """Simulates a volume restoration from backup."""
    source_ip = params.get("source_ip", "0.0.0.0")
    volume = params.get("volume", "primary_data")
    logger.info(f"RECOVERY: Restoring volume {volume} for host {source_ip} from last known good backup.")
    # Simulate restoration
    return f"RECOVERY STARTED: Volume {volume} for {source_ip} is being restored."
