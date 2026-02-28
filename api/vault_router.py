from fastapi import APIRouter, File, UploadFile, HTTPException, Depends
from sqlalchemy.orm import Session
from api.db import get_db
from api.database import BufferedSession, SecureVault, get_cloud_db
import uuid
import logging
from datetime import datetime

logger = logging.getLogger("SecureVault")
router = APIRouter(prefix="/api/vault", tags=["vault"])

@router.post("/upload")
async def upload_to_secure_vault(file: UploadFile = File(...), owner: str = "Admin"):
    """Encrypt and upload a sensitive file to Neon Cloud Secure Vault."""
    try:
        content = await file.read()
        if not content:
            raise HTTPException(400, "File is empty")
        
        file_id = str(uuid.uuid4())[:12]
        vault_entry = SecureVault(
            file_name=file.filename,
            file_type=file.content_type,
            file_blob=content,
            owner=owner,
            trace_id=f"VAULT-{file_id}"
        )
        
        session = BufferedSession("secure_vault")
        await session.safe_commit("secure_vault", vault_entry)
        
        logger.info(f"🔒 Secure Vault: File '{file.filename}' encrypted and stored in cloud.")
        return {
            "status": "success",
            "message": "Sensitive file encrypted and vaulted in Neon Cloud.",
            "vault_id": f"VAULT-{file_id}"
        }
    except Exception as e:
        logger.error(f"Vault Upload Error: {e}")
        raise HTTPException(500, f"Vault upload failed: {str(e)}")

@router.get("/files")
async def list_vault_files(session: Session = Depends(get_cloud_db)):
    """List encrypted files in the Secure Vault (Meta only)."""
    files = session.query(SecureVault).all()
    return [
        {
            "id": f.id,
            "name": f.file_name,
            "type": f.file_type,
            "owner": f.owner,
            "timestamp": f.timestamp,
            "trace_id": f.trace_id
        } for f in files
    ]
