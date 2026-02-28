from pydantic import BaseModel, Field, validator
from datetime import datetime
from typing import Optional
from enum import Enum

class AlertStatus(str, Enum):
    NEW = "NEW"
    INVESTIGATING = "INVESTIGATING"
    RESOLVED = "RESOLVED"
    INFO = "INFO"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"

class AlertCreate(BaseModel):
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    source_ip: str
    event_type: str
    snort_id: Optional[str] = None
    raw_log: Optional[str] = None
    reasoning: Optional[str] = None
    severity: int
    status: Optional[AlertStatus] = AlertStatus.NEW
    is_real: Optional[int] = 0
    source_name: Optional[str] = None
    demo: Optional[int] = 0
    system_id: Optional[str] = "My_PC"

class AlertUpdate(BaseModel):
    status: Optional[AlertStatus] = None
    reasoning: Optional[str] = None

class AlertResponse(AlertCreate):
    id: int
    
    class Config:
        from_attributes = True
