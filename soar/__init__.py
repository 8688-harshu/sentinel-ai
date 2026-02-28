"""SOAR Package — exports PlaybookEngine and all built-in playbooks."""
from soar.playbook_engine import PlaybookEngine, PlaybookResult, ExecutionStatus

from soar.playbooks.ransomware_response    import RANSOMWARE_RESPONSE
from soar.playbooks.credential_stuffing    import CREDENTIAL_STUFFING
from soar.playbooks.honeytoken_triggered   import HONEYTOKEN_TRIGGERED
from soar.playbooks.insider_threat         import INSIDER_THREAT
from soar.playbooks.critical_vulnerability import CRITICAL_VULNERABILITY
from soar.playbooks.document_protection   import DOCUMENT_PROTECTION
from soar.playbooks.recovery_playbook     import RECOVERY_PLAYBOOK
from soar.playbooks.zero_trust_containment import ZERO_TRUST_PLAYBOOK

ALL_PLAYBOOKS = [
    RANSOMWARE_RESPONSE,
    CREDENTIAL_STUFFING,
    HONEYTOKEN_TRIGGERED,
    INSIDER_THREAT,
    CRITICAL_VULNERABILITY,
    DOCUMENT_PROTECTION,
    RECOVERY_PLAYBOOK,
    ZERO_TRUST_PLAYBOOK,
]

def create_engine(db_path: str = "soar_audit.db") -> PlaybookEngine:
    """Create a fully registered PlaybookEngine with all built-in playbooks."""
    engine = PlaybookEngine(db_path)
    for pb in ALL_PLAYBOOKS:
        engine.register(pb)
    return engine
