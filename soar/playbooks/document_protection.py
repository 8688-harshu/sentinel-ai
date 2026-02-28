from soar.playbook_engine import Playbook, PlaybookStep
from soar.actions import notification, data_protection

DOCUMENT_PROTECTION = Playbook(
    id          = "document_protection",
    name        = "Automated Document Protection",
    description = "Encrypts and isolates sensitive files when a threat is detected.",
    trigger_conditions = ["document_threat_detected", "PDF Exploit Payload", "Email Phishing Attempt"],
    severity    = "HIGH",
    steps       = [
        PlaybookStep(
            name        = "NotifyAnalyst",
            description = "Notify security team of suspicious document activity",
            action      = notification.send_slack_alert,
            args_builder= lambda ctx: {
                "title": "⚠️ SENSITIVE DOCUMENT THREAT",
                "message": f"Threat: {ctx.get('event_type')} | File: {ctx.get('file_path')}",
                "webhook_url": ctx.get("slack_webhook", "PLACEHOLDER"),
                "severity": "HIGH"
            }
        ),
        PlaybookStep(
            name        = "SealDocument",
            description = "Encrypt the suspicious file and add .sealed extension",
            action      = data_protection.encrypt_file,
            args_builder= lambda ctx: {"file_path": ctx.get("file_path", "")},
            rollback_action = data_protection.decrypt_file,
            rollback_args_builder = lambda ctx: {"sealed_path": ctx.get("file_path", "") + ".sealed"}
        ),
        PlaybookStep(
            name        = "QuarantineReport",
            description = "Report that the file has been safely encrypted",
            action      = notification.send_email_alert,
            args_builder= lambda ctx: {
                "to": "admin@sentinel.local",
                "subject": "Document Isolated",
                "body": f"The file {ctx.get('file_path')} was identified as high risk and has been encrypted."
            }
        )
    ]
)
