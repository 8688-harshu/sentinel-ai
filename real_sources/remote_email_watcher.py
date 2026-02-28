import imaplib
import email
import email.utils
import time
import logging
import os
import asyncio
from datetime import datetime, timedelta

logger = logging.getLogger("RemoteEmailWatcher")

# Emails from these senders or containing these keywords are HIGH priority
SECURITY_SENDERS = {
    "microsoft", "google", "security", "alert", "no-reply",
    "noreply", "accounts", "signin", "account-security"
}
SECURITY_KEYWORDS = {
    "security alert", "suspicious login", "unauthorized access",
    "account recovered", "sign-in attempt", "new device", "verify",
    "password changed", "2-step", "otp", "phishing", "malware",
    "unusual activity", "someone signed in", "new sign-in"
}

class RemoteEmailWatcher:
    def __init__(self, pipeline):
        self.pipeline    = pipeline
        self.email_addr  = os.getenv("FRIEND_EMAIL")
        self.email_pass  = os.getenv("FRIEND_EMAIL_PASS")
        self.imap_server = os.getenv("IMAP_SERVER", "imap.gmail.com")
        self.running     = False

    async def start(self):
        if not self.email_addr or not self.email_pass:
            logger.warning("Remote Email monitoring skipped: Missing credentials in .env")
            return

        self.running = True
        logger.info(f"🟢 Monitoring Friend Email: {self.email_addr}")

        seen_uids = set()

        while self.running:
            try:
                new_emails = await asyncio.to_thread(self._poll, seen_uids)

                for meta in new_emails:
                    subject   = meta["subject"].lower()
                    sender    = meta["sender"].lower()
                    body_snip = meta.get("body", "")[:300].lower()

                    is_security = (
                        any(s in sender  for s in SECURITY_SENDERS) or
                        any(k in subject for k in SECURITY_KEYWORDS) or
                        any(k in body_snip for k in SECURITY_KEYWORDS)
                    )

                    if is_security:
                        severity = 7
                        etype    = "Friend Email: Security Alert"
                        logger.warning(f"🚨 Security email on Friend_PC: {meta['subject']} from {meta['sender']}")
                    else:
                        # ALL new emails are logged as low-severity for visibility
                        severity = 2
                        etype    = "Friend Email: New Message"
                        logger.info(f"📧 New email on Friend_PC: {meta['subject']} from {meta['sender']}")

                    await self.pipeline.process_real_event({
                        "timestamp":   meta["date"],
                        "source_ip":   "Friend_Email",
                        "event_type":  etype,
                        "severity":    severity,
                        "reasoning":   f"From: {meta['sender']} | Subject: {meta['subject']}",
                        "raw_log":     f"From: {meta['sender']} | Subject: {meta['subject']} | {body_snip[:120]}",
                        "source_name": "Friend_Remote_Email",
                        "system_id":   "Friend_PC"
                    })

            except Exception as e:
                logger.error(f"Remote Email Watcher Error: {e}")

            await asyncio.sleep(30)  # Poll every 30s (was 60s)

    def _poll(self, seen_uids: set) -> list:
        """Blocking IMAP poll — run in thread via asyncio.to_thread."""
        results = []
        try:
            mail = imaplib.IMAP4_SSL(self.imap_server, 993)
            mail.login(self.email_addr, self.email_pass)
            mail.select("inbox")

            # Search last 24 hours
            since = (datetime.utcnow() - timedelta(hours=24)).strftime("%d-%b-%Y")
            status, msgs = mail.uid("search", None, f'(SINCE "{since}")')
            if status != "OK":
                mail.logout()
                return results

            uids = msgs[0].split()
            # Only process UIDs we haven't seen yet
            new_uids = [u for u in uids if u not in seen_uids]
            # Limit burst to 20 at a time to avoid overloading
            for uid in new_uids[-20:]:
                seen_uids.add(uid)
                try:
                    status, data = mail.uid("fetch", uid, "(RFC822)")
                    if status != "OK": continue
                    msg = email.message_from_bytes(data[0][1])

                    subject = str(msg.get("Subject", "(no subject)"))
                    sender  = str(msg.get("From", "unknown"))

                    # Parse date
                    date_str = msg.get("Date", "")
                    try:
                        parsed = email.utils.parsedate_tz(date_str)
                        actual_time = datetime.fromtimestamp(
                            email.utils.mktime_tz(parsed)
                        ).isoformat() if parsed else datetime.utcnow().isoformat()
                    except Exception:
                        actual_time = datetime.utcnow().isoformat()

                    # Extract plain-text body snippet
                    body = ""
                    if msg.is_multipart():
                        for part in msg.walk():
                            if part.get_content_type() == "text/plain":
                                try:
                                    body = part.get_payload(decode=True).decode(errors="ignore")[:500]
                                    break
                                except Exception:
                                    pass
                    else:
                        try:
                            body = msg.get_payload(decode=True).decode(errors="ignore")[:500]
                        except Exception:
                            pass

                    results.append({
                        "subject": subject,
                        "sender":  sender,
                        "date":    actual_time,
                        "body":    body
                    })
                except Exception:
                    continue

            mail.logout()
        except Exception as e:
            logger.error(f"IMAP poll failed: {e}")
        return results

    def stop(self):
        self.running = False
