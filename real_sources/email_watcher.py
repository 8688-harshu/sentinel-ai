import asyncio
import imaplib
import email
import os
import logging
from datetime import datetime

logger = logging.getLogger("EmailWatcher")

async def monitor_emails(pipeline):
    """Monitor real Gmail/Outlook inbox."""
    addr = os.getenv("EMAIL_ADDRESS")
    pwd = os.getenv("EMAIL_APP_PASSWORD")
    server = os.getenv("IMAP_SERVER", "imap.gmail.com")

    if not addr or not pwd:
        logger.warning("⚠️ Email credentials not set. Email monitoring disabled.")
        return

    logger.info(f"🟢 Monitoring Email Inbox: {addr}")
    seen_uids = set()

    while True:
        try:
            mail = imaplib.IMAP4_SSL(server)
            mail.login(addr, pwd)
            mail.select("inbox")
            
            # Search for unread emails from the last 7 days to stay focused on active threats
            from datetime import date, timedelta
            since_date = (date.today() - timedelta(days=7)).strftime("%d-%b-%Y")
            
            # Use UIDs for stable tracking
            status, messages = mail.uid('search', None, f'(UNSEEN SINCE {since_date})')
            if status == 'OK':
                for uid in messages[0].split():
                    if uid in seen_uids:
                        continue
                        
                    status, data = mail.uid('fetch', uid, '(RFC822)')
                    if status == 'OK' and data[0]:
                        msg = email.message_from_bytes(data[0][1])
                        subject = msg.get("Subject", "No Subject")
                        sender = msg.get("From", "Unknown")
                        
                        body = ""
                        try:
                            if msg.is_multipart():
                                for part in msg.walk():
                                    if part.get_content_type() == "text/plain":
                                        payload = part.get_payload(decode=True)
                                        if payload:
                                            body = payload.decode(errors='replace')
                            else:
                                payload = msg.get_payload(decode=True)
                                if payload:
                                    body = payload.decode(errors='replace')
                        except Exception:
                            body = "[Non-decodable body content]"

                        await pipeline.process_real_event({
                            "source_ip": sender,
                            "event_type": "Email Received",
                            "raw_log": f"From: {sender} | Sub: {subject} | Body: {body[:100]}...",
                            "severity": 1 if "alert" not in subject.lower() else 4,
                            "source_name": "Gmail Inbox"
                        })
                        
                        # Mark as SEEN on server so it doesn't show up in search next time
                        mail.uid('STORE', uid, '+FLAGS', '\\Seen')
                        seen_uids.add(uid)
            mail.logout()
        except Exception as e:
            logger.error(f"Email monitoring error: {e}")
            
        await asyncio.sleep(60) # Poll every minute
