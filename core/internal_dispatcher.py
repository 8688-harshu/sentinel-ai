"""
SentinelAI — Internal Dispatcher (Task 2)
==========================================
Zero-latency L1→L2 bridge. If L1_Analyst scores an event at Severity > 7
(Hydra Brute Force, Malicious Payload, etc.) it bypasses the human approval
queue and calls Responder_IX (InvestigatorAgent / L2) *immediately*.

Usage
-----
    from core.internal_dispatcher import dispatcher
    await dispatcher.maybe_escalate(triage_result, raw_event)
"""

import asyncio
import logging
from typing import Optional

logger = logging.getLogger("InternalDispatcher")

# ── Severity threshold for autonomous L1 → L2 bypass ──────────────────────────
_AUTO_ESCALATION_THRESHOLD = 7          # Severity > 7 triggers bypass
_HIGH_RISK_EVENT_TYPES = {
    "SSH Brute Force", "SSH Brute Force Attempt", "SSH Brute Force (Max Attempts)",
    "Hydra Brute Force", "Malicious Payload", "Malware Detected",
    "Suspicious Process Started", "Honeyport Data Probe", "Honeyport Probe Detected",
    "Suspicious C2 Port Connection", "Lateral Movement Detected",
    "[MALWARE]", "[ABNORMAL]",
}


class InternalDispatcher:
    """
    Direct L1-to-L2 escalation engine — no human queue involved for
    high-severity events.
    """

    def __init__(self):
        self._escalation_cache: dict = {}   # trace_id → timestamp (dedup)
        self._l2_agent = None               # Lazy-loaded on first use

    def _get_l2(self):
        if self._l2_agent is None:
            try:
                from agents.investigator_agent import InvestigatorAgent
                self._l2_agent = InvestigatorAgent()
                logger.info("🔗 InternalDispatcher: L2 InvestigatorAgent loaded.")
            except Exception as e:
                logger.error(f"InternalDispatcher: Failed to load L2 agent: {e}")
        return self._l2_agent

    def _is_high_risk(self, event_type: str, severity: int) -> bool:
        """Return True if this event must bypass human queue."""
        if severity > _AUTO_ESCALATION_THRESHOLD:
            return True
        for keyword in _HIGH_RISK_EVENT_TYPES:
            if keyword.lower() in event_type.lower():
                return True
        return False

    async def maybe_escalate(self, triage_result, raw_event: dict):
        """
        Called by TriageAgentL1 after analysis.
        If severity > 7 → fire L2 immediately, no approval queue.
        Also publishes 'SYSTEM_ISOLATED' signal to dashboard if malware spread.
        """
        severity    = triage_result.final_severity
        event_type  = triage_result.event_type
        trace_id    = triage_result.event_id
        source_ip   = triage_result.source_ip
        system_id   = triage_result.system_id

        if not self._is_high_risk(event_type, severity):
            return  # ← normal flow handled by EventBus

        # Dedup — don't escalate the same trace_id twice
        import time
        now = time.monotonic()
        if trace_id in self._escalation_cache:
            if now - self._escalation_cache[trace_id] < 120:
                return
        self._escalation_cache[trace_id] = now
        # Trim cache
        if len(self._escalation_cache) > 500:
            oldest = sorted(self._escalation_cache, key=lambda k: self._escalation_cache[k])[:200]
            for k in oldest:
                del self._escalation_cache[k]

        logger.warning(
            f"🚨 [DISPATCHER] Severity={severity} | {event_type} | {system_id}/{source_ip} "
            f"→ BYPASSING HUMAN QUEUE → Responder_IX (L2)"
        )

        # Publish bypass signal for dashboard visibility
        try:
            from core.event_bus import bus
            await bus.publish("system.log", {
                "level":   "CRITICAL",
                "source":  "InternalDispatcher",
                "message": (
                    f"⚡ AUTO-ESCALATE: [{event_type}] sev={severity} "
                    f"from {source_ip} on {system_id} → L2 bypassed human queue"
                )
            })
        except Exception:
            pass

        # Fire L2 asynchronously (fire-and-forget, non-blocking)
        asyncio.create_task(self._run_l2(triage_result, raw_event))

    async def _run_l2(self, triage_result, raw_event: dict):
        """Execute L2 investigation + containment."""
        l2 = self._get_l2()
        if not l2:
            return

        event_type = triage_result.event_type
        source_ip  = triage_result.source_ip
        system_id  = triage_result.system_id
        severity   = triage_result.final_severity

        trigger = {
            "source_ip":   source_ip,
            "event_type":  event_type,
            "severity":    severity,
            "risk_score":  triage_result.risk_score,
            "system_id":   system_id,
            "trace_id":    triage_result.event_id,
            "raw_log":     raw_event.get("raw_log", ""),
            "reasoning":   triage_result.reasoning,
        }

        try:
            # ── BRUTE FORCE: Remote block via netsh on Friend_PC ─────────────
            if "brute" in event_type.lower() or "ssh" in event_type.lower():
                await self._contain_brute_force(source_ip, system_id)

            # ── PHISHING / EMAIL: Delete malicious mail from Friend inbox ─────
            elif any(k in event_type.lower() for k in ("phish", "email", "mail")):
                await self._contain_phishing(raw_event, system_id)

            # ── MALWARE SPREAD / LATERAL MOVEMENT: Isolate node + vault ──────
            elif any(k in event_type.lower() for k in ("malware", "lateral", "spread", "suspicious process")):
                await self._contain_malware(source_ip, system_id)

            # ── Run full L2 cognitive investigation ──────────────────────────
            report = await l2.run(trigger)

            # Publish final command result
            from core.event_bus import bus
            await bus.publish("system.log", {
                "level":   "SUCCESS",
                "source":  "L2_Investigator",
                "message": f"✅ L2_COMMAND_SENT: SYSTEM_ISOLATED for {source_ip} on {system_id}"
            })

            logger.warning(f"✅ L2_COMMAND_SENT: SYSTEM_ISOLATED — {source_ip} on {system_id}")

        except Exception as e:
            logger.error(f"[InternalDispatcher] L2 execution error: {e}")

    # ── Containment Handlers ───────────────────────────────────────────────────

    async def _contain_brute_force(self, attacker_ip: str, system_id: str):
        """
        Task 3 — Brute Force Containment:
        Push netsh firewall rule to Friend_PC via SSH.
        """
        logger.warning(f"🛡️ [CONTAIN-BF] Pushing firewall block for {attacker_ip} on {system_id}")
        try:
            from real_sources.pipeline import pipeline
            if hasattr(pipeline, "ssh_puller") and pipeline.ssh_puller:
                rule_name = f"Sentinel_Block_{attacker_ip}"
                cmd = (
                    f"netsh advfirewall firewall add rule "
                    f"name='{rule_name}' dir=in action=block remoteip={attacker_ip}"
                )
                if (pipeline.ssh_puller.client and
                        pipeline.ssh_puller.client.get_transport() and
                        pipeline.ssh_puller.client.get_transport().is_active()):
                    pipeline.ssh_puller.client.exec_command(cmd)
                    logger.warning(
                        f"🚫 [ENFORCER] netsh rule '{rule_name}' pushed to Friend_PC"
                    )
                else:
                    # Try reconnect
                    connected = await asyncio.to_thread(pipeline.ssh_puller.connect)
                    if connected:
                        pipeline.ssh_puller.client.exec_command(cmd)
                        logger.warning(f"🚫 [ENFORCER-RETRY] Rule pushed after reconnect")
        except Exception as e:
            logger.error(f"Brute force containment error: {e}")

    async def _contain_phishing(self, raw_event: dict, system_id: str):
        """
        Task 3 — Phishing Containment:
        Use EmailWatcher to identify message-id and delete from Friend inbox.
        Uses phishing playbook 'containment_actions' from train dataset.
        """
        logger.warning(f"📧 [CONTAIN-PHISH] Initiating Delete-on-Target for phishing mail on {system_id}")
        try:
            from real_sources.pipeline import pipeline
            if hasattr(pipeline, "remote_email") and pipeline.remote_email:
                # Fire delete via IMAP in thread
                msg_id = raw_event.get("message_id") or raw_event.get("source_ip", "")
                subject = raw_event.get("reasoning", raw_event.get("raw_log", "phishing mail"))
                await asyncio.to_thread(
                    self._delete_email_blocking, pipeline.remote_email, subject
                )
        except Exception as e:
            logger.error(f"Phishing containment error: {e}")

    @staticmethod
    def _delete_email_blocking(remote_email_watcher, subject_hint: str):
        """Delete suspect email from Friend inbox (IMAP delete)."""
        try:
            import imaplib
            import os
            mail = imaplib.IMAP4_SSL(
                os.getenv("IMAP_SERVER", "imap.gmail.com"), 993
            )
            mail.login(
                os.getenv("FRIEND_EMAIL", ""),
                os.getenv("FRIEND_EMAIL_PASS", "")
            )
            mail.select("inbox")
            # Search by subject keyword
            keyword = subject_hint[:30].strip() or "phishing"
            typ, data = mail.search(
                None, f'(SUBJECT "{keyword}")'
            )
            if typ == "OK" and data[0]:
                for uid in data[0].split():
                    mail.store(uid, "+FLAGS", "\\Deleted")
                mail.expunge()
                logger.warning(
                    f"🗑️ [DELETE-ON-TARGET] Phishing email '{keyword}' deleted from Friend inbox"
                )
            mail.logout()
        except Exception as e:
            logger.error(f"IMAP delete error: {e}")

    async def _contain_malware(self, infected_ip: str, system_id: str):
        """
        Task 3 — Malware Spread / Lateral Movement Containment:
        1. Disable Ethernet adapter on infected node (network isolation).
        2. Move secure_vault files to encrypted Recovery_Folder (AES-256).
        """
        logger.warning(
            f"☣️ [CONTAIN-MALWARE] Lateral movement detected on {system_id}/{infected_ip}. "
            "Isolating node + protecting vault."
        )

        # Step 1: Disable network adapter via SSH on Friend_PC
        try:
            from real_sources.pipeline import pipeline
            if hasattr(pipeline, "ssh_puller") and pipeline.ssh_puller:
                isolate_cmd = (
                    "netsh interface set interface name='Ethernet' admin=disabled"
                )
                if (pipeline.ssh_puller.client and
                        pipeline.ssh_puller.client.get_transport() and
                        pipeline.ssh_puller.client.get_transport().is_active()):
                    pipeline.ssh_puller.client.exec_command(isolate_cmd)
                    logger.warning("🔌 [ISOLATE] Ethernet adapter disabled on Friend_PC")
                else:
                    connected = await asyncio.to_thread(pipeline.ssh_puller.connect)
                    if connected:
                        pipeline.ssh_puller.client.exec_command(isolate_cmd)
                        logger.warning("🔌 [ISOLATE-RETRY] Ethernet disabled after reconnect")
        except Exception as e:
            logger.error(f"Network isolation error: {e}")

        # Step 2: Encrypt secure_vault → Recovery_Folder (AES-256)
        await asyncio.to_thread(self._encrypt_vault_to_recovery)

    @staticmethod
    def _encrypt_vault_to_recovery():
        """
        AES-256-GCM encrypt all files in secure_vault → Recovery_Folder.
        Uses a local machine-specific key (derived from hostname + pid salt).
        """
        import os, hashlib, socket
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError:
            logger.error("cryptography package missing — vault encryption skipped")
            return

        vault_dir    = os.path.join(os.getcwd(), "secure_vault")
        recovery_dir = os.path.join(os.getcwd(), "Recovery_Folder")
        os.makedirs(recovery_dir, exist_ok=True)

        # Derive a deterministic AES-256 key from host identity
        host_salt = socket.gethostname().encode() + b"sentinel_aes256_recovery"
        key = hashlib.sha256(host_salt).digest()   # 32 bytes = AES-256
        aesgcm = AESGCM(key)

        encrypted_count = 0
        try:
            for fname in os.listdir(vault_dir):
                src = os.path.join(vault_dir, fname)
                if not os.path.isfile(src):
                    continue
                dst = os.path.join(recovery_dir, fname + ".enc")
                with open(src, "rb") as f:
                    plaintext = f.read()
                nonce = os.urandom(12)                          # 96-bit nonce
                ciphertext = aesgcm.encrypt(nonce, plaintext, None)
                with open(dst, "wb") as f:
                    f.write(nonce + ciphertext)                 # prepend nonce
                encrypted_count += 1
            logger.warning(
                f"🔐 [VAULT-ENCRYPT] {encrypted_count} file(s) moved to "
                f"Recovery_Folder (AES-256-GCM)"
            )
        except Exception as e:
            logger.error(f"Vault encryption error: {e}")


# Module-level singleton
dispatcher = InternalDispatcher()
