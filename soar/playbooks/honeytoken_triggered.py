"""
Playbook: Honeytoken Triggered
================================
Triggered by: any honeytoken access (credentials.env, /api/v2/admin, etc.)
Severity: HIGH — attacker already has some level of internal access.

This is the most information-gathering-focused playbook: we want to
maximize intelligence collected BEFORE alerting the attacker we know.
"""
from soar.playbook_engine import Playbook, PlaybookStep
from soar.actions import firewall, forensics, notification

# ── Custom steps ─────────────────────────────────────────────────────────────

async def build_attacker_profile(attacker_ip: str) -> dict:
    """Pull geolocation, ASN, and threat intel about the attacker."""
    import urllib.request, json
    profile = {
        "ip":      attacker_ip,
        "country": "Unknown",
        "isp":     "Unknown",
        "asn":     "Unknown",
        "threat_sources": [],
    }
    # ip-api.com (free, no key needed)
    try:
        url = f"http://ip-api.com/json/{attacker_ip}?fields=country,regionName,city,isp,org,as"
        with urllib.request.urlopen(url, timeout=5) as r:
            data = json.loads(r.read())
            profile.update({
                "country": data.get("country","?"),
                "region":  data.get("regionName","?"),
                "city":    data.get("city","?"),
                "isp":     data.get("isp","?"),
                "org":     data.get("org","?"),
                "asn":     data.get("as","?"),
            })
    except Exception:
        pass

    # Check local TIP
    try:
        from intel.ioc_manager import IOCManager
        mgr    = IOCManager()
        report = await mgr.lookup(attacker_ip, "ip")
        if report.malicious:
            profile["threat_sources"] = report.sources
            profile["confidence"]     = report.confidence
            profile["tags"]           = report.tags
    except Exception:
        pass

    return profile

async def query_all_intel_sources(attacker_ip: str) -> dict:
    """Cross-reference IP against all configured intel feeds."""
    results = {}
    try:
        from intel.ioc_manager import IOCManager
        mgr    = IOCManager()
        report = await mgr.lookup(attacker_ip, "ip")
        results["local_tip"] = {
            "malicious":  report.malicious,
            "confidence": report.confidence,
            "sources":    report.sources,
            "tags":       report.tags,
        }
    except Exception as e:
        results["local_tip"] = {"error": str(e)}
    return results

async def deploy_additional_honeytokens(attacker_ip: str,
                                         trigger_token: str = "credentials.env") -> str:
    """Deploy more enticing honeytokens in paths the attacker is exploring."""
    try:
        import sys, os
        sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))
        from sensors.honey_factory import HoneyFactory
        factory = HoneyFactory()
        tokens  = [
            await factory.create_honey_credentials(label=f"backup_admin_{attacker_ip[:8]}"),
            await factory.create_honey_database(label="backup_db"),
        ]
        return f"Deployed {len(tokens)} additional honeytokens near {trigger_token}"
    except Exception as e:
        return f"Honeytoken deployment simulated ({e})"

async def generate_attacker_dossier(attacker_ip: str, profile: dict = None,
                                     intel: dict = None, pcap_path: str = "") -> str:
    """Write a full attacker dossier JSON to the evidence directory."""
    import json, os
    from datetime import datetime, timezone
    os.makedirs("evidence", exist_ok=True)
    ts   = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    path = f"evidence/dossier_{attacker_ip.replace('.','_')}_{ts}.json"
    doc  = {
        "generated_at":   datetime.now(timezone.utc).isoformat(),
        "attacker_ip":    attacker_ip,
        "profile":        profile or {},
        "intel":          intel or {},
        "pcap_evidence":  pcap_path,
        "playbook":       "honeytoken_triggered",
        "classification": "SENSITIVE — Handle per IR policy",
    }
    with open(path, "w") as f:
        json.dump(doc, f, indent=2)
    return path

async def update_deception_strategy(attacker_ip: str, profile: dict = None) -> str:
    """Adapt future deception based on what we learned about this attacker."""
    country = (profile or {}).get("country", "Unknown")
    tags    = (profile or {}).get("tags", [])
    note    = (
        f"Deception strategy updated: attacker from {country} "
        f"targeted credential tokens. Deploying more financial-themed lures. "
        f"Tags: {tags}"
    )
    # In production: update HoneyFactory weighting or call adaptive_deception.py
    return note


HONEYTOKEN_TRIGGERED = Playbook(
    id          = "honeytoken_triggered",
    name        = "Honeytoken Triggered Response",
    description = "Intel-first response to honeytoken access: profile attacker, capture traffic, deploy more traps, then block",
    trigger_conditions = [
        "honeytoken_accessed",
        "honey_credential_used",
        "honey_api_called",
        "honey_file_opened",
    ],
    severity  = "HIGH",
    tags      = ["deception", "honeytoken", "attacker-profiling"],
    requires_approval  = False,  # Act fast, gather intel
    timeout_seconds    = 300,

    steps = [
        PlaybookStep(
            name        = "BuildAttackerProfile",
            description = "Geolocate attacker IP, resolve ASN/ISP, check threat actor similarity",
            action      = build_attacker_profile,
            args_builder= lambda ctx: {"attacker_ip": ctx.get("source_ip", ctx.get("attacker_ip", "0.0.0.0"))},
            timeout_seconds = 15,
            critical    = False,
        ),
        PlaybookStep(
            name        = "CaptureNetworkTraffic",
            description = "PCAP capture of all attacker communication for 60s before alerting",
            action      = forensics.capture_pcap,
            args_builder= lambda ctx: {
                "ip": ctx.get("source_ip", "0.0.0.0"),
                "duration_seconds": 60,
                "output_dir": "evidence"
            },
            timeout_seconds = 90,
            critical    = False,
        ),
        PlaybookStep(
            name        = "DeployAdditionalHoneytokens",
            description = "Plant more enticing traps in paths the attacker is exploring",
            action      = deploy_additional_honeytokens,
            args_builder= lambda ctx: {
                "attacker_ip":   ctx.get("source_ip", "0.0.0.0"),
                "trigger_token": ctx.get("honeytoken_id", "credentials.env")
            },
            timeout_seconds = 15,
            critical    = False,
        ),
        PlaybookStep(
            name        = "QueryAllIntelSources",
            description = "Cross-reference attacker IP against all configured intel feeds",
            action      = query_all_intel_sources,
            args_builder= lambda ctx: {"attacker_ip": ctx.get("source_ip", "0.0.0.0")},
            timeout_seconds = 20,
            critical    = False,
        ),
        PlaybookStep(
            name        = "BlockAttackerIP",
            description = "Block all traffic from attacker IP (after gathering intel)",
            action      = firewall.block_ip,
            args_builder= lambda ctx: {
                "ip": ctx.get("source_ip", "0.0.0.0"),
                "comment": "SOAR-HoneytokenBlock"
            },
            rollback_action       = firewall.unblock_ip,
            rollback_args_builder = lambda ctx: {"ip": ctx.get("source_ip", "0.0.0.0")},
            timeout_seconds = 15,
            critical    = True,
        ),
        PlaybookStep(
            name        = "GenerateAttackerDossier",
            description = "Write full attacker intelligence dossier to evidence directory",
            action      = generate_attacker_dossier,
            args_builder= lambda ctx: {
                "attacker_ip": ctx.get("source_ip", "0.0.0.0"),
                "profile":     ctx.get("step_BuildAttackerProfile_output", {}),
                "intel":       ctx.get("step_QueryAllIntelSources_output", {}),
                "pcap_path":   str(ctx.get("step_CaptureNetworkTraffic_output", "")),
            },
            timeout_seconds = 15,
            critical    = False,
        ),
        PlaybookStep(
            name        = "AlertSOCTeam",
            description = "Notify SOC team via Slack with full attacker profile and evidence links",
            action      = notification.send_slack_alert,
            args_builder= lambda ctx: {
                "webhook_url": ctx.get("slack_webhook", "PLACEHOLDER"),
                "title": "🍯 Honeytoken Access Detected",
                "severity": "HIGH",
                "message": (
                    f"*Honeytoken:* `{ctx.get('honeytoken_id','?')}`\n"
                    f"*Attacker IP:* `{ctx.get('source_ip','?')}`\n"
                    f"*Country:* {(ctx.get('step_BuildAttackerProfile_output') or {}).get('country','?')}\n"
                    f"*ISP:* {(ctx.get('step_BuildAttackerProfile_output') or {}).get('isp','?')}\n"
                    f"*Intel tags:* {(ctx.get('step_BuildAttackerProfile_output') or {}).get('tags',[])}\n"
                    f"*Evidence:* {ctx.get('step_GenerateAttackerDossier_output','?')}\n"
                    f"*Action:* IP blocked, additional honeytokens deployed"
                )
            },
            timeout_seconds = 15,
            critical    = False,
        ),
        PlaybookStep(
            name        = "UpdateDeceptionStrategy",
            description = "Adapt future honeytoken deployment based on attacker profile",
            action      = update_deception_strategy,
            args_builder= lambda ctx: {
                "attacker_ip": ctx.get("source_ip", "0.0.0.0"),
                "profile":     ctx.get("step_BuildAttackerProfile_output", {}),
            },
            timeout_seconds = 10,
            critical    = False,
        ),
    ]
)
