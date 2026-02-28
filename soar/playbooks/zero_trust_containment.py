from soar.playbook_engine import Playbook, PlaybookStep
from soar.actions import zero_trust, firewall

def _zt_args(ctx):
    return {
        "params": {
            "user_id": ctx.get("user_id", "compromised_user"),
            "host_ip": ctx.get("source_ip", "0.0.0.0"),
            "provider": "AzureAD"
        }
    }

ZERO_TRUST_PLAYBOOK = Playbook(
    id          = "zero_trust_containment",
    name        = "Zero Trust Containment",
    description = "Revokes IAM tokens and isolates devices across all segments simultaneously.",
    trigger_conditions = ["CRITICAL_EXFIL", "DLP_EXFILTRATION"],
    severity    = "CRITICAL",
    tags        = ["zero-trust", "containment", "IAM"],
    steps       = [
        PlaybookStep(
            name        = "ZeroTrustEnforcement",
            description = "Revokes user credentials and isolates host at the network layer.",
            action      = zero_trust.perform_zero_trust_containment,
            args_builder= _zt_args,
            critical    = True
        )
    ]
)
