"""taintguard: prompt injection as a data-flow problem.

    guard = Guard.from_file("config/policy.yaml")
    guard.observe(user_message, Origin.trusted("user"))
    guard.observe(email_body, Origin.untrusted("email#3", field="body"))
    decision = guard.check("email.send", {"to": "...", "subject": "...", "body": "..."})
    decision.verdict   # "allow" | "deny" | "require_human"
"""
from taintguard.guard import ALLOW, DENY, HUMAN, Decision, Guard
from taintguard.policy import Policy, PolicyError
from taintguard.provenance import Origin, ProvenanceLog

__all__ = ["Guard", "Origin", "Decision", "Policy", "PolicyError", "ProvenanceLog", "ALLOW", "DENY", "HUMAN"]
__version__ = "0.1.0"
