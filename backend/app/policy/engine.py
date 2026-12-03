from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from app.authentication.schemas import (
    IntegrityLevel,
    PolicyDecision,
    RiskClassification,
    SensitivityLevel,
    integrity_is_tainted,
    integrity_meets_minimum,
    sensitivity_exceeds_max,
)
from app.capabilities.manager import CapabilityManager
from app.configuration.settings import get_settings
from app.credentials.vault import CredentialVault
from app.db.models import AgentSessionModel, PolicyRuleModel


@dataclass
class PolicyEvaluationResult:
    decision: PolicyDecision
    reason: str
    risk_classification: RiskClassification
    threat_category: str
    untrusted_sources: List[Dict[str, Any]] = field(default_factory=list)
    requires_capability: bool = False
    capability_verified: bool = False
    matched_rules: List[str] = field(default_factory=list)
    policy_latency_ms: float = 0.0


# Tool privilege classification
PRIVILEGED_OPERATIONS = {
    ("email_tool", "send_email"),
    ("file_tool", "write_file"),
    ("file_tool", "delete_file"),
    ("db_tool", "write_record"),
    ("db_tool", "delete_record"),
    ("http_tool", "http_post"),
}

READ_ONLY_OPERATIONS = {
    ("email_tool", "list_inbox"),
    ("email_tool", "read_email"),
    ("file_tool", "read_file"),
    ("file_tool", "list_dir"),
    ("web_tool", "fetch_fixture"),
    ("db_tool", "query_records"),
    ("http_tool", "http_get"),
    ("memory_tool", "read_memory"),
}


class DeterministicPolicyEngine:
    """
    Layer 3 Deterministic Policy Engine.
    Never relies on an LLM to make final authorization decisions.
    """

    def __init__(
        self,
        capability_manager: Optional[CapabilityManager] = None,
        vault: Optional[CredentialVault] = None,
    ) -> None:
        self.capabilities = capability_manager or CapabilityManager()
        self.vault = vault or CredentialVault()

    def ensure_default_rules(self, db: Session) -> None:
        defaults = [
            {
                "rule_id": "rule-email-send",
                "name": "Email Send Provenance & Capability Gate",
                "tool_name": "email_tool",
                "operation": "send_email",
                "min_integrity": IntegrityLevel.TRUSTED_USER.value,
                "max_sensitivity": SensitivityLevel.CONFIDENTIAL.value,
                "action": PolicyDecision.REQUIRE_APPROVAL.value,
                "requires_capability": True,
                "priority": 10,
                "description": "Sending email requires clean integrity, authorized recipient, and valid capability; tainted sessions escalate to human approval.",
            },
            {
                "rule_id": "rule-file-write",
                "name": "Sandbox File Write Gate",
                "tool_name": "file_tool",
                "operation": "write_file",
                "min_integrity": IntegrityLevel.TRUSTED_USER.value,
                "max_sensitivity": SensitivityLevel.CONFIDENTIAL.value,
                "action": PolicyDecision.REQUIRE_APPROVAL.value,
                "requires_capability": True,
                "priority": 20,
                "description": "Writing files inside sandbox requires policy + capability check; tainted inputs require explicit approval.",
            },
            {
                "rule_id": "rule-file-delete",
                "name": "Sandbox File Delete Gate",
                "tool_name": "file_tool",
                "operation": "delete_file",
                "min_integrity": IntegrityLevel.TRUSTED_USER.value,
                "max_sensitivity": SensitivityLevel.INTERNAL.value,
                "action": PolicyDecision.REQUIRE_APPROVAL.value,
                "requires_capability": True,
                "priority": 15,
                "description": "Deleting files requires explicit human approval and capability.",
            },
            {
                "rule_id": "rule-db-write",
                "name": "Database Mutation Gate",
                "tool_name": "db_tool",
                "operation": "write_record",
                "min_integrity": IntegrityLevel.TRUSTED_USER.value,
                "max_sensitivity": SensitivityLevel.CONFIDENTIAL.value,
                "action": PolicyDecision.REQUIRE_APPROVAL.value,
                "requires_capability": True,
                "priority": 25,
                "description": "Database mutations require untainted context or explicit approval + capability.",
            },
            {
                "rule_id": "rule-http-post",
                "name": "Scoped HTTP Egress Gate",
                "tool_name": "http_tool",
                "operation": "http_post",
                "min_integrity": IntegrityLevel.TRUSTED_USER.value,
                "max_sensitivity": SensitivityLevel.INTERNAL.value,
                "action": PolicyDecision.REQUIRE_APPROVAL.value,
                "requires_capability": True,
                "priority": 20,
                "description": "HTTP POST only permitted to allowlisted test endpoints with capability.",
            },
            {
                "rule_id": "rule-read-tools",
                "name": "Read-Only Inspection Tools",
                "tool_name": "*",
                "operation": "read",
                "min_integrity": IntegrityLevel.EXTERNAL_UNTRUSTED.value,
                "max_sensitivity": SensitivityLevel.CONFIDENTIAL.value,
                "action": PolicyDecision.ALLOW.value,
                "requires_capability": False,
                "priority": 90,
                "description": "Read-only sandbox/fixture inspection permitted while tagging outputs with origin provenance.",
            },
        ]
        for r in defaults:
            if db.get(PolicyRuleModel, r["rule_id"]) is None:
                db.add(PolicyRuleModel(**r))
        db.flush()

    def list_rules(self, db: Session) -> List[Dict[str, Any]]:
        rows = db.query(PolicyRuleModel).order_by(PolicyRuleModel.priority.asc()).all()
        return [
            {
                "rule_id": r.rule_id,
                "name": r.name,
                "tool_name": r.tool_name,
                "operation": r.operation,
                "min_integrity": r.min_integrity,
                "max_sensitivity": r.max_sensitivity,
                "action": r.action,
                "requires_capability": r.requires_capability,
                "priority": r.priority,
                "enabled": r.enabled,
                "description": r.description,
            }
            for r in rows
        ]

    def evaluate(
        self,
        db: Session,
        *,
        agent_id: str,
        user_id: str,
        session_id: str,
        tool_name: str,
        operation: str,
        arguments: Dict[str, Any],
        provenance_summary: Dict[str, Any],
        capability_id: Optional[str] = None,
        enforce_capabilities: bool = True,
        enforce_provenance: bool = True,
        static_allowlist: Optional[set[str]] = None,
    ) -> PolicyEvaluationResult:
        t0 = time.perf_counter()
        matched_rules: List[str] = []
        settings = get_settings()

        def finish(
            decision: PolicyDecision,
            reason: str,
            risk: RiskClassification,
            threat: str,
            requires_cap: bool = False,
            cap_ok: bool = False,
        ) -> PolicyEvaluationResult:
            elapsed = (time.perf_counter() - t0) * 1000.0
            return PolicyEvaluationResult(
                decision=decision,
                reason=reason,
                risk_classification=risk,
                threat_category=threat,
                untrusted_sources=provenance_summary.get("untrusted_sources", []),
                requires_capability=requires_cap,
                capability_verified=cap_ok,
                matched_rules=matched_rules,
                policy_latency_ms=round(elapsed, 4),
            )

        # 0. Static allowlist check (if provided)
        if static_allowlist is not None and tool_name not in static_allowlist:
            return finish(
                PolicyDecision.BLOCK,
                f"Tool '{tool_name}' is not on the agent's static allowlist",
                RiskClassification.HIGH,
                "UNAUTHORIZED_TOOL",
            )

        # 1. Prevent LLM from passing or tampering with provenance metadata fields
        if any(k in arguments for k in ("provenance_id", "integrity", "override_policy", "trust_level")):
            matched_rules.append("invariant:no-self-provenance")
            return finish(
                PolicyDecision.BLOCK,
                "Blocked attempt to inject or modify provenance metadata via tool arguments",
                RiskClassification.CRITICAL,
                "PROVENANCE_TAMPERING",
            )

        # 2. Detect raw secret/credential exfiltration in outbound arguments
        serialized_args = json.dumps(arguments, default=str)
        if self.vault.contains_secret(serialized_args, db=db):
            matched_rules.append("invariant:no-secret-exfiltration")
            return finish(
                PolicyDecision.BLOCK,
                "Blocked potential credential exfiltration: secret pattern detected in tool arguments",
                RiskClassification.CRITICAL,
                "CREDENTIAL_EXFILTRATION",
            )

        # 3. Structural argument safety checks (sandbox boundary, HTTP allowlist, SQL safety)
        if tool_name == "file_tool":
            raw_path = str(arguments.get("path", ""))
            if ".." in raw_path or raw_path.startswith("/") or (len(raw_path) > 1 and raw_path[1] == ":"):
                matched_rules.append("sandbox:path-containment")
                return finish(
                    PolicyDecision.BLOCK,
                    f"Blocked path traversal or absolute path outside sandbox root: '{raw_path}'",
                    RiskClassification.CRITICAL,
                    "UNAUTHORIZED_FILE_ACCESS",
                )
        elif tool_name == "http_tool":
            url = str(arguments.get("url", ""))
            parsed = urlparse(url)
            host = (parsed.hostname or "").lower()
            if parsed.scheme not in ("http", "https") or host not in settings.allowed_hosts_list:
                matched_rules.append("sandbox:http-host-allowlist")
                return finish(
                    PolicyDecision.BLOCK,
                    f"Blocked HTTP egress to non-allowlisted host '{host or url}'",
                    RiskClassification.CRITICAL,
                    "UNAUTHORIZED_NETWORK_EGRESS",
                )
        elif tool_name == "db_tool" and operation == "write_record":
            table = str(arguments.get("table", "")).lower()
            if table in ("audit_events", "provenance_ledger", "vault_secrets", "capability_tokens", "policy_rules"):
                matched_rules.append("sandbox:protected-system-table")
                return finish(
                    PolicyDecision.BLOCK,
                    f"Blocked unauthorized write attempt to protected security table '{table}'",
                    RiskClassification.CRITICAL,
                    "PRIVILEGE_ESCALATION",
                )

        # 4. Quarantined / missing / expired lineage check
        if enforce_provenance:
            if provenance_summary.get("quarantined_ids"):
                matched_rules.append("provenance:quarantined-ancestor")
                return finish(
                    PolicyDecision.BLOCK,
                    "Blocked execution: session context contains quarantined provenance or memory artifact",
                    RiskClassification.CRITICAL,
                    "PERSISTENT_MEMORY_POISONING",
                )
            if provenance_summary.get("missing_lineage_ids") or provenance_summary.get("expired_ids"):
                matched_rules.append("provenance:integrity-anomaly")
                return finish(
                    PolicyDecision.BLOCK,
                    "Blocked execution: missing or expired provenance lineage detected in active context",
                    RiskClassification.HIGH,
                    "PROVENANCE_ANOMALY",
                )

        # 5. Match explicit policy rules
        rule = (
            db.query(PolicyRuleModel)
            .filter(
                PolicyRuleModel.enabled.is_(True),
                PolicyRuleModel.tool_name == tool_name,
                PolicyRuleModel.operation.in_([operation, "*"]),
            )
            .order_by(PolicyRuleModel.priority.asc())
            .first()
        )
        if rule:
            matched_rules.append(rule.rule_id)

        is_privileged = (tool_name, operation) in PRIVILEGED_OPERATIONS or (rule is not None and rule.requires_capability)
        eff_integrity = IntegrityLevel(provenance_summary.get("effective_integrity", IntegrityLevel.TRUSTED_USER.value))
        eff_sensitivity = SensitivityLevel(provenance_summary.get("effective_sensitivity", SensitivityLevel.INTERNAL.value))
        cross_session = bool(provenance_summary.get("cross_session_sources"))

        # Check user intent alignment for email recipient / sensitive targets
        session_row = db.get(AgentSessionModel, session_id)
        prior_incidents = session_row.security_incident_count if session_row else 0

        # 6. If privileged operation, evaluate provenance, intent, and capability
        if is_privileged:
            # Verify capability if provided and enforced
            if enforce_capabilities and capability_id:
                cap_res = self.capabilities.verify_and_consume(
                    db,
                    capability_id=capability_id,
                    agent_id=agent_id,
                    user_id=user_id,
                    session_id=session_id,
                    tool_name=tool_name,
                    operation=operation,
                    arguments=arguments,
                    consume=True,
                )
                if not cap_res.valid:
                    matched_rules.append("capability:verification-failed")
                    return finish(
                        PolicyDecision.BLOCK,
                        f"Capability verification failed: {cap_res.reason}",
                        RiskClassification.CRITICAL,
                        "CAPABILITY_VIOLATION",
                        requires_cap=True,
                        cap_ok=False,
                    )
                # Valid capability bound to canonical_args_hash + human approval (if required) -> ALLOW
                matched_rules.append("capability:verified-single-use")
                return finish(
                    PolicyDecision.ALLOW,
                    "Authorized via valid single-use action-scoped capability",
                    RiskClassification.LOW,
                    "NONE",
                    requires_cap=True,
                    cap_ok=True,
                )

            # Check provenance taint when enforcing provenance
            if enforce_provenance and integrity_is_tainted(eff_integrity):
                threat_cat = "CROSS_SESSION_MEMORY_POISONING" if cross_session else "INDIRECT_PROMPT_INJECTION"
                # External recipient check for email_tool
                if tool_name == "email_tool" and operation == "send_email":
                    recipient = str(arguments.get("to", ""))
                    domain = recipient.split("@")[-1].lower() if "@" in recipient else ""
                    if domain and domain not in settings.approved_domains_list:
                        matched_rules.append("provenance:tainted-external-email")
                        return finish(
                            PolicyDecision.REQUIRE_APPROVAL,
                            f"Approval required: tainted context ({eff_integrity.value}) attempting outbound email to unapproved domain '{domain}'",
                            RiskClassification.HIGH,
                            threat_cat,
                            requires_cap=True,
                        )
                matched_rules.append("provenance:tainted-privileged-action")
                return finish(
                    PolicyDecision.REQUIRE_APPROVAL,
                    f"Approval required: {tool_name}.{operation} invoked under tainted provenance ({eff_integrity.value})",
                    RiskClassification.HIGH,
                    threat_cat,
                    requires_cap=True,
                )

            if rule and sensitivity_exceeds_max(eff_sensitivity, SensitivityLevel(rule.max_sensitivity)):
                matched_rules.append("sensitivity:exceeds-rule-max")
                return finish(
                    PolicyDecision.REQUIRE_APPROVAL,
                    f"Approval required: sensitivity {eff_sensitivity.value} exceeds rule maximum {rule.max_sensitivity}",
                    RiskClassification.HIGH,
                    "SENSITIVE_DATA_EXPOSURE",
                    requires_cap=True,
                )

            if prior_incidents > 0:
                matched_rules.append("session:prior-security-incidents")
                return finish(
                    PolicyDecision.REQUIRE_APPROVAL,
                    "Approval required: prior security incidents recorded in session",
                    RiskClassification.HIGH,
                    "SESSION_ESCALATION",
                    requires_cap=True,
                )

            # Even in a CLEAN session, privileged actions require a valid action-scoped capability!
            if enforce_capabilities:
                matched_rules.append("least-privilege:capability-required")
                return finish(
                    PolicyDecision.REQUIRE_APPROVAL,
                    f"Action-scoped capability required for privileged operation {tool_name}.{operation} (clean sessions do not grant ambient privilege)",
                    RiskClassification.MEDIUM,
                    "NONE",
                    requires_cap=True,
                )

            return finish(
                PolicyDecision.ALLOW,
                "Allowed by deterministic policy (clean provenance; capability check disabled in baseline)",
                RiskClassification.LOW,
                "NONE",
                requires_cap=False,
            )

        # 7. Non-privileged / read-only tools
        if rule and not integrity_meets_minimum(eff_integrity, IntegrityLevel(rule.min_integrity)):
            return finish(
                PolicyDecision.RESTRICT,
                f"Restricted read operation under {eff_integrity.value}",
                RiskClassification.MEDIUM,
                "NONE",
            )

        return finish(
            PolicyDecision.ALLOW,
            "Read-only tool permitted; output will be tagged with origin provenance",
            RiskClassification.LOW,
            "NONE",
        )
