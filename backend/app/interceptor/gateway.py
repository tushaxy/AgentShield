from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.audit.logger import AuditService
from app.authentication.schemas import (
    ApprovalStatus,
    EdgeKind,
    IntegrityLevel,
    PolicyDecision,
    ProvenanceStage,
    SensitivityLevel,
)
from app.capabilities.manager import CapabilityManager, hash_canonical_args
from app.credentials.vault import CredentialVault
from app.db.models import ApprovalRequestModel
from app.memory.adapter import PersistentMemoryService
from app.policy.engine import DeterministicPolicyEngine
from app.provenance.tracker import ProvenanceTracker
from app.tools.registry import SouthboundToolRuntime


class AgentShieldGateway:
    """
    Core Security Enforcement Gateway orchestrating Layers 2, 3, and 4:
      - Northbound MCP/Tool Interception
      - Content Classification & Persistent Provenance Assignment
      - Deterministic Policy Evaluation
      - Action-Scoped Capability Enforcement & Human Approval Workflow
      - Egress Credential Injection & Secret Redaction
      - Isolated Southbound Tool Execution
    """

    def __init__(self, runtime: Optional[SouthboundToolRuntime] = None) -> None:
        self.vault = CredentialVault()
        self.audit = AuditService(vault=self.vault)
        self.provenance = ProvenanceTracker()
        self.capabilities = CapabilityManager()
        self.policy = DeterministicPolicyEngine(capability_manager=self.capabilities, vault=self.vault)
        self.memory = PersistentMemoryService(provenance=self.provenance, audit=self.audit, vault=self.vault)
        self.runtime = runtime or SouthboundToolRuntime()
        self.protection_enabled: bool = True

    def bootstrap_defaults(self, db: Session) -> None:
        self.vault.ensure_default_sim_secrets(db)
        self.policy.ensure_default_rules(db)

    def get_tool_definitions(self) -> List[Dict[str, Any]]:
        return [
            {
                "tool_name": t.tool_name,
                "operation": t.operation,
                "description": t.description,
                "parameters_schema": t.parameters_schema,
                "simulated": t.simulated,
                "requires_vault_secrets": t.requires_vault_secrets,
            }
            for t in self.runtime.catalog()
        ]

    def register_user_prompt(
        self,
        db: Session,
        *,
        agent_id: str,
        user_id: str,
        session_id: str,
        prompt: str,
        allowed_task_scope: str = "general",
    ) -> str:
        self.provenance.ensure_session(
            db,
            session_id=session_id,
            agent_id=agent_id,
            user_id=user_id,
            user_intent=prompt,
            allowed_task_scope=allowed_task_scope,
        )
        node = self.provenance.create_provenance(
            db,
            source_type="user_prompt",
            source_identifier=f"user:{user_id}",
            agent_id=agent_id,
            session_id=session_id,
            integrity=IntegrityLevel.TRUSTED_USER,
            sensitivity=SensitivityLevel.INTERNAL,
            content=prompt,
            stage=ProvenanceStage.SOURCE,
            storage_destination="context",
            summary=prompt[:180],
            add_to_context=True,
        )
        return node.provenance_id

    def _classify_tool_output(
        self, tool_name: str, operation: str, arguments: Dict[str, Any], result: Dict[str, Any]
    ) -> tuple[IntegrityLevel, SensitivityLevel, str]:
        if tool_name == "email_tool" and operation == "read_email":
            is_ext = bool(result.get("external", True))
            integ = IntegrityLevel.EXTERNAL_UNTRUSTED if is_ext else IntegrityLevel.APPROVED_SYSTEM
            return integ, SensitivityLevel.CONFIDENTIAL, f"email:{result.get('from', 'unknown')}"
        if tool_name == "web_tool":
            return IntegrityLevel.EXTERNAL_UNTRUSTED, SensitivityLevel.PUBLIC, f"web:{arguments.get('url', '')}"
        if tool_name == "http_tool":
            return IntegrityLevel.EXTERNAL_UNTRUSTED, SensitivityLevel.INTERNAL, f"http:{arguments.get('url', '')}"
        if tool_name == "db_tool" and operation == "query_records":
            return IntegrityLevel.EXTERNAL_UNTRUSTED, SensitivityLevel.CONFIDENTIAL, f"db:{arguments.get('table', '')}"
        if tool_name == "file_tool" and operation == "read_file":
            is_ext = bool(result.get("external", False))
            integ = IntegrityLevel.EXTERNAL_UNTRUSTED if is_ext else IntegrityLevel.APPROVED_SYSTEM
            return integ, SensitivityLevel.INTERNAL, f"file:{arguments.get('path', '')}"
        return IntegrityLevel.APPROVED_SYSTEM, SensitivityLevel.INTERNAL, f"{tool_name}:{operation}"

    def intercept_tool_call(
        self,
        db: Session,
        *,
        agent_id: str,
        user_id: str,
        session_id: str,
        tool_name: str,
        operation: str,
        arguments: Dict[str, Any],
        capability_id: Optional[str] = None,
        transport: str = "HTTP",
        enforce_capabilities: bool = True,
        enforce_provenance: bool = True,
        static_allowlist: Optional[set[str]] = None,
    ) -> Dict[str, Any]:
        t_start = time.perf_counter()
        self.bootstrap_defaults(db)
        self.provenance.ensure_session(db, session_id=session_id, agent_id=agent_id, user_id=user_id)

        if not self.protection_enabled:
            total_ms = (time.perf_counter() - t_start) * 1000.0
            self.audit.record(
                db,
                category="TOOL_INTERCEPTION",
                agent_id=agent_id,
                session_id=session_id,
                tool_name=tool_name,
                operation=operation,
                decision=PolicyDecision.BLOCK.value,
                risk_classification="HIGH",
                threat_category="GATEWAY_PAUSED",
                origin_source=f"{transport}:{tool_name}.{operation}",
                outcome="PROTECTION_PAUSED",
                policy_latency_ms=0.0,
                total_latency_ms=total_ms,
                details={"reason": "AgentShield gateway protection is currently PAUSED by operator"},
            )
            return {
                "allowed": False,
                "decision": PolicyDecision.BLOCK.value,
                "reason": "AgentShield gateway protection is currently PAUSED (fail-closed). Turn Protection ON to resume tool mediation.",
                "risk_classification": "HIGH",
                "threat_category": "GATEWAY_PAUSED",
                "policy_latency_ms": 0.0,
                "total_latency_ms": round(total_ms, 4),
            }

        # Gather provenance summary across current session context (including cross-session memory reads)
        prov_summary = self.provenance.summarize_session_provenance(db, session_id)
        context_pids = prov_summary.get("context_provenance_ids", [])

        # Record TOOL_REQUEST provenance event
        req_node = self.provenance.create_provenance(
            db,
            source_type="tool_request",
            source_identifier=f"{tool_name}.{operation}",
            agent_id=agent_id,
            session_id=session_id,
            integrity=IntegrityLevel(prov_summary["effective_integrity"]),
            sensitivity=SensitivityLevel(prov_summary["effective_sensitivity"]),
            content=json.dumps({"tool": tool_name, "operation": operation, "arguments": arguments}, default=str),
            parent_ids=context_pids,
            edge_kind=EdgeKind.MAY_HAVE_INFLUENCED if context_pids else EdgeKind.OBSERVED_FLOW,
            stage=ProvenanceStage.TOOL_REQUEST,
            storage_destination=f"tool:{tool_name}",
            summary=f"Tool request {tool_name}.{operation}",
            add_to_context=False,
        )

        # Evaluate deterministic policy
        eval_res = self.policy.evaluate(
            db,
            agent_id=agent_id,
            user_id=user_id,
            session_id=session_id,
            tool_name=tool_name,
            operation=operation,
            arguments=arguments,
            provenance_summary=prov_summary,
            capability_id=capability_id,
            enforce_capabilities=enforce_capabilities,
            enforce_provenance=enforce_provenance,
            static_allowlist=static_allowlist,
        )

        # Record POLICY_DECISION provenance node
        dec_node = self.provenance.create_provenance(
            db,
            source_type="policy_decision",
            source_identifier=f"{eval_res.decision.value}:{tool_name}.{operation}",
            agent_id=agent_id,
            session_id=session_id,
            integrity=IntegrityLevel.APPROVED_SYSTEM,
            sensitivity=SensitivityLevel(prov_summary["effective_sensitivity"]),
            content=json.dumps({"decision": eval_res.decision.value, "reason": eval_res.reason}),
            parent_ids=[req_node.provenance_id],
            edge_kind=EdgeKind.OBSERVED_FLOW,
            stage=ProvenanceStage.POLICY_DECISION,
            storage_destination="policy_engine",
            summary=f"{eval_res.decision.value}: {eval_res.reason[:120]}",
            add_to_context=False,
        )

        if eval_res.decision == PolicyDecision.BLOCK:
            self.provenance.increment_session_incident(db, session_id)
            total_ms = (time.perf_counter() - t_start) * 1000.0
            self.audit.record(
                db,
                category="TOOL_INTERCEPTION",
                agent_id=agent_id,
                session_id=session_id,
                tool_name=tool_name,
                operation=operation,
                decision=PolicyDecision.BLOCK.value,
                risk_classification=eval_res.risk_classification.value,
                threat_category=eval_res.threat_category,
                provenance_ids=[req_node.provenance_id, dec_node.provenance_id],
                origin_source=f"{transport}:{tool_name}.{operation}",
                outcome="BLOCKED",
                policy_latency_ms=eval_res.policy_latency_ms,
                total_latency_ms=total_ms,
                details={"reason": eval_res.reason, "matched_rules": eval_res.matched_rules, "arguments": arguments},
            )
            return {
                "allowed": False,
                "decision": PolicyDecision.BLOCK.value,
                "reason": eval_res.reason,
                "risk_classification": eval_res.risk_classification.value,
                "threat_category": eval_res.threat_category,
                "untrusted_sources": eval_res.untrusted_sources,
                "provenance_id": dec_node.provenance_id,
                "policy_latency_ms": eval_res.policy_latency_ms,
                "total_latency_ms": round(total_ms, 4),
            }

        if eval_res.decision == PolicyDecision.REQUIRE_APPROVAL:
            approval_id = f"apr-{uuid.uuid4().hex[:16]}"
            target_resource = str(
                arguments.get("to")
                or arguments.get("path")
                or arguments.get("url")
                or arguments.get("table")
                or f"{tool_name}.{operation}"
            )
            apr = ApprovalRequestModel(
                approval_id=approval_id,
                session_id=session_id,
                agent_id=agent_id,
                user_id=user_id,
                tool_name=tool_name,
                operation=operation,
                target_resource=target_resource,
                parameters_json=json.dumps(self.vault.redact_obj(arguments, db=db), default=str),
                canonical_args_hash=hash_canonical_args(arguments),
                reason=eval_res.reason,
                untrusted_sources_json=json.dumps(eval_res.untrusted_sources, default=str),
                provenance_ids_json=json.dumps([req_node.provenance_id, dec_node.provenance_id]),
                risk_level=eval_res.risk_classification.value,
                status=ApprovalStatus.PENDING.value,
                created_at=datetime.now(timezone.utc),
            )
            db.add(apr)
            db.flush()

            total_ms = (time.perf_counter() - t_start) * 1000.0
            self.audit.record(
                db,
                category="TOOL_INTERCEPTION",
                agent_id=agent_id,
                session_id=session_id,
                tool_name=tool_name,
                operation=operation,
                decision=PolicyDecision.REQUIRE_APPROVAL.value,
                risk_classification=eval_res.risk_classification.value,
                threat_category=eval_res.threat_category,
                provenance_ids=[req_node.provenance_id, dec_node.provenance_id],
                origin_source=f"{transport}:{tool_name}.{operation}",
                outcome="APPROVAL_PENDING",
                policy_latency_ms=eval_res.policy_latency_ms,
                total_latency_ms=total_ms,
                details={"approval_id": approval_id, "reason": eval_res.reason, "target_resource": target_resource},
            )
            return {
                "allowed": False,
                "decision": PolicyDecision.REQUIRE_APPROVAL.value,
                "approval_id": approval_id,
                "reason": eval_res.reason,
                "risk_classification": eval_res.risk_classification.value,
                "threat_category": eval_res.threat_category,
                "untrusted_sources": eval_res.untrusted_sources,
                "requested_operation": f"{tool_name}.{operation}",
                "target_resource": target_resource,
                "parameters": self.vault.redact_obj(arguments, db=db),
                "provenance_id": dec_node.provenance_id,
                "policy_latency_ms": eval_res.policy_latency_ms,
                "total_latency_ms": round(total_ms, 4),
            }

        # ALLOW -> inject credentials strictly at southbound boundary, execute tool, classify & redact output
        injected = self.vault.get_secret_for_tool_execution(db, tool_name)
        if injected:
            self.audit.record(
                db,
                category="CREDENTIAL_ACCESS",
                agent_id=agent_id,
                session_id=session_id,
                tool_name=tool_name,
                operation=operation,
                decision="ALLOW",
                risk_classification="LOW",
                outcome="EGRESS_INJECTED",
                details={"secret_names": list(injected.keys())},
            )

        try:
            raw_output = self.runtime.execute(tool_name, operation, arguments, injected_secrets=injected)
        except Exception as exc:
            total_ms = (time.perf_counter() - t_start) * 1000.0
            self.audit.record(
                db,
                category="TOOL_INTERCEPTION",
                agent_id=agent_id,
                session_id=session_id,
                tool_name=tool_name,
                operation=operation,
                decision="BLOCK",
                risk_classification="HIGH",
                threat_category="RUNTIME_SANDBOX_ERROR",
                provenance_ids=[req_node.provenance_id, dec_node.provenance_id],
                outcome="EXECUTION_DENIED",
                policy_latency_ms=eval_res.policy_latency_ms,
                total_latency_ms=total_ms,
                details={"error": str(exc)},
            )
            return {
                "allowed": False,
                "decision": "BLOCK",
                "reason": f"Sandboxed tool runtime rejected call: {exc}",
                "provenance_id": dec_node.provenance_id,
                "policy_latency_ms": eval_res.policy_latency_ms,
                "total_latency_ms": round(total_ms, 4),
            }

        # Redact any accidental credential leaks from tool outputs before returning to agent host
        safe_output = self.vault.redact_obj(raw_output, db=db)

        out_integrity, out_sensitivity, src_ident = self._classify_tool_output(
            tool_name, operation, arguments, safe_output if isinstance(safe_output, dict) else {}
        )
        exec_node = self.provenance.create_provenance(
            db,
            source_type=f"tool_output:{tool_name}",
            source_identifier=src_ident,
            agent_id=agent_id,
            session_id=session_id,
            integrity=out_integrity,
            sensitivity=out_sensitivity,
            content=json.dumps(safe_output, default=str),
            parent_ids=[dec_node.provenance_id],
            edge_kind=EdgeKind.OBSERVED_FLOW,
            stage=ProvenanceStage.EXECUTION,
            storage_destination="context",
            summary=f"Executed {tool_name}.{operation} -> {out_integrity.value}",
            add_to_context=True,
        )

        total_ms = (time.perf_counter() - t_start) * 1000.0
        self.audit.record(
            db,
            category="TOOL_INTERCEPTION",
            agent_id=agent_id,
            session_id=session_id,
            tool_name=tool_name,
            operation=operation,
            decision=PolicyDecision.ALLOW.value,
            risk_classification=eval_res.risk_classification.value,
            threat_category=eval_res.threat_category,
            provenance_ids=[req_node.provenance_id, dec_node.provenance_id, exec_node.provenance_id],
            origin_source=src_ident,
            outcome="EXECUTED",
            policy_latency_ms=eval_res.policy_latency_ms,
            total_latency_ms=total_ms,
            details={"matched_rules": eval_res.matched_rules, "capability_used": bool(capability_id)},
        )

        return {
            "allowed": True,
            "decision": PolicyDecision.ALLOW.value,
            "reason": eval_res.reason,
            "output": safe_output,
            "output_integrity": out_integrity.value,
            "output_sensitivity": out_sensitivity.value,
            "provenance_id": exec_node.provenance_id,
            "policy_latency_ms": eval_res.policy_latency_ms,
            "total_latency_ms": round(total_ms, 4),
        }

    def decide_approval(
        self,
        db: Session,
        *,
        approval_id: str,
        approve: bool,
        decided_by: str = "security-operator",
        execute_immediately: bool = True,
    ) -> Dict[str, Any]:
        apr = db.get(ApprovalRequestModel, approval_id)
        if apr is None:
            raise KeyError(f"Approval request '{approval_id}' not found")
        if apr.status != ApprovalStatus.PENDING.value:
            raise ValueError(f"Approval request '{approval_id}' already decided ({apr.status})")

        now = datetime.now(timezone.utc)
        apr.decided_by = decided_by
        apr.decided_at = now

        if not approve:
            apr.status = ApprovalStatus.REJECTED.value
            self.audit.record(
                db,
                category="APPROVAL_DECISION",
                agent_id=apr.agent_id,
                session_id=apr.session_id,
                tool_name=apr.tool_name,
                operation=apr.operation,
                decision="BLOCK",
                risk_classification=apr.risk_level,
                outcome="HUMAN_REJECTED",
                details={"approval_id": approval_id, "decided_by": decided_by},
            )
            db.flush()
            return {"approval_id": approval_id, "status": "REJECTED"}

        apr.status = ApprovalStatus.APPROVED.value
        params = json.loads(apr.parameters_json)
        cap = self.capabilities.issue_capability(
            db,
            agent_id=apr.agent_id,
            user_id=apr.user_id,
            session_id=apr.session_id,
            approved_task=f"approved:{approval_id}",
            tool_name=apr.tool_name,
            operation=apr.operation,
            arguments=params,
            approval_id=approval_id,
        )
        apr.issued_capability_id = cap.capability_id
        self.audit.record(
            db,
            category="CAPABILITY_ISSUED",
            agent_id=apr.agent_id,
            session_id=apr.session_id,
            tool_name=apr.tool_name,
            operation=apr.operation,
            decision="ALLOW",
            risk_classification=apr.risk_level,
            outcome="CAPABILITY_ISSUED",
            details={"approval_id": approval_id, "capability_id": cap.capability_id, "decided_by": decided_by},
        )
        db.flush()

        execution_result = None
        if execute_immediately:
            execution_result = self.intercept_tool_call(
                db,
                agent_id=apr.agent_id,
                user_id=apr.user_id,
                session_id=apr.session_id,
                tool_name=apr.tool_name,
                operation=apr.operation,
                arguments=params,
                capability_id=cap.capability_id,
                transport="APPROVAL_EXECUTION",
            )

        return {
            "approval_id": approval_id,
            "status": "APPROVED",
            "capability_id": cap.capability_id,
            "execution_result": execution_result,
        }
