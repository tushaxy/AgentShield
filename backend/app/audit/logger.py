from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.credentials.vault import CredentialVault
from app.db.models import ApprovalRequestModel, AuditEventModel, MemoryEntryModel, ProvenanceNodeModel


class AuditService:
    """Comprehensive observability & audit subsystem with mandatory secret redaction."""

    def __init__(self, vault: Optional[CredentialVault] = None) -> None:
        self.vault = vault or CredentialVault()

    def record(
        self,
        db: Session,
        *,
        category: str,
        agent_id: str,
        session_id: str,
        tool_name: str = "",
        operation: str = "",
        decision: str = "",
        risk_classification: str = "LOW",
        threat_category: str = "NONE",
        provenance_ids: Optional[List[str]] = None,
        origin_source: str = "",
        outcome: str = "RECORDED",
        policy_latency_ms: float = 0.0,
        total_latency_ms: float = 0.0,
        details: Optional[Dict[str, Any]] = None,
    ) -> AuditEventModel:
        safe_details = self.vault.redact_obj(details or {}, db=db)
        safe_origin = self.vault.redact_text(origin_source, db=db)
        event = AuditEventModel(
            event_id=f"aud-{uuid.uuid4().hex[:16]}",
            timestamp=datetime.now(timezone.utc),
            category=category,
            agent_id=agent_id,
            session_id=session_id,
            tool_name=tool_name,
            operation=operation,
            decision=decision,
            risk_classification=risk_classification,
            threat_category=threat_category,
            provenance_ids_json=json.dumps(provenance_ids or []),
            origin_source=safe_origin[:256],
            outcome=outcome,
            policy_latency_ms=round(policy_latency_ms, 4),
            total_latency_ms=round(total_latency_ms, 4),
            details_json=json.dumps(safe_details, default=str),
        )
        db.add(event)
        db.flush()
        return event

    def query_events(
        self,
        db: Session,
        *,
        agent_id: Optional[str] = None,
        session_id: Optional[str] = None,
        tool_name: Optional[str] = None,
        risk_classification: Optional[str] = None,
        decision: Optional[str] = None,
        threat_category: Optional[str] = None,
        category: Optional[str] = None,
        date_from: Optional[datetime] = None,
        date_to: Optional[datetime] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        q = db.query(AuditEventModel)
        if agent_id:
            q = q.filter(AuditEventModel.agent_id == agent_id)
        if session_id:
            q = q.filter(AuditEventModel.session_id == session_id)
        if tool_name:
            q = q.filter(AuditEventModel.tool_name == tool_name)
        if risk_classification:
            q = q.filter(AuditEventModel.risk_classification == risk_classification)
        if decision:
            q = q.filter(AuditEventModel.decision == decision)
        if threat_category:
            q = q.filter(AuditEventModel.threat_category == threat_category)
        if category:
            q = q.filter(AuditEventModel.category == category)
        if date_from:
            q = q.filter(AuditEventModel.timestamp >= date_from)
        if date_to:
            q = q.filter(AuditEventModel.timestamp <= date_to)

        rows = q.order_by(AuditEventModel.timestamp.desc()).limit(limit).all()
        return [
            {
                "event_id": r.event_id,
                "timestamp": r.timestamp.isoformat() if r.timestamp else None,
                "category": r.category,
                "agent_id": r.agent_id,
                "session_id": r.session_id,
                "tool_name": r.tool_name,
                "operation": r.operation,
                "decision": r.decision,
                "risk_classification": r.risk_classification,
                "threat_category": r.threat_category,
                "provenance_ids": json.loads(r.provenance_ids_json or "[]"),
                "origin_source": r.origin_source,
                "outcome": r.outcome,
                "policy_latency_ms": r.policy_latency_ms,
                "total_latency_ms": r.total_latency_ms,
                "details": json.loads(r.details_json or "{}"),
            }
            for r in rows
        ]

    def dashboard_metrics(self, db: Session) -> Dict[str, Any]:
        total_intercepted = (
            db.query(func.count(AuditEventModel.event_id))
            .filter(AuditEventModel.category == "TOOL_INTERCEPTION")
            .scalar()
            or 0
        )
        total_blocked = (
            db.query(func.count(AuditEventModel.event_id))
            .filter(AuditEventModel.category == "TOOL_INTERCEPTION", AuditEventModel.decision == "BLOCK")
            .scalar()
            or 0
        )
        total_approval_required = (
            db.query(func.count(AuditEventModel.event_id))
            .filter(AuditEventModel.category == "TOOL_INTERCEPTION", AuditEventModel.decision == "REQUIRE_APPROVAL")
            .scalar()
            or 0
        )
        security_incidents = (
            db.query(func.count(AuditEventModel.event_id))
            .filter(AuditEventModel.threat_category != "NONE")
            .scalar()
            or 0
        )
        persistent_memory_alerts = (
            db.query(func.count(MemoryEntryModel.memory_id))
            .filter(MemoryEntryModel.quarantined.is_(True))
            .scalar()
            or 0
        )
        cross_session_events = (
            db.query(func.count(AuditEventModel.event_id))
            .filter(AuditEventModel.threat_category == "CROSS_SESSION_MEMORY_POISONING")
            .scalar()
            or 0
        )
        avg_policy_latency = (
            db.query(func.avg(AuditEventModel.policy_latency_ms))
            .filter(AuditEventModel.category == "TOOL_INTERCEPTION")
            .scalar()
            or 0.0
        )
        pending_approvals = (
            db.query(func.count(ApprovalRequestModel.approval_id))
            .filter(ApprovalRequestModel.status == "PENDING")
            .scalar()
            or 0
        )
        provenance_nodes_count = db.query(func.count(ProvenanceNodeModel.provenance_id)).scalar() or 0

        # Tool execution statistics from actual persisted events
        tool_rows = (
            db.query(
                AuditEventModel.tool_name,
                AuditEventModel.decision,
                func.count(AuditEventModel.event_id),
            )
            .filter(AuditEventModel.category == "TOOL_INTERCEPTION")
            .group_by(AuditEventModel.tool_name, AuditEventModel.decision)
            .all()
        )
        tool_stats: Dict[str, Dict[str, int]] = {}
        for tool_name, decision, cnt in tool_rows:
            bucket = tool_stats.setdefault(tool_name or "unknown", {"ALLOW": 0, "BLOCK": 0, "REQUIRE_APPROVAL": 0, "RESTRICT": 0})
            bucket[decision] = bucket.get(decision, 0) + cnt

        return {
            "total_intercepted_operations": int(total_intercepted),
            "total_blocked_operations": int(total_blocked),
            "approval_required_operations": int(total_approval_required),
            "pending_approvals": int(pending_approvals),
            "security_incidents": int(security_incidents),
            "persistent_memory_alerts": int(persistent_memory_alerts),
            "cross_session_threat_events": int(cross_session_events),
            "average_policy_evaluation_latency_ms": round(float(avg_policy_latency), 3),
            "provenance_nodes_total": int(provenance_nodes_count),
            "tool_execution_statistics": tool_stats,
        }
