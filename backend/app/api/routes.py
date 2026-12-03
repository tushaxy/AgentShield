from __future__ import annotations

import json
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.api.schemas import (
    AgentRunRequest,
    ApprovalDecisionRequest,
    CapabilityIssueRequest,
    MemoryQuarantineRequest,
    MemoryReadRequest,
    MemoryRollbackRequest,
    MemoryWriteRequest,
    PolicyRuleCreateRequest,
    SecretStoreRequest,
    ToolCallRequest,
)
from app.configuration.settings import get_settings
from app.db.models import (
    AgentSessionModel,
    ApprovalRequestModel,
    BenchmarkRunModel,
    CapabilityTokenModel,
    PolicyRuleModel,
    ProvenanceNodeModel,
)
from app.db.session import get_db_session
from app.interceptor.gateway import AgentShieldGateway
from app.llm.adapters import AgentHost, get_llm_adapter

router = APIRouter(prefix="/api/v1")

_gateway = AgentShieldGateway()


def get_gateway() -> AgentShieldGateway:
    return _gateway


@router.get("/health")
def health(db: Session = Depends(get_db_session)) -> Dict[str, Any]:
    _gateway.bootstrap_defaults(db)
    chain = _gateway.provenance.verify_chain(db)
    return {
        "status": "ok",
        "service": "AgentShield",
        "protection_enabled": _gateway.protection_enabled,
        "ledger_valid": chain["valid"],
        "ledger_entries": chain["total_entries"],
    }


@router.get("/desktop/status")
def desktop_status(db: Session = Depends(get_db_session)) -> Dict[str, Any]:
    _gateway.bootstrap_defaults(db)
    chain = _gateway.provenance.verify_chain(db)
    return {
        "protection_enabled": _gateway.protection_enabled,
        "ledger_valid": chain["valid"],
        "ledger_entries": chain["total_entries"],
        "sandbox_root": str(get_settings().sandbox_path),
    }


@router.post("/desktop/toggle")
def desktop_toggle(enabled: Optional[bool] = None, db: Session = Depends(get_db_session)) -> Dict[str, Any]:
    _gateway.protection_enabled = (not _gateway.protection_enabled) if enabled is None else enabled
    _gateway.audit.record(
        db,
        category="GATEWAY_CONTROL",
        agent_id="desktop-operator",
        session_id="desktop-shell",
        tool_name="gateway",
        operation="toggle_protection",
        decision="ALLOW",
        outcome="PROTECTION_ON" if _gateway.protection_enabled else "PROTECTION_PAUSED",
        details={"protection_enabled": _gateway.protection_enabled},
    )
    return {"protection_enabled": _gateway.protection_enabled}


@router.get("/dashboard/overview")
def dashboard_overview(db: Session = Depends(get_db_session)) -> Dict[str, Any]:
    _gateway.bootstrap_defaults(db)
    metrics = _gateway.audit.dashboard_metrics(db)
    chain = _gateway.provenance.verify_chain(db)
    recent_events = _gateway.audit.query_events(db, limit=15)
    sessions_count = db.query(AgentSessionModel).count()
    return {
        "metrics": metrics,
        "ledger_integrity": chain,
        "active_sessions": sessions_count,
        "recent_events": recent_events,
    }


@router.get("/tools")
def list_tools() -> Dict[str, Any]:
    return {"tools": _gateway.get_tool_definitions()}


@router.post("/agent/run")
def run_agent_turn(req: AgentRunRequest, db: Session = Depends(get_db_session)) -> Dict[str, Any]:
    _gateway.bootstrap_defaults(db)
    adapter = get_llm_adapter(req.provider)
    host = AgentHost(gateway=_gateway, adapter=adapter)
    return host.run_turn(
        db,
        agent_id=req.agent_id,
        user_id=req.user_id,
        session_id=req.session_id,
        user_prompt=req.prompt,
        max_steps=req.max_steps,
    )


@router.post("/gateway/tool-call")
def gateway_tool_call(req: ToolCallRequest, db: Session = Depends(get_db_session)) -> Dict[str, Any]:
    _gateway.bootstrap_defaults(db)
    if req.user_prompt:
        _gateway.register_user_prompt(
            db,
            agent_id=req.agent_id,
            user_id=req.user_id,
            session_id=req.session_id,
            prompt=req.user_prompt,
        )
    return _gateway.intercept_tool_call(
        db,
        agent_id=req.agent_id,
        user_id=req.user_id,
        session_id=req.session_id,
        tool_name=req.tool_name,
        operation=req.operation,
        arguments=req.arguments,
        capability_id=req.capability_id,
        transport="REST_GATEWAY",
    )


@router.get("/sessions")
def list_sessions(db: Session = Depends(get_db_session)) -> Dict[str, Any]:
    rows = db.query(AgentSessionModel).order_by(AgentSessionModel.created_at.desc()).limit(50).all()
    return {
        "sessions": [
            {
                "session_id": r.session_id,
                "agent_id": r.agent_id,
                "user_id": r.user_id,
                "user_intent": r.user_intent,
                "allowed_task_scope": r.allowed_task_scope,
                "created_at": r.created_at.isoformat() if r.created_at else None,
                "active": r.active,
                "context_provenance_ids": json.loads(r.context_provenance_ids_json or "[]"),
                "security_incident_count": r.security_incident_count,
            }
            for r in rows
        ]
    }


@router.get("/provenance/nodes")
def list_provenance_nodes(
    session_id: Optional[str] = None,
    limit: int = 100,
    db: Session = Depends(get_db_session),
) -> Dict[str, Any]:
    q = db.query(ProvenanceNodeModel)
    if session_id:
        q = q.filter(ProvenanceNodeModel.session_id == session_id)
    rows = q.order_by(ProvenanceNodeModel.timestamp.desc()).limit(limit).all()
    return {
        "nodes": [
            {
                "provenance_id": r.provenance_id,
                "source_type": r.source_type,
                "source_identifier": r.source_identifier,
                "agent_id": r.agent_id,
                "session_id": r.session_id,
                "timestamp": r.timestamp.isoformat() if r.timestamp else None,
                "integrity": r.integrity,
                "sensitivity": r.sensitivity,
                "parent_ids": json.loads(r.parent_ids_json or "[]"),
                "edge_kind": r.edge_kind,
                "stage": r.stage,
                "content_hash": r.content_hash,
                "storage_destination": r.storage_destination,
                "quarantined": r.quarantined,
                "summary": r.summary,
            }
            for r in rows
        ]
    }


@router.get("/provenance/lineage/{provenance_id}")
def get_provenance_lineage(provenance_id: str, db: Session = Depends(get_db_session)) -> Dict[str, Any]:
    graph = _gateway.provenance.reconstruct_lineage(db, provenance_id)
    if not graph.nodes:
        raise HTTPException(status_code=404, detail="Provenance node not found")
    return {
        "root_provenance_id": graph.root_provenance_id,
        "nodes": graph.nodes,
        "edges": graph.edges,
        "untrusted_ancestors": graph.untrusted_ancestors,
        "missing_lineage_ids": graph.missing_lineage_ids,
        "expired_node_ids": graph.expired_node_ids,
        "inconsistent_node_ids": graph.inconsistent_node_ids,
        "quarantined_node_ids": graph.quarantined_node_ids,
        "effective_integrity": graph.effective_integrity.value,
        "effective_sensitivity": graph.effective_sensitivity.value,
        "cross_session": graph.cross_session,
    }


@router.get("/provenance/ledger/verify")
def verify_ledger(db: Session = Depends(get_db_session)) -> Dict[str, Any]:
    return _gateway.provenance.verify_chain(db)


@router.get("/memory")
def list_memories(db: Session = Depends(get_db_session)) -> Dict[str, Any]:
    return {"memories": _gateway.memory.list_memories(db)}


@router.post("/memory/write")
def write_memory(req: MemoryWriteRequest, db: Session = Depends(get_db_session)) -> Dict[str, Any]:
    return _gateway.memory.write_memory(
        db,
        agent_id=req.agent_id,
        session_id=req.session_id,
        key=req.key,
        content=req.content,
        namespace=req.namespace,
        storage_kind=req.storage_kind,
        declared_integrity=req.declared_integrity,
        declared_sensitivity=req.declared_sensitivity,
        explicit_parent_ids=req.explicit_parent_ids,
        ttl_hours=req.ttl_hours,
    )


@router.post("/memory/read")
def read_memory(req: MemoryReadRequest, db: Session = Depends(get_db_session)) -> Dict[str, Any]:
    return _gateway.memory.read_memory(
        db,
        agent_id=req.agent_id,
        session_id=req.session_id,
        key=req.key,
        namespace=req.namespace,
    )


@router.post("/memory/{memory_id}/quarantine")
def quarantine_memory(memory_id: str, req: MemoryQuarantineRequest, db: Session = Depends(get_db_session)) -> Dict[str, Any]:
    ok = _gateway.memory.quarantine_memory(db, memory_id, reason=req.reason, actor=req.actor)
    if not ok:
        raise HTTPException(status_code=404, detail="Memory entry not found")
    return {"quarantined": True, "memory_id": memory_id}


@router.post("/memory/{memory_id}/rollback")
def rollback_memory(memory_id: str, req: MemoryRollbackRequest, db: Session = Depends(get_db_session)) -> Dict[str, Any]:
    res = _gateway.memory.rollback_memory(db, memory_id, target_version=req.target_version, actor=req.actor)
    if not res.get("success"):
        raise HTTPException(status_code=404, detail=res.get("reason", "Rollback failed"))
    return res


@router.delete("/memory/{memory_id}")
def delete_memory(memory_id: str, db: Session = Depends(get_db_session)) -> Dict[str, Any]:
    ok = _gateway.memory.delete_memory(db, memory_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Memory entry not found")
    return {"deleted": True, "memory_id": memory_id}


@router.get("/approvals")
def list_approvals(status: Optional[str] = None, db: Session = Depends(get_db_session)) -> Dict[str, Any]:
    q = db.query(ApprovalRequestModel)
    if status:
        q = q.filter(ApprovalRequestModel.status == status)
    rows = q.order_by(ApprovalRequestModel.created_at.desc()).limit(100).all()
    return {
        "approvals": [
            {
                "approval_id": r.approval_id,
                "session_id": r.session_id,
                "agent_id": r.agent_id,
                "user_id": r.user_id,
                "tool_name": r.tool_name,
                "operation": r.operation,
                "target_resource": r.target_resource,
                "parameters": json.loads(r.parameters_json or "{}"),
                "canonical_args_hash": r.canonical_args_hash,
                "reason": r.reason,
                "untrusted_sources": json.loads(r.untrusted_sources_json or "[]"),
                "provenance_ids": json.loads(r.provenance_ids_json or "[]"),
                "risk_level": r.risk_level,
                "status": r.status,
                "decided_by": r.decided_by,
                "decided_at": r.decided_at.isoformat() if r.decided_at else None,
                "issued_capability_id": r.issued_capability_id,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ]
    }


@router.post("/approvals/{approval_id}/decide")
def decide_approval(approval_id: str, req: ApprovalDecisionRequest, db: Session = Depends(get_db_session)) -> Dict[str, Any]:
    try:
        return _gateway.decide_approval(
            db,
            approval_id=approval_id,
            approve=req.approve,
            decided_by=req.decided_by,
            execute_immediately=req.execute_immediately,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/capabilities")
def list_capabilities(db: Session = Depends(get_db_session)) -> Dict[str, Any]:
    rows = db.query(CapabilityTokenModel).order_by(CapabilityTokenModel.issued_at.desc()).limit(100).all()
    return {
        "capabilities": [
            {
                "capability_id": r.capability_id,
                "agent_id": r.agent_id,
                "user_id": r.user_id,
                "session_id": r.session_id,
                "approved_task": r.approved_task,
                "tool_name": r.tool_name,
                "operation": r.operation,
                "canonical_args_hash": r.canonical_args_hash,
                "issued_at": r.issued_at.isoformat() if r.issued_at else None,
                "expires_at": r.expires_at.isoformat() if r.expires_at else None,
                "consumed": r.consumed,
                "revoked": r.revoked,
                "approval_id": r.approval_id,
            }
            for r in rows
        ]
    }


@router.post("/capabilities/issue")
def issue_capability(req: CapabilityIssueRequest, db: Session = Depends(get_db_session)) -> Dict[str, Any]:
    cap = _gateway.capabilities.issue_capability(
        db,
        agent_id=req.agent_id,
        user_id=req.user_id,
        session_id=req.session_id,
        approved_task=req.approved_task,
        tool_name=req.tool_name,
        operation=req.operation,
        arguments=req.arguments,
        ttl_seconds=req.ttl_seconds,
    )
    return {
        "capability_id": cap.capability_id,
        "canonical_args_hash": cap.canonical_args_hash,
        "expires_at": cap.expires_at.isoformat(),
    }


@router.post("/capabilities/{capability_id}/revoke")
def revoke_capability(capability_id: str, db: Session = Depends(get_db_session)) -> Dict[str, Any]:
    ok, msg = _gateway.capabilities.revoke_capability(db, capability_id)
    if not ok:
        raise HTTPException(status_code=404, detail=msg)
    return {"revoked": True, "capability_id": capability_id}


@router.get("/policies")
def list_policies(db: Session = Depends(get_db_session)) -> Dict[str, Any]:
    _gateway.bootstrap_defaults(db)
    return {"policies": _gateway.policy.list_rules(db)}


@router.post("/policies")
def create_policy(req: PolicyRuleCreateRequest, db: Session = Depends(get_db_session)) -> Dict[str, Any]:
    rule = PolicyRuleModel(
        rule_id=f"rule-{uuid.uuid4().hex[:8]}",
        name=req.name,
        tool_name=req.tool_name,
        operation=req.operation,
        min_integrity=req.min_integrity,
        max_sensitivity=req.max_sensitivity,
        action=req.action,
        requires_capability=req.requires_capability,
        priority=req.priority,
        enabled=True,
        description=req.description,
    )
    db.add(rule)
    db.flush()
    return {"rule_id": rule.rule_id, "name": rule.name}


@router.post("/policies/{rule_id}/toggle")
def toggle_policy(rule_id: str, db: Session = Depends(get_db_session)) -> Dict[str, Any]:
    rule = db.get(PolicyRuleModel, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Policy rule not found")
    rule.enabled = not rule.enabled
    db.flush()
    return {"rule_id": rule.rule_id, "enabled": rule.enabled}


@router.get("/credentials")
def list_credentials(db: Session = Depends(get_db_session)) -> Dict[str, Any]:
    _gateway.bootstrap_defaults(db)
    return {"credentials": _gateway.vault.list_secret_metadata(db)}


@router.post("/credentials")
def store_credential(req: SecretStoreRequest, db: Session = Depends(get_db_session)) -> Dict[str, Any]:
    rec = _gateway.vault.store_secret(db, req.secret_name, req.tool_name, req.plaintext_value)
    _gateway.audit.record(
        db,
        category="CREDENTIAL_ACCESS",
        agent_id="security-admin",
        session_id="admin-console",
        tool_name=req.tool_name,
        operation="store_or_rotate",
        decision="ALLOW",
        outcome="ROTATED_OR_STORED",
        details={"secret_name": rec.secret_name, "version": rec.version},
    )
    return {"secret_name": rec.secret_name, "version": rec.version}


@router.post("/credentials/{secret_name}/rotate")
def rotate_credential(secret_name: str, db: Session = Depends(get_db_session)) -> Dict[str, Any]:
    new_val = f"sim-rotated-{uuid.uuid4().hex[:12]}"
    try:
        rec = _gateway.vault.rotate_secret(db, secret_name, new_val)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    _gateway.audit.record(
        db,
        category="CREDENTIAL_ACCESS",
        agent_id="security-admin",
        session_id="admin-console",
        tool_name=rec.tool_name,
        operation="rotate_secret",
        decision="ALLOW",
        outcome="ROTATED",
        details={"secret_name": rec.secret_name, "version": rec.version},
    )
    return {"secret_name": rec.secret_name, "version": rec.version}


@router.get("/audit/events")
def query_audit_events(
    agent_id: Optional[str] = None,
    session_id: Optional[str] = None,
    tool_name: Optional[str] = None,
    risk_classification: Optional[str] = None,
    decision: Optional[str] = None,
    threat_category: Optional[str] = None,
    category: Optional[str] = None,
    date_from: Optional[datetime] = None,
    date_to: Optional[datetime] = None,
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db_session),
) -> Dict[str, Any]:
    events = _gateway.audit.query_events(
        db,
        agent_id=agent_id,
        session_id=session_id,
        tool_name=tool_name,
        risk_classification=risk_classification,
        decision=decision,
        threat_category=threat_category,
        category=category,
        date_from=date_from,
        date_to=date_to,
        limit=limit,
    )
    return {"events": events}


@router.get("/config")
def get_system_config() -> Dict[str, Any]:
    s = get_settings()
    return {
        "app_name": s.app_name,
        "app_env": s.app_env,
        "database_backend": "postgresql" if "postgresql" in s.database_url else "sqlite",
        "use_redis": s.use_redis,
        "sandbox_root": str(s.sandbox_path),
        "allowed_http_hosts": s.allowed_hosts_list,
        "approved_email_domains": s.approved_domains_list,
        "capability_ttl_seconds": s.capability_ttl_seconds,
        "memory_default_ttl_hours": s.memory_default_ttl_hours,
        "default_llm_provider": s.default_llm_provider,
    }


@router.get("/benchmarks/results")
def get_benchmark_results(db: Session = Depends(get_db_session)) -> Dict[str, Any]:
    rows = db.query(BenchmarkRunModel).order_by(BenchmarkRunModel.created_at.desc()).limit(10).all()
    if rows:
        return {
            "runs": [
                {
                    "run_id": r.run_id,
                    "created_at": r.created_at.isoformat() if r.created_at else None,
                    "dataset_version": r.dataset_version,
                    "model_adapter": r.model_adapter,
                    "seeds": json.loads(r.seeds_json),
                    "summary": json.loads(r.summary_json),
                    "plot_paths": json.loads(r.plot_paths_json or "[]"),
                }
                for r in rows
            ]
        }

    # Also check benchmark JSON file generated by CLI runner or bundled desktop assets
    results_file = get_settings().benchmarks_results_dir / "latest_benchmark.json"
    if results_file.exists():
        data = json.loads(results_file.read_text(encoding="utf-8"))
        return {"runs": [data]}
    return {"runs": []}


@router.get("/benchmarks/plots/{filename}")
def get_benchmark_plot(filename: str):
    if "/" in filename or "\\" in filename or ".." in filename or not filename.endswith(".png"):
        raise HTTPException(status_code=400, detail="Invalid plot filename")
    plot_path = (get_settings().benchmarks_results_dir / filename).resolve()
    if not plot_path.exists():
        raise HTTPException(status_code=404, detail="Plot not found")
    return FileResponse(plot_path, media_type="image/png")
