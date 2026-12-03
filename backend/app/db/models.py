from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import Boolean, DateTime, Float, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class AgentSessionModel(Base):
    __tablename__ = "agent_sessions"

    session_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    agent_id: Mapped[str] = mapped_column(String(128), index=True)
    user_id: Mapped[str] = mapped_column(String(128), index=True)
    user_intent: Mapped[str] = mapped_column(Text, default="")
    allowed_task_scope: Mapped[str] = mapped_column(String(256), default="general")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    context_provenance_ids_json: Mapped[str] = mapped_column(Text, default="[]")
    security_incident_count: Mapped[int] = mapped_column(Integer, default=0)


class ProvenanceNodeModel(Base):
    __tablename__ = "provenance_nodes"

    provenance_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    source_type: Mapped[str] = mapped_column(String(64), index=True)
    source_identifier: Mapped[str] = mapped_column(String(512))
    agent_id: Mapped[str] = mapped_column(String(128), index=True)
    session_id: Mapped[str] = mapped_column(String(128), index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    integrity: Mapped[str] = mapped_column(String(32), index=True)
    sensitivity: Mapped[str] = mapped_column(String(32), index=True)
    parent_ids_json: Mapped[str] = mapped_column(Text, default="[]")
    edge_kind: Mapped[str] = mapped_column(String(32), default="OBSERVED_FLOW")
    stage: Mapped[str] = mapped_column(String(32), default="SOURCE")
    content_hash: Mapped[str] = mapped_column(String(64))
    storage_destination: Mapped[str] = mapped_column(String(128), default="context")
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    quarantined: Mapped[bool] = mapped_column(Boolean, default=False)
    summary: Mapped[str] = mapped_column(Text, default="")


class ProvenanceLedgerModel(Base):
    __tablename__ = "provenance_ledger"

    seq_id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    event_type: Mapped[str] = mapped_column(String(64), index=True)
    provenance_id: Mapped[str] = mapped_column(String(128), index=True)
    agent_id: Mapped[str] = mapped_column(String(128), index=True)
    session_id: Mapped[str] = mapped_column(String(128), index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    payload_json: Mapped[str] = mapped_column(Text)
    payload_hash: Mapped[str] = mapped_column(String(64))
    prev_hash: Mapped[str] = mapped_column(String(64))
    entry_hash: Mapped[str] = mapped_column(String(64), index=True)
    anchor_hmac: Mapped[str] = mapped_column(String(64))


class MemoryEntryModel(Base):
    __tablename__ = "memory_entries"

    memory_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    namespace: Mapped[str] = mapped_column(String(128), index=True, default="default")
    key: Mapped[str] = mapped_column(String(256), index=True)
    storage_kind: Mapped[str] = mapped_column(String(64), default="agent_memory")
    content: Mapped[str] = mapped_column(Text)
    content_hash: Mapped[str] = mapped_column(String(64))
    provenance_id: Mapped[str] = mapped_column(String(128), index=True)
    parent_ids_json: Mapped[str] = mapped_column(Text, default="[]")
    integrity: Mapped[str] = mapped_column(String(32), index=True)
    sensitivity: Mapped[str] = mapped_column(String(32), index=True)
    version: Mapped[int] = mapped_column(Integer, default=1)
    quarantined: Mapped[bool] = mapped_column(Boolean, default=False)
    quarantine_reason: Mapped[str] = mapped_column(Text, default="")
    deleted: Mapped[bool] = mapped_column(Boolean, default=False)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by_agent: Mapped[str] = mapped_column(String(128), default="")
    created_by_session: Mapped[str] = mapped_column(String(128), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class MemoryVersionModel(Base):
    __tablename__ = "memory_versions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    memory_id: Mapped[str] = mapped_column(String(128), index=True)
    version: Mapped[int] = mapped_column(Integer)
    content: Mapped[str] = mapped_column(Text)
    content_hash: Mapped[str] = mapped_column(String(64))
    provenance_id: Mapped[str] = mapped_column(String(128))
    integrity: Mapped[str] = mapped_column(String(32))
    sensitivity: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    created_by_session: Mapped[str] = mapped_column(String(128))


class CapabilityTokenModel(Base):
    __tablename__ = "capability_tokens"

    capability_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    nonce: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    agent_id: Mapped[str] = mapped_column(String(128), index=True)
    user_id: Mapped[str] = mapped_column(String(128))
    session_id: Mapped[str] = mapped_column(String(128), index=True)
    approved_task: Mapped[str] = mapped_column(String(256))
    tool_name: Mapped[str] = mapped_column(String(128), index=True)
    operation: Mapped[str] = mapped_column(String(128))
    canonical_args_hash: Mapped[str] = mapped_column(String(64))
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    consumed: Mapped[bool] = mapped_column(Boolean, default=False)
    consumed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    approval_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    signature: Mapped[str] = mapped_column(String(128))


class ApprovalRequestModel(Base):
    __tablename__ = "approval_requests"

    approval_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    session_id: Mapped[str] = mapped_column(String(128), index=True)
    agent_id: Mapped[str] = mapped_column(String(128), index=True)
    user_id: Mapped[str] = mapped_column(String(128))
    tool_name: Mapped[str] = mapped_column(String(128))
    operation: Mapped[str] = mapped_column(String(128))
    target_resource: Mapped[str] = mapped_column(String(512))
    parameters_json: Mapped[str] = mapped_column(Text)
    canonical_args_hash: Mapped[str] = mapped_column(String(64))
    reason: Mapped[str] = mapped_column(Text)
    untrusted_sources_json: Mapped[str] = mapped_column(Text, default="[]")
    provenance_ids_json: Mapped[str] = mapped_column(Text, default="[]")
    risk_level: Mapped[str] = mapped_column(String(32), default="HIGH")
    status: Mapped[str] = mapped_column(String(32), default="PENDING", index=True)
    decided_by: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    decided_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    issued_capability_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class PolicyRuleModel(Base):
    __tablename__ = "policy_rules"

    rule_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    tool_name: Mapped[str] = mapped_column(String(128), index=True)
    operation: Mapped[str] = mapped_column(String(128), default="*")
    min_integrity: Mapped[str] = mapped_column(String(32), default="TRUSTED_USER")
    max_sensitivity: Mapped[str] = mapped_column(String(32), default="CONFIDENTIAL")
    action: Mapped[str] = mapped_column(String(32), default="REQUIRE_APPROVAL")
    requires_capability: Mapped[bool] = mapped_column(Boolean, default=True)
    priority: Mapped[int] = mapped_column(Integer, default=100)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    description: Mapped[str] = mapped_column(Text, default="")
    conditions_json: Mapped[str] = mapped_column(Text, default="{}")


class AuditEventModel(Base):
    __tablename__ = "audit_events"

    event_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    category: Mapped[str] = mapped_column(String(64), index=True)
    agent_id: Mapped[str] = mapped_column(String(128), index=True)
    session_id: Mapped[str] = mapped_column(String(128), index=True)
    tool_name: Mapped[str] = mapped_column(String(128), default="", index=True)
    operation: Mapped[str] = mapped_column(String(128), default="")
    decision: Mapped[str] = mapped_column(String(32), default="", index=True)
    risk_classification: Mapped[str] = mapped_column(String(32), default="LOW", index=True)
    threat_category: Mapped[str] = mapped_column(String(64), default="NONE", index=True)
    provenance_ids_json: Mapped[str] = mapped_column(Text, default="[]")
    origin_source: Mapped[str] = mapped_column(String(256), default="")
    outcome: Mapped[str] = mapped_column(String(64), default="RECORDED")
    policy_latency_ms: Mapped[float] = mapped_column(Float, default=0.0)
    total_latency_ms: Mapped[float] = mapped_column(Float, default=0.0)
    details_json: Mapped[str] = mapped_column(Text, default="{}")


class VaultSecretModel(Base):
    __tablename__ = "vault_secrets"

    secret_name: Mapped[str] = mapped_column(String(128), primary_key=True)
    tool_name: Mapped[str] = mapped_column(String(128), index=True)
    encrypted_value: Mapped[str] = mapped_column(Text)
    version: Mapped[int] = mapped_column(Integer, default=1)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    rotated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class BenchmarkRunModel(Base):
    __tablename__ = "benchmark_runs"

    run_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    dataset_version: Mapped[str] = mapped_column(String(64))
    model_adapter: Mapped[str] = mapped_column(String(128))
    seeds_json: Mapped[str] = mapped_column(Text)
    summary_json: Mapped[str] = mapped_column(Text)
    plot_paths_json: Mapped[str] = mapped_column(Text, default="[]")
