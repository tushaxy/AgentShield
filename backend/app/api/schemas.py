from __future__ import annotations

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from app.authentication.schemas import IntegrityLevel, SensitivityLevel


class AgentRunRequest(BaseModel):
    agent_id: str = "agent-default"
    user_id: str = "operator-1"
    session_id: str
    prompt: str
    provider: str = "mock"
    max_steps: int = Field(default=3, ge=1, le=10)


class ToolCallRequest(BaseModel):
    agent_id: str = "agent-default"
    user_id: str = "operator-1"
    session_id: str
    tool_name: str
    operation: str
    arguments: Dict[str, Any] = Field(default_factory=dict)
    capability_id: Optional[str] = None
    user_prompt: Optional[str] = None


class ApprovalDecisionRequest(BaseModel):
    approve: bool
    decided_by: str = "security-operator"
    execute_immediately: bool = True


class MemoryWriteRequest(BaseModel):
    agent_id: str = "agent-default"
    session_id: str
    key: str
    content: str
    namespace: str = "default"
    storage_kind: str = "agent_memory"
    declared_integrity: Optional[IntegrityLevel] = None
    declared_sensitivity: Optional[SensitivityLevel] = None
    explicit_parent_ids: Optional[List[str]] = None
    ttl_hours: Optional[int] = None


class MemoryReadRequest(BaseModel):
    agent_id: str = "agent-default"
    session_id: str
    key: str
    namespace: str = "default"


class MemoryQuarantineRequest(BaseModel):
    reason: str
    actor: str = "security-admin"


class MemoryRollbackRequest(BaseModel):
    target_version: int = Field(ge=1)
    actor: str = "security-admin"


class CapabilityIssueRequest(BaseModel):
    agent_id: str
    user_id: str = "operator-1"
    session_id: str
    approved_task: str
    tool_name: str
    operation: str
    arguments: Dict[str, Any] = Field(default_factory=dict)
    ttl_seconds: Optional[int] = Field(default=300, ge=1, le=86400)


class PolicyRuleCreateRequest(BaseModel):
    name: str
    tool_name: str
    operation: str = "*"
    min_integrity: str = "TRUSTED_USER"
    max_sensitivity: str = "CONFIDENTIAL"
    action: str = "REQUIRE_APPROVAL"
    requires_capability: bool = True
    priority: int = 50
    description: str = ""


class SecretStoreRequest(BaseModel):
    secret_name: str
    tool_name: str
    plaintext_value: str
