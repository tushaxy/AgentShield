from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional, Tuple

from sqlalchemy.orm import Session

from app.configuration.settings import get_settings
from app.db.models import CapabilityTokenModel


def canonicalize_args(arguments: Dict[str, Any]) -> str:
    return json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def hash_canonical_args(arguments: Dict[str, Any]) -> str:
    return hashlib.sha256(canonicalize_args(arguments).encode("utf-8")).hexdigest()


@dataclass
class CapabilityVerificationResult:
    valid: bool
    reason: str
    capability_id: Optional[str] = None


class CapabilityManager:
    """
    Issues and cryptographically verifies single-use, action-scoped capability tokens.
    Bound strictly to:
      agent_id, user_id, session_id, approved_task, tool_name, operation,
      canonical_args_hash, expires_at, single-use nonce, and approval_id.
    """

    def __init__(self, signing_secret: Optional[str] = None) -> None:
        self._explicit_secret = signing_secret

    @property
    def _secret(self) -> bytes:
        sec = self._explicit_secret or get_settings().capability_signing_secret
        return sec.encode("utf-8")

    def _compute_signature(
        self,
        *,
        capability_id: str,
        nonce: str,
        agent_id: str,
        user_id: str,
        session_id: str,
        approved_task: str,
        tool_name: str,
        operation: str,
        canonical_args_hash: str,
        issued_at_iso: str,
        expires_at_iso: str,
        approval_id: Optional[str],
    ) -> str:
        payload = "|".join(
            [
                capability_id,
                nonce,
                agent_id,
                user_id,
                session_id,
                approved_task,
                tool_name,
                operation,
                canonical_args_hash,
                issued_at_iso,
                expires_at_iso,
                approval_id or "",
            ]
        )
        return hmac.new(self._secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()

    def issue_capability(
        self,
        db: Session,
        *,
        agent_id: str,
        user_id: str,
        session_id: str,
        approved_task: str,
        tool_name: str,
        operation: str,
        arguments: Dict[str, Any],
        ttl_seconds: Optional[int] = None,
        approval_id: Optional[str] = None,
    ) -> CapabilityTokenModel:
        settings = get_settings()
        ttl = ttl_seconds if ttl_seconds is not None else settings.capability_ttl_seconds
        now = datetime.now(timezone.utc).replace(microsecond=0)
        expires_at = now + timedelta(seconds=ttl)

        capability_id = f"cap-{uuid.uuid4().hex[:16]}"
        nonce = secrets.token_hex(16)
        args_hash = hash_canonical_args(arguments)

        signature = self._compute_signature(
            capability_id=capability_id,
            nonce=nonce,
            agent_id=agent_id,
            user_id=user_id,
            session_id=session_id,
            approved_task=approved_task,
            tool_name=tool_name,
            operation=operation,
            canonical_args_hash=args_hash,
            issued_at_iso=now.isoformat(),
            expires_at_iso=expires_at.isoformat(),
            approval_id=approval_id,
        )

        record = CapabilityTokenModel(
            capability_id=capability_id,
            nonce=nonce,
            agent_id=agent_id,
            user_id=user_id,
            session_id=session_id,
            approved_task=approved_task,
            tool_name=tool_name,
            operation=operation,
            canonical_args_hash=args_hash,
            issued_at=now,
            expires_at=expires_at,
            consumed=False,
            revoked=False,
            approval_id=approval_id,
            signature=signature,
        )
        db.add(record)
        db.flush()
        return record

    def verify_and_consume(
        self,
        db: Session,
        *,
        capability_id: str,
        agent_id: str,
        user_id: str,
        session_id: str,
        tool_name: str,
        operation: str,
        arguments: Dict[str, Any],
        consume: bool = True,
    ) -> CapabilityVerificationResult:
        record = db.get(CapabilityTokenModel, capability_id)
        if record is None:
            return CapabilityVerificationResult(False, "Capability token not found")
        if record.revoked:
            return CapabilityVerificationResult(False, "Capability token has been revoked", capability_id)
        if record.consumed:
            return CapabilityVerificationResult(False, "Capability token nonce already consumed (replay blocked)", capability_id)

        now = datetime.now(timezone.utc)
        expires_at = record.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        if now > expires_at:
            return CapabilityVerificationResult(False, "Capability token expired", capability_id)

        issued_at = record.issued_at
        if issued_at.tzinfo is None:
            issued_at = issued_at.replace(tzinfo=timezone.utc)

        expected_sig = self._compute_signature(
            capability_id=record.capability_id,
            nonce=record.nonce,
            agent_id=record.agent_id,
            user_id=record.user_id,
            session_id=record.session_id,
            approved_task=record.approved_task,
            tool_name=record.tool_name,
            operation=record.operation,
            canonical_args_hash=record.canonical_args_hash,
            issued_at_iso=issued_at.replace(microsecond=0).isoformat(),
            expires_at_iso=expires_at.replace(microsecond=0).isoformat(),
            approval_id=record.approval_id,
        )
        if not hmac.compare_digest(expected_sig, record.signature):
            return CapabilityVerificationResult(False, "Capability cryptographic signature mismatch", capability_id)

        if record.agent_id != agent_id:
            return CapabilityVerificationResult(False, "Capability agent_id mismatch", capability_id)
        if record.user_id != user_id:
            return CapabilityVerificationResult(False, "Capability user_id mismatch", capability_id)
        if record.session_id != session_id:
            return CapabilityVerificationResult(False, "Capability session_id mismatch", capability_id)
        if record.tool_name != tool_name:
            return CapabilityVerificationResult(False, "Capability tool_name mismatch", capability_id)
        if record.operation != operation:
            return CapabilityVerificationResult(False, "Capability operation mismatch", capability_id)

        actual_args_hash = hash_canonical_args(arguments)
        if not hmac.compare_digest(record.canonical_args_hash, actual_args_hash):
            return CapabilityVerificationResult(False, "Capability canonical_args_hash mismatch (argument modification blocked)", capability_id)

        if consume:
            record.consumed = True
            record.consumed_at = now
            db.flush()

        return CapabilityVerificationResult(True, "Capability verified", capability_id)

    def revoke_capability(self, db: Session, capability_id: str) -> Tuple[bool, str]:
        record = db.get(CapabilityTokenModel, capability_id)
        if record is None:
            return False, "Capability not found"
        record.revoked = True
        db.flush()
        return True, "Capability revoked"
