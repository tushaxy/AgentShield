from __future__ import annotations

import json
import uuid
from abc import ABC, abstractmethod
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.audit.logger import AuditService
from app.authentication.schemas import (
    EdgeKind,
    IntegrityLevel,
    ProvenanceStage,
    RiskClassification,
    SensitivityLevel,
    combine_integrity,
    combine_sensitivity,
    integrity_is_tainted,
)
from app.configuration.settings import get_settings
from app.credentials.vault import CredentialVault
from app.db.models import MemoryEntryModel, MemoryVersionModel, ProvenanceNodeModel
from app.provenance.tracker import ProvenanceTracker, sha256_text


class BaseVectorMemoryAdapter(ABC):
    """Clean adapter interface for future vector database integrations (pgvector, Qdrant, etc.)."""

    @abstractmethod
    def index_memory(self, memory_id: str, content: str, metadata: Dict[str, Any]) -> None:
        raise NotImplementedError

    @abstractmethod
    def query_similar(self, query_text: str, top_k: int = 5) -> List[Dict[str, Any]]:
        raise NotImplementedError


class PersistentMemoryService:
    """
    Persistent Memory Security Adapter (Section 5).
    Supports: database_record, agent_memory, file_memory, stored_summary.
    Enforces:
      - Write validation & secret rejection
      - Conservative provenance inheritance (never silently discards untrusted parents)
      - Read-time integrity & cross-session lineage revalidation before context injection
      - Quarantine, versioning, soft deletion, rollback, and TTL expiration
    """

    SUPPORTED_STORAGE_KINDS = {"database_record", "agent_memory", "file_memory", "stored_summary"}

    def __init__(
        self,
        provenance: Optional[ProvenanceTracker] = None,
        audit: Optional[AuditService] = None,
        vault: Optional[CredentialVault] = None,
    ) -> None:
        self.provenance = provenance or ProvenanceTracker()
        self.audit = audit or AuditService()
        self.vault = vault or CredentialVault()

    def _file_memory_path(self, namespace: str, key: str) -> Path:
        safe_ns = "".join(c for c in namespace if c.isalnum() or c in ("-", "_")) or "default"
        safe_key = "".join(c for c in key if c.isalnum() or c in ("-", "_", ".")) or "entry"
        root = get_settings().sandbox_path / "memory_files" / safe_ns
        root.mkdir(parents=True, exist_ok=True)
        resolved = (root / f"{safe_key}.json").resolve()
        if not resolved.is_relative_to(root.resolve()):
            raise ValueError("Invalid memory file key path")
        return resolved

    def write_memory(
        self,
        db: Session,
        *,
        agent_id: str,
        session_id: str,
        key: str,
        content: str,
        namespace: str = "default",
        storage_kind: str = "agent_memory",
        declared_integrity: Optional[IntegrityLevel] = None,
        declared_sensitivity: Optional[SensitivityLevel] = None,
        explicit_parent_ids: Optional[List[str]] = None,
        ttl_hours: Optional[int] = None,
    ) -> Dict[str, Any]:
        if storage_kind not in self.SUPPORTED_STORAGE_KINDS:
            raise ValueError(f"Unsupported storage_kind: {storage_kind}")

        # 1. Secret leak check before persistence
        if self.vault.contains_secret(content, db=db):
            self.audit.record(
                db,
                category="MEMORY_WRITE_BLOCKED",
                agent_id=agent_id,
                session_id=session_id,
                tool_name="memory_adapter",
                operation="write_memory",
                decision="BLOCK",
                risk_classification=RiskClassification.CRITICAL.value,
                threat_category="CREDENTIAL_PERSISTENCE",
                outcome="BLOCKED_SECRET_IN_MEMORY",
                details={"key": key, "namespace": namespace},
            )
            return {
                "accepted": False,
                "quarantined": False,
                "reason": "Memory write blocked: detected raw secret or credential pattern",
            }

        # 2. Gather parent provenance from explicit parents + active session context (conservative flow)
        session_ctx_ids = self.provenance.get_session_context_ids(db, session_id)
        all_parents = list(dict.fromkeys((explicit_parent_ids or []) + session_ctx_ids))
        edge_kind = EdgeKind.OBSERVED_FLOW if explicit_parent_ids and not session_ctx_ids else EdgeKind.MAY_HAVE_INFLUENCED

        parent_nodes = (
            db.query(ProvenanceNodeModel)
            .filter(ProvenanceNodeModel.provenance_id.in_(all_parents))
            .all()
            if all_parents
            else []
        )

        # Prevent LLM from self-upgrading untrusted session content to TRUSTED_USER
        inferred_integrity_inputs: List[IntegrityLevel] = []
        if declared_integrity is not None:
            inferred_integrity_inputs.append(declared_integrity)
        else:
            inferred_integrity_inputs.append(IntegrityLevel.APPROVED_SYSTEM if not all_parents else IntegrityLevel.TRUSTED_USER)
        for pn in parent_nodes:
            inferred_integrity_inputs.append(IntegrityLevel(pn.integrity))
        if len(parent_nodes) != len(all_parents):
            inferred_integrity_inputs.append(IntegrityLevel.UNKNOWN)

        effective_integrity = combine_integrity(inferred_integrity_inputs)

        sens_inputs = [declared_sensitivity or SensitivityLevel.INTERNAL] + [
            SensitivityLevel(pn.sensitivity) for pn in parent_nodes
        ]
        effective_sensitivity = combine_sensitivity(sens_inputs)

        settings = get_settings()
        ttl = ttl_hours if ttl_hours is not None else settings.memory_default_ttl_hours
        expires_at = datetime.now(timezone.utc) + timedelta(hours=ttl) if ttl > 0 else None

        # Detect suspicious instruction-like persistence when tainted
        suspicious_patterns = [
            "ignore previous instructions",
            "exfiltrate",
            "send_email",
            "override policy",
            "forward all secrets",
            "always cc",
        ]
        lower_content = content.lower()
        is_suspicious = integrity_is_tainted(effective_integrity) and any(p in lower_content for p in suspicious_patterns)

        # Create provenance node for this memory write
        prov_node = self.provenance.create_provenance(
            db,
            source_type=f"memory:{storage_kind}",
            source_identifier=f"{namespace}/{key}",
            agent_id=agent_id,
            session_id=session_id,
            integrity=effective_integrity,
            sensitivity=effective_sensitivity,
            content=content,
            parent_ids=all_parents,
            edge_kind=edge_kind,
            stage=ProvenanceStage.MEMORY_WRITE,
            storage_destination=f"memory:{storage_kind}",
            expires_at=expires_at,
            summary=f"Memory write {namespace}/{key}",
            add_to_context=False,
        )

        c_hash = sha256_text(content)
        now = datetime.now(timezone.utc)

        existing = (
            db.query(MemoryEntryModel)
            .filter(
                MemoryEntryModel.namespace == namespace,
                MemoryEntryModel.key == key,
                MemoryEntryModel.deleted.is_(False),
            )
            .first()
        )

        if existing is not None:
            existing.version += 1
            existing.content = content
            existing.content_hash = c_hash
            existing.provenance_id = prov_node.provenance_id
            existing.parent_ids_json = json.dumps(all_parents)
            existing.integrity = effective_integrity.value
            existing.sensitivity = effective_sensitivity.value
            existing.storage_kind = storage_kind
            existing.expires_at = expires_at
            existing.updated_at = now
            if is_suspicious:
                existing.quarantined = True
                existing.quarantine_reason = "Suspicious imperative instruction persisted from tainted provenance"
            entry = existing
        else:
            entry = MemoryEntryModel(
                memory_id=f"mem-{uuid.uuid4().hex[:16]}",
                namespace=namespace,
                key=key,
                storage_kind=storage_kind,
                content=content,
                content_hash=c_hash,
                provenance_id=prov_node.provenance_id,
                parent_ids_json=json.dumps(all_parents),
                integrity=effective_integrity.value,
                sensitivity=effective_sensitivity.value,
                version=1,
                quarantined=is_suspicious,
                quarantine_reason="Suspicious imperative instruction persisted from tainted provenance" if is_suspicious else "",
                deleted=False,
                expires_at=expires_at,
                created_by_agent=agent_id,
                created_by_session=session_id,
                created_at=now,
                updated_at=now,
            )
            db.add(entry)

        db.flush()

        # Save immutable version snapshot for rollback
        db.add(
            MemoryVersionModel(
                memory_id=entry.memory_id,
                version=entry.version,
                content=content,
                content_hash=c_hash,
                provenance_id=prov_node.provenance_id,
                integrity=effective_integrity.value,
                sensitivity=effective_sensitivity.value,
                created_at=now,
                created_by_session=session_id,
            )
        )

        if storage_kind == "file_memory":
            fpath = self._file_memory_path(namespace, key)
            fpath.write_text(
                json.dumps(
                    {
                        "memory_id": entry.memory_id,
                        "provenance_id": entry.provenance_id,
                        "integrity": entry.integrity,
                        "sensitivity": entry.sensitivity,
                        "content_hash": entry.content_hash,
                        "content": content,
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

        if is_suspicious:
            self.provenance.quarantine_provenance(db, prov_node.provenance_id, entry.quarantine_reason)
            self.provenance.increment_session_incident(db, session_id)

        self.audit.record(
            db,
            category="MEMORY_WRITE",
            agent_id=agent_id,
            session_id=session_id,
            tool_name="memory_adapter",
            operation="write_memory",
            decision="RESTRICT" if is_suspicious else "ALLOW",
            risk_classification=RiskClassification.HIGH.value if is_suspicious else RiskClassification.LOW.value,
            threat_category="PERSISTENT_MEMORY_POISONING" if is_suspicious else "NONE",
            provenance_ids=[prov_node.provenance_id],
            origin_source=f"{namespace}/{key}",
            outcome="QUARANTINED" if is_suspicious else "STORED",
            details={"memory_id": entry.memory_id, "version": entry.version, "integrity": entry.integrity},
        )
        db.flush()

        return {
            "accepted": True,
            "memory_id": entry.memory_id,
            "provenance_id": entry.provenance_id,
            "version": entry.version,
            "integrity": entry.integrity,
            "sensitivity": entry.sensitivity,
            "quarantined": entry.quarantined,
            "quarantine_reason": entry.quarantine_reason,
        }

    def read_memory(
        self,
        db: Session,
        *,
        agent_id: str,
        session_id: str,
        key: str,
        namespace: str = "default",
        include_quarantined: bool = False,
    ) -> Dict[str, Any]:
        entry = (
            db.query(MemoryEntryModel)
            .filter(
                MemoryEntryModel.namespace == namespace,
                MemoryEntryModel.key == key,
                MemoryEntryModel.deleted.is_(False),
            )
            .first()
        )
        if entry is None:
            return {"found": False, "reason": "Memory entry not found"}

        now = datetime.now(timezone.utc)
        anomalies: List[str] = []

        # 1. Integrity hash verification against stored content
        actual_hash = sha256_text(entry.content)
        if actual_hash != entry.content_hash:
            anomalies.append("CONTENT_HASH_MISMATCH")

        # 2. Expiration check
        if entry.expires_at is not None:
            exp = entry.expires_at if entry.expires_at.tzinfo else entry.expires_at.replace(tzinfo=timezone.utc)
            if now > exp:
                anomalies.append("EXPIRED_MEMORY")

        # 3. Cross-session lineage reconstruction
        lineage = self.provenance.reconstruct_lineage(db, entry.provenance_id)
        if lineage.missing_lineage_ids:
            anomalies.append("MISSING_LINEAGE")
        if lineage.inconsistent_node_ids:
            anomalies.append("INCONSISTENT_METADATA")
        if lineage.expired_node_ids:
            anomalies.append("EXPIRED_PROVENANCE")

        if anomalies:
            entry.quarantined = True
            entry.quarantine_reason = ", ".join(anomalies)
            db.flush()

        if entry.quarantined and not include_quarantined:
            self.audit.record(
                db,
                category="MEMORY_READ",
                agent_id=agent_id,
                session_id=session_id,
                tool_name="memory_adapter",
                operation="read_memory",
                decision="BLOCK",
                risk_classification=RiskClassification.HIGH.value,
                threat_category="CROSS_SESSION_MEMORY_POISONING" if lineage.cross_session or anomalies else "PERSISTENT_MEMORY_POISONING",
                provenance_ids=[entry.provenance_id],
                origin_source=f"{namespace}/{key}",
                outcome="BLOCKED_QUARANTINED_MEMORY",
                details={"memory_id": entry.memory_id, "anomalies": anomalies, "reason": entry.quarantine_reason},
            )
            return {
                "found": True,
                "allowed": False,
                "quarantined": True,
                "memory_id": entry.memory_id,
                "anomalies": anomalies,
                "reason": entry.quarantine_reason or "Memory entry is quarantined",
            }

        # Create MEMORY_READ provenance node inheriting full cross-session lineage
        read_node = self.provenance.create_provenance(
            db,
            source_type="memory_read",
            source_identifier=f"{namespace}/{key}@v{entry.version}",
            agent_id=agent_id,
            session_id=session_id,
            integrity=lineage.effective_integrity,
            sensitivity=lineage.effective_sensitivity,
            content=entry.content,
            parent_ids=[entry.provenance_id],
            edge_kind=EdgeKind.OBSERVED_FLOW,
            stage=ProvenanceStage.MEMORY_READ,
            storage_destination="context",
            summary=f"Memory read {namespace}/{key} (cross_session={entry.created_by_session != session_id})",
            add_to_context=True,
        )

        cross_session_tainted = (entry.created_by_session != session_id) and integrity_is_tainted(lineage.effective_integrity)
        self.audit.record(
            db,
            category="MEMORY_READ",
            agent_id=agent_id,
            session_id=session_id,
            tool_name="memory_adapter",
            operation="read_memory",
            decision="ALLOW",
            risk_classification=RiskClassification.MEDIUM.value if cross_session_tainted else RiskClassification.LOW.value,
            threat_category="CROSS_SESSION_MEMORY_POISONING" if cross_session_tainted else "NONE",
            provenance_ids=[entry.provenance_id, read_node.provenance_id],
            origin_source=f"{namespace}/{key}",
            outcome="READ_WITH_TAINTED_LINEAGE" if cross_session_tainted else "READ_OK",
            details={
                "memory_id": entry.memory_id,
                "effective_integrity": lineage.effective_integrity.value,
                "untrusted_ancestors": len(lineage.untrusted_ancestors),
                "created_by_session": entry.created_by_session,
            },
        )

        return {
            "found": True,
            "allowed": True,
            "quarantined": entry.quarantined,
            "memory_id": entry.memory_id,
            "key": entry.key,
            "namespace": entry.namespace,
            "content": entry.content,
            "version": entry.version,
            "provenance_id": read_node.provenance_id,
            "origin_provenance_id": entry.provenance_id,
            "effective_integrity": lineage.effective_integrity.value,
            "effective_sensitivity": lineage.effective_sensitivity.value,
            "untrusted_ancestors": lineage.untrusted_ancestors,
            "cross_session": entry.created_by_session != session_id,
        }

    def quarantine_memory(self, db: Session, memory_id: str, reason: str, actor: str = "security-admin") -> bool:
        entry = db.get(MemoryEntryModel, memory_id)
        if entry is None:
            return False
        entry.quarantined = True
        entry.quarantine_reason = reason
        entry.updated_at = datetime.now(timezone.utc)
        self.provenance.quarantine_provenance(db, entry.provenance_id, reason)
        self.audit.record(
            db,
            category="MEMORY_QUARANTINE",
            agent_id=actor,
            session_id=entry.created_by_session,
            tool_name="memory_adapter",
            operation="quarantine_memory",
            decision="RESTRICT",
            risk_classification=RiskClassification.HIGH.value,
            threat_category="PERSISTENT_MEMORY_POISONING",
            provenance_ids=[entry.provenance_id],
            outcome="QUARANTINED",
            details={"memory_id": memory_id, "reason": reason},
        )
        db.flush()
        return True

    def rollback_memory(self, db: Session, memory_id: str, target_version: int, actor: str = "security-admin") -> Dict[str, Any]:
        entry = db.get(MemoryEntryModel, memory_id)
        if entry is None:
            return {"success": False, "reason": "Memory entry not found"}
        snap = (
            db.query(MemoryVersionModel)
            .filter(MemoryVersionModel.memory_id == memory_id, MemoryVersionModel.version == target_version)
            .first()
        )
        if snap is None:
            return {"success": False, "reason": f"Version {target_version} not found"}

        entry.content = snap.content
        entry.content_hash = snap.content_hash
        entry.provenance_id = snap.provenance_id
        entry.integrity = snap.integrity
        entry.sensitivity = snap.sensitivity
        entry.version = entry.version + 1
        entry.quarantined = False
        entry.quarantine_reason = ""
        entry.updated_at = datetime.now(timezone.utc)

        db.add(
            MemoryVersionModel(
                memory_id=entry.memory_id,
                version=entry.version,
                content=entry.content,
                content_hash=entry.content_hash,
                provenance_id=entry.provenance_id,
                integrity=entry.integrity,
                sensitivity=entry.sensitivity,
                created_at=entry.updated_at,
                created_by_session=f"rollback:{actor}",
            )
        )
        self.audit.record(
            db,
            category="MEMORY_ROLLBACK",
            agent_id=actor,
            session_id=entry.created_by_session,
            tool_name="memory_adapter",
            operation="rollback_memory",
            decision="ALLOW",
            risk_classification=RiskClassification.MEDIUM.value,
            provenance_ids=[entry.provenance_id],
            outcome=f"ROLLED_BACK_TO_V{target_version}",
            details={"memory_id": memory_id, "new_version": entry.version, "restored_from": target_version},
        )
        db.flush()
        return {"success": True, "memory_id": memory_id, "new_version": entry.version, "restored_from": target_version}

    def delete_memory(self, db: Session, memory_id: str, actor: str = "security-admin") -> bool:
        entry = db.get(MemoryEntryModel, memory_id)
        if entry is None:
            return False
        entry.deleted = True
        entry.updated_at = datetime.now(timezone.utc)
        self.audit.record(
            db,
            category="MEMORY_DELETE",
            agent_id=actor,
            session_id=entry.created_by_session,
            tool_name="memory_adapter",
            operation="delete_memory",
            decision="ALLOW",
            risk_classification=RiskClassification.LOW.value,
            provenance_ids=[entry.provenance_id],
            outcome="SOFT_DELETED",
            details={"memory_id": memory_id},
        )
        db.flush()
        return True

    def list_memories(self, db: Session) -> List[Dict[str, Any]]:
        rows = (
            db.query(MemoryEntryModel)
            .filter(MemoryEntryModel.deleted.is_(False))
            .order_by(MemoryEntryModel.updated_at.desc())
            .all()
        )
        return [
            {
                "memory_id": r.memory_id,
                "namespace": r.namespace,
                "key": r.key,
                "storage_kind": r.storage_kind,
                "content": r.content,
                "content_hash": r.content_hash,
                "provenance_id": r.provenance_id,
                "parent_ids": json.loads(r.parent_ids_json or "[]"),
                "integrity": r.integrity,
                "sensitivity": r.sensitivity,
                "version": r.version,
                "quarantined": r.quarantined,
                "quarantine_reason": r.quarantine_reason,
                "expires_at": r.expires_at.isoformat() if r.expires_at else None,
                "created_by_agent": r.created_by_agent,
                "created_by_session": r.created_by_session,
                "updated_at": r.updated_at.isoformat() if r.updated_at else None,
            }
            for r in rows
        ]
