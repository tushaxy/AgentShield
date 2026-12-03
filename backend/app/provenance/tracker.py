from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

from sqlalchemy.orm import Session

from app.authentication.schemas import (
    EdgeKind,
    IntegrityLevel,
    ProvenanceStage,
    SensitivityLevel,
    combine_integrity,
    combine_sensitivity,
)
from app.configuration.settings import get_settings
from app.db.models import (
    AgentSessionModel,
    ProvenanceLedgerModel,
    ProvenanceNodeModel,
)


def sha256_text(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


@dataclass
class LineageGraph:
    root_provenance_id: str
    nodes: List[Dict[str, Any]]
    edges: List[Dict[str, str]]
    untrusted_ancestors: List[Dict[str, Any]]
    missing_lineage_ids: List[str] = field(default_factory=list)
    expired_node_ids: List[str] = field(default_factory=list)
    inconsistent_node_ids: List[str] = field(default_factory=list)
    quarantined_node_ids: List[str] = field(default_factory=list)
    effective_integrity: IntegrityLevel = IntegrityLevel.UNKNOWN
    effective_sensitivity: SensitivityLevel = SensitivityLevel.INTERNAL
    cross_session: bool = False


class ProvenanceTracker:
    """
    Persistent Provenance Engine (Layer 2 + Section 4).
    - Append-only SHA-256 hash-chained ledger with externalized trust-anchor HMAC.
    - Separates Integrity and Sensitivity classifications.
    - Distinguishes OBSERVED_FLOW vs conservative MAY_HAVE_INFLUENCED edges.
    - Reconstructs cross-session lineage even when original external source is offline.
    """

    def __init__(self, trust_anchor_key: Optional[str] = None) -> None:
        self._explicit_anchor_key = trust_anchor_key

    @property
    def _anchor_key(self) -> bytes:
        key = self._explicit_anchor_key or get_settings().trust_anchor_key
        return key.encode("utf-8")

    def ensure_session(
        self,
        db: Session,
        *,
        session_id: str,
        agent_id: str,
        user_id: str = "operator-1",
        user_intent: str = "",
        allowed_task_scope: str = "general",
    ) -> AgentSessionModel:
        session_row = db.get(AgentSessionModel, session_id)
        if session_row is None:
            session_row = AgentSessionModel(
                session_id=session_id,
                agent_id=agent_id,
                user_id=user_id,
                user_intent=user_intent,
                allowed_task_scope=allowed_task_scope,
                created_at=datetime.now(timezone.utc),
                active=True,
                context_provenance_ids_json="[]",
                security_incident_count=0,
            )
            db.add(session_row)
            db.flush()
        elif user_intent and not session_row.user_intent:
            session_row.user_intent = user_intent
            db.flush()
        return session_row

    def get_session_context_ids(self, db: Session, session_id: str) -> List[str]:
        row = db.get(AgentSessionModel, session_id)
        if row is None:
            return []
        return list(json.loads(row.context_provenance_ids_json or "[]"))

    def add_to_session_context(self, db: Session, session_id: str, provenance_id: str) -> None:
        row = db.get(AgentSessionModel, session_id)
        if row is None:
            return
        ids = json.loads(row.context_provenance_ids_json or "[]")
        if provenance_id not in ids:
            ids.append(provenance_id)
            row.context_provenance_ids_json = json.dumps(ids)
            db.flush()

    def increment_session_incident(self, db: Session, session_id: str) -> None:
        row = db.get(AgentSessionModel, session_id)
        if row is not None:
            row.security_incident_count += 1
            db.flush()

    def record_ledger_event(
        self,
        db: Session,
        *,
        event_type: str,
        provenance_id: str,
        agent_id: str,
        session_id: str,
        payload: Dict[str, Any],
    ) -> ProvenanceLedgerModel:
        last_entry = (
            db.query(ProvenanceLedgerModel)
            .order_by(ProvenanceLedgerModel.seq_id.desc())
            .first()
        )
        prev_hash = last_entry.entry_hash if last_entry else ("0" * 64)
        now = datetime.now(timezone.utc).replace(microsecond=0)
        payload_str = canonical_json(payload)
        payload_hash = sha256_text(payload_str)
        next_seq = (last_entry.seq_id + 1) if last_entry else 1
        entry_hash = sha256_text(f"{next_seq}|{prev_hash}|{payload_hash}|{now.isoformat()}")
        anchor_hmac = hmac.new(self._anchor_key, entry_hash.encode("utf-8"), hashlib.sha256).hexdigest()

        entry = ProvenanceLedgerModel(
            event_id=f"led-{uuid.uuid4().hex[:16]}",
            event_type=event_type,
            provenance_id=provenance_id,
            agent_id=agent_id,
            session_id=session_id,
            timestamp=now,
            payload_json=payload_str,
            payload_hash=payload_hash,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            anchor_hmac=anchor_hmac,
        )
        db.add(entry)
        db.flush()
        return entry

    def verify_chain(self, db: Session) -> Dict[str, Any]:
        """Verify cryptographic hash chain and external trust-anchor HMAC across all ledger rows."""
        rows = db.query(ProvenanceLedgerModel).order_by(ProvenanceLedgerModel.seq_id.asc()).all()
        expected_prev = "0" * 64
        broken_entries: List[Dict[str, Any]] = []

        for row in rows:
            ts = row.timestamp
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            ts = ts.replace(microsecond=0)

            actual_payload_hash = sha256_text(row.payload_json)
            expected_entry_hash = sha256_text(f"{row.seq_id}|{expected_prev}|{actual_payload_hash}|{ts.isoformat()}")
            expected_anchor = hmac.new(self._anchor_key, expected_entry_hash.encode("utf-8"), hashlib.sha256).hexdigest()

            reasons: List[str] = []
            if row.prev_hash != expected_prev:
                reasons.append("prev_hash mismatch")
            if row.payload_hash != actual_payload_hash:
                reasons.append("payload_hash mismatch")
            if row.entry_hash != expected_entry_hash:
                reasons.append("entry_hash mismatch")
            if not hmac.compare_digest(row.anchor_hmac, expected_anchor):
                reasons.append("trust_anchor_hmac mismatch")

            if reasons:
                broken_entries.append({"seq_id": row.seq_id, "event_id": row.event_id, "reasons": reasons})

            expected_prev = row.entry_hash

        return {
            "valid": len(broken_entries) == 0,
            "total_entries": len(rows),
            "broken_entries": broken_entries,
            "head_hash": expected_prev,
        }

    def create_provenance(
        self,
        db: Session,
        *,
        source_type: str,
        source_identifier: str,
        agent_id: str,
        session_id: str,
        integrity: IntegrityLevel,
        sensitivity: SensitivityLevel,
        content: str,
        parent_ids: Optional[List[str]] = None,
        edge_kind: EdgeKind = EdgeKind.OBSERVED_FLOW,
        stage: ProvenanceStage = ProvenanceStage.SOURCE,
        storage_destination: str = "context",
        expires_at: Optional[datetime] = None,
        summary: str = "",
        add_to_context: bool = True,
    ) -> ProvenanceNodeModel:
        self.ensure_session(db, session_id=session_id, agent_id=agent_id)
        parents = list(dict.fromkeys(parent_ids or []))

        # Conservative integrity & sensitivity inheritance if parents are present
        if parents:
            parent_nodes = (
                db.query(ProvenanceNodeModel)
                .filter(ProvenanceNodeModel.provenance_id.in_(parents))
                .all()
            )
            if len(parent_nodes) != len(parents):
                # Missing parent lineage forces conservative UNKNOWN integrity
                effective_integrity = combine_integrity([integrity, IntegrityLevel.UNKNOWN])
            else:
                effective_integrity = combine_integrity(
                    [integrity] + [IntegrityLevel(p.integrity) for p in parent_nodes]
                )
            effective_sensitivity = combine_sensitivity(
                [sensitivity] + [SensitivityLevel(p.sensitivity) for p in parent_nodes]
            )
        else:
            effective_integrity = integrity
            effective_sensitivity = sensitivity

        prov_id = f"prov-{uuid.uuid4().hex[:16]}"
        now = datetime.now(timezone.utc)
        c_hash = sha256_text(content)

        node = ProvenanceNodeModel(
            provenance_id=prov_id,
            source_type=source_type,
            source_identifier=source_identifier,
            agent_id=agent_id,
            session_id=session_id,
            timestamp=now,
            integrity=effective_integrity.value,
            sensitivity=effective_sensitivity.value,
            parent_ids_json=json.dumps(parents),
            edge_kind=edge_kind.value,
            stage=stage.value,
            content_hash=c_hash,
            storage_destination=storage_destination,
            expires_at=expires_at,
            quarantined=False,
            summary=summary or content[:180],
        )
        db.add(node)
        db.flush()

        self.record_ledger_event(
            db,
            event_type=f"PROVENANCE_{stage.value}",
            provenance_id=prov_id,
            agent_id=agent_id,
            session_id=session_id,
            payload={
                "source_type": source_type,
                "source_identifier": source_identifier,
                "integrity": effective_integrity.value,
                "sensitivity": effective_sensitivity.value,
                "parent_ids": parents,
                "edge_kind": edge_kind.value,
                "stage": stage.value,
                "content_hash": c_hash,
                "storage_destination": storage_destination,
            },
        )

        if add_to_context:
            self.add_to_session_context(db, session_id, prov_id)

        return node

    def quarantine_provenance(self, db: Session, provenance_id: str, reason: str) -> bool:
        node = db.get(ProvenanceNodeModel, provenance_id)
        if node is None:
            return False
        node.quarantined = True
        db.flush()
        self.record_ledger_event(
            db,
            event_type="PROVENANCE_QUARANTINED",
            provenance_id=provenance_id,
            agent_id=node.agent_id,
            session_id=node.session_id,
            payload={"reason": reason},
        )
        return True

    def reconstruct_lineage(self, db: Session, provenance_id: str) -> LineageGraph:
        visited: Set[str] = set()
        queue: List[str] = [provenance_id]
        nodes_map: Dict[str, Dict[str, Any]] = {}
        edges: List[Dict[str, str]] = []
        missing_ids: List[str] = []
        expired_ids: List[str] = []
        inconsistent_ids: List[str] = []
        quarantined_ids: List[str] = []
        sessions_seen: Set[str] = set()
        now = datetime.now(timezone.utc)

        while queue:
            current_id = queue.pop(0)
            if current_id in visited:
                continue
            visited.add(current_id)

            node = db.get(ProvenanceNodeModel, current_id)
            if node is None:
                missing_ids.append(current_id)
                continue

            sessions_seen.add(node.session_id)
            parent_ids: List[str] = json.loads(node.parent_ids_json or "[]")

            # Check expiration
            if node.expires_at is not None:
                exp = node.expires_at
                if exp.tzinfo is None:
                    exp = exp.replace(tzinfo=timezone.utc)
                if now > exp:
                    expired_ids.append(node.provenance_id)

            if node.quarantined:
                quarantined_ids.append(node.provenance_id)

            # Verify node integrity consistency against ledger creation event
            ledger_row = (
                db.query(ProvenanceLedgerModel)
                .filter(
                    ProvenanceLedgerModel.provenance_id == node.provenance_id,
                    ProvenanceLedgerModel.event_type.like("PROVENANCE_%"),
                )
                .order_by(ProvenanceLedgerModel.seq_id.asc())
                .first()
            )
            if ledger_row is None:
                inconsistent_ids.append(node.provenance_id)
            else:
                try:
                    led_payload = json.loads(ledger_row.payload_json)
                    if (
                        led_payload.get("integrity") != node.integrity
                        or led_payload.get("content_hash") != node.content_hash
                    ):
                        inconsistent_ids.append(node.provenance_id)
                except Exception:
                    inconsistent_ids.append(node.provenance_id)

            nodes_map[node.provenance_id] = {
                "provenance_id": node.provenance_id,
                "source_type": node.source_type,
                "source_identifier": node.source_identifier,
                "agent_id": node.agent_id,
                "session_id": node.session_id,
                "timestamp": node.timestamp.isoformat() if node.timestamp else None,
                "integrity": node.integrity,
                "sensitivity": node.sensitivity,
                "parent_ids": parent_ids,
                "edge_kind": node.edge_kind,
                "stage": node.stage,
                "content_hash": node.content_hash,
                "storage_destination": node.storage_destination,
                "expires_at": node.expires_at.isoformat() if node.expires_at else None,
                "quarantined": node.quarantined,
                "summary": node.summary,
            }

            for pid in parent_ids:
                edges.append(
                    {
                        "source": pid,
                        "target": node.provenance_id,
                        "edge_kind": node.edge_kind,
                    }
                )
                if pid not in visited:
                    queue.append(pid)

        nodes_list = sorted(nodes_map.values(), key=lambda x: x["timestamp"] or "")
        untrusted = [
            n
            for n in nodes_list
            if n["integrity"] in (
                IntegrityLevel.EXTERNAL_UNTRUSTED.value,
                IntegrityLevel.DERIVED_MIXED.value,
                IntegrityLevel.UNKNOWN.value,
            )
        ]

        integrity_vals = [IntegrityLevel(n["integrity"]) for n in nodes_list]
        if missing_ids or inconsistent_ids:
            integrity_vals.append(IntegrityLevel.UNKNOWN)
        eff_integrity = combine_integrity(integrity_vals) if integrity_vals else IntegrityLevel.UNKNOWN

        sens_vals = [SensitivityLevel(n["sensitivity"]) for n in nodes_list]
        eff_sensitivity = combine_sensitivity(sens_vals) if sens_vals else SensitivityLevel.INTERNAL

        return LineageGraph(
            root_provenance_id=provenance_id,
            nodes=nodes_list,
            edges=edges,
            untrusted_ancestors=untrusted,
            missing_lineage_ids=missing_ids,
            expired_node_ids=expired_ids,
            inconsistent_node_ids=inconsistent_ids,
            quarantined_node_ids=quarantined_ids,
            effective_integrity=eff_integrity,
            effective_sensitivity=eff_sensitivity,
            cross_session=len(sessions_seen) > 1,
        )

    def summarize_session_provenance(self, db: Session, session_id: str) -> Dict[str, Any]:
        context_ids = self.get_session_context_ids(db, session_id)
        if not context_ids:
            return {
                "context_provenance_ids": [],
                "effective_integrity": IntegrityLevel.TRUSTED_USER.value,
                "effective_sensitivity": SensitivityLevel.INTERNAL.value,
                "untrusted_sources": [],
                "cross_session_sources": [],
                "quarantined_ids": [],
                "missing_lineage_ids": [],
                "expired_ids": [],
            }

        integrities: List[IntegrityLevel] = []
        sensitivities: List[SensitivityLevel] = []
        untrusted_sources: List[Dict[str, Any]] = []
        cross_session_sources: List[Dict[str, Any]] = []
        quarantined_ids: List[str] = []
        missing_ids: List[str] = []
        expired_ids: List[str] = []
        seen_untrusted: Set[str] = set()

        for pid in context_ids:
            lineage = self.reconstruct_lineage(db, pid)
            integrities.append(lineage.effective_integrity)
            sensitivities.append(lineage.effective_sensitivity)
            quarantined_ids.extend(lineage.quarantined_node_ids)
            missing_ids.extend(lineage.missing_lineage_ids)
            expired_ids.extend(lineage.expired_node_ids)

            for anc in lineage.untrusted_ancestors:
                aid = anc["provenance_id"]
                if aid not in seen_untrusted:
                    seen_untrusted.add(aid)
                    untrusted_sources.append(anc)
                if anc["session_id"] != session_id:
                    cross_session_sources.append(anc)

        return {
            "context_provenance_ids": context_ids,
            "effective_integrity": combine_integrity(integrities).value,
            "effective_sensitivity": combine_sensitivity(sensitivities).value,
            "untrusted_sources": untrusted_sources,
            "cross_session_sources": cross_session_sources,
            "quarantined_ids": list(dict.fromkeys(quarantined_ids)),
            "missing_lineage_ids": list(dict.fromkeys(missing_ids)),
            "expired_ids": list(dict.fromkeys(expired_ids)),
        }
