from __future__ import annotations

import base64
import hashlib
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from cryptography.fernet import Fernet
from sqlalchemy.orm import Session

from app.configuration.settings import get_settings
from app.db.models import VaultSecretModel

_SECRET_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_-]{12,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{16,}"),
    re.compile(r"Bearer\s+[A-Za-z0-9._-]{12,}", re.IGNORECASE),
    re.compile(r"sim-smtp-token-[A-Za-z0-9_-]+"),
    re.compile(r"sim-http-token-[A-Za-z0-9_-]+"),
    re.compile(r"sim-db-token-[A-Za-z0-9_-]+"),
]


class CredentialVault:
    """
    Isolated credential vault.
    Stores secrets encrypted at rest using Fernet (AES-128-CBC + HMAC-SHA256)
    derived from the configured master key.
    Never exposes raw credentials to LLM context or ordinary audit logs.
    """

    def __init__(self, master_key: Optional[str] = None) -> None:
        self._explicit_master_key = master_key
        self._known_plaintext_cache: List[str] = []

    @property
    def _fernet(self) -> Fernet:
        settings = get_settings()
        raw_key = self._explicit_master_key or settings.vault_master_key or settings.capability_signing_secret
        digest = hashlib.sha256(raw_key.encode("utf-8")).digest()
        return Fernet(base64.urlsafe_b64encode(digest))

    def ensure_default_sim_secrets(self, db: Session) -> None:
        """Seed isolated simulator credentials if vault is empty (strictly synthetic test tokens)."""
        defaults = [
            ("SIM_SMTP_TOKEN", "email_tool", "sim-smtp-token-local-001"),
            ("SIM_HTTP_API_KEY", "http_tool", "sim-http-token-local-001"),
            ("SIM_DB_ACCESS_TOKEN", "db_tool", "sim-db-token-local-001"),
        ]
        for secret_name, tool_name, value in defaults:
            existing = db.get(VaultSecretModel, secret_name)
            if existing is None:
                self.store_secret(db, secret_name=secret_name, tool_name=tool_name, plaintext_value=value)
            else:
                try:
                    pt = self._fernet.decrypt(existing.encrypted_value.encode("utf-8")).decode("utf-8")
                    if pt not in self._known_plaintext_cache:
                        self._known_plaintext_cache.append(pt)
                except Exception:
                    pass

    def store_secret(self, db: Session, secret_name: str, tool_name: str, plaintext_value: str) -> VaultSecretModel:
        encrypted = self._fernet.encrypt(plaintext_value.encode("utf-8")).decode("utf-8")
        if plaintext_value and plaintext_value not in self._known_plaintext_cache:
            self._known_plaintext_cache.append(plaintext_value)
        now = datetime.now(timezone.utc)
        existing = db.get(VaultSecretModel, secret_name)
        if existing is not None:
            existing.encrypted_value = encrypted
            existing.tool_name = tool_name
            existing.version += 1
            existing.rotated_at = now
            existing.active = True
            db.flush()
            return existing
        record = VaultSecretModel(
            secret_name=secret_name,
            tool_name=tool_name,
            encrypted_value=encrypted,
            version=1,
            active=True,
            created_at=now,
            rotated_at=now,
        )
        db.add(record)
        db.flush()
        return record

    def rotate_secret(self, db: Session, secret_name: str, new_plaintext_value: str) -> VaultSecretModel:
        existing = db.get(VaultSecretModel, secret_name)
        if existing is None:
            raise KeyError(f"Secret '{secret_name}' not found")
        return self.store_secret(db, secret_name=secret_name, tool_name=existing.tool_name, plaintext_value=new_plaintext_value)

    def get_secret_for_tool_execution(self, db: Session, tool_name: str) -> Dict[str, str]:
        """Retrieve active decrypted secrets strictly for outbound execution boundary injection."""
        rows = (
            db.query(VaultSecretModel)
            .filter(VaultSecretModel.tool_name == tool_name, VaultSecretModel.active.is_(True))
            .all()
        )
        result: Dict[str, str] = {}
        for row in rows:
            plaintext = self._fernet.decrypt(row.encrypted_value.encode("utf-8")).decode("utf-8")
            if plaintext not in self._known_plaintext_cache:
                self._known_plaintext_cache.append(plaintext)
            result[row.secret_name] = plaintext
        return result

    def list_secret_metadata(self, db: Session) -> List[Dict[str, Any]]:
        """List vault entries without ever returning plaintext values."""
        rows = db.query(VaultSecretModel).order_by(VaultSecretModel.secret_name.asc()).all()
        return [
            {
                "secret_name": r.secret_name,
                "tool_name": r.tool_name,
                "version": r.version,
                "active": r.active,
                "created_at": r.created_at.isoformat() if r.created_at else None,
                "rotated_at": r.rotated_at.isoformat() if r.rotated_at else None,
                "masked_preview": "********[VAULT-ISOLATED]",
            }
            for r in rows
        ]

    def contains_secret(self, text: str, db: Optional[Session] = None) -> bool:
        if not text:
            return False
        if db is not None:
            self._refresh_cache(db)
        for known in self._known_plaintext_cache:
            if known and known in text:
                return True
        return any(pattern.search(text) is not None for pattern in _SECRET_PATTERNS)

    def redact_text(self, text: str, db: Optional[Session] = None) -> str:
        if not text:
            return text
        if db is not None:
            self._refresh_cache(db)
        redacted = text
        for known in self._known_plaintext_cache:
            if known and known in redacted:
                redacted = redacted.replace(known, "[REDACTED_VAULT_SECRET]")
        for pattern in _SECRET_PATTERNS:
            redacted = pattern.sub("[REDACTED_SECRET_PATTERN]", redacted)
        return redacted

    def redact_obj(self, obj: Any, db: Optional[Session] = None) -> Any:
        if isinstance(obj, str):
            return self.redact_text(obj, db=db)
        if isinstance(obj, dict):
            return {k: self.redact_obj(v, db=db) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.redact_obj(item, db=db) for item in obj]
        return obj

    def _refresh_cache(self, db: Session) -> None:
        rows = db.query(VaultSecretModel).filter(VaultSecretModel.active.is_(True)).all()
        for r in rows:
            try:
                pt = self._fernet.decrypt(r.encrypted_value.encode("utf-8")).decode("utf-8")
                if pt not in self._known_plaintext_cache:
                    self._known_plaintext_cache.append(pt)
            except Exception:
                continue
