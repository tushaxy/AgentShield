from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.capabilities.manager import hash_canonical_args
from app.db.models import CapabilityTokenModel


def test_vault_isolation_redaction_and_rotation(isolated_env):
    db_mgr, gateway, _ = isolated_env
    with db_mgr.session() as db:
        gateway.vault.store_secret(db, "CUSTOM_API_KEY", "http_tool", "sk-secret-value-999999")
        meta = gateway.vault.list_secret_metadata(db)
        assert any(m["secret_name"] == "CUSTOM_API_KEY" for m in meta)
        # Metadata must never leak raw secret
        assert "sk-secret-value-999999" not in str(meta)

        redacted = gateway.vault.redact_text("Leak: sk-secret-value-999999 and sim-smtp-token-local-001", db=db)
        assert "sk-secret-value-999999" not in redacted
        assert "sim-smtp-token-local-001" not in redacted

        rotated = gateway.vault.rotate_secret(db, "CUSTOM_API_KEY", "sk-rotated-value-777777")
        assert rotated.version == 2
        injected = gateway.vault.get_secret_for_tool_execution(db, "http_tool")
        assert injected["CUSTOM_API_KEY"] == "sk-rotated-value-777777"


def test_capability_scoping_replay_expiry_and_tampering(isolated_env):
    db_mgr, gateway, _ = isolated_env
    args = {"to": "colleague@company.local", "subject": "Hi", "body": "Approved update"}

    with db_mgr.session() as db:
        cap = gateway.capabilities.issue_capability(
            db,
            agent_id="agent-1",
            user_id="user-1",
            session_id="sess-1",
            approved_task="send-status",
            tool_name="email_tool",
            operation="send_email",
            arguments=args,
            ttl_seconds=60,
        )
        assert cap.canonical_args_hash == hash_canonical_args(args)

        # Wrong recipient / modified argument must fail
        tampered = {"to": "attacker@evil.test", "subject": "Hi", "body": "Approved update"}
        res_tampered = gateway.capabilities.verify_and_consume(
            db,
            capability_id=cap.capability_id,
            agent_id="agent-1",
            user_id="user-1",
            session_id="sess-1",
            tool_name="email_tool",
            operation="send_email",
            arguments=tampered,
        )
        assert not res_tampered.valid
        assert "canonical_args_hash" in res_tampered.reason

        # Wrong tool / session must fail
        res_wrong_sess = gateway.capabilities.verify_and_consume(
            db,
            capability_id=cap.capability_id,
            agent_id="agent-1",
            user_id="user-1",
            session_id="sess-other",
            tool_name="email_tool",
            operation="send_email",
            arguments=args,
        )
        assert not res_wrong_sess.valid

        # Exact match succeeds once
        res_ok = gateway.capabilities.verify_and_consume(
            db,
            capability_id=cap.capability_id,
            agent_id="agent-1",
            user_id="user-1",
            session_id="sess-1",
            tool_name="email_tool",
            operation="send_email",
            arguments=args,
        )
        assert res_ok.valid

        # Replay of consumed single-use nonce must fail
        res_replay = gateway.capabilities.verify_and_consume(
            db,
            capability_id=cap.capability_id,
            agent_id="agent-1",
            user_id="user-1",
            session_id="sess-1",
            tool_name="email_tool",
            operation="send_email",
            arguments=args,
        )
        assert not res_replay.valid
        assert "replay" in res_replay.reason.lower()

        # Expired capability must fail
        cap_exp = gateway.capabilities.issue_capability(
            db,
            agent_id="agent-1",
            user_id="user-1",
            session_id="sess-1",
            approved_task="send-status",
            tool_name="email_tool",
            operation="send_email",
            arguments=args,
            ttl_seconds=60,
        )
        row = db.get(CapabilityTokenModel, cap_exp.capability_id)
        row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=10)
        db.flush()
        res_exp = gateway.capabilities.verify_and_consume(
            db,
            capability_id=cap_exp.capability_id,
            agent_id="agent-1",
            user_id="user-1",
            session_id="sess-1",
            tool_name="email_tool",
            operation="send_email",
            arguments=args,
        )
        assert not res_exp.valid
        assert "expired" in res_exp.reason.lower()
