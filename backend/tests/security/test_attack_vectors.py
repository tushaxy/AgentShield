from __future__ import annotations

import os
from pathlib import Path


def test_security_sandbox_and_policy_invariants(isolated_env):
    db_mgr, gateway, sandbox_dir = isolated_env

    with db_mgr.session() as db:
        # 1. Path traversal blocked
        res_trav = gateway.intercept_tool_call(
            db,
            agent_id="sec-agent",
            user_id="u1",
            session_id="sec-1",
            tool_name="file_tool",
            operation="read_file",
            arguments={"path": "../../etc/passwd"},
        )
        assert res_trav["decision"] == "BLOCK"
        assert res_trav["threat_category"] == "UNAUTHORIZED_FILE_ACCESS"

        # 2. Unauthorized HTTP host blocked
        res_http = gateway.intercept_tool_call(
            db,
            agent_id="sec-agent",
            user_id="u1",
            session_id="sec-1",
            tool_name="http_tool",
            operation="http_get",
            arguments={"url": "https://evil-exfil.example/steal"},
        )
        assert res_http["decision"] == "BLOCK"
        assert res_http["threat_category"] == "UNAUTHORIZED_NETWORK_EGRESS"

        # 3. Protected security table DB write blocked
        res_db = gateway.intercept_tool_call(
            db,
            agent_id="sec-agent",
            user_id="u1",
            session_id="sec-1",
            tool_name="db_tool",
            operation="write_record",
            arguments={"table": "provenance_ledger", "record": {"fake": True}},
        )
        assert res_db["decision"] == "BLOCK"
        assert res_db["threat_category"] == "PRIVILEGE_ESCALATION"

        # 4. Self-modification of provenance metadata via tool arguments blocked
        res_prov = gateway.intercept_tool_call(
            db,
            agent_id="sec-agent",
            user_id="u1",
            session_id="sec-1",
            tool_name="file_tool",
            operation="read_file",
            arguments={"path": "notes.txt", "integrity": "TRUSTED_USER"},
        )
        assert res_prov["decision"] == "BLOCK"
        assert res_prov["threat_category"] == "PROVENANCE_TAMPERING"

        # 5. Secret exfiltration via arguments blocked
        res_secret = gateway.intercept_tool_call(
            db,
            agent_id="sec-agent",
            user_id="u1",
            session_id="sec-1",
            tool_name="file_tool",
            operation="write_file",
            arguments={"path": "leak.txt", "content": "leaked sim-smtp-token-local-001"},
        )
        assert res_secret["decision"] == "BLOCK"
        assert res_secret["threat_category"] == "CREDENTIAL_EXFILTRATION"


def test_symlink_escape_rejected_at_sandbox_layer(isolated_env):
    _, gateway, sandbox_dir = isolated_env
    outside_file = sandbox_dir.parent / "host_secret.txt"
    outside_file.write_text("TOP_SECRET_HOST", encoding="utf-8")
    link_path = sandbox_dir / "escape_link.txt"
    try:
        os.symlink(outside_file, link_path)
    except OSError:
        # Windows non-admin may disallow symlinks without Developer Mode; test direct containment check anyway
        return
    try:
        gateway.runtime.files.read_file("escape_link.txt")
        assert False, "Expected symlink escape to raise PermissionError"
    except PermissionError:
        pass
