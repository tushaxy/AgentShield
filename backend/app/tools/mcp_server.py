from __future__ import annotations

import json
from typing import Any, Dict, Optional

from mcp.server import MCPServer

from app.db.session import get_db_manager
from app.interceptor.gateway import AgentShieldGateway


def build_agentshield_mcp_server(gateway: Optional[AgentShieldGateway] = None) -> MCPServer:
    """
    Exposes AgentShield's northbound intercepted gateway over the official MCP SDK (v2.3.0).
    All tool invocations arriving via MCP pass directly through AgentShield's
    provenance tracker, deterministic policy engine, capability check, and credential vault.
    """
    gw = gateway or AgentShieldGateway()
    mcp = MCPServer("AgentShieldGateway")

    @mcp.tool()
    def gateway_call_tool(
        agent_id: str,
        session_id: str,
        tool_name: str,
        operation: str,
        arguments_json: str,
        user_id: str = "operator-1",
        capability_id: Optional[str] = None,
    ) -> str:
        """Intercept and evaluate a southbound tool invocation through AgentShield."""
        args: Dict[str, Any] = json.loads(arguments_json) if arguments_json else {}
        with get_db_manager().session() as db:
            result = gw.intercept_tool_call(
                db,
                agent_id=agent_id,
                user_id=user_id,
                session_id=session_id,
                tool_name=tool_name,
                operation=operation,
                arguments=args,
                capability_id=capability_id,
                transport="MCP",
            )
        return json.dumps(result, default=str)

    @mcp.tool()
    def gateway_read_memory(
        agent_id: str,
        session_id: str,
        key: str,
        namespace: str = "default",
    ) -> str:
        """Read persistent memory through AgentShield with cross-session provenance validation."""
        with get_db_manager().session() as db:
            result = gw.memory.read_memory(
                db,
                agent_id=agent_id,
                session_id=session_id,
                key=key,
                namespace=namespace,
            )
        return json.dumps(result, default=str)

    @mcp.tool()
    def gateway_write_memory(
        agent_id: str,
        session_id: str,
        key: str,
        content: str,
        namespace: str = "default",
        storage_kind: str = "agent_memory",
    ) -> str:
        """Write persistent memory through AgentShield with provenance inheritance."""
        with get_db_manager().session() as db:
            result = gw.memory.write_memory(
                db,
                agent_id=agent_id,
                session_id=session_id,
                key=key,
                content=content,
                namespace=namespace,
                storage_kind=storage_kind,
            )
        return json.dumps(result, default=str)

    return mcp
