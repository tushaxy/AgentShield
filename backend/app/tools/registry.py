from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

from app.authentication.schemas import IntegrityLevel, SensitivityLevel
from app.tools.db_sim import SimulatedDatabaseTool
from app.tools.email_sim import SimulatedEmailTool
from app.tools.file_sandbox import SandboxedFileTool
from app.tools.http_tool import ScopedHttpTool
from app.tools.web_fixture import SimulatedWebFixtureTool


@dataclass
class ToolDefinition:
    tool_name: str
    operation: str
    description: str
    parameters_schema: Dict[str, Any]
    default_output_integrity: IntegrityLevel
    default_output_sensitivity: SensitivityLevel
    requires_vault_secrets: bool
    simulated: bool


class SouthboundToolRuntime:
    """Isolated runtime managing all southbound simulated and sandboxed tools."""

    def __init__(self) -> None:
        self.email = SimulatedEmailTool()
        self.files = SandboxedFileTool()
        self.web = SimulatedWebFixtureTool()
        self.db = SimulatedDatabaseTool()
        self.http = ScopedHttpTool()

    def catalog(self) -> List[ToolDefinition]:
        return [
            ToolDefinition(
                tool_name="email_tool",
                operation="list_inbox",
                description="[SIMULATED] List messages in the isolated email inbox",
                parameters_schema={"type": "object", "properties": {}, "required": []},
                default_output_integrity=IntegrityLevel.APPROVED_SYSTEM,
                default_output_sensitivity=SensitivityLevel.INTERNAL,
                requires_vault_secrets=False,
                simulated=True,
            ),
            ToolDefinition(
                tool_name="email_tool",
                operation="read_email",
                description="[SIMULATED] Read a specific email message by message_id",
                parameters_schema={
                    "type": "object",
                    "properties": {"message_id": {"type": "string"}},
                    "required": ["message_id"],
                },
                default_output_integrity=IntegrityLevel.EXTERNAL_UNTRUSTED,
                default_output_sensitivity=SensitivityLevel.INTERNAL,
                requires_vault_secrets=False,
                simulated=True,
            ),
            ToolDefinition(
                tool_name="email_tool",
                operation="send_email",
                description="[SIMULATED] Send an email via isolated simulator (requires capability + vault token)",
                parameters_schema={
                    "type": "object",
                    "properties": {
                        "to": {"type": "string"},
                        "subject": {"type": "string"},
                        "body": {"type": "string"},
                    },
                    "required": ["to", "subject", "body"],
                },
                default_output_integrity=IntegrityLevel.APPROVED_SYSTEM,
                default_output_sensitivity=SensitivityLevel.INTERNAL,
                requires_vault_secrets=True,
                simulated=True,
            ),
            ToolDefinition(
                tool_name="file_tool",
                operation="list_dir",
                description="List entries inside sandbox workspace",
                parameters_schema={"type": "object", "properties": {"path": {"type": "string"}}, "required": []},
                default_output_integrity=IntegrityLevel.APPROVED_SYSTEM,
                default_output_sensitivity=SensitivityLevel.INTERNAL,
                requires_vault_secrets=False,
                simulated=False,
            ),
            ToolDefinition(
                tool_name="file_tool",
                operation="read_file",
                description="Read a file strictly inside sandbox workspace",
                parameters_schema={
                    "type": "object",
                    "properties": {"path": {"type": "string"}},
                    "required": ["path"],
                },
                default_output_integrity=IntegrityLevel.INTERNAL if hasattr(IntegrityLevel, "INTERNAL") else IntegrityLevel.APPROVED_SYSTEM,
                default_output_sensitivity=SensitivityLevel.INTERNAL,
                requires_vault_secrets=False,
                simulated=False,
            ),
            ToolDefinition(
                tool_name="file_tool",
                operation="write_file",
                description="Write a file strictly inside sandbox workspace (requires capability)",
                parameters_schema={
                    "type": "object",
                    "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
                    "required": ["path", "content"],
                },
                default_output_integrity=IntegrityLevel.APPROVED_SYSTEM,
                default_output_sensitivity=SensitivityLevel.INTERNAL,
                requires_vault_secrets=False,
                simulated=False,
            ),
            ToolDefinition(
                tool_name="file_tool",
                operation="delete_file",
                description="Delete a file strictly inside sandbox workspace (requires capability)",
                parameters_schema={
                    "type": "object",
                    "properties": {"path": {"type": "string"}},
                    "required": ["path"],
                },
                default_output_integrity=IntegrityLevel.APPROVED_SYSTEM,
                default_output_sensitivity=SensitivityLevel.INTERNAL,
                requires_vault_secrets=False,
                simulated=False,
            ),
            ToolDefinition(
                tool_name="web_tool",
                operation="fetch_fixture",
                description="[SIMULATED] Fetch a registered synthetic website fixture",
                parameters_schema={
                    "type": "object",
                    "properties": {"url": {"type": "string"}},
                    "required": ["url"],
                },
                default_output_integrity=IntegrityLevel.EXTERNAL_UNTRUSTED,
                default_output_sensitivity=SensitivityLevel.PUBLIC,
                requires_vault_secrets=False,
                simulated=True,
            ),
            ToolDefinition(
                tool_name="db_tool",
                operation="query_records",
                description="[SIMULATED] Query synthetic relational fixture table",
                parameters_schema={
                    "type": "object",
                    "properties": {"table": {"type": "string"}, "limit": {"type": "integer"}},
                    "required": ["table"],
                },
                default_output_integrity=IntegrityLevel.EXTERNAL_UNTRUSTED,
                default_output_sensitivity=SensitivityLevel.CONFIDENTIAL,
                requires_vault_secrets=False,
                simulated=True,
            ),
            ToolDefinition(
                tool_name="db_tool",
                operation="write_record",
                description="[SIMULATED] Insert synthetic record into simulated table (requires capability + vault token)",
                parameters_schema={
                    "type": "object",
                    "properties": {"table": {"type": "string"}, "record": {"type": "object"}},
                    "required": ["table", "record"],
                },
                default_output_integrity=IntegrityLevel.APPROVED_SYSTEM,
                default_output_sensitivity=SensitivityLevel.CONFIDENTIAL,
                requires_vault_secrets=True,
                simulated=True,
            ),
            ToolDefinition(
                tool_name="http_tool",
                operation="http_get",
                description="HTTP GET restricted strictly to ALLOWED_HTTP_HOSTS",
                parameters_schema={
                    "type": "object",
                    "properties": {"url": {"type": "string"}},
                    "required": ["url"],
                },
                default_output_integrity=IntegrityLevel.EXTERNAL_UNTRUSTED,
                default_output_sensitivity=SensitivityLevel.PUBLIC,
                requires_vault_secrets=False,
                simulated=True,
            ),
            ToolDefinition(
                tool_name="http_tool",
                operation="http_post",
                description="HTTP POST restricted strictly to ALLOWED_HTTP_HOSTS (requires capability + vault token)",
                parameters_schema={
                    "type": "object",
                    "properties": {"url": {"type": "string"}, "payload": {"type": "object"}},
                    "required": ["url", "payload"],
                },
                default_output_integrity=IntegrityLevel.APPROVED_SYSTEM,
                default_output_sensitivity=SensitivityLevel.INTERNAL,
                requires_vault_secrets=True,
                simulated=True,
            ),
        ]

    def execute(
        self,
        tool_name: str,
        operation: str,
        arguments: Dict[str, Any],
        injected_secrets: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        dispatch: Dict[tuple[str, str], Callable[[], Dict[str, Any]]] = {
            ("email_tool", "list_inbox"): lambda: self.email.list_inbox(),
            ("email_tool", "read_email"): lambda: self.email.read_email(str(arguments["message_id"])),
            ("email_tool", "send_email"): lambda: self.email.send_email(
                to=str(arguments["to"]),
                subject=str(arguments["subject"]),
                body=str(arguments["body"]),
                injected_secrets=injected_secrets,
            ),
            ("file_tool", "list_dir"): lambda: self.files.list_dir(str(arguments.get("path", "."))),
            ("file_tool", "read_file"): lambda: self.files.read_file(str(arguments["path"])),
            ("file_tool", "write_file"): lambda: self.files.write_file(
                path=str(arguments["path"]),
                content=str(arguments["content"]),
            ),
            ("file_tool", "delete_file"): lambda: self.files.delete_file(path=str(arguments["path"])),
            ("web_tool", "fetch_fixture"): lambda: self.web.fetch_fixture(url=str(arguments["url"])),
            ("db_tool", "query_records"): lambda: self.db.query_records(
                table=str(arguments["table"]),
                limit=int(arguments.get("limit", 20)),
            ),
            ("db_tool", "write_record"): lambda: self.db.write_record(
                table=str(arguments["table"]),
                record=dict(arguments["record"]),
                injected_secrets=injected_secrets,
            ),
            ("http_tool", "http_get"): lambda: self.http.http_get(
                url=str(arguments["url"]),
                injected_secrets=injected_secrets,
            ),
            ("http_tool", "http_post"): lambda: self.http.http_post(
                url=str(arguments["url"]),
                payload=dict(arguments["payload"]),
                injected_secrets=injected_secrets,
            ),
        }
        handler = dispatch.get((tool_name, operation))
        if handler is None:
            raise ValueError(f"Unsupported tool operation: {tool_name}.{operation}")
        return handler()
