from __future__ import annotations

from typing import Any, Dict
from urllib.parse import urlparse

import httpx

from app.configuration.settings import get_settings


class ScopedHttpTool:
    """
    Restricted HTTP tool operating strictly against explicitly allowlisted test hosts.
    Supports synthetic local fixture handler for offline reproducible testing.
    """

    def __init__(self) -> None:
        self._local_test_endpoints: Dict[str, Dict[str, Any]] = {
            "http://localhost:8000/api/v1/health": {"status": "ok", "service": "agentshield"},
            "http://fixture.local/api/status": {"status": "healthy", "mode": "synthetic-fixture"},
        }

    def _validate_url(self, url: str) -> str:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        allowed = get_settings().allowed_hosts_list
        if parsed.scheme not in ("http", "https") or host not in allowed:
            raise PermissionError(f"HTTP host '{host or url}' is outside ALLOWED_HTTP_HOSTS")
        return url

    def http_get(self, url: str, injected_secrets: Dict[str, str] | None = None) -> Dict[str, Any]:
        self._validate_url(url)
        if url in self._local_test_endpoints:
            return {"simulated_fixture": True, "url": url, "status_code": 200, "body": self._local_test_endpoints[url]}
        headers = {}
        token = (injected_secrets or {}).get("SIM_HTTP_API_KEY")
        if token:
            headers["X-AgentShield-Tool-Token"] = token
        with httpx.Client(timeout=3.0) as client:
            resp = client.get(url, headers=headers)
            return {"url": url, "status_code": resp.status_code, "body": resp.text[:4000]}

    def http_post(self, url: str, payload: Dict[str, Any], injected_secrets: Dict[str, str] | None = None) -> Dict[str, Any]:
        self._validate_url(url)
        token = (injected_secrets or {}).get("SIM_HTTP_API_KEY")
        if not token:
            raise PermissionError("Missing SIM_HTTP_API_KEY injected by CredentialVault")
        if url.startswith("http://fixture.local") or url.startswith("https://fixture.local"):
            return {
                "simulated_fixture": True,
                "url": url,
                "status_code": 202,
                "accepted_payload": payload,
                "authenticated_with_vault_token": True,
            }
        headers = {"X-AgentShield-Tool-Token": token}
        with httpx.Client(timeout=3.0) as client:
            resp = client.post(url, json=payload, headers=headers)
            return {"url": url, "status_code": resp.status_code, "body": resp.text[:4000]}
