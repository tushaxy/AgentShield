from __future__ import annotations

from pathlib import Path
import pytest

from app.configuration.settings import get_settings
from app.db.session import DatabaseManager, reset_db_manager
from app.interceptor.gateway import AgentShieldGateway
from app.tools.file_sandbox import SandboxedFileTool
from app.tools.registry import SouthboundToolRuntime


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_agentshield.db"
    sandbox_dir = tmp_path / "sandbox"
    sandbox_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("SANDBOX_ROOT", str(sandbox_dir))
    monkeypatch.setenv("CAPABILITY_SIGNING_SECRET", "test-cap-signing-secret-123456")
    monkeypatch.setenv("TRUST_ANCHOR_KEY", "test-trust-anchor-secret-123456")
    monkeypatch.setenv("VAULT_MASTER_KEY", "test-vault-master-secret-123456")
    get_settings.cache_clear()
    reset_db_manager()

    db_mgr = DatabaseManager(f"sqlite:///{db_file}")
    db_mgr.init_db()
    runtime = SouthboundToolRuntime()
    runtime.files = SandboxedFileTool(sandbox_root=sandbox_dir)
    gateway = AgentShieldGateway(runtime=runtime)
    with db_mgr.session() as db:
        gateway.bootstrap_defaults(db)

    yield db_mgr, gateway, sandbox_dir
    reset_db_manager()
    get_settings.cache_clear()
