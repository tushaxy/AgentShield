from __future__ import annotations

import json
import os
import secrets
import sys
from functools import lru_cache
from pathlib import Path
from typing import Dict, List

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_IS_FROZEN = getattr(sys, "frozen", False)
_BUNDLE_ROOT = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[3]))
_BACKEND_ROOT = Path(__file__).resolve().parents[2]


def _default_data_dir() -> Path:
    if _IS_FROZEN:
        base = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "AgentShield"
        base.mkdir(parents=True, exist_ok=True)
        return base
    return _BACKEND_ROOT


def _load_or_create_dev_keys() -> Dict[str, str]:
    key_file = _default_data_dir() / ".dev_keys.json"
    if key_file.exists():
        try:
            data = json.loads(key_file.read_text(encoding="utf-8"))
            if all(k in data for k in ("capability_signing_secret", "trust_anchor_key", "vault_master_key")):
                return data
        except Exception:
            pass
    data = {
        "capability_signing_secret": secrets.token_hex(32),
        "trust_anchor_key": secrets.token_hex(32),
        "vault_master_key": secrets.token_hex(32),
    }
    key_file.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return data


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_env: str = "development"
    app_name: str = "AgentShield"
    api_host: str = "127.0.0.1" if _IS_FROZEN else "0.0.0.0"
    api_port: int = 8000

    database_url: str = f"sqlite:///{(_default_data_dir() / 'agentshield.db').as_posix()}"
    redis_url: str = "redis://localhost:6379/0"
    use_redis: bool = False

    # Never hardcode production secrets; dev keys persist locally in .dev_keys.json if env vars are unset.
    capability_signing_secret: str = ""
    trust_anchor_key: str = ""
    vault_master_key: str = ""

    sandbox_root: str = str((_default_data_dir() / "sandbox_workspace").as_posix())
    allowed_http_hosts: str = "127.0.0.1,localhost,fixture.local"
    approved_email_domains: str = "company.local,internal.example,approved-partner.local"
    capability_ttl_seconds: int = 300
    memory_default_ttl_hours: int = 168

    default_llm_provider: str = "mock"
    openai_api_key: str = ""
    anthropic_api_key: str = ""
    gemini_api_key: str = ""
    local_llm_base_url: str = "http://localhost:11434/v1"

    @model_validator(mode="after")
    def _ensure_keys(self) -> "Settings":
        if not (self.capability_signing_secret and self.trust_anchor_key and self.vault_master_key):
            dev_keys = _load_or_create_dev_keys()
            if not self.capability_signing_secret:
                self.capability_signing_secret = dev_keys["capability_signing_secret"]
            if not self.trust_anchor_key:
                self.trust_anchor_key = dev_keys["trust_anchor_key"]
            if not self.vault_master_key:
                self.vault_master_key = dev_keys["vault_master_key"]
        return self

    @property
    def allowed_hosts_list(self) -> List[str]:
        return [h.strip().lower() for h in self.allowed_http_hosts.split(",") if h.strip()]

    @property
    def approved_domains_list(self) -> List[str]:
        return [d.strip().lower() for d in self.approved_email_domains.split(",") if d.strip()]

    @property
    def sandbox_path(self) -> Path:
        p = Path(self.sandbox_root).resolve()
        p.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def frontend_static_dir(self) -> Path:
        if _IS_FROZEN:
            return _BUNDLE_ROOT / "frontend_out"
        return Path(__file__).resolve().parents[3] / "frontend" / "out"

    @property
    def benchmarks_results_dir(self) -> Path:
        if _IS_FROZEN:
            return _BUNDLE_ROOT / "benchmarks" / "results"
        return Path(__file__).resolve().parents[3] / "benchmarks" / "results"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
