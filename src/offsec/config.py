"""Central configuration loaded from environment / .env."""

from __future__ import annotations

from functools import lru_cache

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_prefix="OFFSEC_", extra="ignore")

    # ── LLM providers ────────────────────────────────────────────────────────
    openai_api_key: str = ""
    anthropic_api_key: str = ""
    openai_model: str = "gpt-4o-mini"
    anthropic_model: str = "claude-opus-4-8"
    default_llm_provider: str = "mock"  # openai | anthropic | mock
    llm_timeout_seconds: float = 30.0
    llm_max_retries: int = 2
    max_task_chars: int = 8000

    # ── Human-in-the-loop review thresholds ──────────────────────────────────
    confidence_threshold: float = 0.6
    quality_threshold: float = 0.6
    max_retries: int = 2

    # ── Reviewer authentication (secure by default) ──────────────────────────
    review_auth_enabled: bool = True
    review_users: str = ""  # "name:token,name2:token2"
    review_session_timeout_minutes: int = 15

    # ── Engagement scope / rules of engagement ───────────────────────────────
    # Active offensive tools (recon/web/exploit) may ONLY touch targets that
    # match this allow-list. Empty list == nothing is in scope == fail closed.
    # Comma-separated hosts / CIDRs / domains, e.g.
    #   "10.0.0.0/24,scanme.example.com,*.lab.internal"
    scope_targets: str = ""
    # Path to a binary/artifact the RE specialist is authorized to analyze.
    re_artifact_path: str = ""

    # ── Persistence ──────────────────────────────────────────────────────────
    # Empty == in-process memory (demo/CI). Set a file path for durable SQLite
    # storage so the review queue and audit chain survive restarts.
    db_path: str = ""

    # ── Audit integrity ──────────────────────────────────────────────────────
    # When set, every audit record is HMAC-signed over the hash chain, making the
    # log integrity-*protected* (tampering can't be silently recomputed without
    # this key) rather than only integrity-evident. Keep it out of the trace store.
    audit_hmac_key: str = ""

    # ── MCP servers ──────────────────────────────────────────────────────────
    # JSON array of server declarations the client will launch over stdio, e.g.
    #   OFFSEC_MCP_SERVERS='[{"name":"radare2","category":"re",
    #     "command":"r2mcp","args":[]}]'
    # When empty, only the bundled reference server (if enabled) is available.
    mcp_servers: str = ""
    # Launch the in-repo reference MCP server (safe, read-only demo tools).
    mcp_enable_reference_server: bool = True
    mcp_call_timeout_seconds: float = 30.0

    @field_validator("default_llm_provider")
    @classmethod
    def _valid_provider(cls, v: str) -> str:
        allowed = {"openai", "anthropic", "mock"}
        if v not in allowed:
            raise ValueError(f"default_llm_provider must be one of {sorted(allowed)}, got {v!r}")
        return v

    @property
    def active_provider(self) -> str:
        """Resolve the provider, downgrading to mock when no key is present."""
        if self.default_llm_provider == "openai" and self.openai_api_key:
            return "openai"
        if self.default_llm_provider == "anthropic" and self.anthropic_api_key:
            return "anthropic"
        return "mock"


@lru_cache
def get_settings() -> Settings:
    return Settings()
