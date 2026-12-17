"""Settings, read from the environment (prefix `GUARD_`) or a `.env` file."""

from __future__ import annotations

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="GUARD_", env_file=".env", extra="ignore")

    ollama_url: str = "http://localhost:11434"
    provider_timeout_s: float = 300.0
    anthropic_api_key: SecretStr | None = None
    openai_api_key: SecretStr | None = None

    # Injection scanner: score at or above which input is blocked / tool output is tainted.
    injection_threshold: float = 0.5
    # Presidio: minimum recognizer confidence that counts as PII.
    pii_threshold: float = 0.5
    spacy_model: str = "en_core_web_sm"

    # Signing key for least-privilege grants and approval tokens. Override in production.
    signing_key: SecretStr = SecretStr("dev-only-signing-key-change-me")
