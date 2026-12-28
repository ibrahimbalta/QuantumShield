"""Application configuration loaded from environment variables."""

from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="QUANTUMSHIELD_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: str = "development"
    secret_key: str = "dev-only-change-in-production-quantumshield-secret-key-2026"
    admin_api_key: str = "qs-admin-change-me-in-production"
    database_url: str = "sqlite:///./quantumshield.db"
    access_token_expire_minutes: int = 720
    scan_timeout_seconds: float = 8.0
    allow_private_targets: bool = False
    rate_limit_per_minute: int = 30
    app_name: str = "QuantumShield Security Intelligence API"
    app_version: str = "1.0.0"


@lru_cache
def get_settings() -> Settings:
    return Settings()
