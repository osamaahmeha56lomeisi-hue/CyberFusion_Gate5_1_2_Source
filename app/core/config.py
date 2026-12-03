from functools import lru_cache
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "CyberFusion"
    app_env: Literal["development", "test", "staging", "production"] = "development"
    database_url: str = (
        "postgresql+psycopg://cf_app:replace-with-64-char-hex@localhost:5432/cyberfusion"
    )
    migration_database_url: str | None = None
    session_cookie_name: str = "cf_session"
    session_cookie_secure: bool = False
    session_cookie_samesite: Literal["lax", "strict", "none"] = "lax"
    session_ttl_minutes: int = Field(default=30, ge=5, le=1440)
    csrf_header_name: str = "X-CSRF-Token"
    log_level: str = "INFO"

    @model_validator(mode="after")
    def validate_production_security(self) -> "Settings":
        if self.session_cookie_samesite == "none" and not self.session_cookie_secure:
            raise ValueError("SESSION_COOKIE_SECURE must be true when SameSite=None")
        if self.app_env == "production":
            if not self.session_cookie_secure:
                raise ValueError("SESSION_COOKIE_SECURE must be true in production")
            if self.database_url.startswith("sqlite"):
                raise ValueError("SQLite is not permitted as the production database")
            if self.migration_database_url and self.migration_database_url.startswith("sqlite"):
                raise ValueError("SQLite is not permitted as the production migration database")
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
