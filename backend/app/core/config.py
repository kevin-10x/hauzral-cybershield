from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from cryptography.fernet import Fernet
from pydantic import SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        secrets_dir="/run/secrets" if Path("/run/secrets").is_dir() else None,
        env_file=".env",
        env_prefix="CS_",
        extra="ignore",
        hide_input_in_errors=True,
    )

    environment: Literal["development", "test", "production"] = "development"
    database_url: SecretStr | None = None
    # Separate migration owner credentials from the restricted runtime login.
    migration_database_url: SecretStr | None = None
    auth_key: SecretStr | None = None
    public_lab: bool = False
    google_client_id: str | None = None
    registration_enabled: bool = True
    browser_origins: list[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    ]
    cors_origins: list[str] = []
    trusted_hosts: list[str] = ["localhost", "127.0.0.1"]
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    @model_validator(mode="after")
    def validate_configuration(self) -> "Settings":
        for dsn in (self.database_url, self.migration_database_url):
            if dsn and not dsn.get_secret_value().startswith("postgresql+psycopg://"):
                raise ValueError("Database must use the postgresql+psycopg driver")
        if self.auth_key:
            try:
                Fernet(self.auth_key.get_secret_value().encode())
            except (ValueError, TypeError):
                raise ValueError("CS_AUTH_KEY must be a Fernet key") from None
        if not self.trusted_hosts or any("*" in host for host in self.trusted_hosts):
            raise ValueError("Explicit trusted hosts are required")
        for origin in set(self.cors_origins + self.browser_origins):
            parts = urlsplit(origin)
            if (
                parts.scheme not in {"http", "https"}
                or not parts.hostname
                or parts.username
                or parts.password
                or parts.path
                or parts.query
                or parts.fragment
                or "*" in origin
            ):
                raise ValueError("CORS entries must be explicit HTTP(S) origins")
            if self.environment == "production" and parts.scheme != "https":
                raise ValueError("Production cross-origin requests must use HTTPS")
        if self.environment == "production":
            if "registration_enabled" not in self.model_fields_set:
                self.registration_enabled = False
            if not self.database_url:
                raise ValueError("Production requires an explicit database URL")
            if not self.auth_key or not self.browser_origins:
                raise ValueError(
                    "Production requires an auth encryption key and HTTPS browser origins"
                )
            if self.log_level == "DEBUG":
                raise ValueError("Debug logging is disabled in production")
        if not set(self.cors_origins).issubset(self.browser_origins):
            raise ValueError("CORS origins must also be approved browser origins")
        return self
