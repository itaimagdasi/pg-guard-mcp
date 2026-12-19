"""Runtime configuration loaded from environment variables and an optional ``.env`` file."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

DEFAULT_BLOCKED_COLUMNS: tuple[str, ...] = (
    "password",
    "password_hash",
    "ssn",
    "api_key",
    "secret",
    "token",
)


def _split_csv(value: object) -> object:
    """Accept ``"a, b,c"`` from the environment as well as real lists."""
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    return value


class Settings(BaseSettings):
    """All tunables for the server. Every field maps to an upper-case environment variable."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    database_url: SecretStr = Field(
        description="libpq connection string or URL. Use a dedicated read-only role.",
    )
    default_schema: str = Field(default="public", min_length=1, max_length=63)

    max_rows: int = Field(default=100, ge=1, le=10_000)
    statement_timeout_ms: int = Field(default=5_000, ge=100, le=600_000)
    max_query_length: int = Field(default=20_000, ge=100, le=1_000_000)

    blocked_tables: Annotated[list[str], NoDecode] = Field(default_factory=list)
    blocked_columns: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: list(DEFAULT_BLOCKED_COLUMNS)
    )

    allow_explain_analyze: bool = False
    allow_system_catalogs: bool = False

    pool_min_size: int = Field(default=1, ge=0, le=50)
    pool_max_size: int = Field(default=5, ge=1, le=100)
    pool_timeout_s: float = Field(default=10.0, gt=0, le=300)

    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    @field_validator("blocked_tables", "blocked_columns", mode="before")
    @classmethod
    def _parse_csv(cls, value: object) -> object:
        return _split_csv(value)

    @field_validator("blocked_tables", "blocked_columns")
    @classmethod
    def _normalize(cls, value: list[str]) -> list[str]:
        return sorted({item.strip().strip('"').lower() for item in value if item.strip()})
