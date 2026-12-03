"""Typed runtime configuration for the ZENITH 2K26 BFSI-01 proxy."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr

from core.models import Dialect

_DEV_FALLBACK_SALT = "zenith-bfsi01-dev-salt-do-not-use-in-prod"
EnvironmentMode = Literal["dev", "test", "prod"]


class ProxySettings(BaseModel):
    """Validated runtime settings loaded from environment variables."""

    model_config = ConfigDict(frozen=True)

    env: EnvironmentMode = "dev"
    mask_salt: SecretStr
    sqlite_url: str = "sqlite:///data/bank_sqlite.db"
    postgres_url: str = "postgresql+psycopg://bank:bankpass@localhost:5432/bankdb"
    mysql_url: str = "mysql+pymysql://root:bankpass@localhost:3306/bankdb"
    audit_db_path: Path = Path("data/audit.db")
    scanner_sample_size: int = Field(default=100, ge=1, le=5000)
    default_query_limit: int = Field(default=500, ge=1, le=50000)

    def url_for_dialect(self, dialect: Dialect) -> str:
        """Return the configured connection URL for the given SQL dialect."""
        if dialect == "sqlite":
            return self.sqlite_url
        if dialect == "postgres":
            return self.postgres_url
        return self.mysql_url


def load_settings() -> ProxySettings:
    """Load and validate ProxySettings from process environment variables."""
    raw_env = os.environ.get("ZENITH_ENV", "dev").strip().lower()
    if raw_env not in ("dev", "test", "prod"):
        raise ValueError(f"Unsupported ZENITH_ENV value: {raw_env!r}")
    env_mode: EnvironmentMode = raw_env  # type: ignore[assignment]

    raw_salt = os.environ.get("ZENITH_MASK_SALT", "").strip()
    if env_mode == "prod":
        if not raw_salt or raw_salt == _DEV_FALLBACK_SALT or len(raw_salt) < 16:
            raise ValueError(
                "ZENITH_MASK_SALT must be explicitly set (>=16 chars) when ZENITH_ENV=prod"
            )
    effective_salt = raw_salt or _DEV_FALLBACK_SALT

    return ProxySettings(
        env=env_mode,
        mask_salt=SecretStr(effective_salt),
        sqlite_url=os.environ.get("ZENITH_SQLITE_URL", "sqlite:///data/bank_sqlite.db"),
        postgres_url=os.environ.get(
            "ZENITH_POSTGRES_URL",
            "postgresql+psycopg://bank:bankpass@localhost:5432/bankdb",
        ),
        mysql_url=os.environ.get(
            "ZENITH_MYSQL_URL",
            "mysql+pymysql://root:bankpass@localhost:3306/bankdb",
        ),
        audit_db_path=Path(os.environ.get("ZENITH_AUDIT_DB_PATH", "data/audit.db")),
        scanner_sample_size=int(os.environ.get("ZENITH_SCANNER_SAMPLE_SIZE", "100")),
        default_query_limit=int(os.environ.get("ZENITH_DEFAULT_QUERY_LIMIT", "500")),
    )
