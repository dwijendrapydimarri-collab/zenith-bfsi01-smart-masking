"""Typed runtime configuration for the ZENITH 2K26 BFSI-01 proxy."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    field_validator,
    model_validator,
)
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError

from core.models import Dialect

_DEV_FALLBACK_SALT = "zenith-bfsi01-dev-salt-do-not-use-in-prod"
_DEV_FALLBACK_JWT_SECRET = "zenith-bfsi01-dev-jwt-secret-do-not-use-in-prod"
EnvironmentMode = Literal["dev", "test", "prod"]
AuditBackendMode = Literal["auto", "sqlite", "postgres"]


def _normalize_pg_target(raw_url: str) -> tuple[str, int, str]:
    """Parse and canonicalize a PostgreSQL URL to (host, port, database)."""
    try:
        parsed = make_url(raw_url)
    except ArgumentError as exc:
        raise ValueError(f"Invalid PostgreSQL URL: {exc}") from exc

    if parsed.get_backend_name() not in ("postgres", "postgresql"):
        raise ValueError(
            f"audit_postgres_url must use a PostgreSQL backend, got {parsed.get_backend_name()!r}"
        )

    query_host_raw = parsed.query.get("host")
    if isinstance(query_host_raw, (tuple, list)):
        query_host = query_host_raw[0] if query_host_raw else ""
    else:
        query_host = str(query_host_raw) if query_host_raw is not None else ""

    raw_host = (parsed.host or query_host or "localhost").strip().lower()
    host = "localhost" if raw_host in ("localhost", "127.0.0.1", "::1") else raw_host
    port = parsed.port or 5432
    database = (parsed.database or "").strip().strip("/")
    if not database:
        raise ValueError("audit_postgres_url must include a non-empty database name")
    return (host, port, database)


class ProxySettings(BaseModel):
    """Validated runtime settings loaded from environment variables."""

    model_config = ConfigDict(frozen=True)

    env: EnvironmentMode = "dev"
    mask_salt: SecretStr
    jwt_secret: SecretStr = Field(
        default_factory=lambda: SecretStr(_DEV_FALLBACK_JWT_SECRET)
    )
    jwt_ttl_seconds: int = Field(default=3600, ge=60, le=86400)
    min_k_anonymity: int = Field(default=5, ge=2, le=1000)
    sqlite_url: str = "sqlite:///data/bank_sqlite.db"
    postgres_url: str = "postgresql+psycopg://bank:bankpass@localhost:5432/bankdb"
    mysql_url: str = "mysql+pymysql://root:bankpass@localhost:3306/bankdb"
    audit_db_path: Path = Path("data/audit.db")
    audit_postgres_url: str | None = None
    audit_backend: AuditBackendMode = "auto"
    scanner_sample_size: int = Field(default=100, ge=1, le=5000)
    default_query_limit: int = Field(default=500, ge=1, le=50000)
    rate_limit_rps: float = Field(default=30.0, gt=0.0, allow_inf_nan=False)
    rate_limit_burst: int = Field(default=60, ge=1)
    circuit_breaker_failure_threshold: int = Field(default=5, ge=1)
    circuit_breaker_cooldown_seconds: float = Field(
        default=30.0, gt=0.0, allow_inf_nan=False
    )
    bulkhead_max_concurrency: int = Field(default=16, ge=1)

    @field_validator("audit_postgres_url", mode="before")
    @classmethod
    def _normalize_audit_postgres_url(cls, value: object) -> object:
        if isinstance(value, str):
            stripped = value.strip()
            return stripped or None
        return value

    @model_validator(mode="after")
    def _validate_security_and_isolation(self) -> ProxySettings:
        if self.env == "prod":
            salt_val = self.mask_salt.get_secret_value().strip()
            if not salt_val or salt_val == _DEV_FALLBACK_SALT or len(salt_val) < 16:
                raise ValueError(
                    "mask_salt must be explicitly set (>=16 chars, not dev fallback) when env='prod'"
                )
            jwt_val = self.jwt_secret.get_secret_value().strip()
            if not jwt_val or jwt_val == _DEV_FALLBACK_JWT_SECRET or len(jwt_val) < 16:
                raise ValueError(
                    "jwt_secret must be explicitly set (>=16 chars, not dev fallback) when env='prod'"
                )

        if self.audit_backend == "postgres" and self.audit_postgres_url is None:
            raise ValueError(
                "audit_postgres_url must be configured when audit_backend='postgres'"
            )

        if self.audit_postgres_url is not None:
            audit_target = _normalize_pg_target(self.audit_postgres_url)
            try:
                bank_target: tuple[str, int, str] | None = _normalize_pg_target(
                    self.postgres_url
                )
            except ValueError:
                bank_target = None
            if bank_target is not None and audit_target == bank_target:
                raise ValueError(
                    "audit_postgres_url must point to a separate database from postgres_url "
                    "(e.g. auditdb vs bankdb)"
                )

        return self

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

    raw_jwt_secret = os.environ.get("ZENITH_JWT_SECRET", "").strip()
    if env_mode == "prod":
        if (
            not raw_jwt_secret
            or raw_jwt_secret == _DEV_FALLBACK_JWT_SECRET
            or len(raw_jwt_secret) < 16
        ):
            raise ValueError(
                "ZENITH_JWT_SECRET must be explicitly set (>=16 chars) when ZENITH_ENV=prod"
            )
    effective_jwt_secret = raw_jwt_secret or _DEV_FALLBACK_JWT_SECRET

    raw_audit_backend = os.environ.get("ZENITH_AUDIT_BACKEND", "auto").strip().lower()
    if raw_audit_backend not in ("auto", "sqlite", "postgres"):
        raise ValueError(f"Unsupported ZENITH_AUDIT_BACKEND value: {raw_audit_backend!r}")
    audit_backend_mode: AuditBackendMode = raw_audit_backend  # type: ignore[assignment]

    return ProxySettings(
        env=env_mode,
        mask_salt=SecretStr(effective_salt),
        jwt_secret=SecretStr(effective_jwt_secret),
        jwt_ttl_seconds=int(os.environ.get("ZENITH_JWT_TTL_SECONDS", "3600")),
        min_k_anonymity=int(os.environ.get("ZENITH_MIN_K_ANONYMITY", "5")),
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
        audit_postgres_url=os.environ.get("ZENITH_AUDIT_POSTGRES_URL"),
        audit_backend=audit_backend_mode,
        scanner_sample_size=int(os.environ.get("ZENITH_SCANNER_SAMPLE_SIZE", "100")),
        default_query_limit=int(os.environ.get("ZENITH_DEFAULT_QUERY_LIMIT", "500")),
        rate_limit_rps=float(os.environ.get("ZENITH_RATE_LIMIT_RPS", "30.0")),
        rate_limit_burst=int(os.environ.get("ZENITH_RATE_LIMIT_BURST", "60")),
        circuit_breaker_failure_threshold=int(
            os.environ.get("ZENITH_CB_FAILURE_THRESHOLD", "5")
        ),
        circuit_breaker_cooldown_seconds=float(
            os.environ.get("ZENITH_CB_COOLDOWN_SECONDS", "30.0")
        ),
        bulkhead_max_concurrency=int(
            os.environ.get("ZENITH_BULKHEAD_MAX_CONCURRENCY", "16")
        ),
    )
