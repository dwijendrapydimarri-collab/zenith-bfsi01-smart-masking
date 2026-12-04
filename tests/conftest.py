"""Pytest fixtures for ZENITH 2K26 BFSI-01 red-team, parity, and zero-mutation tests."""

from __future__ import annotations

import logging
import socket
from collections.abc import Iterator
from pathlib import Path
from typing import Final

import psycopg
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.engine import Engine, make_url

from api.app import create_app
from core.audit import PostgresAuditBackend
from core.auth import create_hs256_token
from core.config import ProxySettings, _normalize_pg_target, load_settings
from core.models import DatabaseChecksum, Dialect, Role, SensitivityCatalog
from core.scanner import scan_database
from db.adapters import (
    build_dsn,
    compute_db_checksum,
    create_readonly_engine,
    create_seeder_engine,
)
from db.seed import DEFAULT_TX_COUNT, seed_database

_LOGGER: Final[logging.Logger] = logging.getLogger(__name__)
_TEST_SALT: Final[str] = "zenith-bfsi01-redteam-test-salt-2026"
_TEST_JWT_SECRET: Final[str] = "zenith-bfsi01-redteam-jwt-secret-2026"
_ALL_ROLES: Final[tuple[Role, ...]] = ("dba", "auditor", "analyst", "support")
_NETWORK_DIALECT_PORTS: Final[dict[Dialect, int]] = {"postgres": 5432, "mysql": 3306}
_TCP_PROBE_TIMEOUT_SECONDS: Final[float] = 0.5


def make_auth_headers(
    role: Role,
    sub: str = "test-user",
    secret: str = _TEST_JWT_SECRET,
    ttl_seconds: int = 3600,
) -> dict[str, str]:
    """Build signed HS256 Authorization Bearer headers for the requested role."""
    token = create_hs256_token(
        sub=sub,
        role=role,
        secret=secret,
        ttl_seconds=ttl_seconds,
    )
    return {"Authorization": f"Bearer {token}"}


@pytest.hookimpl(tryfirst=True)
def pytest_configure(config: pytest.Config) -> None:
    """Keep pytest temporary databases inside workspace .pytest_cache when basetemp is unset."""
    if not getattr(config.option, "basetemp", None):
        workspace_tmp = Path(__file__).resolve().parent.parent / ".pytest_cache" / "basetemp"
        workspace_tmp.parent.mkdir(parents=True, exist_ok=True)
        config.option.basetemp = str(workspace_tmp)


def _probe_live_network_dialect(
    dialect: Dialect,
    settings: ProxySettings,
) -> Engine | None:
    """Return a seeded read-only Engine for postgres/mysql if reachable, else None."""
    if dialect == "sqlite":
        return None

    dsn_rw = build_dsn(dialect, settings, read_only=False)
    parsed = make_url(dsn_rw)
    host = parsed.host
    port = parsed.port or _NETWORK_DIALECT_PORTS.get(dialect)
    if not host or port is None:
        return None

    try:
        with socket.create_connection((host, port), timeout=_TCP_PROBE_TIMEOUT_SECONDS):
            pass
    except OSError:
        return None

    seeder: Engine | None = None
    ro_engine: Engine | None = None
    try:
        seeder = create_seeder_engine(dialect, dsn_rw)
        with seeder.connect() as conn:
            conn.execute(text("SELECT 1"))
        seed_database(seeder, tx_count=DEFAULT_TX_COUNT, seed=2026)
        seeder.dispose()
        seeder = None

        dsn_ro = build_dsn(dialect, settings, read_only=True)
        ro_engine = create_readonly_engine(dialect, dsn_ro)
        with ro_engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return ro_engine
    except Exception as exc:  # noqa: BLE001
        _LOGGER.info(
            "Skipping live '%s' parity fixture (%s)", dialect, type(exc).__name__
        )
        if seeder is not None:
            seeder.dispose()
        if ro_engine is not None:
            ro_engine.dispose()
        return None


@pytest.fixture(scope="session")
def test_salt() -> str:
    """Return the deterministic deployment salt used across test assertions."""
    return _TEST_SALT


@pytest.fixture(scope="session")
def test_jwt_secret() -> str:
    """Return the deterministic HS256 JWT secret used across test assertions."""
    return _TEST_JWT_SECRET


@pytest.fixture(scope="session")
def role_headers(test_jwt_secret: str) -> dict[Role, dict[str, str]]:
    """Pre-signed Authorization Bearer headers for all four RBAC roles."""
    return {
        role: make_auth_headers(role=role, sub=f"test-{role}", secret=test_jwt_secret)
        for role in _ALL_ROLES
    }


@pytest.fixture(scope="session")
def sqlite_db_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Allocate an isolated temporary SQLite banking database file for tests."""
    return tmp_path_factory.mktemp("bank_db") / "bank_test.db"


@pytest.fixture(scope="session")
def sqlite_settings(
    sqlite_db_path: Path,
    tmp_path_factory: pytest.TempPathFactory,
    test_salt: str,
    test_jwt_secret: str,
) -> ProxySettings:
    """Build isolated ProxySettings backed by temporary SQLite and audit databases."""
    base = load_settings()
    audit_path = tmp_path_factory.mktemp("audit_db") / "audit.db"
    return ProxySettings(
        env="test",
        mask_salt=SecretStr(test_salt),
        jwt_secret=SecretStr(test_jwt_secret),
        min_k_anonymity=5,
        sqlite_url=f"sqlite:///{sqlite_db_path.as_posix()}",
        postgres_url=base.postgres_url,
        mysql_url=base.mysql_url,
        audit_db_path=audit_path,
        scanner_sample_size=100,
        default_query_limit=500,
    )


@pytest.fixture(scope="session")
def seeded_sqlite_engine(sqlite_settings: ProxySettings) -> Iterator[Engine]:
    """Seed an isolated SQLite database once and yield a strictly read-only Engine."""
    seeder_dsn = build_dsn("sqlite", sqlite_settings, read_only=False)
    seeder_engine = create_seeder_engine("sqlite", seeder_dsn)
    try:
        seed_database(seeder_engine, tx_count=DEFAULT_TX_COUNT, seed=2026)
    finally:
        seeder_engine.dispose()

    ro_dsn = build_dsn("sqlite", sqlite_settings, read_only=True)
    ro_engine = create_readonly_engine("sqlite", ro_dsn)
    try:
        yield ro_engine
    finally:
        ro_engine.dispose()


@pytest.fixture(scope="session")
def pre_suite_checksum(seeded_sqlite_engine: Engine) -> DatabaseChecksum:
    """Capture the baseline SHA-256 checksum immediately after deterministic seeding."""
    return compute_db_checksum(seeded_sqlite_engine, "sqlite")


@pytest.fixture(scope="session")
def sqlite_catalog(
    seeded_sqlite_engine: Engine,
    pre_suite_checksum: DatabaseChecksum,
) -> SensitivityCatalog:
    """Scan the seeded SQLite database once into a cached SensitivityCatalog."""
    _ = pre_suite_checksum
    return scan_database(seeded_sqlite_engine, "sqlite", sample_size=100)


@pytest.fixture(scope="session")
def catalogs_by_dialect(
    sqlite_catalog: SensitivityCatalog,
) -> dict[Dialect, SensitivityCatalog]:
    """Construct dialect-tagged SensitivityCatalog views for offline AST parity tests."""
    return {
        "sqlite": sqlite_catalog,
        "postgres": sqlite_catalog.model_copy(update={"dialect": "postgres"}),
        "mysql": sqlite_catalog.model_copy(update={"dialect": "mysql"}),
    }


@pytest.fixture(scope="session")
def live_dialect_engines(
    sqlite_settings: ProxySettings,
    seeded_sqlite_engine: Engine,
    pre_suite_checksum: DatabaseChecksum,
) -> Iterator[dict[Dialect, Engine]]:
    """Yield active read-only engines for SQLite plus reachable Postgres/MySQL targets."""
    _ = pre_suite_checksum
    engines: dict[Dialect, Engine] = {"sqlite": seeded_sqlite_engine}
    extra_engines: list[Engine] = []

    for dialect in ("postgres", "mysql"):
        live_engine = _probe_live_network_dialect(dialect, sqlite_settings)
        if live_engine is not None:
            engines[dialect] = live_engine
            extra_engines.append(live_engine)

    try:
        yield engines
    finally:
        for eng in extra_engines:
            eng.dispose()


@pytest.fixture(scope="session")
def api_client(
    sqlite_settings: ProxySettings,
    pre_suite_checksum: DatabaseChecksum,
) -> Iterator[TestClient]:
    """Yield a FastAPI TestClient wired to isolated temporary SQLite and audit stores."""
    _ = pre_suite_checksum
    app = create_app(sqlite_settings)
    with TestClient(app) as client:
        yield client


def _to_psycopg_conninfo(raw_url: str) -> str:
    """Convert an SQLAlchemy PostgreSQL URL into a libpq/psycopg conninfo string."""
    parsed = make_url(raw_url)
    return parsed.set(drivername="postgresql").render_as_string(hide_password=False)


def _reset_pg_audit_tables(audit_pg_url: str) -> None:
    """Drop WORM-protected audit tables cleanly because DELETE/TRUNCATE triggers block them."""
    conninfo = _to_psycopg_conninfo(audit_pg_url)
    with psycopg.connect(conninfo, autocommit=True, connect_timeout=5) as conn:
        with conn.cursor() as cur:
            cur.execute(
                "DROP TABLE IF EXISTS audit_entries, idempotency_records, column_overrides CASCADE"
            )
            cur.execute(
                "DROP FUNCTION IF EXISTS prevent_audit_entries_mutation() CASCADE"
            )


@pytest.fixture(scope="session")
def live_audit_postgres_url() -> str | None:
    """Return a verified live PostgreSQL auditdb URL if reachable, else None."""
    base = load_settings()
    candidate: str | None = base.audit_postgres_url

    if candidate is None:
        bank_parsed = make_url(base.postgres_url)
        bank_host = bank_parsed.host
        bank_port = bank_parsed.port or 5432
        if not bank_host:
            return None
        try:
            with socket.create_connection(
                (bank_host, bank_port), timeout=_TCP_PROBE_TIMEOUT_SECONDS
            ):
                pass
        except OSError:
            return None
        candidate = bank_parsed.set(database="auditdb").render_as_string(
            hide_password=False
        )

    if _normalize_pg_target(candidate) == _normalize_pg_target(base.postgres_url):
        raise AssertionError(
            "ZENITH_AUDIT_POSTGRES_URL must target a separate database from postgres_url"
        )

    parsed = make_url(candidate)
    host = parsed.host
    port = parsed.port or 5432
    if not host:
        return None

    try:
        with socket.create_connection((host, port), timeout=_TCP_PROBE_TIMEOUT_SECONDS):
            pass
    except OSError:
        return None

    try:
        conninfo = _to_psycopg_conninfo(candidate)
        with psycopg.connect(conninfo, connect_timeout=2) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                cur.fetchone()
        return candidate
    except Exception as exc:  # noqa: BLE001
        _LOGGER.info(
            "Skipping live PostgreSQL auditdb fixture (%s)", type(exc).__name__
        )
        return None


@pytest.fixture(scope="function")
def pg_audit_backend(
    live_audit_postgres_url: str | None,
    sqlite_settings: ProxySettings,
) -> Iterator[PostgresAuditBackend]:
    """Yield a clean schema-initialized PostgresAuditBackend backed by live auditdb."""
    if live_audit_postgres_url is None:
        pytest.skip("Live PostgreSQL auditdb is not reachable")

    _reset_pg_audit_tables(live_audit_postgres_url)
    backend = PostgresAuditBackend(
        live_audit_postgres_url,
        bank_postgres_url=sqlite_settings.postgres_url,
    )
    try:
        backend.init_schema()
        yield backend
    finally:
        backend.close()
        _reset_pg_audit_tables(live_audit_postgres_url)
