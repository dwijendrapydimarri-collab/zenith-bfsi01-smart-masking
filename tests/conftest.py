"""Pytest fixtures for ZENITH 2K26 BFSI-01 red-team, parity, and zero-mutation tests."""

from __future__ import annotations

import logging
import socket
from collections.abc import Iterator
from pathlib import Path
from typing import Final

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.engine import Engine, make_url

from api.app import create_app
from core.config import ProxySettings, load_settings
from core.models import DatabaseChecksum, Dialect, SensitivityCatalog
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
_NETWORK_DIALECT_PORTS: Final[dict[Dialect, int]] = {"postgres": 5432, "mysql": 3306}
_TCP_PROBE_TIMEOUT_SECONDS: Final[float] = 0.5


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
def sqlite_db_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Allocate an isolated temporary SQLite banking database file for tests."""
    return tmp_path_factory.mktemp("bank_db") / "bank_test.db"


@pytest.fixture(scope="session")
def sqlite_settings(
    sqlite_db_path: Path,
    tmp_path_factory: pytest.TempPathFactory,
    test_salt: str,
) -> ProxySettings:
    """Build isolated ProxySettings backed by temporary SQLite and audit databases."""
    base = load_settings()
    audit_path = tmp_path_factory.mktemp("audit_db") / "audit.db"
    return ProxySettings(
        env="test",
        mask_salt=SecretStr(test_salt),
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
