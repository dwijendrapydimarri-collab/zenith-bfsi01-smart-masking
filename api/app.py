"""FastAPI proxy service wiring AST validation, read-only execution, masking, and audit."""

from __future__ import annotations

import argparse
import logging
import socket
import threading
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field

import uvicorn
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import SQLAlchemyError

from core.ast_guard import validate_and_resolve
from core.audit import AuditLogger, hash_query
from core.config import ProxySettings, load_settings
from core.masker import apply_masking
from core.models import (
    AuditEntry,
    AuditVerifyResult,
    CellValue,
    Dialect,
    HealthResponse,
    ProjectedColumn,
    QueryRequest,
    QueryResponse,
    SensitivityCatalog,
)
from core.scanner import scan_database
from db.adapters import build_dsn, create_readonly_engine, execute_readonly_query

_LOGGER = logging.getLogger(__name__)
_ALL_DIALECTS: tuple[Dialect, ...] = ("sqlite", "postgres", "mysql")
_DEFAULT_PORTS: dict[Dialect, int] = {"postgres": 5432, "mysql": 3306}
_TCP_PROBE_TIMEOUT_SECONDS: float = 0.35


@dataclass
class ProxyState:
    """In-memory runtime state managed across the FastAPI lifespan."""

    settings: ProxySettings
    audit_logger: AuditLogger
    engines: dict[Dialect, Engine] = field(default_factory=dict)
    catalogs: dict[Dialect, SensitivityCatalog] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)


def _is_network_endpoint_reachable(dialect: Dialect, dsn: str) -> bool:
    """Quick TCP reachability pre-check so stopped Docker engines fail fast."""
    if dialect == "sqlite":
        return True
    parsed = make_url(dsn)
    host = parsed.host
    if not host:
        return False
    port = parsed.port or _DEFAULT_PORTS.get(dialect)
    if port is None:
        return False
    try:
        with socket.create_connection((host, port), timeout=_TCP_PROBE_TIMEOUT_SECONDS):
            return True
    except OSError:
        return False


def _probe_and_init_dialect(state: ProxyState, dialect: Dialect) -> bool:
    """Initialize a read-only engine and SensitivityCatalog for dialect if reachable."""
    dsn = build_dsn(dialect, state.settings, read_only=True)
    if not _is_network_endpoint_reachable(dialect, dsn):
        return False

    engine: Engine | None = None
    try:
        engine = create_readonly_engine(dialect, dsn)
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        catalog = scan_database(
            engine,
            dialect,
            sample_size=state.settings.scanner_sample_size,
        )
    except Exception as exc:  # noqa: BLE001
        _LOGGER.warning("Dialect '%s' initialization skipped (%s)", dialect, type(exc).__name__)
        if engine is not None:
            engine.dispose()
        return False

    with state.lock:
        old_engine = state.engines.get(dialect)
        state.engines[dialect] = engine
        state.catalogs[dialect] = catalog
    if old_engine is not None and old_engine is not engine:
        old_engine.dispose()
    return True


def _ensure_dialect_ready(
    state: ProxyState,
    dialect: Dialect,
    *,
    refresh_catalog: bool = False,
) -> tuple[Engine, SensitivityCatalog] | None:
    """Return active (Engine, SensitivityCatalog) for dialect, initializing lazily if needed."""
    with state.lock:
        engine = state.engines.get(dialect)
        catalog = state.catalogs.get(dialect)

    if engine is None or catalog is None:
        if not _probe_and_init_dialect(state, dialect):
            return None
        with state.lock:
            engine = state.engines.get(dialect)
            catalog = state.catalogs.get(dialect)
        if engine is None or catalog is None:
            return None
        return engine, catalog

    if refresh_catalog:
        try:
            refreshed = scan_database(
                engine,
                dialect,
                sample_size=state.settings.scanner_sample_size,
            )
        except Exception as exc:  # noqa: BLE001
            _LOGGER.warning(
                "Catalog refresh failed for '%s' (%s)", dialect, type(exc).__name__
            )
            return None
        with state.lock:
            state.catalogs[dialect] = refreshed
        return engine, refreshed

    return engine, catalog


def _check_dialect_health(state: ProxyState, dialect: Dialect) -> bool:
    """Check whether dialect currently answers SELECT 1 on its read-only engine."""
    with state.lock:
        engine = state.engines.get(dialect)
    if engine is None:
        return _probe_and_init_dialect(state, dialect)

    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except Exception:  # noqa: BLE001
        with state.lock:
            stale = state.engines.pop(dialect, None)
            state.catalogs.pop(dialect, None)
        if stale is not None:
            stale.dispose()
        return False


def _align_rows_to_projections(
    raw_cols: list[str],
    raw_rows: list[dict[str, CellValue]],
    projections: list[ProjectedColumn],
) -> tuple[list[str], list[dict[str, CellValue]]]:
    """Align driver-specific column keys with AST GuardDecision.projections."""
    if not projections:
        return raw_cols, raw_rows
    if len(raw_cols) != len(projections):
        return raw_cols, raw_rows

    target_cols = [proj.output_name for proj in projections]
    if raw_cols == target_cols:
        return target_cols, raw_rows

    aligned_rows: list[dict[str, CellValue]] = []
    for row in raw_rows:
        aligned_row: dict[str, CellValue] = {}
        for raw_col, target_col in zip(raw_cols, target_cols, strict=True):
            aligned_row[target_col] = row.get(raw_col)
        aligned_rows.append(aligned_row)
    return target_cols, aligned_rows


def _build_blocked_response(
    *,
    state: ProxyState,
    payload: QueryRequest,
    query_sha256: str,
    block_reason: str,
    started_at: float,
) -> JSONResponse:
    """Log a blocked query to AuditLogger and build an HTTP 403 QueryResponse."""
    latency_ms = round((time.perf_counter() - started_at) * 1000.0, 3)
    entry = state.audit_logger.log_event(
        role=payload.role,
        dialect=payload.dialect,
        query_sha256=query_sha256,
        masked_columns=[],
        blocked=True,
        block_reason=block_reason,
        row_count=0,
        latency_ms=latency_ms,
    )
    body = QueryResponse(
        allowed=False,
        blocked=True,
        block_reason=block_reason,
        role=payload.role,
        dialect=payload.dialect,
        query_sha256=query_sha256,
        columns=[],
        masked_columns=[],
        lineage=[],
        rows=[],
        row_count=0,
        latency_ms=latency_ms,
        entry_hash=entry.entry_hash,
    )
    return JSONResponse(status_code=403, content=body.model_dump(mode="json"))


def _get_state(request: Request) -> ProxyState:
    """Retrieve initialized ProxyState from FastAPI application state."""
    return request.app.state.proxy


def create_app(settings: ProxySettings | None = None) -> FastAPI:
    """Construct and configure the ZENITH 2K26 BFSI-01 FastAPI application."""
    configured_settings = settings

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        active_settings = configured_settings or load_settings()
        audit_logger = AuditLogger(active_settings.audit_db_path)
        state = ProxyState(settings=active_settings, audit_logger=audit_logger)
        for dialect in _ALL_DIALECTS:
            _probe_and_init_dialect(state, dialect)
        application.state.proxy = state
        try:
            yield
        finally:
            with state.lock:
                engines_to_dispose = list(state.engines.values())
                state.engines.clear()
                state.catalogs.clear()
            for engine in engines_to_dispose:
                engine.dispose()

    fastapi_app = FastAPI(
        title="ZENITH 2K26 BFSI-01 SQL Masking Proxy",
        version="0.1.0",
        lifespan=lifespan,
    )

    @fastapi_app.post(
        "/query",
        response_model=QueryResponse,
        responses={403: {"model": QueryResponse}},
    )
    def post_query(payload: QueryRequest, request: Request) -> QueryResponse | JSONResponse:
        """Validate SQL via AST guard, execute read-only, mask cells, and audit log."""
        started_at = time.perf_counter()
        state = _get_state(request)
        q_sha256 = hash_query(payload.sql)

        ready = _ensure_dialect_ready(state, payload.dialect)
        if ready is None:
            return _build_blocked_response(
                state=state,
                payload=payload,
                query_sha256=q_sha256,
                block_reason=f"Target dialect '{payload.dialect}' is unavailable",
                started_at=started_at,
            )
        engine, catalog = ready

        decision = validate_and_resolve(
            sql=payload.sql,
            dialect=payload.dialect,
            role=payload.role,
            catalog=catalog,
        )
        if not decision.allowed:
            return _build_blocked_response(
                state=state,
                payload=payload,
                query_sha256=q_sha256,
                block_reason=decision.block_reason or "Blocked by AST security guard",
                started_at=started_at,
            )

        executable_sql = decision.rewritten_sql or payload.sql
        try:
            raw_cols, raw_rows = execute_readonly_query(engine, executable_sql)
        except SQLAlchemyError as exc:
            return _build_blocked_response(
                state=state,
                payload=payload,
                query_sha256=q_sha256,
                block_reason=f"Read-only query execution rejected ({type(exc).__name__})",
                started_at=started_at,
            )

        columns, aligned_rows = _align_rows_to_projections(
            raw_cols,
            raw_rows,
            decision.projections,
        )
        masked_rows, masked_columns = apply_masking(
            rows=aligned_rows,
            projections=decision.projections,
            role=payload.role,
            mask_salt=state.settings.mask_salt.get_secret_value(),
        )

        latency_ms = round((time.perf_counter() - started_at) * 1000.0, 3)
        entry = state.audit_logger.log_event(
            role=payload.role,
            dialect=payload.dialect,
            query_sha256=q_sha256,
            masked_columns=masked_columns,
            blocked=False,
            block_reason=None,
            row_count=len(masked_rows),
            latency_ms=latency_ms,
        )
        return QueryResponse(
            allowed=True,
            blocked=False,
            block_reason=None,
            role=payload.role,
            dialect=payload.dialect,
            query_sha256=q_sha256,
            columns=columns,
            masked_columns=masked_columns,
            lineage=decision.projections,
            rows=masked_rows,
            row_count=len(masked_rows),
            latency_ms=latency_ms,
            entry_hash=entry.entry_hash,
        )

    @fastapi_app.get("/catalog", response_model=SensitivityCatalog)
    def get_catalog(
        request: Request,
        dialect: Dialect = "sqlite",
        refresh: bool = False,
    ) -> SensitivityCatalog:
        """Return the cached or refreshed SensitivityCatalog for the selected dialect."""
        state = _get_state(request)
        ready = _ensure_dialect_ready(state, dialect, refresh_catalog=refresh)
        if ready is None:
            raise HTTPException(
                status_code=503,
                detail=f"Catalog unavailable: dialect '{dialect}' is not connected",
            )
        return ready[1]

    @fastapi_app.get("/audit", response_model=list[AuditEntry])
    def get_audit(
        request: Request,
        limit: int = Query(default=100, ge=1, le=5000),
        offset: int = Query(default=0, ge=0),
    ) -> list[AuditEntry]:
        """Return paginated chronological audit log entries."""
        state = _get_state(request)
        return state.audit_logger.list_entries(limit=limit, offset=offset)

    @fastapi_app.get("/audit/verify", response_model=AuditVerifyResult)
    def get_audit_verify(request: Request) -> AuditVerifyResult:
        """Verify end-to-end cryptographic hash-chain integrity of audit.db."""
        state = _get_state(request)
        return state.audit_logger.verify_audit_chain()

    @fastapi_app.get("/health", response_model=HealthResponse)
    def get_health(request: Request) -> HealthResponse:
        """Report dialect connectivity and audit hash-chain verification health."""
        state = _get_state(request)
        dialects: dict[Dialect, bool] = {
            dialect: _check_dialect_health(state, dialect)
            for dialect in _ALL_DIALECTS
        }
        verify_res = state.audit_logger.verify_audit_chain()
        status = "ok" if dialects.get("sqlite", False) and verify_res.valid else "degraded"
        return HealthResponse(
            status=status,
            dialects=dialects,
            audit_chain_valid=verify_res.valid,
        )

    return fastapi_app


app = create_app()


def main(argv: list[str] | None = None) -> None:
    """Serve the ZENITH 2K26 BFSI-01 FastAPI proxy via Uvicorn."""
    parser = argparse.ArgumentParser(
        description="Run ZENITH 2K26 BFSI-01 SQL masking proxy API."
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000)")
    args = parser.parse_args(argv)
    uvicorn.run(app, host=args.host, port=int(args.port))


if __name__ == "__main__":
    main()
