"""FastAPI proxy service wiring AST validation, read-only execution, masking, and audit."""

from __future__ import annotations

import argparse
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
import logging
import math
import socket
import threading
import time
from typing import cast

import uvicorn
from fastapi import FastAPI, Query, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import SQLAlchemyError

from core.ast_guard import validate_and_resolve
from core.audit import AuditLogger, IdempotencyConflictError, hash_query
from core.auth import (
    AuthError,
    JWTClaims,
    create_hs256_token,
    extract_bearer_token,
    verify_hs256_token,
)
from core.config import ProxySettings, load_settings
from core.masker import apply_masking
from core.models import (
    AuditEntry,
    AuditVerifyResult,
    BulkheadSlotSnapshot,
    CatalogGraphResponse,
    CatalogSummary,
    CellValue,
    CircuitBreakerDialectSnapshot,
    ColumnOverrideRecord,
    ColumnOverrideRequest,
    DatabaseChecksum,
    Dialect,
    EvidencePackResponse,
    ForeignKeyEdge,
    HealthResponse,
    IdempotencyRecord,
    MetricsSnapshot,
    ProjectedColumn,
    QueryRequest,
    QueryResponse,
    RateLimiterSnapshot,
    ResilienceSnapshot,
    Role,
    SensitivityCatalog,
    SensitivityTag,
    TokenRequest,
    TokenResponse,
)
from core.resilience import (
    BulkheadManager,
    DialectCircuitBreaker,
    MetricsRegistry,
    TokenBucketRateLimiter,
)
from core.scanner import apply_catalog_overrides, build_catalog_graph, scan_database
from db.adapters import (
    build_dsn,
    compute_db_checksum,
    create_readonly_engine,
    execute_readonly_query,
    inspect_foreign_keys,
)

_LOGGER = logging.getLogger(__name__)
_ALL_DIALECTS: tuple[Dialect, ...] = ("sqlite", "postgres", "mysql")
_ALL_SENSITIVITY_TAGS: tuple[SensitivityTag, ...] = (
    "PII_HIGH",
    "FINANCIAL_CONFIDENTIAL",
    "PSEUDO_KEY",
    "PUBLIC",
)
_AUDITOR_OR_DBA_ROLES: tuple[Role, ...] = ("auditor", "dba")
_DEFAULT_PORTS: dict[Dialect, int] = {"postgres": 5432, "mysql": 3306}
_TCP_PROBE_TIMEOUT_SECONDS: float = 0.35


@dataclass
class ProxyState:
    """In-memory runtime state managed across the FastAPI lifespan."""

    settings: ProxySettings
    audit_logger: AuditLogger
    rate_limiter: TokenBucketRateLimiter
    circuit_breaker: DialectCircuitBreaker
    bulkhead: BulkheadManager
    metrics: MetricsRegistry
    engines: dict[Dialect, Engine] = field(default_factory=dict)
    catalogs: dict[Dialect, SensitivityCatalog] = field(default_factory=dict)
    fk_edges: dict[Dialect, list[ForeignKeyEdge]] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)
    catalog_locks: dict[Dialect, threading.Lock] = field(
        default_factory=lambda: {d: threading.Lock() for d in _ALL_DIALECTS}
    )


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
    """Initialize a read-only engine, SensitivityCatalog, and FK graph for dialect if reachable."""
    dsn = build_dsn(dialect, state.settings, read_only=True)
    if not _is_network_endpoint_reachable(dialect, dsn):
        return False

    dialect_lock = state.catalog_locks[dialect]
    with dialect_lock:
        engine: Engine | None = None
        try:
            engine = create_readonly_engine(dialect, dsn)
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            overrides = state.audit_logger.list_overrides(dialect=dialect)
            catalog = scan_database(
                engine,
                dialect,
                sample_size=state.settings.scanner_sample_size,
                overrides=overrides,
            )
            fk_edges = inspect_foreign_keys(engine)
        except Exception as exc:  # noqa: BLE001
            _LOGGER.warning(
                "Dialect '%s' initialization skipped (%s)", dialect, type(exc).__name__
            )
            if engine is not None:
                engine.dispose()
            return False

        with state.lock:
            old_engine = state.engines.get(dialect)
            state.engines[dialect] = engine
            state.catalogs[dialect] = catalog
            state.fk_edges[dialect] = fk_edges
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
        dialect_lock = state.catalog_locks[dialect]
        need_reprobe = False
        with dialect_lock:
            with state.lock:
                current_engine = state.engines.get(dialect)
            if current_engine is None:
                need_reprobe = True
            else:
                try:
                    overrides = state.audit_logger.list_overrides(dialect=dialect)
                    refreshed = scan_database(
                        current_engine,
                        dialect,
                        sample_size=state.settings.scanner_sample_size,
                        overrides=overrides,
                    )
                    fk_edges = inspect_foreign_keys(current_engine)
                except Exception as exc:  # noqa: BLE001
                    _LOGGER.warning(
                        "Catalog refresh failed for '%s' (%s)", dialect, type(exc).__name__
                    )
                    return None
                with state.lock:
                    state.catalogs[dialect] = refreshed
                    state.fk_edges[dialect] = fk_edges
                return current_engine, refreshed

        if need_reprobe:
            if not _probe_and_init_dialect(state, dialect):
                return None
            with state.lock:
                reprobed_engine = state.engines.get(dialect)
                reprobed_catalog = state.catalogs.get(dialect)
            if reprobed_engine is None or reprobed_catalog is None:
                return None
            return reprobed_engine, reprobed_catalog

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
            state.fk_edges.pop(dialect, None)
        if stale is not None:
            stale.dispose()
        return False


def _get_cached_fk_edges(state: ProxyState, dialect: Dialect) -> list[ForeignKeyEdge]:
    """Return a shallow copy of cached ForeignKeyEdge entries for dialect."""
    with state.lock:
        return list(state.fk_edges.get(dialect, []))


def _sync_breaker_metrics(state: ProxyState) -> None:
    """Synchronize current circuit breaker states onto Prometheus gauge metrics."""
    for dialect in _ALL_DIALECTS:
        state.metrics.set_circuit_breaker_state(
            dialect,
            state.circuit_breaker.get_state(dialect),
        )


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


def _error_response(
    status_code: int,
    code: str,
    detail: str,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    """Construct a structured JSON error response."""
    return JSONResponse(
        status_code=status_code,
        content={"detail": detail, "code": code},
        headers=headers,
    )


def _authenticate_request(request: Request, state: ProxyState) -> JWTClaims:
    """Extract and verify HS256 JWT Bearer claims from the incoming request."""
    token = extract_bearer_token(request.headers.get("authorization"))
    return verify_hs256_token(token, state.settings.jwt_secret.get_secret_value())


def _require_roles(claims: JWTClaims, allowed_roles: tuple[Role, ...]) -> JSONResponse | None:
    """Return an HTTP 403 JSONResponse if claims.role is outside allowed_roles."""
    if claims.role not in allowed_roles:
        return _error_response(
            403,
            "INSUFFICIENT_ROLE",
            f"Role '{claims.role}' is not authorized to access this endpoint",
        )
    return None


def _save_idempotency_or_conflict(
    *,
    state: ProxyState,
    request_id: str | None,
    role: Role,
    dialect: Dialect,
    query_sha256: str,
    status_code: int,
    response_body: QueryResponse,
    created_at: str,
) -> JSONResponse | None:
    """Persist an IdempotencyRecord when request_id is supplied, returning 409 on conflict."""
    if request_id is None:
        return None
    record = IdempotencyRecord(
        request_id=request_id,
        role=role,
        dialect=dialect,
        query_sha256=query_sha256,
        status_code=status_code,
        response=response_body,
        created_at=created_at,
    )
    try:
        state.audit_logger.save_idempotency_record(record)
    except IdempotencyConflictError:
        return _error_response(
            409,
            "IDEMPOTENCY_CONFLICT",
            f"Idempotency conflict for X-Request-Id '{request_id}'",
        )
    return None


def _build_blocked_response(
    *,
    state: ProxyState,
    role: Role,
    dialect: Dialect,
    query_sha256: str,
    block_reason: str,
    latency_ms: float,
    state_trace: list[str],
    status_code: int = 403,
    request_id: str | None = None,
) -> JSONResponse:
    """Log a blocked query to AuditLogger and build a structured QueryResponse."""
    entry = state.audit_logger.log_event(
        role=role,
        dialect=dialect,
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
        role=role,
        dialect=dialect,
        query_sha256=query_sha256,
        columns=[],
        masked_columns=[],
        lineage=[],
        rows=[],
        row_count=0,
        latency_ms=latency_ms,
        entry_hash=entry.entry_hash,
        state_trace=state_trace,
    )
    if status_code in (200, 403) and request_id is not None:
        conflict_resp = _save_idempotency_or_conflict(
            state=state,
            request_id=request_id,
            role=role,
            dialect=dialect,
            query_sha256=query_sha256,
            status_code=status_code,
            response_body=body,
            created_at=entry.timestamp,
        )
        if conflict_resp is not None:
            return conflict_resp
    return JSONResponse(status_code=status_code, content=body.model_dump(mode="json"))


def _build_catalog_summary(catalog: SensitivityCatalog) -> CatalogSummary:
    """Summarize table, column, sensitivity tag, free-text, and override counts."""
    tag_counts: dict[SensitivityTag, int] = {tag: 0 for tag in _ALL_SENSITIVITY_TAGS}
    column_count = 0
    free_text_columns = 0
    override_count = 0
    for table_schema in catalog.tables.values():
        for col in table_schema.columns:
            column_count += 1
            tag_counts[col.tag] = tag_counts.get(col.tag, 0) + 1
            if col.is_free_text:
                free_text_columns += 1
            if col.override_applied:
                override_count += 1
    return CatalogSummary(
        dialect=catalog.dialect,
        generated_at=catalog.generated_at,
        table_count=len(catalog.tables),
        column_count=column_count,
        tag_counts=tag_counts,
        free_text_columns=free_text_columns,
        override_count=override_count,
    )


def _get_state(request: Request) -> ProxyState:
    """Retrieve initialized ProxyState from FastAPI application state."""
    return cast(ProxyState, request.app.state.proxy)


def create_app(settings: ProxySettings | None = None) -> FastAPI:
    """Construct and configure the ZENITH 2K26 BFSI-01 FastAPI application."""
    configured_settings = settings

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        active_settings = configured_settings or load_settings()
        audit_logger = AuditLogger.from_settings(active_settings)
        rate_limiter = TokenBucketRateLimiter(
            rps=active_settings.rate_limit_rps,
            burst=active_settings.rate_limit_burst,
        )
        circuit_breaker = DialectCircuitBreaker(
            failure_threshold=active_settings.circuit_breaker_failure_threshold,
            cooldown_seconds=active_settings.circuit_breaker_cooldown_seconds,
            dialects=_ALL_DIALECTS,
        )
        bulkhead = BulkheadManager(
            max_concurrency=active_settings.bulkhead_max_concurrency,
        )
        metrics = MetricsRegistry(dialects=_ALL_DIALECTS)
        state = ProxyState(
            settings=active_settings,
            audit_logger=audit_logger,
            rate_limiter=rate_limiter,
            circuit_breaker=circuit_breaker,
            bulkhead=bulkhead,
            metrics=metrics,
        )
        for dialect in _ALL_DIALECTS:
            _probe_and_init_dialect(state, dialect)
        _sync_breaker_metrics(state)
        application.state.proxy = state
        try:
            yield
        finally:
            with state.lock:
                engines_to_dispose = list(state.engines.values())
                state.engines.clear()
                state.catalogs.clear()
                state.fk_edges.clear()
            for engine in engines_to_dispose:
                engine.dispose()
            state.audit_logger.close()

    fastapi_app = FastAPI(
        title="ZENITH 2K26 BFSI-01 SQL Masking Proxy",
        version="1.0.0",
        lifespan=lifespan,
    )

    @fastapi_app.exception_handler(AuthError)
    def handle_auth_error(_request: Request, exc: AuthError) -> JSONResponse:
        """Return HTTP 401 with WWW-Authenticate: Bearer on JWT/Auth failures."""
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.message, "code": exc.code},
            headers={"WWW-Authenticate": "Bearer"},
        )

    @fastapi_app.post("/auth/token", response_model=TokenResponse)
    def post_auth_token(
        payload: TokenRequest,
        request: Request,
    ) -> TokenResponse | JSONResponse:
        """Issue a signed HS256 JWT token for dev/test environments only."""
        state = _get_state(request)
        if state.settings.env == "prod":
            return _error_response(
                403,
                "TOKEN_ENDPOINT_DISABLED",
                "Token issuance endpoint is disabled in prod",
            )
        ttl = (
            payload.ttl_seconds
            if payload.ttl_seconds is not None
            else state.settings.jwt_ttl_seconds
        )
        now = int(time.time())
        token = create_hs256_token(
            sub=payload.sub,
            role=payload.role,
            secret=state.settings.jwt_secret.get_secret_value(),
            ttl_seconds=ttl,
            now=now,
        )
        return TokenResponse(
            access_token=token,
            token_type="bearer",
            sub=payload.sub,
            role=payload.role,
            iat=now,
            exp=now + ttl,
            expires_in=ttl,
        )

    @fastapi_app.post(
        "/query",
        response_model=QueryResponse,
        responses={
            401: {"description": "Authentication required or invalid JWT"},
            403: {"model": QueryResponse},
            409: {"description": "X-Request-Id idempotency conflict"},
            429: {"description": "Token-bucket rate limit exceeded"},
            503: {"description": "Bulkhead saturated, circuit open, or dialect unavailable"},
        },
    )
    def post_query(payload: QueryRequest, request: Request) -> QueryResponse | JSONResponse:
        """Validate SQL via AST guard, execute read-only, mask cells, and audit log."""
        started_at = time.perf_counter()
        state = _get_state(request)
        claims = _authenticate_request(request, state)
        effective_role: Role = claims.role
        q_sha256 = hash_query(payload.sql)

        if payload.role is not None and payload.role != effective_role:
            latency_ms = round((time.perf_counter() - started_at) * 1000.0, 3)
            state.metrics.record_blocked(
                effective_role, payload.dialect, "ROLE_SPOOF_MISMATCH"
            )
            state.metrics.record_query(
                effective_role, payload.dialect, "blocked", latency_ms
            )
            return _build_blocked_response(
                state=state,
                role=effective_role,
                dialect=payload.dialect,
                query_sha256=q_sha256,
                block_reason=(
                    f"ROLE_SPOOF_MISMATCH: requested role '{payload.role}' "
                    f"does not match authenticated JWT role '{effective_role}'"
                ),
                latency_ms=latency_ms,
                state_trace=["AUTHENTICATED", "AUDITED"],
                status_code=403,
            )

        raw_request_id = request.headers.get("x-request-id")
        request_id = (
            raw_request_id.strip()
            if raw_request_id is not None and raw_request_id.strip()
            else None
        )
        if request_id is not None:
            existing = state.audit_logger.get_idempotency_record(request_id)
            if existing is not None:
                if (existing.role, existing.dialect, existing.query_sha256) == (
                    effective_role,
                    payload.dialect,
                    q_sha256,
                ):
                    return JSONResponse(
                        status_code=existing.status_code,
                        content=existing.response.model_dump(mode="json"),
                    )
                return _error_response(
                    409,
                    "IDEMPOTENCY_CONFLICT",
                    f"Idempotency conflict for X-Request-Id '{request_id}'",
                )

        allowed, retry_after = state.rate_limiter.allow(claims.sub, effective_role)
        if not allowed:
            latency_ms = round((time.perf_counter() - started_at) * 1000.0, 3)
            state.metrics.record_rate_limited(effective_role)
            state.metrics.record_query(
                effective_role, payload.dialect, "rate_limited", latency_ms
            )
            retry_after_header = str(max(1, math.ceil(retry_after)))
            return _error_response(
                429,
                "RATE_LIMITED",
                "Rate limit exceeded",
                headers={"Retry-After": retry_after_header},
            )

        state_trace: list[str] = ["AUTHENTICATED", "RATE_CHECKED"]

        with state.lock:
            engine = state.engines.get(payload.dialect)
            catalog = state.catalogs.get(payload.dialect)

        if engine is None or catalog is None:
            if state.circuit_breaker.get_state(payload.dialect) == "OPEN":
                _sync_breaker_metrics(state)
                latency_ms = round((time.perf_counter() - started_at) * 1000.0, 3)
                state.metrics.record_query(
                    effective_role, payload.dialect, "circuit_open", latency_ms
                )
                return _error_response(
                    503,
                    "CIRCUIT_BREAKER_OPEN",
                    f"Circuit breaker OPEN for dialect '{payload.dialect}'",
                )
            if not state.circuit_breaker.before_call(payload.dialect):
                _sync_breaker_metrics(state)
                latency_ms = round((time.perf_counter() - started_at) * 1000.0, 3)
                state.metrics.record_query(
                    effective_role, payload.dialect, "circuit_open", latency_ms
                )
                return _error_response(
                    503,
                    "CIRCUIT_BREAKER_OPEN",
                    f"Circuit breaker OPEN for dialect '{payload.dialect}'",
                )
            try:
                ready = _ensure_dialect_ready(state, payload.dialect)
            except Exception:
                state.circuit_breaker.record_failure(payload.dialect)
                _sync_breaker_metrics(state)
                raise
            if ready is None:
                state.circuit_breaker.record_failure(payload.dialect)
                _sync_breaker_metrics(state)
                latency_ms = round((time.perf_counter() - started_at) * 1000.0, 3)
                state.metrics.record_blocked(
                    effective_role, payload.dialect, "DIALECT_UNAVAILABLE"
                )
                state.metrics.record_query(
                    effective_role, payload.dialect, "error", latency_ms
                )
                return _build_blocked_response(
                    state=state,
                    role=effective_role,
                    dialect=payload.dialect,
                    query_sha256=q_sha256,
                    block_reason=f"Target dialect '{payload.dialect}' is unavailable",
                    latency_ms=latency_ms,
                    state_trace=[*state_trace, "DIALECT_UNAVAILABLE", "AUDITED"],
                    status_code=503,
                )
            state.circuit_breaker.record_success(payload.dialect)
            _sync_breaker_metrics(state)
            engine, catalog = ready

        decision = validate_and_resolve(
            sql=payload.sql,
            dialect=payload.dialect,
            role=effective_role,
            catalog=catalog,
            min_k_anonymity=state.settings.min_k_anonymity,
        )
        if not decision.allowed:
            block_reason = decision.block_reason or "Blocked by AST security guard"
            is_parse_block = block_reason.startswith(
                ("Empty SQL", "SQL parse error:", "Only single-statement")
            )
            blocked_trace = (
                [*state_trace, "PARSE_BLOCKED", "AUDITED"]
                if is_parse_block
                else [*state_trace, "PARSED", "POLICY_BLOCKED", "AUDITED"]
            )
            latency_ms = round((time.perf_counter() - started_at) * 1000.0, 3)
            state.metrics.record_blocked(
                effective_role, payload.dialect, "AST_POLICY_BLOCK"
            )
            state.metrics.record_query(
                effective_role, payload.dialect, "blocked", latency_ms
            )
            return _build_blocked_response(
                state=state,
                role=effective_role,
                dialect=payload.dialect,
                query_sha256=q_sha256,
                block_reason=block_reason,
                latency_ms=latency_ms,
                state_trace=blocked_trace,
                status_code=403,
                request_id=request_id,
            )

        state_trace.extend(["PARSED", "POLICY_CHECKED"])

        if not state.bulkhead.acquire(payload.dialect, effective_role):
            latency_ms = round((time.perf_counter() - started_at) * 1000.0, 3)
            state.metrics.record_query(
                effective_role, payload.dialect, "bulkhead_saturated", latency_ms
            )
            return _error_response(
                503,
                "BULKHEAD_SATURATED",
                "Concurrency bulkhead saturated",
            )

        try:
            if not state.circuit_breaker.before_call(payload.dialect):
                _sync_breaker_metrics(state)
                latency_ms = round((time.perf_counter() - started_at) * 1000.0, 3)
                state.metrics.record_query(
                    effective_role, payload.dialect, "circuit_open", latency_ms
                )
                return _error_response(
                    503,
                    "CIRCUIT_BREAKER_OPEN",
                    f"Circuit breaker OPEN for dialect '{payload.dialect}'",
                )

            executable_sql = decision.rewritten_sql or payload.sql
            try:
                raw_cols, raw_rows = execute_readonly_query(engine, executable_sql)
            except SQLAlchemyError as exc:
                state.circuit_breaker.record_failure(payload.dialect)
                _sync_breaker_metrics(state)
                latency_ms = round((time.perf_counter() - started_at) * 1000.0, 3)
                state.metrics.record_blocked(
                    effective_role, payload.dialect, "EXECUTION_FAILED"
                )
                state.metrics.record_query(
                    effective_role, payload.dialect, "error", latency_ms
                )
                return _build_blocked_response(
                    state=state,
                    role=effective_role,
                    dialect=payload.dialect,
                    query_sha256=q_sha256,
                    block_reason=f"Read-only query execution rejected ({type(exc).__name__})",
                    latency_ms=latency_ms,
                    state_trace=[*state_trace, "EXECUTION_FAILED", "AUDITED"],
                    status_code=503,
                )
            except Exception:
                state.circuit_breaker.record_failure(payload.dialect)
                _sync_breaker_metrics(state)
                raise
            else:
                state.circuit_breaker.record_success(payload.dialect)
                _sync_breaker_metrics(state)
                state_trace.append("EXECUTED_RO")
        finally:
            state.bulkhead.release(payload.dialect, effective_role)

        columns, aligned_rows = _align_rows_to_projections(
            raw_cols,
            raw_rows,
            decision.projections,
        )
        masked_rows, masked_columns = apply_masking(
            rows=aligned_rows,
            projections=decision.projections,
            role=effective_role,
            mask_salt=state.settings.mask_salt.get_secret_value(),
        )
        state_trace.append("MASKED")

        latency_ms = round((time.perf_counter() - started_at) * 1000.0, 3)
        entry = state.audit_logger.log_event(
            role=effective_role,
            dialect=payload.dialect,
            query_sha256=q_sha256,
            masked_columns=masked_columns,
            blocked=False,
            block_reason=None,
            row_count=len(masked_rows),
            latency_ms=latency_ms,
        )
        state_trace.append("AUDITED")
        state.metrics.record_query(
            effective_role, payload.dialect, "allowed", latency_ms
        )

        body = QueryResponse(
            allowed=True,
            blocked=False,
            block_reason=None,
            role=effective_role,
            dialect=payload.dialect,
            query_sha256=q_sha256,
            columns=columns,
            masked_columns=masked_columns,
            lineage=decision.projections,
            rows=masked_rows,
            row_count=len(masked_rows),
            latency_ms=latency_ms,
            entry_hash=entry.entry_hash,
            state_trace=state_trace,
        )
        conflict_resp = _save_idempotency_or_conflict(
            state=state,
            request_id=request_id,
            role=effective_role,
            dialect=payload.dialect,
            query_sha256=q_sha256,
            status_code=200,
            response_body=body,
            created_at=entry.timestamp,
        )
        if conflict_resp is not None:
            return conflict_resp
        return body

    @fastapi_app.get("/catalog", response_model=SensitivityCatalog)
    def get_catalog(
        request: Request,
        dialect: Dialect = "sqlite",
        refresh: bool = False,
    ) -> SensitivityCatalog | JSONResponse:
        """Return the cached or refreshed SensitivityCatalog for the selected dialect."""
        state = _get_state(request)
        _authenticate_request(request, state)
        ready = _ensure_dialect_ready(state, dialect, refresh_catalog=refresh)
        if ready is None:
            return _error_response(
                503,
                "DIALECT_UNAVAILABLE",
                f"Catalog unavailable: dialect '{dialect}' is not connected",
            )
        return ready[1]

    @fastapi_app.get("/catalog/graph", response_model=CatalogGraphResponse)
    def get_catalog_graph(
        request: Request,
        dialect: Dialect = "sqlite",
        refresh: bool = False,
    ) -> CatalogGraphResponse | JSONResponse:
        """Return the entity and foreign-key sensitivity lineage graph for dialect."""
        state = _get_state(request)
        _authenticate_request(request, state)
        ready = _ensure_dialect_ready(state, dialect, refresh_catalog=refresh)
        if ready is None:
            return _error_response(
                503,
                "DIALECT_UNAVAILABLE",
                f"Catalog unavailable: dialect '{dialect}' is not connected",
            )
        fk_edges = _get_cached_fk_edges(state, dialect)
        return build_catalog_graph(ready[1], fk_edges)

    @fastapi_app.post("/catalog/override", response_model=ColumnOverrideRecord)
    def post_catalog_override(
        payload: ColumnOverrideRequest,
        request: Request,
    ) -> ColumnOverrideRecord | JSONResponse:
        """Persist a Centaur sensitivity tag override and refresh the cached catalog."""
        started_at = time.perf_counter()
        state = _get_state(request)
        claims = _authenticate_request(request, state)
        role_err = _require_roles(claims, _AUDITOR_OR_DBA_ROLES)
        if role_err is not None:
            return role_err

        ready = _ensure_dialect_ready(state, payload.dialect)
        if ready is None:
            return _error_response(
                503,
                "DIALECT_UNAVAILABLE",
                f"Catalog unavailable: dialect '{payload.dialect}' is not connected",
            )

        with state.catalog_locks[payload.dialect]:
            with state.lock:
                catalog = state.catalogs.get(payload.dialect) or ready[1]

            table_schema = catalog.get_table(payload.table_name)
            col_cls = (
                table_schema.get_column(payload.column_name)
                if table_schema is not None
                else None
            )
            if table_schema is None or col_cls is None:
                return _error_response(
                    404,
                    "COLUMN_NOT_FOUND",
                    (
                        f"Column '{payload.table_name}.{payload.column_name}' "
                        f"not found in dialect '{payload.dialect}'"
                    ),
                )

            canon_table = table_schema.table_name.lower()
            canon_col = col_cls.column_name.lower()
            now_iso = datetime.now(timezone.utc).isoformat()
            latency_ms = round((time.perf_counter() - started_at) * 1000.0, 3)

            override_digest = hash_query(
                f"CATALOG_OVERRIDE:{payload.dialect}:{canon_table}.{canon_col}:"
                f"{payload.tag}:{payload.reason}"
            )
            audit_entry = state.audit_logger.log_event(
                role=claims.role,
                dialect=payload.dialect,
                query_sha256=override_digest,
                masked_columns=[f"{canon_table}.{canon_col}"],
                blocked=False,
                block_reason=None,
                row_count=1,
                latency_ms=latency_ms,
                timestamp=now_iso,
            )

            record = ColumnOverrideRecord(
                dialect=payload.dialect,
                table_name=canon_table,
                column_name=canon_col,
                tag=payload.tag,
                is_free_text=payload.is_free_text,
                is_numeric_financial=payload.is_numeric_financial,
                reason=payload.reason,
                overridden_by=claims.sub,
                overridden_role=claims.role,
                updated_at=now_iso,
                audit_entry_hash=audit_entry.entry_hash,
            )
            saved_record = state.audit_logger.upsert_override(record)
            overrides = state.audit_logger.list_overrides(dialect=payload.dialect)
            updated_catalog = apply_catalog_overrides(catalog, overrides)
            with state.lock:
                state.catalogs[payload.dialect] = updated_catalog

        return saved_record

    @fastapi_app.get("/audit", response_model=list[AuditEntry])
    def get_audit(
        request: Request,
        limit: int = Query(default=100, ge=1, le=5000),
        offset: int = Query(default=0, ge=0),
    ) -> list[AuditEntry] | JSONResponse:
        """Return paginated chronological audit log entries (auditor/dba only)."""
        state = _get_state(request)
        claims = _authenticate_request(request, state)
        role_err = _require_roles(claims, _AUDITOR_OR_DBA_ROLES)
        if role_err is not None:
            return role_err
        return state.audit_logger.list_entries(limit=limit, offset=offset)

    @fastapi_app.get("/audit/verify", response_model=AuditVerifyResult)
    def get_audit_verify(request: Request) -> AuditVerifyResult | JSONResponse:
        """Verify end-to-end cryptographic hash-chain integrity (auditor/dba only)."""
        state = _get_state(request)
        claims = _authenticate_request(request, state)
        role_err = _require_roles(claims, _AUDITOR_OR_DBA_ROLES)
        if role_err is not None:
            return role_err
        return state.audit_logger.verify_audit_chain()

    @fastapi_app.get("/audit/evidence-pack", response_model=EvidencePackResponse)
    def get_audit_evidence_pack(
        request: Request,
    ) -> EvidencePackResponse | JSONResponse:
        """Return deterministic compliance evidence pack (auditor/dba only)."""
        state = _get_state(request)
        claims = _authenticate_request(request, state)
        role_err = _require_roles(claims, _AUDITOR_OR_DBA_ROLES)
        if role_err is not None:
            return role_err

        with state.lock:
            engines_snapshot = dict(state.engines)
            catalogs_snapshot = dict(state.catalogs)

        db_checksums: dict[Dialect, DatabaseChecksum] = {}
        for dialect, engine in engines_snapshot.items():
            try:
                db_checksums[dialect] = compute_db_checksum(engine, dialect)
            except SQLAlchemyError as exc:
                _LOGGER.warning(
                    "Checksum skipped for dialect '%s' (%s)",
                    dialect,
                    type(exc).__name__,
                )

        catalog_summaries: dict[Dialect, CatalogSummary] = {
            dialect: _build_catalog_summary(catalog)
            for dialect, catalog in catalogs_snapshot.items()
        }

        _sync_breaker_metrics(state)
        resilience_snapshot = ResilienceSnapshot(
            rate_limiter=RateLimiterSnapshot.model_validate(
                state.rate_limiter.snapshot()
            ),
            circuit_breaker={
                key: CircuitBreakerDialectSnapshot.model_validate(val)
                for key, val in state.circuit_breaker.snapshot().items()
            },
            bulkhead={
                key: BulkheadSlotSnapshot.model_validate(val)
                for key, val in state.bulkhead.snapshot().items()
            },
        )
        metrics_snapshot = MetricsSnapshot.model_validate(state.metrics.snapshot())

        return EvidencePackResponse(
            generated_at=datetime.now(timezone.utc).isoformat(),
            generated_by=claims.sub,
            generated_role=claims.role,
            env=state.settings.env,
            audit_backend=state.audit_logger.backend_name,
            audit_verification=state.audit_logger.verify_audit_chain(),
            db_checksums=db_checksums,
            catalog_summaries=catalog_summaries,
            overrides=state.audit_logger.list_overrides(),
            resilience=resilience_snapshot,
            metrics=metrics_snapshot,
        )

    @fastapi_app.get("/metrics")
    def get_metrics(request: Request) -> Response:
        """Expose Prometheus 0.0.4 text telemetry metrics without authentication."""
        state = _get_state(request)
        _sync_breaker_metrics(state)
        return Response(
            content=state.metrics.render_prometheus(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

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
