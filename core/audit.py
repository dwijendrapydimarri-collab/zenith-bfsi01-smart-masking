"""Pluggable WORM hash-chained audit store, idempotency cache, and override persistence."""

from __future__ import annotations

import hashlib
import json
import math
import queue
import secrets
import sqlite3
import threading
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Final, LiteralString, Protocol, cast, runtime_checkable

import psycopg
from psycopg.pq import TransactionStatus
from sqlalchemy.engine import make_url

from core.config import ProxySettings, _normalize_pg_target
from core.models import (
    AuditEntry,
    AuditVerifyResult,
    ColumnOverrideRecord,
    Dialect,
    IdempotencyRecord,
    QueryResponse,
    Role,
    SensitivityTag,
)

GENESIS_HASH: Final[str] = "0" * 64
PG_AUDIT_LOCK_KEY: Final[int] = 73019283

# ---------------------------------------------------------------------------
# SQLite static SQL constants
# ---------------------------------------------------------------------------

_SQLITE_SCHEMA_SQL: Final[LiteralString] = """
CREATE TABLE IF NOT EXISTS audit_entries (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    role TEXT NOT NULL,
    dialect TEXT NOT NULL,
    query_sha256 TEXT NOT NULL,
    masked_columns_json TEXT NOT NULL,
    blocked INTEGER NOT NULL,
    block_reason TEXT,
    row_count INTEGER NOT NULL,
    latency_ms REAL NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_audit_no_update
BEFORE UPDATE ON audit_entries
BEGIN
    SELECT RAISE(ABORT, 'immutable audit log');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete
BEFORE DELETE ON audit_entries
BEGIN
    SELECT RAISE(ABORT, 'immutable audit log');
END;

CREATE TABLE IF NOT EXISTS idempotency_records (
    request_id TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    dialect TEXT NOT NULL,
    query_sha256 TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS column_overrides (
    override_id INTEGER PRIMARY KEY AUTOINCREMENT,
    dialect TEXT NOT NULL,
    table_name TEXT NOT NULL,
    column_name TEXT NOT NULL,
    tag TEXT NOT NULL,
    is_free_text INTEGER,
    is_numeric_financial INTEGER,
    reason TEXT NOT NULL,
    overridden_by TEXT NOT NULL,
    overridden_role TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    audit_entry_hash TEXT,
    UNIQUE (dialect, table_name, column_name)
);
"""

_SQLITE_SELECT_TAIL_SQL: Final[LiteralString] = (
    "SELECT seq, entry_hash FROM audit_entries ORDER BY seq DESC LIMIT 1"
)

_SQLITE_INSERT_AUDIT_SQL: Final[LiteralString] = """
INSERT INTO audit_entries (
    seq,
    timestamp,
    role,
    dialect,
    query_sha256,
    masked_columns_json,
    blocked,
    block_reason,
    row_count,
    latency_ms,
    prev_hash,
    entry_hash
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""

_SQLITE_LIST_AUDIT_SQL: Final[LiteralString] = """
SELECT
    seq,
    timestamp,
    role,
    dialect,
    query_sha256,
    masked_columns_json,
    blocked,
    block_reason,
    row_count,
    latency_ms,
    prev_hash,
    entry_hash
FROM audit_entries
ORDER BY seq ASC
LIMIT ? OFFSET ?
"""

_SQLITE_VERIFY_AUDIT_SQL: Final[LiteralString] = """
SELECT
    seq,
    timestamp,
    role,
    dialect,
    query_sha256,
    masked_columns_json,
    blocked,
    block_reason,
    row_count,
    latency_ms,
    prev_hash,
    entry_hash
FROM audit_entries
ORDER BY seq ASC
"""

_SQLITE_GET_IDEMPOTENCY_SQL: Final[LiteralString] = """
SELECT
    request_id,
    role,
    dialect,
    query_sha256,
    status_code,
    response_json,
    created_at
FROM idempotency_records
WHERE request_id = ?
"""

_SQLITE_CHECK_IDEMPOTENCY_SQL: Final[LiteralString] = """
SELECT role, dialect, query_sha256
FROM idempotency_records
WHERE request_id = ?
"""

_SQLITE_INSERT_IDEMPOTENCY_SQL: Final[LiteralString] = """
INSERT INTO idempotency_records (
    request_id,
    role,
    dialect,
    query_sha256,
    status_code,
    response_json,
    created_at
) VALUES (?, ?, ?, ?, ?, ?, ?)
"""

_SQLITE_UPSERT_OVERRIDE_SQL: Final[LiteralString] = """
INSERT INTO column_overrides (
    dialect,
    table_name,
    column_name,
    tag,
    is_free_text,
    is_numeric_financial,
    reason,
    overridden_by,
    overridden_role,
    updated_at,
    audit_entry_hash
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(dialect, table_name, column_name) DO UPDATE SET
    tag = excluded.tag,
    is_free_text = excluded.is_free_text,
    is_numeric_financial = excluded.is_numeric_financial,
    reason = excluded.reason,
    overridden_by = excluded.overridden_by,
    overridden_role = excluded.overridden_role,
    updated_at = excluded.updated_at,
    audit_entry_hash = excluded.audit_entry_hash
RETURNING override_id
"""

_SQLITE_LIST_OVERRIDES_ALL_SQL: Final[LiteralString] = """
SELECT
    override_id,
    dialect,
    table_name,
    column_name,
    tag,
    is_free_text,
    is_numeric_financial,
    reason,
    overridden_by,
    overridden_role,
    updated_at,
    audit_entry_hash
FROM column_overrides
ORDER BY override_id ASC
"""

_SQLITE_LIST_OVERRIDES_BY_DIALECT_SQL: Final[LiteralString] = """
SELECT
    override_id,
    dialect,
    table_name,
    column_name,
    tag,
    is_free_text,
    is_numeric_financial,
    reason,
    overridden_by,
    overridden_role,
    updated_at,
    audit_entry_hash
FROM column_overrides
WHERE dialect = ?
ORDER BY override_id ASC
"""

# ---------------------------------------------------------------------------
# PostgreSQL static SQL constants
# ---------------------------------------------------------------------------

_PG_SET_TX_REPEATABLE_READ_RO_SQL: Final[LiteralString] = (
    "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"
)
_PG_SET_TX_READ_ONLY_SQL: Final[LiteralString] = "SET TRANSACTION READ ONLY"
_PG_SET_LOCAL_STATEMENT_TIMEOUT_SQL: Final[LiteralString] = (
    "SET LOCAL statement_timeout = '15s'"
)
_PG_SET_LOCAL_LOCK_TIMEOUT_SQL: Final[LiteralString] = (
    "SET LOCAL lock_timeout = '10s'"
)
_PG_ADVISORY_LOCK_SQL: Final[LiteralString] = (
    "SELECT pg_advisory_xact_lock(73019283)"
)

_PG_CREATE_AUDIT_TABLE_SQL: Final[LiteralString] = """
CREATE TABLE IF NOT EXISTS audit_entries (
    seq BIGINT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    role TEXT NOT NULL CHECK (role IN ('dba', 'auditor', 'analyst', 'support')),
    dialect TEXT NOT NULL CHECK (dialect IN ('sqlite', 'postgres', 'mysql')),
    query_sha256 TEXT NOT NULL CHECK (char_length(btrim(query_sha256)) > 0),
    masked_columns JSONB NOT NULL CHECK (jsonb_typeof(masked_columns) = 'array'),
    blocked BOOLEAN NOT NULL,
    block_reason TEXT,
    row_count BIGINT NOT NULL CHECK (row_count >= 0),
    latency_ms DOUBLE PRECISION NOT NULL CHECK (latency_ms >= 0),
    prev_hash TEXT NOT NULL CHECK (char_length(prev_hash) = 64),
    entry_hash TEXT NOT NULL UNIQUE CHECK (char_length(entry_hash) = 64)
)
"""

_PG_CREATE_AUDIT_IDX_ROLE_DIALECT_SEQ_SQL: Final[LiteralString] = """
CREATE INDEX IF NOT EXISTS idx_audit_entries_role_dialect_seq
    ON audit_entries (role, dialect, seq DESC)
"""

_PG_CREATE_AUDIT_IDX_BLOCKED_SEQ_SQL: Final[LiteralString] = """
CREATE INDEX IF NOT EXISTS idx_audit_entries_blocked_seq
    ON audit_entries (seq DESC)
    WHERE blocked IS TRUE
"""

_PG_CREATE_AUDIT_IDX_RECORDED_AT_SQL: Final[LiteralString] = """
CREATE INDEX IF NOT EXISTS idx_audit_entries_recorded_at
    ON audit_entries (recorded_at DESC)
"""

_PG_CREATE_WORM_FUNCTION_SQL: Final[LiteralString] = """
CREATE OR REPLACE FUNCTION prevent_audit_entries_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'immutable audit log: % on audit_entries is prohibited', TG_OP;
END;
$$
"""

_PG_CREATE_WORM_TRIGGERS_SQL: Final[LiteralString] = """
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_trigger AS t
        WHERE t.tgrelid = 'audit_entries'::regclass
          AND t.tgname = 'trg_audit_entries_immutable'
          AND NOT t.tgisinternal
    ) THEN
        CREATE TRIGGER trg_audit_entries_immutable
        BEFORE UPDATE OR DELETE ON audit_entries
        FOR EACH ROW
        EXECUTE FUNCTION prevent_audit_entries_mutation();
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_trigger AS t
        WHERE t.tgrelid = 'audit_entries'::regclass
          AND t.tgname = 'trg_audit_entries_no_truncate'
          AND NOT t.tgisinternal
    ) THEN
        CREATE TRIGGER trg_audit_entries_no_truncate
        BEFORE TRUNCATE ON audit_entries
        FOR EACH STATEMENT
        EXECUTE FUNCTION prevent_audit_entries_mutation();
    END IF;
END
$$
"""

_PG_CREATE_IDEMPOTENCY_TABLE_SQL: Final[LiteralString] = """
CREATE TABLE IF NOT EXISTS idempotency_records (
    request_id TEXT PRIMARY KEY CHECK (char_length(btrim(request_id)) > 0),
    role TEXT NOT NULL CHECK (role IN ('dba', 'auditor', 'analyst', 'support')),
    dialect TEXT NOT NULL CHECK (dialect IN ('sqlite', 'postgres', 'mysql')),
    query_sha256 TEXT NOT NULL CHECK (char_length(btrim(query_sha256)) > 0),
    status_code INTEGER NOT NULL CHECK (status_code BETWEEN 100 AND 599),
    response_json JSONB NOT NULL,
    created_at TEXT NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
)
"""

_PG_CREATE_IDEMPOTENCY_IDX_SQL: Final[LiteralString] = """
CREATE INDEX IF NOT EXISTS idx_idempotency_records_recorded_at
    ON idempotency_records (recorded_at DESC)
"""

_PG_CREATE_OVERRIDES_TABLE_SQL: Final[LiteralString] = """
CREATE TABLE IF NOT EXISTS column_overrides (
    override_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    dialect TEXT NOT NULL CHECK (dialect IN ('sqlite', 'postgres', 'mysql')),
    table_name TEXT NOT NULL CHECK (char_length(btrim(table_name)) > 0),
    column_name TEXT NOT NULL CHECK (char_length(btrim(column_name)) > 0),
    tag TEXT NOT NULL CHECK (
        tag IN ('PII_HIGH', 'FINANCIAL_CONFIDENTIAL', 'PSEUDO_KEY', 'PUBLIC')
    ),
    is_free_text BOOLEAN,
    is_numeric_financial BOOLEAN,
    reason TEXT NOT NULL CHECK (char_length(btrim(reason)) > 0),
    overridden_by TEXT NOT NULL CHECK (char_length(btrim(overridden_by)) > 0),
    overridden_role TEXT NOT NULL CHECK (
        overridden_role IN ('dba', 'auditor', 'analyst', 'support')
    ),
    updated_at TEXT NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    audit_entry_hash TEXT,
    CONSTRAINT uq_column_overrides_target UNIQUE (dialect, table_name, column_name)
)
"""

_PG_SCHEMA_STATEMENTS: Final[tuple[LiteralString, ...]] = (
    _PG_CREATE_AUDIT_TABLE_SQL,
    _PG_CREATE_AUDIT_IDX_ROLE_DIALECT_SEQ_SQL,
    _PG_CREATE_AUDIT_IDX_BLOCKED_SEQ_SQL,
    _PG_CREATE_AUDIT_IDX_RECORDED_AT_SQL,
    _PG_CREATE_WORM_FUNCTION_SQL,
    _PG_CREATE_WORM_TRIGGERS_SQL,
    _PG_CREATE_IDEMPOTENCY_TABLE_SQL,
    _PG_CREATE_IDEMPOTENCY_IDX_SQL,
    _PG_CREATE_OVERRIDES_TABLE_SQL,
)

_PG_SELECT_TAIL_SQL: Final[LiteralString] = (
    "SELECT seq, entry_hash FROM audit_entries ORDER BY seq DESC LIMIT 1"
)

_PG_INSERT_AUDIT_SQL: Final[LiteralString] = """
INSERT INTO audit_entries (
    seq,
    timestamp,
    role,
    dialect,
    query_sha256,
    masked_columns,
    blocked,
    block_reason,
    row_count,
    latency_ms,
    prev_hash,
    entry_hash
) VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s, %s)
"""

_PG_LIST_AUDIT_SQL: Final[LiteralString] = """
SELECT
    seq,
    timestamp,
    role,
    dialect,
    query_sha256,
    masked_columns,
    blocked,
    block_reason,
    row_count,
    latency_ms,
    prev_hash,
    entry_hash
FROM audit_entries
ORDER BY seq ASC
LIMIT %s OFFSET %s
"""

_PG_VERIFY_AUDIT_SQL: Final[LiteralString] = """
SELECT
    seq,
    timestamp,
    role,
    dialect,
    query_sha256,
    masked_columns,
    blocked,
    block_reason,
    row_count,
    latency_ms,
    prev_hash,
    entry_hash
FROM audit_entries
ORDER BY seq ASC
"""

_PG_GET_IDEMPOTENCY_SQL: Final[LiteralString] = """
SELECT
    request_id,
    role,
    dialect,
    query_sha256,
    status_code,
    response_json,
    created_at
FROM idempotency_records
WHERE request_id = %s
"""

_PG_INSERT_IDEMPOTENCY_SQL: Final[LiteralString] = """
INSERT INTO idempotency_records (
    request_id,
    role,
    dialect,
    query_sha256,
    status_code,
    response_json,
    created_at
) VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s)
ON CONFLICT (request_id) DO NOTHING
RETURNING request_id
"""

_PG_CHECK_IDEMPOTENCY_SQL: Final[LiteralString] = """
SELECT role, dialect, query_sha256
FROM idempotency_records
WHERE request_id = %s
"""

_PG_UPSERT_OVERRIDE_SQL: Final[LiteralString] = """
INSERT INTO column_overrides (
    dialect,
    table_name,
    column_name,
    tag,
    is_free_text,
    is_numeric_financial,
    reason,
    overridden_by,
    overridden_role,
    updated_at,
    audit_entry_hash
) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
ON CONFLICT (dialect, table_name, column_name) DO UPDATE SET
    tag = EXCLUDED.tag,
    is_free_text = EXCLUDED.is_free_text,
    is_numeric_financial = EXCLUDED.is_numeric_financial,
    reason = EXCLUDED.reason,
    overridden_by = EXCLUDED.overridden_by,
    overridden_role = EXCLUDED.overridden_role,
    updated_at = EXCLUDED.updated_at,
    recorded_at = NOW(),
    audit_entry_hash = EXCLUDED.audit_entry_hash
RETURNING override_id
"""

_PG_LIST_OVERRIDES_ALL_SQL: Final[LiteralString] = """
SELECT
    override_id,
    dialect,
    table_name,
    column_name,
    tag,
    is_free_text,
    is_numeric_financial,
    reason,
    overridden_by,
    overridden_role,
    updated_at,
    audit_entry_hash
FROM column_overrides
ORDER BY override_id ASC
"""

_PG_LIST_OVERRIDES_BY_DIALECT_SQL: Final[LiteralString] = """
SELECT
    override_id,
    dialect,
    table_name,
    column_name,
    tag,
    is_free_text,
    is_numeric_financial,
    reason,
    overridden_by,
    overridden_role,
    updated_at,
    audit_entry_hash
FROM column_overrides
WHERE dialect = %s
ORDER BY override_id ASC
"""


# ---------------------------------------------------------------------------
# Exceptions, Protocol & Shared Hashing / Verification Helpers
# ---------------------------------------------------------------------------


class IdempotencyConflictError(Exception):
    """Raised when an existing X-Request-Id is replayed with mismatched payload or role."""

    def __init__(self, request_id: str, message: str | None = None) -> None:
        self.request_id = request_id
        super().__init__(
            message or f"Idempotency conflict for request_id={request_id!r}"
        )


@runtime_checkable
class AuditBackend(Protocol):
    """Structural persistence interface for WORM audit logs, idempotency, and overrides."""

    def init_schema(self) -> None: ...

    def log_event(
        self,
        role: Role,
        dialect: Dialect,
        query_sha256: str,
        masked_columns: list[str],
        blocked: bool,
        block_reason: str | None = None,
        row_count: int = 0,
        latency_ms: float = 0.0,
        timestamp: str | None = None,
    ) -> AuditEntry: ...

    def list_entries(self, limit: int = 100, offset: int = 0) -> list[AuditEntry]: ...

    def verify_audit_chain(self) -> AuditVerifyResult: ...

    def get_idempotency_record(self, request_id: str) -> IdempotencyRecord | None: ...

    def save_idempotency_record(self, record: IdempotencyRecord) -> None: ...

    def upsert_override(self, record: ColumnOverrideRecord) -> ColumnOverrideRecord: ...

    def list_overrides(
        self, dialect: Dialect | None = None
    ) -> list[ColumnOverrideRecord]: ...


def hash_query(sql: str) -> str:
    """Compute SHA-256 hex digest of an incoming SQL query string."""
    return hashlib.sha256(sql.encode("utf-8")).hexdigest()


def compute_entry_hash(
    seq: int,
    timestamp: str,
    role: str,
    dialect: str,
    query_sha256: str,
    masked_columns: list[str],
    blocked: bool,
    block_reason: str | None,
    row_count: int,
    latency_ms: float,
    prev_hash: str,
) -> str:
    """Compute deterministic SHA-256 hash over canonical JSON of all audit fields."""
    latency_val = float(latency_ms)
    if not math.isfinite(latency_val):
        raise ValueError(f"latency_ms must be finite, got {latency_ms!r}")
    latency_val += 0.0

    payload: dict[str, object] = {
        "seq": int(seq),
        "timestamp": timestamp,
        "role": role,
        "dialect": dialect,
        "query_sha256": query_sha256,
        "masked_columns": list(masked_columns),
        "blocked": bool(blocked),
        "block_reason": block_reason,
        "row_count": int(row_count),
        "latency_ms": latency_val,
        "prev_hash": prev_hash,
    }
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _decode_masked_columns(raw_value: object) -> list[str]:
    """Decode JSON/JSONB masked_columns column into a deterministic list of strings."""
    if isinstance(raw_value, list):
        return [str(col) for col in raw_value]
    if isinstance(raw_value, str):
        parsed = json.loads(raw_value)
        if not isinstance(parsed, list):
            raise ValueError("masked_columns_json must decode to a list")
        return [str(col) for col in parsed]
    raise ValueError("masked_columns must decode to a list")


def _rows_to_audit_entries(rows: Sequence[tuple[object, ...]]) -> list[AuditEntry]:
    """Convert raw database rows into typed AuditEntry models."""
    entries: list[AuditEntry] = []
    for row in rows:
        masked_cols = _decode_masked_columns(row[5])
        entries.append(
            AuditEntry(
                seq=int(cast(int, row[0])),
                timestamp=str(row[1]),
                role=cast(Role, str(row[2])),
                dialect=cast(Dialect, str(row[3])),
                query_sha256=str(row[4]),
                masked_columns=masked_cols,
                blocked=bool(row[6]),
                block_reason=str(row[7]) if row[7] is not None else None,
                row_count=int(cast(int, row[8])),
                latency_ms=float(cast(float, row[9])) + 0.0,
                prev_hash=str(row[10]),
                entry_hash=str(row[11]),
            )
        )
    return entries


def _verify_rows_chain(rows: Sequence[tuple[object, ...]]) -> AuditVerifyResult:
    """Verify sequence contiguity, prev_hash linkage, and SHA-256 digests."""
    total = len(rows)
    if total == 0:
        return AuditVerifyResult(
            valid=True,
            total_entries=0,
            first_invalid_seq=None,
            error=None,
        )

    expected_prev = GENESIS_HASH
    for idx, row in enumerate(rows):
        expected_seq = idx + 1
        row_seq = int(cast(int, row[0]))
        if row_seq != expected_seq:
            return AuditVerifyResult(
                valid=False,
                total_entries=total,
                first_invalid_seq=expected_seq,
                error=f"Sequence gap or mismatch: expected seq {expected_seq}, found {row_seq}",
            )

        row_prev_hash = str(row[10])
        if row_prev_hash != expected_prev:
            return AuditVerifyResult(
                valid=False,
                total_entries=total,
                first_invalid_seq=row_seq,
                error=f"prev_hash mismatch at seq {row_seq}",
            )

        try:
            masked_cols = _decode_masked_columns(row[5])
        except Exception as exc:
            return AuditVerifyResult(
                valid=False,
                total_entries=total,
                first_invalid_seq=row_seq,
                error=f"Malformed masked_columns_json at seq {row_seq}: {exc}",
            )

        try:
            recomputed_hash = compute_entry_hash(
                seq=row_seq,
                timestamp=str(row[1]),
                role=str(row[2]),
                dialect=str(row[3]),
                query_sha256=str(row[4]),
                masked_columns=masked_cols,
                blocked=bool(row[6]),
                block_reason=str(row[7]) if row[7] is not None else None,
                row_count=int(cast(int, row[8])),
                latency_ms=float(cast(float, row[9])),
                prev_hash=row_prev_hash,
            )
        except (ValueError, TypeError) as exc:
            return AuditVerifyResult(
                valid=False,
                total_entries=total,
                first_invalid_seq=row_seq,
                error=f"Invalid audit field at seq {row_seq}: {exc}",
            )
        row_entry_hash = str(row[11])
        if row_entry_hash != recomputed_hash:
            return AuditVerifyResult(
                valid=False,
                total_entries=total,
                first_invalid_seq=row_seq,
                error=f"entry_hash mismatch at seq {row_seq}",
            )

        expected_prev = row_entry_hash

    return AuditVerifyResult(
        valid=True,
        total_entries=total,
        first_invalid_seq=None,
        error=None,
    )


def _decode_query_response(raw_value: object) -> QueryResponse:
    """Decode stored response_json from SQLite TEXT or Postgres JSONB."""
    if isinstance(raw_value, dict):
        return QueryResponse.model_validate(raw_value)
    if isinstance(raw_value, str):
        return QueryResponse.model_validate_json(raw_value)
    raise ValueError(f"Unsupported response_json payload type: {type(raw_value).__name__}")


def _decode_optional_bool(raw_value: object) -> bool | None:
    """Decode SQLite integer or Postgres boolean into bool | None."""
    if raw_value is None:
        return None
    if isinstance(raw_value, bool):
        return raw_value
    return bool(int(cast(int, raw_value)))


def _normalize_override_fields(
    record: ColumnOverrideRecord,
) -> tuple[str, str]:
    """Normalize and validate override target (table_name, column_name)."""
    table_name = record.table_name.strip().lower()
    column_name = record.column_name.strip().lower()
    if not table_name or not column_name:
        raise ValueError("table_name and column_name must not be blank")
    if not record.reason.strip() or not record.overridden_by.strip():
        raise ValueError("reason and overridden_by must not be blank")
    return table_name, column_name


def _row_to_override_record(row: tuple[object, ...]) -> ColumnOverrideRecord:
    """Convert a database row from column_overrides into a ColumnOverrideRecord."""
    return ColumnOverrideRecord(
        override_id=int(cast(int, row[0])),
        dialect=cast(Dialect, str(row[1])),
        table_name=str(row[2]),
        column_name=str(row[3]),
        tag=cast(SensitivityTag, str(row[4])),
        is_free_text=_decode_optional_bool(row[5]),
        is_numeric_financial=_decode_optional_bool(row[6]),
        reason=str(row[7]),
        overridden_by=str(row[8]),
        overridden_role=cast(Role, str(row[9])),
        updated_at=str(row[10]),
        audit_entry_hash=str(row[11]) if row[11] is not None else None,
    )


# ---------------------------------------------------------------------------
# SQLiteAuditBackend
# ---------------------------------------------------------------------------

_SQLITE_PATH_LOCKS_GUARD: Final[threading.Lock] = threading.Lock()
_SQLITE_PATH_LOCKS: Final[dict[str, threading.Lock]] = {}


def _get_sqlite_path_lock(db_path: Path) -> threading.Lock:
    """Return a shared per-resolved-path lock for file-backed SQLite databases."""
    resolved_key = str(db_path.resolve())
    with _SQLITE_PATH_LOCKS_GUARD:
        lock = _SQLITE_PATH_LOCKS.get(resolved_key)
        if lock is None:
            lock = threading.Lock()
            _SQLITE_PATH_LOCKS[resolved_key] = lock
        return lock


class SQLiteAuditBackend:
    """Thread-safe local WORM SQLite audit backend with WAL, busy_timeout, and BEGIN IMMEDIATE."""

    def __init__(self, db_path: Path | str) -> None:
        self._raw_path = str(db_path)
        self._is_memory = self._raw_path == ":memory:"
        self._db_path = Path(db_path)
        self._lock = (
            threading.Lock()
            if self._is_memory
            else _get_sqlite_path_lock(self._db_path)
        )
        self._memory_conn: sqlite3.Connection | None = None
        if not self._is_memory:
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_schema()

    @property
    def backend_name(self) -> str:
        """Return backend identifier."""
        return "sqlite"

    def _open_connection(self) -> tuple[sqlite3.Connection, bool]:
        """Return a configured SQLite connection and whether caller must close it."""
        if self._is_memory:
            if self._memory_conn is None:
                conn = sqlite3.connect(
                    ":memory:",
                    timeout=30.0,
                    isolation_level=None,
                    check_same_thread=False,
                )
                conn.execute("PRAGMA busy_timeout = 5000;")
                conn.execute("PRAGMA synchronous = FULL;")
                conn.execute("PRAGMA foreign_keys = ON;")
                self._memory_conn = conn
            return self._memory_conn, False

        conn = sqlite3.connect(
            str(self._db_path),
            timeout=30.0,
            isolation_level=None,
            check_same_thread=False,
        )
        try:
            conn.execute("PRAGMA busy_timeout = 5000;")
            conn.execute("PRAGMA synchronous = FULL;")
            conn.execute("PRAGMA foreign_keys = ON;")
        except Exception:
            conn.close()
            raise
        return conn, True

    def init_schema(self) -> None:
        """Create audit, idempotency, and override tables plus WORM triggers idempotently."""
        max_attempts = 20
        with self._lock:
            for attempt in range(max_attempts):
                conn: sqlite3.Connection | None = None
                should_close = False
                try:
                    conn, should_close = self._open_connection()
                    if not self._is_memory:
                        mode_row = conn.execute("PRAGMA journal_mode;").fetchone()
                        current_mode = (
                            str(mode_row[0]).strip().lower()
                            if mode_row is not None
                            else ""
                        )
                        if current_mode != "wal":
                            conn.execute("PRAGMA journal_mode = WAL;")
                    conn.executescript(_SQLITE_SCHEMA_SQL)
                    return
                except sqlite3.OperationalError as exc:
                    msg = str(exc).lower()
                    is_retryable = "locked" in msg or "busy" in msg
                    if not is_retryable or attempt >= max_attempts - 1:
                        raise
                finally:
                    if should_close and conn is not None:
                        conn.close()
                backoff = min(0.01 * (attempt + 1), 0.1) + (
                    secrets.randbelow(20) / 1000.0
                )
                time.sleep(backoff)

    def log_event(
        self,
        role: Role,
        dialect: Dialect,
        query_sha256: str,
        masked_columns: list[str],
        blocked: bool,
        block_reason: str | None = None,
        row_count: int = 0,
        latency_ms: float = 0.0,
        timestamp: str | None = None,
    ) -> AuditEntry:
        """Append a hash-chained audit entry inside a serialized BEGIN IMMEDIATE transaction."""
        raw_latency = float(latency_ms)
        if not math.isfinite(raw_latency):
            raise ValueError(f"latency_ms must be finite, got {latency_ms!r}")
        clean_latency = round(raw_latency, 3) + 0.0

        event_ts = (
            timestamp if timestamp is not None else datetime.now(timezone.utc).isoformat()
        )
        clean_masked = list(masked_columns)
        masked_json = json.dumps(clean_masked, separators=(",", ":"), ensure_ascii=True)
        clean_row_count = int(row_count)
        clean_blocked = bool(blocked)

        with self._lock:
            conn, should_close = self._open_connection()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    row = conn.execute(_SQLITE_SELECT_TAIL_SQL).fetchone()
                    if row is None:
                        next_seq = 1
                        prev_hash = GENESIS_HASH
                    else:
                        next_seq = int(row[0]) + 1
                        prev_hash = str(row[1])

                    entry_hash = compute_entry_hash(
                        seq=next_seq,
                        timestamp=event_ts,
                        role=role,
                        dialect=dialect,
                        query_sha256=query_sha256,
                        masked_columns=clean_masked,
                        blocked=clean_blocked,
                        block_reason=block_reason,
                        row_count=clean_row_count,
                        latency_ms=clean_latency,
                        prev_hash=prev_hash,
                    )

                    conn.execute(
                        _SQLITE_INSERT_AUDIT_SQL,
                        (
                            next_seq,
                            event_ts,
                            role,
                            dialect,
                            query_sha256,
                            masked_json,
                            1 if clean_blocked else 0,
                            block_reason,
                            clean_row_count,
                            clean_latency,
                            prev_hash,
                            entry_hash,
                        ),
                    )
                    conn.execute("COMMIT;")
                except Exception:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                    raise
            finally:
                if should_close:
                    conn.close()

        return AuditEntry(
            seq=next_seq,
            timestamp=event_ts,
            role=role,
            dialect=dialect,
            query_sha256=query_sha256,
            masked_columns=clean_masked,
            blocked=clean_blocked,
            block_reason=block_reason,
            row_count=clean_row_count,
            latency_ms=clean_latency,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

    def list_entries(self, limit: int = 100, offset: int = 0) -> list[AuditEntry]:
        """Return chronological audit entries with pagination."""
        if limit < 0 or offset < 0:
            raise ValueError("limit and offset must be non-negative")

        with self._lock:
            conn, should_close = self._open_connection()
            try:
                rows = conn.execute(_SQLITE_LIST_AUDIT_SQL, (limit, offset)).fetchall()
            finally:
                if should_close:
                    conn.close()

        return _rows_to_audit_entries(rows)

    def verify_audit_chain(self) -> AuditVerifyResult:
        """Verify sequence contiguity, prev_hash linkage, and SHA-256 digests."""
        with self._lock:
            conn, should_close = self._open_connection()
            try:
                rows = conn.execute(_SQLITE_VERIFY_AUDIT_SQL).fetchall()
            finally:
                if should_close:
                    conn.close()

        return _verify_rows_chain(rows)

    def get_idempotency_record(self, request_id: str) -> IdempotencyRecord | None:
        """Retrieve a cached idempotency record by request_id, or None if absent."""
        with self._lock:
            conn, should_close = self._open_connection()
            try:
                row = conn.execute(
                    _SQLITE_GET_IDEMPOTENCY_SQL, (request_id,)
                ).fetchone()
            finally:
                if should_close:
                    conn.close()

        if row is None:
            return None

        return IdempotencyRecord(
            request_id=str(row[0]),
            role=cast(Role, str(row[1])),
            dialect=cast(Dialect, str(row[2])),
            query_sha256=str(row[3]),
            status_code=int(row[4]),
            response=_decode_query_response(row[5]),
            created_at=str(row[6]),
        )

    def save_idempotency_record(self, record: IdempotencyRecord) -> None:
        """Persist an idempotency record or raise IdempotencyConflictError on mismatch."""
        response_json = record.response.model_dump_json()
        with self._lock:
            conn, should_close = self._open_connection()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    existing = conn.execute(
                        _SQLITE_CHECK_IDEMPOTENCY_SQL, (record.request_id,)
                    ).fetchone()
                    if existing is not None:
                        existing_key = (
                            str(existing[0]),
                            str(existing[1]),
                            str(existing[2]),
                        )
                        incoming_key = (
                            record.role,
                            record.dialect,
                            record.query_sha256,
                        )
                        if existing_key != incoming_key:
                            raise IdempotencyConflictError(record.request_id)
                        conn.execute("COMMIT;")
                        return

                    conn.execute(
                        _SQLITE_INSERT_IDEMPOTENCY_SQL,
                        (
                            record.request_id,
                            record.role,
                            record.dialect,
                            record.query_sha256,
                            int(record.status_code),
                            response_json,
                            record.created_at,
                        ),
                    )
                    conn.execute("COMMIT;")
                except Exception:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                    raise
            finally:
                if should_close:
                    conn.close()

    def upsert_override(self, record: ColumnOverrideRecord) -> ColumnOverrideRecord:
        """Atomically insert or update a human sensitivity tag override."""
        table_name, column_name = _normalize_override_fields(record)
        free_text_int = (
            None if record.is_free_text is None else (1 if record.is_free_text else 0)
        )
        numeric_fin_int = (
            None
            if record.is_numeric_financial is None
            else (1 if record.is_numeric_financial else 0)
        )

        with self._lock:
            conn, should_close = self._open_connection()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    row = conn.execute(
                        _SQLITE_UPSERT_OVERRIDE_SQL,
                        (
                            record.dialect,
                            table_name,
                            column_name,
                            record.tag,
                            free_text_int,
                            numeric_fin_int,
                            record.reason,
                            record.overridden_by,
                            record.overridden_role,
                            record.updated_at,
                            record.audit_entry_hash,
                        ),
                    ).fetchone()
                    if row is None:
                        raise RuntimeError("SQLite upsert_override did not return override_id")
                    override_id = int(row[0])
                    conn.execute("COMMIT;")
                except Exception:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                    raise
            finally:
                if should_close:
                    conn.close()

        return record.model_copy(
            update={
                "override_id": override_id,
                "table_name": table_name,
                "column_name": column_name,
            }
        )

    def list_overrides(
        self, dialect: Dialect | None = None
    ) -> list[ColumnOverrideRecord]:
        """Return persisted column sensitivity overrides, optionally filtered by dialect."""
        with self._lock:
            conn, should_close = self._open_connection()
            try:
                if dialect is None:
                    rows = conn.execute(_SQLITE_LIST_OVERRIDES_ALL_SQL).fetchall()
                else:
                    rows = conn.execute(
                        _SQLITE_LIST_OVERRIDES_BY_DIALECT_SQL, (dialect,)
                    ).fetchall()
            finally:
                if should_close:
                    conn.close()

        return [_row_to_override_record(row) for row in rows]

    def close(self) -> None:
        """Close persistent in-memory SQLite connection if open."""
        with self._lock:
            if self._memory_conn is not None:
                self._memory_conn.close()
                self._memory_conn = None


# ---------------------------------------------------------------------------
# PostgresAuditBackend
# ---------------------------------------------------------------------------


def _safe_close_pg_conn(conn: psycopg.Connection[tuple[object, ...]]) -> None:
    """Best-effort close of a psycopg connection without raising secondary exceptions."""
    try:
        if not conn.closed:
            conn.close()
    except Exception:  # noqa: BLE001
        pass


class PostgresAuditBackend:
    """Multi-node PostgreSQL WORM audit backend using advisory locks and bounded pooling."""

    def __init__(
        self,
        audit_postgres_url: str,
        *,
        bank_postgres_url: str | None = None,
        max_pool_size: int = 20,
        idle_timeout_seconds: float = 300.0,
        connect_timeout_seconds: int = 10,
        acquire_timeout_seconds: float = 30.0,
    ) -> None:
        if max_pool_size < 1:
            raise ValueError("max_pool_size must be >= 1")

        audit_target = _normalize_pg_target(audit_postgres_url)
        if bank_postgres_url is not None:
            try:
                bank_target: tuple[str, int, str] | None = _normalize_pg_target(
                    bank_postgres_url
                )
            except ValueError:
                bank_target = None
            if bank_target is not None and audit_target == bank_target:
                raise ValueError(
                    "audit_postgres_url must point to a separate database from postgres_url "
                    "(e.g. auditdb vs bankdb)"
                )

        parsed = make_url(audit_postgres_url)
        normalized = parsed.set(drivername="postgresql")
        self._conninfo: str = normalized.render_as_string(hide_password=False)
        self._safe_url: str = normalized.render_as_string(hide_password=True)

        self._max_pool_size = max_pool_size
        self._idle_timeout_seconds = idle_timeout_seconds
        self._connect_timeout_seconds = connect_timeout_seconds
        self._acquire_timeout_seconds = acquire_timeout_seconds

        self._semaphore = threading.BoundedSemaphore(max_pool_size)
        self._pool: queue.LifoQueue[
            tuple[psycopg.Connection[tuple[object, ...]], float]
        ] = queue.LifoQueue(maxsize=max_pool_size)
        self._closed = False
        self._schema_initialized = False
        self._schema_lock = threading.RLock()

    @property
    def backend_name(self) -> str:
        """Return backend identifier."""
        return "postgres"

    @property
    def safe_url(self) -> str:
        """Return redacted Postgres connection URL without credentials."""
        return self._safe_url

    @contextmanager
    def _connection(self) -> Iterator[psycopg.Connection[tuple[object, ...]]]:
        """Borrow a healthy pooled psycopg connection and return or evict it safely."""
        if self._closed:
            raise RuntimeError("PostgresAuditBackend is closed")

        acquired = self._semaphore.acquire(timeout=self._acquire_timeout_seconds)
        if not acquired:
            raise TimeoutError(
                f"Timed out waiting for pooled Postgres audit connection ({self._safe_url})"
            )

        conn: psycopg.Connection[tuple[object, ...]] | None = None
        try:
            while True:
                try:
                    pooled_conn, last_used = self._pool.get_nowait()
                except queue.Empty:
                    break

                if (
                    pooled_conn.closed
                    or pooled_conn.broken
                    or (time.monotonic() - last_used) > self._idle_timeout_seconds
                ):
                    _safe_close_pg_conn(pooled_conn)
                    continue

                if pooled_conn.info.transaction_status != TransactionStatus.IDLE:
                    try:
                        pooled_conn.rollback()
                    except Exception:  # noqa: BLE001
                        _safe_close_pg_conn(pooled_conn)
                        continue

                conn = pooled_conn
                break

            if conn is None:
                conn = psycopg.connect(
                    self._conninfo,
                    autocommit=False,
                    prepare_threshold=None,
                    connect_timeout=self._connect_timeout_seconds,
                )

            yield conn
        except Exception:
            if conn is not None:
                if conn.closed or conn.broken:
                    _safe_close_pg_conn(conn)
                    conn = None
                elif conn.info.transaction_status != TransactionStatus.IDLE:
                    try:
                        conn.rollback()
                    except Exception:  # noqa: BLE001
                        _safe_close_pg_conn(conn)
                        conn = None
            raise
        finally:
            if conn is not None:
                if self._closed or conn.closed or conn.broken:
                    _safe_close_pg_conn(conn)
                else:
                    try:
                        if conn.info.transaction_status != TransactionStatus.IDLE:
                            conn.rollback()
                        self._pool.put_nowait((conn, time.monotonic()))
                    except Exception:  # noqa: BLE001
                        _safe_close_pg_conn(conn)
            self._semaphore.release()

    def _ensure_schema(self) -> None:
        """Lazily initialize Postgres audit schema once before the first DB operation."""
        if self._schema_initialized:
            return
        with self._schema_lock:
            if self._schema_initialized:
                return
            self.init_schema()

    def init_schema(self) -> None:
        """Create tables, indexes, and PL/pgSQL WORM triggers under advisory lock."""
        with self._schema_lock:
            with self._connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(_PG_SET_LOCAL_STATEMENT_TIMEOUT_SQL)
                    cur.execute(_PG_SET_LOCAL_LOCK_TIMEOUT_SQL)
                    cur.execute(_PG_ADVISORY_LOCK_SQL)
                    for stmt in _PG_SCHEMA_STATEMENTS:
                        cur.execute(stmt)
                conn.commit()
            self._schema_initialized = True

    def log_event(
        self,
        role: Role,
        dialect: Dialect,
        query_sha256: str,
        masked_columns: list[str],
        blocked: bool,
        block_reason: str | None = None,
        row_count: int = 0,
        latency_ms: float = 0.0,
        timestamp: str | None = None,
    ) -> AuditEntry:
        """Append a hash-chained audit entry serialized via pg_advisory_xact_lock."""
        raw_latency = float(latency_ms)
        if not math.isfinite(raw_latency):
            raise ValueError(f"latency_ms must be finite, got {latency_ms!r}")
        clean_latency = round(raw_latency, 3) + 0.0

        self._ensure_schema()

        event_ts = (
            timestamp if timestamp is not None else datetime.now(timezone.utc).isoformat()
        )
        clean_masked = list(masked_columns)
        masked_json = json.dumps(clean_masked, separators=(",", ":"), ensure_ascii=True)
        clean_row_count = int(row_count)
        clean_blocked = bool(blocked)

        with self._connection() as conn:
            with conn.cursor() as cur:
                cur.execute(_PG_SET_LOCAL_STATEMENT_TIMEOUT_SQL)
                cur.execute(_PG_SET_LOCAL_LOCK_TIMEOUT_SQL)
                cur.execute(_PG_ADVISORY_LOCK_SQL)
                cur.execute(_PG_SELECT_TAIL_SQL)
                row = cur.fetchone()
                if row is None:
                    next_seq = 1
                    prev_hash = GENESIS_HASH
                else:
                    next_seq = int(cast(int, row[0])) + 1
                    prev_hash = str(row[1])

                entry_hash = compute_entry_hash(
                    seq=next_seq,
                    timestamp=event_ts,
                    role=role,
                    dialect=dialect,
                    query_sha256=query_sha256,
                    masked_columns=clean_masked,
                    blocked=clean_blocked,
                    block_reason=block_reason,
                    row_count=clean_row_count,
                    latency_ms=clean_latency,
                    prev_hash=prev_hash,
                )

                cur.execute(
                    _PG_INSERT_AUDIT_SQL,
                    (
                        next_seq,
                        event_ts,
                        role,
                        dialect,
                        query_sha256,
                        masked_json,
                        clean_blocked,
                        block_reason,
                        clean_row_count,
                        clean_latency,
                        prev_hash,
                        entry_hash,
                    ),
                )
            conn.commit()

        return AuditEntry(
            seq=next_seq,
            timestamp=event_ts,
            role=role,
            dialect=dialect,
            query_sha256=query_sha256,
            masked_columns=clean_masked,
            blocked=clean_blocked,
            block_reason=block_reason,
            row_count=clean_row_count,
            latency_ms=clean_latency,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

    def list_entries(self, limit: int = 100, offset: int = 0) -> list[AuditEntry]:
        """Return chronological audit entries with pagination."""
        if limit < 0 or offset < 0:
            raise ValueError("limit and offset must be non-negative")
        self._ensure_schema()

        with self._connection() as conn:
            with conn.cursor() as cur:
                cur.execute(_PG_SET_TX_READ_ONLY_SQL)
                cur.execute(_PG_SET_LOCAL_STATEMENT_TIMEOUT_SQL)
                cur.execute(_PG_LIST_AUDIT_SQL, (limit, offset))
                rows = cur.fetchall()
            conn.commit()

        return _rows_to_audit_entries(rows)

    def verify_audit_chain(self) -> AuditVerifyResult:
        """Verify sequence contiguity, prev_hash linkage, and SHA-256 digests."""
        self._ensure_schema()

        with self._connection() as conn:
            with conn.cursor() as cur:
                cur.execute(_PG_SET_TX_REPEATABLE_READ_RO_SQL)
                cur.execute(_PG_SET_LOCAL_STATEMENT_TIMEOUT_SQL)
                cur.execute(_PG_VERIFY_AUDIT_SQL)
                rows = cur.fetchall()
            conn.commit()

        return _verify_rows_chain(rows)

    def get_idempotency_record(self, request_id: str) -> IdempotencyRecord | None:
        """Retrieve a cached idempotency record by request_id, or None if absent."""
        self._ensure_schema()

        with self._connection() as conn:
            with conn.cursor() as cur:
                cur.execute(_PG_SET_TX_READ_ONLY_SQL)
                cur.execute(_PG_SET_LOCAL_STATEMENT_TIMEOUT_SQL)
                cur.execute(_PG_GET_IDEMPOTENCY_SQL, (request_id,))
                row = cur.fetchone()
            conn.commit()

        if row is None:
            return None

        return IdempotencyRecord(
            request_id=str(row[0]),
            role=cast(Role, str(row[1])),
            dialect=cast(Dialect, str(row[2])),
            query_sha256=str(row[3]),
            status_code=int(cast(int, row[4])),
            response=_decode_query_response(row[5]),
            created_at=str(row[6]),
        )

    def save_idempotency_record(self, record: IdempotencyRecord) -> None:
        """Atomically persist an idempotency record or raise IdempotencyConflictError."""
        self._ensure_schema()
        response_json = record.response.model_dump_json()

        with self._connection() as conn:
            with conn.cursor() as cur:
                cur.execute(_PG_SET_LOCAL_STATEMENT_TIMEOUT_SQL)
                cur.execute(_PG_SET_LOCAL_LOCK_TIMEOUT_SQL)
                cur.execute(
                    _PG_INSERT_IDEMPOTENCY_SQL,
                    (
                        record.request_id,
                        record.role,
                        record.dialect,
                        record.query_sha256,
                        int(record.status_code),
                        response_json,
                        record.created_at,
                    ),
                )
                inserted = cur.fetchone()
                if inserted is None:
                    cur.execute(_PG_CHECK_IDEMPOTENCY_SQL, (record.request_id,))
                    existing = cur.fetchone()
                    if existing is None:
                        raise RuntimeError(
                            "Idempotency insert conflicted but existing row was not found"
                        )
                    existing_key = (
                        str(existing[0]),
                        str(existing[1]),
                        str(existing[2]),
                    )
                    incoming_key = (
                        record.role,
                        record.dialect,
                        record.query_sha256,
                    )
                    if existing_key != incoming_key:
                        raise IdempotencyConflictError(record.request_id)
            conn.commit()

    def upsert_override(self, record: ColumnOverrideRecord) -> ColumnOverrideRecord:
        """Atomically insert or update a human sensitivity tag override."""
        table_name, column_name = _normalize_override_fields(record)
        self._ensure_schema()

        with self._connection() as conn:
            with conn.cursor() as cur:
                cur.execute(_PG_SET_LOCAL_STATEMENT_TIMEOUT_SQL)
                cur.execute(_PG_SET_LOCAL_LOCK_TIMEOUT_SQL)
                cur.execute(
                    _PG_UPSERT_OVERRIDE_SQL,
                    (
                        record.dialect,
                        table_name,
                        column_name,
                        record.tag,
                        record.is_free_text,
                        record.is_numeric_financial,
                        record.reason,
                        record.overridden_by,
                        record.overridden_role,
                        record.updated_at,
                        record.audit_entry_hash,
                    ),
                )
                row = cur.fetchone()
                if row is None:
                    raise RuntimeError(
                        "Postgres upsert_override did not return override_id"
                    )
                override_id = int(cast(int, row[0]))
            conn.commit()

        return record.model_copy(
            update={
                "override_id": override_id,
                "table_name": table_name,
                "column_name": column_name,
            }
        )

    def list_overrides(
        self, dialect: Dialect | None = None
    ) -> list[ColumnOverrideRecord]:
        """Return persisted column sensitivity overrides, optionally filtered by dialect."""
        self._ensure_schema()

        with self._connection() as conn:
            with conn.cursor() as cur:
                cur.execute(_PG_SET_TX_READ_ONLY_SQL)
                cur.execute(_PG_SET_LOCAL_STATEMENT_TIMEOUT_SQL)
                if dialect is None:
                    cur.execute(_PG_LIST_OVERRIDES_ALL_SQL)
                else:
                    cur.execute(_PG_LIST_OVERRIDES_BY_DIALECT_SQL, (dialect,))
                rows = cur.fetchall()
            conn.commit()

        return [_row_to_override_record(row) for row in rows]

    def close(self) -> None:
        """Drain and close all idle pooled Postgres connections."""
        self._closed = True
        while True:
            try:
                conn, _ = self._pool.get_nowait()
            except queue.Empty:
                break
            _safe_close_pg_conn(conn)


# ---------------------------------------------------------------------------
# Backend Factory & AuditLogger Facade
# ---------------------------------------------------------------------------


def create_audit_backend(settings: ProxySettings) -> AuditBackend:
    """Construct the configured AuditBackend without silent Postgres-to-SQLite fallback."""
    if settings.audit_backend == "sqlite":
        return SQLiteAuditBackend(settings.audit_db_path)

    if settings.audit_backend == "postgres":
        if settings.audit_postgres_url is None:
            raise ValueError(
                "audit_postgres_url must be configured when audit_backend='postgres'"
            )
        return PostgresAuditBackend(
            settings.audit_postgres_url,
            bank_postgres_url=settings.postgres_url,
        )

    if settings.audit_postgres_url is not None:
        return PostgresAuditBackend(
            settings.audit_postgres_url,
            bank_postgres_url=settings.postgres_url,
        )
    return SQLiteAuditBackend(settings.audit_db_path)


class AuditLogger:
    """Thread-safe, append-only audit log facade delegating to an AuditBackend."""

    def __init__(
        self,
        db_path: Path | str | None = None,
        backend: AuditBackend | None = None,
    ) -> None:
        if backend is not None:
            self._backend: AuditBackend = backend
        elif db_path is not None:
            self._backend = SQLiteAuditBackend(db_path)
        else:
            self._backend = SQLiteAuditBackend(Path("data/audit.db"))

    @classmethod
    def from_settings(cls, settings: ProxySettings) -> AuditLogger:
        """Construct an AuditLogger backed by the backend selected in ProxySettings."""
        return cls(backend=create_audit_backend(settings))

    @property
    def backend(self) -> AuditBackend:
        """Return the underlying AuditBackend instance."""
        return self._backend

    @property
    def backend_name(self) -> str:
        """Return the active backend name (safe for minimal protocol mocks)."""
        raw = getattr(self._backend, "backend_name", None)
        if isinstance(raw, str) and raw:
            return raw
        return type(self._backend).__name__

    def init_schema(self) -> None:
        """Initialize backend schema and WORM triggers."""
        self._backend.init_schema()

    def log_event(
        self,
        role: Role,
        dialect: Dialect,
        query_sha256: str,
        masked_columns: list[str],
        blocked: bool,
        block_reason: str | None = None,
        row_count: int = 0,
        latency_ms: float = 0.0,
        timestamp: str | None = None,
    ) -> AuditEntry:
        """Append a hash-chained audit entry via the configured backend."""
        return self._backend.log_event(
            role=role,
            dialect=dialect,
            query_sha256=query_sha256,
            masked_columns=masked_columns,
            blocked=blocked,
            block_reason=block_reason,
            row_count=row_count,
            latency_ms=latency_ms,
            timestamp=timestamp,
        )

    def list_entries(self, limit: int = 100, offset: int = 0) -> list[AuditEntry]:
        """Return chronological audit entries with pagination."""
        return self._backend.list_entries(limit=limit, offset=offset)

    def verify_audit_chain(self) -> AuditVerifyResult:
        """Verify sequence contiguity, prev_hash linkage, and SHA-256 digests."""
        return self._backend.verify_audit_chain()

    def get_idempotency_record(self, request_id: str) -> IdempotencyRecord | None:
        """Retrieve a cached idempotency record by request_id."""
        return self._backend.get_idempotency_record(request_id)

    def save_idempotency_record(self, record: IdempotencyRecord) -> None:
        """Persist an idempotency record or raise IdempotencyConflictError."""
        self._backend.save_idempotency_record(record)

    def upsert_override(self, record: ColumnOverrideRecord) -> ColumnOverrideRecord:
        """Insert or update a human sensitivity tag override."""
        return self._backend.upsert_override(record)

    def list_overrides(
        self, dialect: Dialect | None = None
    ) -> list[ColumnOverrideRecord]:
        """Return persisted column sensitivity overrides."""
        return self._backend.list_overrides(dialect=dialect)

    def close(self) -> None:
        """Close backend resources if supported by the underlying backend."""
        close_fn = getattr(self._backend, "close", None)
        if callable(close_fn):
            close_fn()
