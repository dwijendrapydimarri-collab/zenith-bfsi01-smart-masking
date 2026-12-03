"""Isolated append-only hash-chained SQLite audit store."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Final, cast

from core.models import AuditEntry, AuditVerifyResult, Dialect, Role

GENESIS_HASH: Final[str] = "0" * 64

_AUDIT_SCHEMA_SQL: Final[str] = """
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
"""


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
        "latency_ms": float(latency_ms),
        "prev_hash": prev_hash,
    }
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditLogger:
    """Thread-safe, append-only SQLite audit log with SHA-256 hash chaining."""

    def __init__(self, db_path: Path | str) -> None:
        self._db_path = Path(db_path)
        self._is_memory = str(db_path) == ":memory:"
        self._lock = threading.Lock()
        self._memory_conn: sqlite3.Connection | None = None
        if not self._is_memory:
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_schema()

    def _open_connection(self) -> tuple[sqlite3.Connection, bool]:
        """Return a SQLite connection and whether the caller must close it."""
        if self._is_memory:
            if self._memory_conn is None:
                self._memory_conn = sqlite3.connect(
                    ":memory:",
                    timeout=30.0,
                    isolation_level=None,
                    check_same_thread=False,
                )
            return self._memory_conn, False
        conn = sqlite3.connect(
            str(self._db_path),
            timeout=30.0,
            isolation_level=None,
            check_same_thread=False,
        )
        return conn, True

    def init_schema(self) -> None:
        """Create audit table and immutability triggers idempotently."""
        with self._lock:
            conn, should_close = self._open_connection()
            try:
                if not self._is_memory:
                    conn.execute("PRAGMA journal_mode = WAL;")
                    conn.execute("PRAGMA synchronous = FULL;")
                conn.executescript(_AUDIT_SCHEMA_SQL)
            finally:
                if should_close:
                    conn.close()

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
        """Append a hash-chained audit entry inside a serialized IMMEDIATE transaction."""
        event_ts = timestamp or datetime.now(timezone.utc).isoformat()
        clean_masked = list(masked_columns)
        masked_json = json.dumps(clean_masked, separators=(",", ":"), ensure_ascii=True)
        clean_row_count = int(row_count)
        clean_latency = round(float(latency_ms), 3)
        clean_blocked = bool(blocked)

        with self._lock:
            conn, should_close = self._open_connection()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    row = conn.execute(
                        "SELECT seq, entry_hash FROM audit_entries ORDER BY seq DESC LIMIT 1"
                    ).fetchone()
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
                        """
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
                        """,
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
                rows = conn.execute(
                    """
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
                    """,
                    (limit, offset),
                ).fetchall()
            finally:
                if should_close:
                    conn.close()

        entries: list[AuditEntry] = []
        for row in rows:
            parsed_masked = json.loads(str(row[5]))
            entries.append(
                AuditEntry(
                    seq=int(row[0]),
                    timestamp=str(row[1]),
                    role=cast(Role, str(row[2])),
                    dialect=cast(Dialect, str(row[3])),
                    query_sha256=str(row[4]),
                    masked_columns=[str(col) for col in parsed_masked],
                    blocked=bool(row[6]),
                    block_reason=str(row[7]) if row[7] is not None else None,
                    row_count=int(row[8]),
                    latency_ms=float(row[9]),
                    prev_hash=str(row[10]),
                    entry_hash=str(row[11]),
                )
            )
        return entries

    def verify_audit_chain(self) -> AuditVerifyResult:
        """Verify sequence contiguity, prev_hash linkage, and SHA-256 digests."""
        with self._lock:
            conn, should_close = self._open_connection()
            try:
                rows = conn.execute(
                    """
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
                ).fetchall()
            finally:
                if should_close:
                    conn.close()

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
            row_seq = int(row[0])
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
                parsed_masked = json.loads(str(row[5]))
                if not isinstance(parsed_masked, list):
                    raise ValueError("masked_columns_json must decode to a list")
                masked_cols = [str(col) for col in parsed_masked]
            except Exception as exc:
                return AuditVerifyResult(
                    valid=False,
                    total_entries=total,
                    first_invalid_seq=row_seq,
                    error=f"Malformed masked_columns_json at seq {row_seq}: {exc}",
                )

            recomputed_hash = compute_entry_hash(
                seq=row_seq,
                timestamp=str(row[1]),
                role=str(row[2]),
                dialect=str(row[3]),
                query_sha256=str(row[4]),
                masked_columns=masked_cols,
                blocked=bool(row[6]),
                block_reason=str(row[7]) if row[7] is not None else None,
                row_count=int(row[8]),
                latency_ms=float(row[9]),
                prev_hash=row_prev_hash,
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
