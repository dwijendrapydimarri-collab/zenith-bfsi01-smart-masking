"""Multi-dialect read-only database adapters, cell normalization, and checksums."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import date, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

from sqlalchemy import MetaData, Table, asc, create_engine, event, inspect, select, text
from sqlalchemy.engine import Engine, URL, make_url

from core.config import ProxySettings
from core.models import CellValue, DatabaseChecksum, Dialect, TableChecksum


def _sqlite_file_path_from_url(url: URL) -> str | None:
    """Extract a POSIX-normalized file path from a SQLite URL, or None for :memory:."""
    if url.query.get("mode") == "memory":
        return None
    raw_db = url.database
    if raw_db is None or raw_db == "" or raw_db == ":memory:":
        return None

    path_part = raw_db
    if path_part.startswith("file:///"):
        remainder = path_part[len("file:///") :]
        if len(remainder) >= 2 and remainder[1] == ":":
            path_part = remainder
        else:
            path_part = f"/{remainder}"
    elif path_part.startswith("file:"):
        path_part = path_part[len("file:") :]

    return path_part.replace("\\", "/")


def _escape_sqlite_uri_path(posix_path: str) -> str:
    """Percent-encode characters with special meaning in SQLite file URIs."""
    return posix_path.replace("%", "%25").replace("?", "%3F").replace("#", "%23")


def _sqlite_uri_from_path(posix_path: str, *, read_only: bool) -> str:
    """Build a sqlite3.connect(..., uri=True) URI string for Windows and POSIX paths."""
    escaped = _escape_sqlite_uri_path(posix_path)
    if read_only:
        return f"file:{escaped}?mode=ro"
    return f"file:{escaped}"


def build_dsn(dialect: Dialect, settings: ProxySettings, *, read_only: bool) -> str:
    """Build a dialect connection DSN, adding read-only URI parameters for SQLite files."""
    raw_url = settings.url_for_dialect(dialect)
    if dialect != "sqlite":
        return raw_url

    parsed = make_url(raw_url)
    posix_path = _sqlite_file_path_from_url(parsed)
    if posix_path is None:
        return raw_url

    escaped_path = _escape_sqlite_uri_path(posix_path)
    if read_only:
        return f"sqlite:///file:{escaped_path}?mode=ro&uri=true"
    return f"sqlite:///{escaped_path}"


def _attach_sqlite_readonly_listener(engine: Engine) -> None:
    """Enforce SQLite PRAGMA query_only = ON on every new DBAPI connection."""

    @event.listens_for(engine, "connect")
    def _on_sqlite_connect(dbapi_connection: Any, _connection_record: Any) -> None:
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA query_only = ON")
        finally:
            cursor.close()


def _attach_postgres_readonly_listener(engine: Engine) -> None:
    """Enforce PostgreSQL session-level read-only transactions on every connection."""

    @event.listens_for(engine, "connect")
    def _on_postgres_connect(dbapi_connection: Any, _connection_record: Any) -> None:
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY")
        finally:
            cursor.close()
        # Commit so the session-level setting is not reverted if the pool rolls back.
        dbapi_connection.commit()


def _attach_mysql_readonly_listener(engine: Engine) -> None:
    """Enforce MySQL session-level read-only transactions on every connection."""

    @event.listens_for(engine, "connect")
    def _on_mysql_connect(dbapi_connection: Any, _connection_record: Any) -> None:
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("SET SESSION TRANSACTION READ ONLY")
        finally:
            cursor.close()
        dbapi_connection.commit()


def create_readonly_engine(dialect: Dialect, dsn: str) -> Engine:
    """Create a read-only SQLAlchemy Engine with driver-level session safeguards."""
    if dialect == "sqlite":
        parsed = make_url(dsn)
        posix_path = _sqlite_file_path_from_url(parsed)
        if posix_path is None:
            engine = create_engine(dsn, connect_args={"check_same_thread": False})
        else:
            escaped_path = _escape_sqlite_uri_path(posix_path)
            normalized_dsn = f"sqlite:///file:{escaped_path}?mode=ro&uri=true"
            sqlite_uri = _sqlite_uri_from_path(posix_path, read_only=True)

            def _connect_sqlite_readonly() -> sqlite3.Connection:
                return sqlite3.connect(
                    sqlite_uri,
                    uri=True,
                    check_same_thread=False,
                )

            engine = create_engine(normalized_dsn, creator=_connect_sqlite_readonly)

        _attach_sqlite_readonly_listener(engine)
        return engine

    if dialect == "postgres":
        engine = create_engine(dsn, pool_pre_ping=True)
        _attach_postgres_readonly_listener(engine)
        return engine

    if dialect == "mysql":
        engine = create_engine(dsn, pool_pre_ping=True)
        _attach_mysql_readonly_listener(engine)
        return engine

    raise ValueError(f"Unsupported dialect: {dialect!r}")


def create_seeder_engine(dialect: Dialect, dsn: str) -> Engine:
    """Create a read-write SQLAlchemy Engine intended solely for seeding and fixtures."""
    if dialect == "sqlite":
        parsed = make_url(dsn)
        posix_path = _sqlite_file_path_from_url(parsed)
        if posix_path is None:
            engine = create_engine(dsn, connect_args={"check_same_thread": False})
        else:
            Path(posix_path).parent.mkdir(parents=True, exist_ok=True)
            normalized_dsn = f"sqlite:///{_escape_sqlite_uri_path(posix_path)}"
            engine = create_engine(
                normalized_dsn,
                connect_args={"check_same_thread": False},
            )

        @event.listens_for(engine, "connect")
        def _on_sqlite_seeder_connect(
            dbapi_connection: Any, _connection_record: Any
        ) -> None:
            cursor = dbapi_connection.cursor()
            try:
                cursor.execute("PRAGMA foreign_keys = ON")
            finally:
                cursor.close()

        return engine

    if dialect in ("postgres", "mysql"):
        return create_engine(dsn, pool_pre_ping=True)

    raise ValueError(f"Unsupported dialect: {dialect!r}")


def normalize_cell(value: object) -> CellValue:
    """Normalize driver-specific SQL values into canonical JSON-compatible CellValue."""
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value
    if isinstance(value, Decimal):
        if value.is_nan() or value.is_infinite():
            return str(value)
        return float(Decimal(str(value)).quantize(Decimal("0.01")))
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if isinstance(value, str):
        return value
    return str(value)


def execute_readonly_query(
    engine: Engine, sql: str
) -> tuple[list[str], list[dict[str, CellValue]]]:
    """Execute a validated read-only SQL query and return normalized columns and rows."""
    with engine.connect() as conn:
        result = conn.execute(text(sql))
        if not result.returns_rows:
            return [], []
        columns = [str(col) for col in result.keys()]
        rows: list[dict[str, CellValue]] = []
        for raw_row in result.fetchall():
            rows.append(
                {
                    col_name: normalize_cell(cell_val)
                    for col_name, cell_val in zip(columns, raw_row, strict=True)
                }
            )
        return columns, rows


def inspect_schema(
    engine: Engine,
) -> dict[str, tuple[list[str], list[tuple[str, str]]]]:
    """Inspect live database tables, primary keys, and column types in sorted order."""
    inspector = inspect(engine)
    table_names = sorted(inspector.get_table_names(), key=str.lower)
    schema: dict[str, tuple[list[str], list[tuple[str, str]]]] = {}

    for table_name in table_names:
        pk_constraint = inspector.get_pk_constraint(table_name)
        constrained_cols = pk_constraint.get("constrained_columns") or []
        primary_keys = [str(col).lower() for col in constrained_cols]

        reflected_cols = inspector.get_columns(table_name)
        columns: list[tuple[str, str]] = [
            (str(col["name"]).lower(), str(col["type"])) for col in reflected_cols
        ]
        schema[table_name.lower()] = (primary_keys, columns)

    return schema


def compute_db_checksum(engine: Engine, dialect: Dialect) -> DatabaseChecksum:
    """Compute deterministic per-table and root SHA-256 digests over all rows."""
    inspector = inspect(engine)
    raw_table_names = inspector.get_table_names()
    actual_name_by_lower = {name.lower(): name for name in raw_table_names}
    schema = inspect_schema(engine)

    metadata = MetaData()
    table_checksums: dict[str, TableChecksum] = {}

    with engine.connect() as conn:
        for table_key in sorted(schema.keys()):
            pk_cols, _ = schema[table_key]
            actual_table_name = actual_name_by_lower[table_key]
            table_obj = Table(actual_table_name, metadata, autoload_with=conn)
            col_by_lower = {col.name.lower(): col for col in table_obj.columns}
            sorted_col_names = sorted(col_by_lower.keys())
            select_cols = [col_by_lower[name] for name in sorted_col_names]

            if pk_cols and all(pk in col_by_lower for pk in pk_cols):
                order_cols = [asc(col_by_lower[pk]) for pk in pk_cols]
            else:
                order_cols = [asc(col_by_lower[name]) for name in sorted_col_names]

            stmt = select(*select_cols).order_by(*order_cols)
            result = conn.execute(stmt)

            table_hasher = hashlib.sha256()
            row_count = 0
            for raw_row in result:
                row_count += 1
                normalized_row: dict[str, CellValue] = {
                    col_name: normalize_cell(cell_val)
                    for col_name, cell_val in zip(
                        sorted_col_names, raw_row, strict=True
                    )
                }
                canonical_json = json.dumps(
                    normalized_row,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                )
                table_hasher.update(canonical_json.encode("utf-8"))
                table_hasher.update(b"\n")

            table_checksums[table_key] = TableChecksum(
                table_name=table_key,
                row_count=row_count,
                sha256=table_hasher.hexdigest(),
            )

    root_payload = json.dumps(
        {
            name: {"row_count": tc.row_count, "sha256": tc.sha256}
            for name, tc in sorted(table_checksums.items())
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    root_sha256 = hashlib.sha256(root_payload.encode("utf-8")).hexdigest()
    return DatabaseChecksum(
        dialect=dialect,
        tables=table_checksums,
        root_sha256=root_sha256,
    )
