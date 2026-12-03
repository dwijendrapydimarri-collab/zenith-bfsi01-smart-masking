"""Shared Pydantic v2 domain and API contracts for ZENITH 2K26 BFSI-01."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Dialect = Literal["sqlite", "postgres", "mysql"]
Role = Literal["dba", "auditor", "analyst", "support"]
SensitivityTag = Literal["PII_HIGH", "FINANCIAL_CONFIDENTIAL", "PSEUDO_KEY", "PUBLIC"]
PassSource = Literal["PASS_1_SCHEMA", "PASS_2_CONTENT"]
CellValue = str | int | float | bool | None

SENSITIVITY_PRECEDENCE: dict[SensitivityTag, int] = {
    "PUBLIC": 0,
    "PSEUDO_KEY": 1,
    "FINANCIAL_CONFIDENTIAL": 2,
    "PII_HIGH": 3,
}


class ColumnClassification(BaseModel):
    """Sensitivity metadata determined for a single schema column."""

    table_name: str
    column_name: str
    data_type: str
    tag: SensitivityTag
    is_free_text: bool = False
    is_numeric_financial: bool = False
    confidence: float = Field(ge=0.0, le=1.0)
    pass_source: PassSource
    reason: str


class TableSchema(BaseModel):
    """Classified schema description for a database table."""

    table_name: str
    primary_keys: list[str]
    columns: list[ColumnClassification]

    def get_column(self, column_name: str) -> ColumnClassification | None:
        """Look up a column classification case-insensitively."""
        target = column_name.lower()
        for col in self.columns:
            if col.column_name.lower() == target:
                return col
        return None


class SensitivityCatalog(BaseModel):
    """Live classified catalog across all tables in a database dialect."""

    dialect: Dialect
    generated_at: str
    tables: dict[str, TableSchema]

    def get_table(self, table_name: str) -> TableSchema | None:
        """Look up a table schema case-insensitively."""
        target = table_name.lower()
        for key, schema in self.tables.items():
            if key.lower() == target:
                return schema
        return None


class ColumnSource(BaseModel):
    """Resolved base column contributing to a projected output column."""

    table: str
    column: str
    tag: SensitivityTag
    is_free_text: bool = False
    is_numeric_financial: bool = False


class ProjectedColumn(BaseModel):
    """Output projection metadata carrying resolved source lineage."""

    output_name: str
    sources: list[ColumnSource] = Field(default_factory=list)
    effective_tag: SensitivityTag = "PUBLIC"
    is_free_text: bool = False
    is_numeric_financial: bool = False


class GuardDecision(BaseModel):
    """Result of sqlglot AST validation, wildcard expansion, and lineage analysis."""

    allowed: bool
    block_reason: str | None = None
    rewritten_sql: str | None = None
    projections: list[ProjectedColumn] = Field(default_factory=list)
    referenced_tables: list[str] = Field(default_factory=list)


class QueryRequest(BaseModel):
    """Incoming SQL proxy query payload."""

    model_config = ConfigDict(extra="forbid")

    sql: str = Field(min_length=1)
    role: Role
    dialect: Dialect


class QueryResponse(BaseModel):
    """Structured SQL proxy response with lineage, masked rows, and audit hash."""

    allowed: bool
    blocked: bool
    block_reason: str | None = None
    role: Role
    dialect: Dialect
    query_sha256: str
    columns: list[str] = Field(default_factory=list)
    masked_columns: list[str] = Field(default_factory=list)
    lineage: list[ProjectedColumn] = Field(default_factory=list)
    rows: list[dict[str, CellValue]] = Field(default_factory=list)
    row_count: int = 0
    latency_ms: float
    entry_hash: str


class TableChecksum(BaseModel):
    """Deterministic SHA-256 checksum for a single sorted database table."""

    table_name: str
    row_count: int
    sha256: str


class DatabaseChecksum(BaseModel):
    """Deterministic pre/post database checksum across all tables."""

    dialect: Dialect
    tables: dict[str, TableChecksum]
    root_sha256: str


class AuditEntry(BaseModel):
    """Immutable hash-chained audit record stored in isolated audit.db."""

    seq: int
    timestamp: str
    role: Role
    dialect: Dialect
    query_sha256: str
    masked_columns: list[str]
    blocked: bool
    block_reason: str | None = None
    row_count: int
    latency_ms: float
    prev_hash: str
    entry_hash: str


class AuditVerifyResult(BaseModel):
    """Integrity verification summary for the audit hash chain."""

    valid: bool
    total_entries: int
    first_invalid_seq: int | None = None
    error: str | None = None


class HealthResponse(BaseModel):
    """Proxy health summary across configured dialects and audit chain."""

    status: Literal["ok", "degraded"]
    dialects: dict[Dialect, bool]
    audit_chain_valid: bool
