"""Shared Pydantic v2 domain and API contracts for ZENITH 2K26 BFSI-01."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

Dialect = Literal["sqlite", "postgres", "mysql"]
Role = Literal["dba", "auditor", "analyst", "support"]
SensitivityTag = Literal["PII_HIGH", "FINANCIAL_CONFIDENTIAL", "PSEUDO_KEY", "PUBLIC"]
PassSource = Literal["PASS_1_SCHEMA", "PASS_2_CONTENT", "PASS_3_STATISTICAL", "HUMAN_OVERRIDE"]
CellValue = str | int | float | bool | None

SENSITIVITY_PRECEDENCE: dict[SensitivityTag, int] = {
    "PUBLIC": 0,
    "PSEUDO_KEY": 1,
    "FINANCIAL_CONFIDENTIAL": 2,
    "PII_HIGH": 3,
}


class SignalEvidence(BaseModel):
    """Triangulated 3-pass classification evidence for a single column."""

    pass1_matched: bool = False
    pass1_reason: str | None = None
    pass2_matched: bool = False
    pass2_categories: list[str] = Field(default_factory=list)
    pass2_embedded_hits: int = Field(default=0, ge=0)
    pass3_mean_length: float = Field(default=0.0, ge=0.0)
    pass3_shannon_entropy: float = Field(default=0.0, ge=0.0)
    pass3_multi_offset_density: float = Field(default=0.0, ge=0.0)
    pass3_is_unstructured_prose: bool = False
    sample_count: int = Field(default=0, ge=0)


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
    signals: SignalEvidence | None = None
    override_applied: bool = False
    override_reason: str | None = None
    override_by: str | None = None
    override_at: str | None = None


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
    role: Role | None = None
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
    state_trace: list[str] = Field(default_factory=list)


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


class ForeignKeyEdge(BaseModel):
    """Directed foreign-key relationship between two catalog tables."""

    source_table: str
    source_column: str
    target_table: str
    target_column: str
    constraint_name: str | None = None


class CatalogGraphNode(BaseModel):
    """Table-level summary node in the sensitivity lineage graph."""

    table_name: str
    primary_keys: list[str] = Field(default_factory=list)
    column_count: int = Field(default=0, ge=0)
    tag_counts: dict[SensitivityTag, int] = Field(default_factory=dict)
    free_text_columns: int = Field(default=0, ge=0)
    override_count: int = Field(default=0, ge=0)


class CatalogGraphResponse(BaseModel):
    """Entity and foreign-key sensitivity lineage graph for a dialect."""

    dialect: Dialect
    generated_at: str
    nodes: list[CatalogGraphNode] = Field(default_factory=list)
    edges: list[ForeignKeyEdge] = Field(default_factory=list)


class ColumnOverrideRequest(BaseModel):
    """Human-in-the-loop Centaur sensitivity tag override request."""

    model_config = ConfigDict(extra="forbid")

    dialect: Dialect = "sqlite"
    table_name: str = Field(min_length=1)
    column_name: str = Field(min_length=1)
    tag: SensitivityTag
    is_free_text: bool | None = None
    is_numeric_financial: bool | None = None
    reason: str = Field(min_length=1, max_length=500)

    @field_validator("table_name", "column_name", "reason")
    @classmethod
    def _strip_non_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field must not be blank or whitespace only")
        return cleaned


class ColumnOverrideRecord(BaseModel):
    """Persisted Centaur sensitivity override record stored in the audit store."""

    override_id: int | None = None
    dialect: Dialect
    table_name: str
    column_name: str
    tag: SensitivityTag
    is_free_text: bool | None = None
    is_numeric_financial: bool | None = None
    reason: str
    overridden_by: str
    overridden_role: Role
    updated_at: str
    audit_entry_hash: str | None = None


class TokenRequest(BaseModel):
    """Development/test JWT issuance payload for POST /auth/token."""

    model_config = ConfigDict(extra="forbid")

    role: Role
    sub: str = Field(default="dev-user", min_length=1, max_length=128)
    ttl_seconds: int | None = Field(default=None, ge=60, le=86400)

    @field_validator("sub")
    @classmethod
    def _strip_sub_non_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("sub must not be blank or whitespace only")
        return cleaned


class TokenResponse(BaseModel):
    """Issued HS256 JWT token response."""

    access_token: str
    token_type: Literal["bearer"] = "bearer"
    sub: str
    role: Role
    iat: int
    exp: int
    expires_in: int


class IdempotencyRecord(BaseModel):
    """Stored idempotent response keyed by X-Request-Id in the audit store."""

    request_id: str
    role: Role
    dialect: Dialect
    query_sha256: str
    status_code: int = Field(ge=100, le=599)
    response: QueryResponse
    created_at: str


class CatalogSummary(BaseModel):
    """Compact catalog sensitivity summary for evidence pack reporting."""

    dialect: Dialect
    generated_at: str
    table_count: int = Field(ge=0)
    column_count: int = Field(ge=0)
    tag_counts: dict[SensitivityTag, int] = Field(default_factory=dict)
    free_text_columns: int = Field(default=0, ge=0)
    override_count: int = Field(default=0, ge=0)


class RateLimiterSnapshot(BaseModel):
    """Structured snapshot matching TokenBucketRateLimiter.snapshot()."""

    rps: float = Field(default=30.0, gt=0.0)
    burst: int = Field(default=60, ge=1)
    active_buckets: int = Field(default=0, ge=0)


class CircuitBreakerDialectSnapshot(BaseModel):
    """Per-dialect state snapshot matching DialectCircuitBreaker.snapshot()."""

    state: Literal["CLOSED", "HALF_OPEN", "OPEN"]
    state_code: int = Field(ge=0, le=2)
    consecutive_failures: int = Field(default=0, ge=0)
    half_open_probe_in_flight: bool = False


class BulkheadSlotSnapshot(BaseModel):
    """Per-(dialect, role) bulkhead snapshot matching BulkheadManager.snapshot()."""

    max_concurrency: int = Field(ge=1)
    active: int = Field(default=0, ge=0)
    rejected: int = Field(default=0, ge=0)


class ResilienceSnapshot(BaseModel):
    """Combined runtime resilience state across rate limiter, circuit breaker, and bulkhead."""

    rate_limiter: RateLimiterSnapshot = Field(default_factory=RateLimiterSnapshot)
    circuit_breaker: dict[str, CircuitBreakerDialectSnapshot] = Field(default_factory=dict)
    bulkhead: dict[str, BulkheadSlotSnapshot] = Field(default_factory=dict)


class MetricsSnapshot(BaseModel):
    """Structured telemetry snapshot matching MetricsRegistry.snapshot()."""

    queries_total: int = Field(default=0, ge=0)
    queries_by_label: dict[str, int] = Field(default_factory=dict)
    blocked_total: int = Field(default=0, ge=0)
    blocked_by_label: dict[str, int] = Field(default_factory=dict)
    rate_limited_total: int = Field(default=0, ge=0)
    rate_limited_by_role: dict[str, int] = Field(default_factory=dict)
    circuit_breaker_state: dict[str, int] = Field(default_factory=dict)
    query_latency_ms_avg: float = Field(default=0.0, ge=0.0)
    query_latency_ms_p95: float = Field(default=0.0, ge=0.0)
    latency_sample_count: int = Field(default=0, ge=0)


class EvidencePackResponse(BaseModel):
    """Compliance evidence pack aggregating checksums, audit proof, overrides, and telemetry."""

    generated_at: str
    generated_by: str
    generated_role: Role
    env: str
    audit_backend: str
    audit_verification: AuditVerifyResult
    db_checksums: dict[Dialect, DatabaseChecksum] = Field(default_factory=dict)
    catalog_summaries: dict[Dialect, CatalogSummary] = Field(default_factory=dict)
    overrides: list[ColumnOverrideRecord] = Field(default_factory=list)
    resilience: ResilienceSnapshot = Field(default_factory=ResilienceSnapshot)
    metrics: MetricsSnapshot = Field(default_factory=MetricsSnapshot)
