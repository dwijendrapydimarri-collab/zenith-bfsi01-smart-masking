"""Streamlit interactive workbench for the ZENITH 2K26 BFSI-01 V1 SQL masking proxy."""

from __future__ import annotations

import os
import re
import sys
import time
from pathlib import Path

import httpx
import streamlit as st
from pydantic import BaseModel, Field, ValidationError

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from core.models import (  # noqa: E402
    AuditEntry,
    AuditVerifyResult,
    CatalogGraphResponse,
    CellValue,
    ColumnClassification,
    ColumnOverrideRecord,
    ColumnOverrideRequest,
    Dialect,
    EvidencePackResponse,
    HealthResponse,
    ProjectedColumn,
    QueryRequest,
    QueryResponse,
    Role,
    SensitivityCatalog,
    SensitivityTag,
    TokenRequest,
    TokenResponse,
)

DEFAULT_API_URL: str = "http://127.0.0.1:8000"
REQUEST_TIMEOUT_SECONDS: float = 15.0
DIALECTS: tuple[Dialect, ...] = ("sqlite", "postgres", "mysql")
ROLES: tuple[Role, ...] = ("support", "analyst", "auditor", "dba")
GOVERNANCE_ROLES: tuple[Role, ...] = ("auditor", "dba")
SENSITIVITY_TAGS: tuple[SensitivityTag, ...] = (
    "PII_HIGH",
    "FINANCIAL_CONFIDENTIAL",
    "PSEUDO_KEY",
    "PUBLIC",
)

_PROM_QUERY_RE = re.compile(
    r'^zenith_queries_total\{role="([^"]+)",dialect="([^"]+)",status="([^"]+)"\}\s+(\d+)$'
)
_PROM_BLOCKED_RE = re.compile(
    r'^zenith_blocked_total\{role="([^"]+)",dialect="([^"]+)",reason="([^"]+)"\}\s+(\d+)$'
)
_PROM_RATE_LIMITED_RE = re.compile(
    r'^zenith_rate_limited_total\{role="([^"]+)"\}\s+(\d+)$'
)
_PROM_CB_STATE_RE = re.compile(
    r'^zenith_circuit_breaker_state\{dialect="([^"]+)"\}\s+(\d+)$'
)
_PROM_LAT_AVG_RE = re.compile(r"^zenith_query_latency_ms_avg\s+([0-9]+(?:\.[0-9]+)?)$")
_PROM_LAT_P95_RE = re.compile(r"^zenith_query_latency_ms_p95\s+([0-9]+(?:\.[0-9]+)?)$")


class ApiErrorDetail(BaseModel):
    """Structured FastAPI error payload returned on 401/403/404/409/429/503."""

    detail: str
    code: str | None = None


class PresetQuery(BaseModel):
    """Predefined SQL demonstration query shown in the sidebar."""

    label: str
    description: str
    sql: str


class CatalogTableRow(BaseModel):
    """Flattened catalog column entry with 3-signal triangulation and override metadata."""

    table_name: str
    primary_keys: str
    column_name: str
    data_type: str
    tag: SensitivityTag
    is_free_text: bool
    is_numeric_financial: bool
    pass_source: str
    confidence: float
    pass1_matched: bool
    pass2_matched: bool
    pass2_categories: str
    pass2_embedded_hits: int
    pass3_mean_length: float
    pass3_shannon_entropy: float
    pass3_multi_offset_density: float
    pass3_is_unstructured_prose: bool
    sample_count: int
    override_applied: bool
    override_reason: str
    reason: str


class CatalogNodeRow(BaseModel):
    """Flattened sensitivity lineage graph node row."""

    table_name: str
    primary_keys: str
    column_count: int
    pii_high: int
    financial_confidential: int
    pseudo_key: int
    public: int
    free_text_columns: int
    override_count: int


class CatalogEdgeRow(BaseModel):
    """Flattened foreign-key edge row for Tab 2 graph inspection."""

    source_table: str
    source_column: str
    target_table: str
    target_column: str
    constraint_name: str


class LineageRow(BaseModel):
    """Flattened output column lineage entry for UI display."""

    output_name: str
    effective_tag: SensitivityTag
    sources: str
    is_free_text: bool
    is_numeric_financial: bool


class AuditDisplayRow(BaseModel):
    """Flattened audit log record for chronological table rendering."""

    seq: int
    timestamp: str
    role: Role
    dialect: Dialect
    blocked: bool
    block_reason: str
    masked_columns: str
    row_count: int
    latency_ms: float
    query_sha256: str
    prev_hash: str
    entry_hash: str


class PrometheusQueryRow(BaseModel):
    """Single parsed sample from zenith_queries_total."""

    role: str
    dialect: str
    status: str
    count: int


class PrometheusBlockedRow(BaseModel):
    """Single parsed sample from zenith_blocked_total."""

    role: str
    dialect: str
    reason: str
    count: int


class ParsedPrometheusMetrics(BaseModel):
    """Parsed Prometheus 0.0.4 telemetry summary from GET /metrics."""

    queries_total: int = 0
    blocked_total: int = 0
    rate_limited_total: int = 0
    query_rows: list[PrometheusQueryRow] = Field(default_factory=list)
    blocked_rows: list[PrometheusBlockedRow] = Field(default_factory=list)
    rate_limited_by_role: dict[str, int] = Field(default_factory=dict)
    cb_states: dict[str, int] = Field(default_factory=dict)
    latency_avg_ms: float = 0.0
    latency_p95_ms: float = 0.0


class BulkheadDisplayRow(BaseModel):
    """Flattened per-(dialect, role) bulkhead utilization row."""

    slot: str
    max_concurrency: int
    active: int
    rejected: int


PRESET_QUERIES: tuple[PresetQuery, ...] = (
    PresetQuery(
        label="Support Ticket Join",
        description="Joins tickets, customers, accounts, and cards to inspect role masking and free-text scrubbing.",
        sql=(
            "SELECT\n"
            "    t.ticket_id,\n"
            "    t.status,\n"
            "    t.description,\n"
            "    c.full_name,\n"
            "    cd.card_number,\n"
            "    a.balance\n"
            "FROM support_tickets t\n"
            "JOIN customers c ON t.customer_id = c.customer_id\n"
            "JOIN accounts a ON c.customer_id = a.customer_id\n"
            "JOIN cards cd ON a.account_id = cd.account_id\n"
            "LIMIT 10"
        ),
    ),
    PresetQuery(
        label="Analyst Aggregation",
        description=(
            "Aggregates transaction counts and exact Decimal totals by branch_id "
            "(50 txns/branch >= k=5 anonymity threshold)."
        ),
        sql=(
            "SELECT\n"
            "    a.branch_id,\n"
            "    COUNT(t.txn_id) AS txn_count,\n"
            "    SUM(t.amount) AS total_amount\n"
            "FROM accounts a\n"
            "JOIN transactions t ON a.account_id = t.account_id\n"
            "GROUP BY a.branch_id\n"
            "ORDER BY a.branch_id\n"
            "LIMIT 15"
        ),
    ),
    PresetQuery(
        label="k-Anonymity Suppression Demo (k<5)",
        description=(
            "Groups by account_id (3-4 txns/account < 5): non-DBA roles are suppressed "
            "to 0 rows by HAVING COUNT(*) >= 5 while DBA returns full groups."
        ),
        sql=(
            "SELECT\n"
            "    a.account_id,\n"
            "    COUNT(t.txn_id) AS txn_count,\n"
            "    SUM(t.amount) AS total_amount\n"
            "FROM accounts a\n"
            "JOIN transactions t ON a.account_id = t.account_id\n"
            "GROUP BY a.account_id\n"
            "LIMIT 15"
        ),
    ),
    PresetQuery(
        label="SELECT * Lineage Test",
        description="Expands SELECT * deterministically against the live schema catalog before masking.",
        sql="SELECT * FROM customers LIMIT 10",
    ),
    PresetQuery(
        label="Blocked SUBSTR Probe",
        description="Attempts substring extraction on a PII_HIGH column (blocked for non-DBA roles).",
        sql=(
            "SELECT\n"
            "    c.customer_id,\n"
            "    SUBSTR(c.email, 1, 5) AS email_probe\n"
            "FROM customers c\n"
            "LIMIT 10"
        ),
    ),
    PresetQuery(
        label="Blocked WHERE LIKE Inference",
        description="Attempts prefix inference via WHERE LIKE on PII_HIGH email (blocked for non-DBA roles).",
        sql=(
            "SELECT\n"
            "    c.customer_id,\n"
            "    c.full_name\n"
            "FROM customers c\n"
            "WHERE c.email LIKE 'a%'\n"
            "LIMIT 10"
        ),
    ),
    PresetQuery(
        label="Blocked DROP TABLE",
        description="Stacked DDL injection attempt (blocked across all roles including DBA).",
        sql="SELECT 1; DROP TABLE customers;",
    ),
)


def get_api_url() -> str:
    """Return the configured FastAPI proxy base URL without trailing slash."""
    raw = os.environ.get("ZENITH_API_URL", DEFAULT_API_URL).strip()
    return (raw or DEFAULT_API_URL).rstrip("/")


def _format_exception(exc: Exception) -> str:
    """Format transport or validation failures cleanly without leaking secrets."""
    return f"{type(exc).__name__}: {exc}"


def _auth_headers(token: str) -> dict[str, str]:
    """Build Authorization Bearer header for protected API requests."""
    return {"Authorization": f"Bearer {token}"}


def _parse_api_error(response: httpx.Response) -> str:
    """Format an API error payload cleanly, surfacing error codes and Retry-After."""
    extra_parts: list[str] = []
    if response.status_code == 429:
        retry_after = response.headers.get("Retry-After")
        if retry_after:
            extra_parts.append(f"Retry-After={retry_after}s")
    try:
        raw = response.json()
        if isinstance(raw, dict):
            parsed = ApiErrorDetail.model_validate(raw)
            code_part = f" [{parsed.code}]" if parsed.code else ""
            suffix = f" ({', '.join(extra_parts)})" if extra_parts else ""
            return f"HTTP {response.status_code}{code_part}: {parsed.detail}{suffix}"
    except (ValidationError, ValueError):
        pass
    suffix = f" ({', '.join(extra_parts)})" if extra_parts else ""
    return f"HTTP {response.status_code}{suffix}: {response.text[:300]}"


def acquire_role_token(
    api_url: str,
    role: Role,
    *,
    force_refresh: bool = False,
) -> tuple[str | None, str | None]:
    """Acquire and cache a signed HS256 JWT per role via POST /auth/token (or manual prod token)."""
    token_cache: dict[Role, TokenResponse] = st.session_state["role_tokens"]
    now_ts = int(time.time())
    if not force_refresh and role in token_cache:
        cached = token_cache[role]
        if now_ts < cached.exp - 15:
            return cached.access_token, None

    manual_token = str(st.session_state.get("manual_bearer_token", "")).strip()
    if st.session_state.get("token_endpoint_disabled", False) and manual_token:
        return manual_token, None

    try:
        req = TokenRequest(role=role, sub=f"streamlit-{role}")
        with httpx.Client(base_url=api_url, timeout=REQUEST_TIMEOUT_SECONDS) as client:
            response = client.post("/auth/token", json=req.model_dump(mode="json"))
    except httpx.HTTPError as exc:
        if manual_token:
            return manual_token, None
        return None, _format_exception(exc)

    if response.status_code == 200:
        try:
            token_resp = TokenResponse.model_validate(response.json())
            token_cache[role] = token_resp
            st.session_state["token_endpoint_disabled"] = False
            return token_resp.access_token, None
        except (ValidationError, ValueError) as exc:
            return None, _format_exception(exc)

    if response.status_code == 403:
        st.session_state["token_endpoint_disabled"] = True
        if manual_token:
            return manual_token, None
        return None, (
            "POST /auth/token is disabled in prod mode; paste a valid Bearer JWT in the sidebar."
        )

    return None, _parse_api_error(response)


def _get_with_jwt_retry(
    api_url: str,
    path: str,
    role: Role,
    params: dict[str, str | bool | int] | None = None,
) -> tuple[httpx.Response | None, str | None]:
    """Execute a protected GET request with automatic 1-time 401 JWT refresh retry."""
    token, token_err = acquire_role_token(api_url, role)
    if token_err is not None or token is None:
        return None, token_err or f"Unable to acquire JWT for role '{role}'."

    try:
        with httpx.Client(base_url=api_url, timeout=REQUEST_TIMEOUT_SECONDS) as client:
            response = client.get(path, params=params, headers=_auth_headers(token))
            if response.status_code == 401:
                refreshed, refresh_err = acquire_role_token(
                    api_url, role, force_refresh=True
                )
                if refresh_err is None and refreshed is not None:
                    response = client.get(
                        path, params=params, headers=_auth_headers(refreshed)
                    )
        return response, None
    except httpx.HTTPError as exc:
        return None, _format_exception(exc)


def fetch_health(api_url: str) -> tuple[HealthResponse | None, str | None]:
    """Query unauthenticated GET /health and validate HealthResponse."""
    try:
        with httpx.Client(base_url=api_url, timeout=REQUEST_TIMEOUT_SECONDS) as client:
            response = client.get("/health")
        if response.status_code != 200:
            return None, _parse_api_error(response)
        return HealthResponse.model_validate(response.json()), None
    except (httpx.HTTPError, ValidationError, ValueError) as exc:
        return None, _format_exception(exc)


def execute_query(
    api_url: str,
    sql: str,
    role: Role,
    dialect: Dialect,
) -> tuple[QueryResponse | None, str | None]:
    """Send authenticated POST /query and discriminate QueryResponse vs ApiErrorDetail."""
    token, token_err = acquire_role_token(api_url, role)
    if token_err is not None or token is None:
        return None, token_err or f"Unable to acquire JWT for role '{role}'."

    try:
        payload = QueryRequest(sql=sql, role=role, dialect=dialect)
        body_json = payload.model_dump(mode="json")
        with httpx.Client(base_url=api_url, timeout=REQUEST_TIMEOUT_SECONDS) as client:
            response = client.post(
                "/query",
                json=body_json,
                headers=_auth_headers(token),
            )
            if response.status_code == 401:
                refreshed, refresh_err = acquire_role_token(
                    api_url, role, force_refresh=True
                )
                if refresh_err is None and refreshed is not None:
                    response = client.post(
                        "/query",
                        json=body_json,
                        headers=_auth_headers(refreshed),
                    )

        if response.status_code == 200:
            return QueryResponse.model_validate(response.json()), None

        if response.status_code in (403, 503):
            raw = response.json()
            if isinstance(raw, dict) and "allowed" in raw and "state_trace" in raw:
                return QueryResponse.model_validate(raw), None
            return None, _parse_api_error(response)

        return None, _parse_api_error(response)
    except (httpx.HTTPError, ValidationError, ValueError) as exc:
        return None, _format_exception(exc)


def fetch_catalog(
    api_url: str,
    dialect: Dialect,
    role: Role = "auditor",
    refresh: bool = False,
) -> tuple[SensitivityCatalog | None, str | None]:
    """Query authenticated GET /catalog and validate SensitivityCatalog."""
    response, req_err = _get_with_jwt_retry(
        api_url,
        "/catalog",
        role=role,
        params={"dialect": dialect, "refresh": refresh},
    )
    if req_err is not None or response is None:
        return None, req_err or "Failed to query /catalog."
    if response.status_code != 200:
        return None, _parse_api_error(response)
    try:
        return SensitivityCatalog.model_validate(response.json()), None
    except (ValidationError, ValueError) as exc:
        return None, _format_exception(exc)


def fetch_catalog_graph(
    api_url: str,
    dialect: Dialect,
    role: Role = "auditor",
    refresh: bool = False,
) -> tuple[CatalogGraphResponse | None, str | None]:
    """Query authenticated GET /catalog/graph and validate CatalogGraphResponse."""
    response, req_err = _get_with_jwt_retry(
        api_url,
        "/catalog/graph",
        role=role,
        params={"dialect": dialect, "refresh": refresh},
    )
    if req_err is not None or response is None:
        return None, req_err or "Failed to query /catalog/graph."
    if response.status_code != 200:
        return None, _parse_api_error(response)
    try:
        return CatalogGraphResponse.model_validate(response.json()), None
    except (ValidationError, ValueError) as exc:
        return None, _format_exception(exc)


def submit_catalog_override(
    api_url: str,
    override_req: ColumnOverrideRequest,
    role: Role,
) -> tuple[ColumnOverrideRecord | None, str | None]:
    """Submit a Centaur human-in-the-loop override via POST /catalog/override."""
    token, token_err = acquire_role_token(api_url, role)
    if token_err is not None or token is None:
        return None, token_err or f"Unable to acquire JWT for role '{role}'."

    try:
        body_json = override_req.model_dump(mode="json")
        with httpx.Client(base_url=api_url, timeout=REQUEST_TIMEOUT_SECONDS) as client:
            response = client.post(
                "/catalog/override",
                json=body_json,
                headers=_auth_headers(token),
            )
            if response.status_code == 401:
                refreshed, refresh_err = acquire_role_token(
                    api_url, role, force_refresh=True
                )
                if refresh_err is None and refreshed is not None:
                    response = client.post(
                        "/catalog/override",
                        json=body_json,
                        headers=_auth_headers(refreshed),
                    )
        if response.status_code != 200:
            return None, _parse_api_error(response)
        return ColumnOverrideRecord.model_validate(response.json()), None
    except (httpx.HTTPError, ValidationError, ValueError) as exc:
        return None, _format_exception(exc)


def fetch_audit_entries(
    api_url: str,
    limit: int = 100,
    offset: int = 0,
    role: Role = "auditor",
) -> tuple[list[AuditEntry] | None, str | None]:
    """Query authenticated GET /audit and validate chronological AuditEntry items."""
    response, req_err = _get_with_jwt_retry(
        api_url,
        "/audit",
        role=role,
        params={"limit": limit, "offset": offset},
    )
    if req_err is not None or response is None:
        return None, req_err or "Failed to query /audit."
    if response.status_code != 200:
        return None, _parse_api_error(response)
    try:
        raw_items = response.json()
        if not isinstance(raw_items, list):
            return None, "Unexpected response format from /audit (expected JSON array)."
        return [AuditEntry.model_validate(item) for item in raw_items], None
    except (ValidationError, ValueError) as exc:
        return None, _format_exception(exc)


def fetch_audit_verify(
    api_url: str,
    role: Role = "auditor",
) -> tuple[AuditVerifyResult | None, str | None]:
    """Query authenticated GET /audit/verify and validate AuditVerifyResult."""
    response, req_err = _get_with_jwt_retry(api_url, "/audit/verify", role=role)
    if req_err is not None or response is None:
        return None, req_err or "Failed to query /audit/verify."
    if response.status_code != 200:
        return None, _parse_api_error(response)
    try:
        return AuditVerifyResult.model_validate(response.json()), None
    except (ValidationError, ValueError) as exc:
        return None, _format_exception(exc)


def fetch_evidence_pack(
    api_url: str,
    role: Role = "auditor",
) -> tuple[EvidencePackResponse | None, str | None]:
    """Query authenticated GET /audit/evidence-pack and validate EvidencePackResponse."""
    response, req_err = _get_with_jwt_retry(api_url, "/audit/evidence-pack", role=role)
    if req_err is not None or response is None:
        return None, req_err or "Failed to query /audit/evidence-pack."
    if response.status_code != 200:
        return None, _parse_api_error(response)
    try:
        return EvidencePackResponse.model_validate(response.json()), None
    except (ValidationError, ValueError) as exc:
        return None, _format_exception(exc)


def fetch_metrics_text(api_url: str) -> tuple[str | None, str | None]:
    """Query unauthenticated GET /metrics and return Prometheus 0.0.4 text."""
    try:
        with httpx.Client(base_url=api_url, timeout=REQUEST_TIMEOUT_SECONDS) as client:
            response = client.get("/metrics")
        if response.status_code != 200:
            return None, _parse_api_error(response)
        return response.text, None
    except httpx.HTTPError as exc:
        return None, _format_exception(exc)


def parse_prometheus_metrics(raw_text: str) -> ParsedPrometheusMetrics:
    """Deterministically parse Prometheus 0.0.4 exposition output from GET /metrics."""
    parsed = ParsedPrometheusMetrics()
    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        q_match = _PROM_QUERY_RE.match(line)
        if q_match:
            count = int(q_match.group(4))
            parsed.queries_total += count
            parsed.query_rows.append(
                PrometheusQueryRow(
                    role=q_match.group(1),
                    dialect=q_match.group(2),
                    status=q_match.group(3),
                    count=count,
                )
            )
            continue
        b_match = _PROM_BLOCKED_RE.match(line)
        if b_match:
            count = int(b_match.group(4))
            parsed.blocked_total += count
            parsed.blocked_rows.append(
                PrometheusBlockedRow(
                    role=b_match.group(1),
                    dialect=b_match.group(2),
                    reason=b_match.group(3),
                    count=count,
                )
            )
            continue
        r_match = _PROM_RATE_LIMITED_RE.match(line)
        if r_match:
            count = int(r_match.group(2))
            parsed.rate_limited_total += count
            parsed.rate_limited_by_role[r_match.group(1)] = count
            continue
        cb_match = _PROM_CB_STATE_RE.match(line)
        if cb_match:
            parsed.cb_states[cb_match.group(1)] = int(cb_match.group(2))
            continue
        avg_match = _PROM_LAT_AVG_RE.match(line)
        if avg_match:
            parsed.latency_avg_ms = float(avg_match.group(1))
            continue
        p95_match = _PROM_LAT_P95_RE.match(line)
        if p95_match:
            parsed.latency_p95_ms = float(p95_match.group(1))
    return parsed


def _init_session_state() -> None:
    """Initialize required Streamlit session state keys once per session."""
    if "selected_dialect" not in st.session_state:
        st.session_state["selected_dialect"] = "sqlite"
    if "sql_editor" not in st.session_state:
        st.session_state["sql_editor"] = PRESET_QUERIES[0].sql
    if "role_results" not in st.session_state:
        st.session_state["role_results"] = None
    if "last_executed_sql" not in st.session_state:
        st.session_state["last_executed_sql"] = ""
    if "last_executed_dialect" not in st.session_state:
        st.session_state["last_executed_dialect"] = "sqlite"
    if "catalog_cache" not in st.session_state:
        st.session_state["catalog_cache"] = {}
    if "graph_cache" not in st.session_state:
        st.session_state["graph_cache"] = {}
    if "health_cache" not in st.session_state:
        st.session_state["health_cache"] = None
    if "audit_cache" not in st.session_state:
        st.session_state["audit_cache"] = None
    if "evidence_pack_cache" not in st.session_state:
        st.session_state["evidence_pack_cache"] = None
    if "metrics_cache" not in st.session_state:
        st.session_state["metrics_cache"] = None
    if "role_tokens" not in st.session_state:
        st.session_state["role_tokens"] = {}
    if "manual_bearer_token" not in st.session_state:
        st.session_state["manual_bearer_token"] = ""
    if "token_endpoint_disabled" not in st.session_state:
        st.session_state["token_endpoint_disabled"] = False
    if "governance_role" not in st.session_state:
        st.session_state["governance_role"] = "auditor"


def _short_hash(digest: str, length: int = 14) -> str:
    """Shorten a SHA-256 hex digest for compact table/card display."""
    if len(digest) <= length:
        return digest
    return f"{digest[:length]}..."


def _trace_badge_color(step: str) -> str:
    """Map an execution state_trace token to a native Streamlit badge color."""
    if step in ("PARSE_BLOCKED", "POLICY_BLOCKED", "EXECUTION_FAILED", "DIALECT_UNAVAILABLE"):
        return "red"
    if step in ("MASKED", "POLICY_CHECKED"):
        return "blue"
    if step in ("AUTHENTICATED", "RATE_CHECKED", "PARSED", "EXECUTED_RO", "AUDITED"):
        return "green"
    return "gray"


def _to_lineage_rows(projections: list[ProjectedColumn]) -> list[dict[str, CellValue]]:
    """Convert ProjectedColumn models into display rows for st.dataframe."""
    rows: list[dict[str, CellValue]] = []
    for proj in projections:
        source_labels = [f"{src.table}.{src.column} ({src.tag})" for src in proj.sources]
        item = LineageRow(
            output_name=proj.output_name,
            effective_tag=proj.effective_tag,
            sources=", ".join(source_labels) if source_labels else "<literal / aggregate>",
            is_free_text=proj.is_free_text,
            is_numeric_financial=proj.is_numeric_financial,
        )
        rows.append(item.model_dump())
    return rows


def _to_catalog_rows(
    catalog: SensitivityCatalog,
    table_filter: str,
    tag_filter: str,
) -> list[dict[str, CellValue]]:
    """Convert SensitivityCatalog tables/columns into filtered 3-signal display rows."""
    rows: list[dict[str, CellValue]] = []
    for table_name in sorted(catalog.tables.keys()):
        if table_filter != "All" and table_name != table_filter:
            continue
        table_schema = catalog.tables[table_name]
        pk_text = ", ".join(table_schema.primary_keys) if table_schema.primary_keys else "-"
        for col in table_schema.columns:
            if tag_filter != "All" and col.tag != tag_filter:
                continue
            sig = col.signals
            item = CatalogTableRow(
                table_name=col.table_name,
                primary_keys=pk_text,
                column_name=col.column_name,
                data_type=col.data_type,
                tag=col.tag,
                is_free_text=col.is_free_text,
                is_numeric_financial=col.is_numeric_financial,
                pass_source=col.pass_source,
                confidence=col.confidence,
                pass1_matched=sig.pass1_matched if sig is not None else False,
                pass2_matched=sig.pass2_matched if sig is not None else False,
                pass2_categories=(
                    ", ".join(sig.pass2_categories) if sig and sig.pass2_categories else "-"
                ),
                pass2_embedded_hits=sig.pass2_embedded_hits if sig is not None else 0,
                pass3_mean_length=round(sig.pass3_mean_length, 2) if sig is not None else 0.0,
                pass3_shannon_entropy=round(sig.pass3_shannon_entropy, 3) if sig is not None else 0.0,
                pass3_multi_offset_density=(
                    round(sig.pass3_multi_offset_density, 3) if sig is not None else 0.0
                ),
                pass3_is_unstructured_prose=(
                    sig.pass3_is_unstructured_prose if sig is not None else False
                ),
                sample_count=sig.sample_count if sig is not None else 0,
                override_applied=col.override_applied,
                override_reason=col.override_reason or "-",
                reason=col.reason,
            )
            rows.append(item.model_dump())
    return rows


def _to_graph_node_rows(graph: CatalogGraphResponse) -> list[dict[str, CellValue]]:
    """Convert CatalogGraphNode items into table rows for Tab 2 inspection."""
    rows: list[dict[str, CellValue]] = []
    for node in graph.nodes:
        row = CatalogNodeRow(
            table_name=node.table_name,
            primary_keys=", ".join(node.primary_keys) if node.primary_keys else "-",
            column_count=node.column_count,
            pii_high=node.tag_counts.get("PII_HIGH", 0),
            financial_confidential=node.tag_counts.get("FINANCIAL_CONFIDENTIAL", 0),
            pseudo_key=node.tag_counts.get("PSEUDO_KEY", 0),
            public=node.tag_counts.get("PUBLIC", 0),
            free_text_columns=node.free_text_columns,
            override_count=node.override_count,
        )
        rows.append(row.model_dump())
    return rows


def _to_graph_edge_rows(graph: CatalogGraphResponse) -> list[dict[str, CellValue]]:
    """Convert ForeignKeyEdge items into table rows for Tab 2 inspection."""
    rows: list[dict[str, CellValue]] = []
    for edge in graph.edges:
        row = CatalogEdgeRow(
            source_table=edge.source_table,
            source_column=edge.source_column,
            target_table=edge.target_table,
            target_column=edge.target_column,
            constraint_name=edge.constraint_name or "-",
        )
        rows.append(row.model_dump())
    return rows


def _dot_escape(value: str) -> str:
    """Escape Graphviz DOT string literal characters cleanly."""
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _build_catalog_dot(graph: CatalogGraphResponse) -> str:
    """Build a deterministic Graphviz DOT graph from CatalogGraphResponse."""
    lines: list[str] = [
        "digraph ZenithCatalogGraph {",
        '  rankdir="LR";',
        '  graph [bgcolor="transparent", pad="0.2", nodesep="0.45", ranksep="0.75"];',
        '  node [shape="box", style="rounded,filled", fontname="Segoe UI", fontsize="11", fillcolor="#F8FAFC", color="#334155"];',
        '  edge [fontname="Consolas", fontsize="9", color="#475569", fontcolor="#1E293B"];',
    ]
    for node in graph.nodes:
        pii = node.tag_counts.get("PII_HIGH", 0)
        fin = node.tag_counts.get("FINANCIAL_CONFIDENTIAL", 0)
        pseudo = node.tag_counts.get("PSEUDO_KEY", 0)
        pub = node.tag_counts.get("PUBLIC", 0)
        fill = "#FEF2F2" if pii > 0 else ("#EFF6FF" if fin > 0 else "#F8FAFC")
        border = "#B91C1C" if pii > 0 else ("#1D4ED8" if fin > 0 else "#475569")
        label = (
            f"{_dot_escape(node.table_name)} ({node.column_count} cols)\\n"
            f"PII:{pii} FIN:{fin} KEY:{pseudo} PUB:{pub}"
        )
        if node.override_count > 0:
            label += f"\\nOverrides:{node.override_count}"
        node_id = _dot_escape(node.table_name)
        lines.append(f'  "{node_id}" [label="{label}", fillcolor="{fill}", color="{border}"];')

    for edge in graph.edges:
        src = _dot_escape(edge.source_table)
        tgt = _dot_escape(edge.target_table)
        lbl = _dot_escape(f"{edge.source_column} -> {edge.target_column}")
        lines.append(f'  "{src}" -> "{tgt}" [label="{lbl}"];')

    lines.append("}")
    return "\n".join(lines)


def _to_audit_rows(
    entries: list[AuditEntry],
    status_filter: str,
) -> list[dict[str, CellValue]]:
    """Convert AuditEntry models into filtered chronological display rows."""
    rows: list[dict[str, CellValue]] = []
    for entry in entries:
        if status_filter == "Allowed Only" and entry.blocked:
            continue
        if status_filter == "Blocked Only" and not entry.blocked:
            continue
        item = AuditDisplayRow(
            seq=entry.seq,
            timestamp=entry.timestamp,
            role=entry.role,
            dialect=entry.dialect,
            blocked=entry.blocked,
            block_reason=entry.block_reason or "-",
            masked_columns=", ".join(entry.masked_columns) if entry.masked_columns else "-",
            row_count=entry.row_count,
            latency_ms=round(entry.latency_ms, 2),
            query_sha256=_short_hash(entry.query_sha256, 16),
            prev_hash=_short_hash(entry.prev_hash, 16),
            entry_hash=_short_hash(entry.entry_hash, 16),
        )
        rows.append(item.model_dump())
    return rows


def _format_cell_rows(
    columns: list[str],
    rows: list[dict[str, CellValue]],
) -> list[dict[str, CellValue]]:
    """Preserve column order and verbatim canonical Decimal string values."""
    if not rows:
        return []
    if not columns:
        return rows
    ordered_rows: list[dict[str, CellValue]] = []
    for row in rows:
        ordered_rows.append({col: row.get(col) for col in columns})
    return ordered_rows


def _parse_tri_bool(choice: str) -> bool | None:
    """Convert a Tri-State selectbox value into bool | None."""
    if choice == "True":
        return True
    if choice == "False":
        return False
    return None


def _get_governance_role() -> Role:
    """Return the active governance role (auditor or dba) from session state."""
    raw = st.session_state.get("governance_role", "auditor")
    return "dba" if raw == "dba" else "auditor"


def render_sidebar(api_url: str) -> Dialect:
    """Render dialect selector, live /health status, JWT status, and preset SQL buttons."""
    with st.sidebar:
        st.title("ZENITH 2K26")
        st.caption("BFSI-01 Deterministic SQL Masking Proxy (V1)")
        st.code(api_url, language=None)

        selected_dialect: Dialect = st.selectbox(
            "Target Dialect",
            options=list(DIALECTS),
            index=list(DIALECTS).index(st.session_state["selected_dialect"]),
            key="dialect_selector",
        )
        st.session_state["selected_dialect"] = selected_dialect

        governance_choice: str = st.radio(
            "Governance JWT Role (Catalog/Audit)",
            options=list(GOVERNANCE_ROLES),
            index=0 if _get_governance_role() == "auditor" else 1,
            horizontal=True,
        )
        st.session_state["governance_role"] = "dba" if governance_choice == "dba" else "auditor"

        with st.expander(
            "JWT Auth & Prod Token Fallback",
            expanded=bool(st.session_state.get("token_endpoint_disabled", False)),
        ):
            token_cache: dict[Role, TokenResponse] = st.session_state["role_tokens"]
            cached_roles = ", ".join(sorted(token_cache.keys())) if token_cache else "None yet"
            st.caption(f"Cached dev/test JWTs: `{cached_roles}`")
            manual_val = st.text_input(
                "Manual Bearer JWT (required if ZENITH_ENV=prod)",
                value=str(st.session_state.get("manual_bearer_token", "")),
                type="password",
                key="manual_token_input",
            )
            st.session_state["manual_bearer_token"] = manual_val.strip()
            if st.button("Refresh All Role JWTs", width="stretch"):
                st.session_state["role_tokens"] = {}
                for role in ROLES:
                    acquire_role_token(api_url, role, force_refresh=True)

        st.divider()
        st.subheader("Proxy Health")
        if st.button("Refresh Health", width="stretch"):
            st.session_state["health_cache"] = fetch_health(api_url)
        elif st.session_state["health_cache"] is None:
            st.session_state["health_cache"] = fetch_health(api_url)

        health_data, health_err = st.session_state["health_cache"]
        if health_err is not None or health_data is None:
            st.badge("API UNREACHABLE", color="red")
            st.caption(health_err or "Failed to query /health.")
        else:
            if health_data.status == "ok":
                st.badge("HEALTH: OK", color="green")
            else:
                st.badge("HEALTH: DEGRADED", color="orange")

            chain_label = (
                "AUDIT CHAIN: VALID"
                if health_data.audit_chain_valid
                else "AUDIT CHAIN: INVALID"
            )
            chain_color = "green" if health_data.audit_chain_valid else "red"
            st.badge(chain_label, color=chain_color)

            dialect_cols = st.columns(len(DIALECTS))
            for idx, d_name in enumerate(DIALECTS):
                available = health_data.dialects.get(d_name, False)
                with dialect_cols[idx]:
                    st.badge(
                        f"{d_name}: {'UP' if available else 'DOWN'}",
                        color="green" if available else "gray",
                    )

        st.divider()
        st.subheader("Preset SQL Queries")
        for idx, preset in enumerate(PRESET_QUERIES):
            if st.button(
                preset.label,
                key=f"preset_btn_{idx}",
                help=preset.description,
                width="stretch",
            ):
                st.session_state["sql_editor"] = preset.sql

    return selected_dialect


def _render_state_trace_pills(state_trace: list[str]) -> None:
    """Render deterministic execution state_trace steps as native Streamlit badges."""
    if not state_trace:
        return
    badges = " ".join(
        f":{_trace_badge_color(step)}-badge[{step}]" for step in state_trace
    )
    st.caption("**Execution State Trace:**")
    st.markdown(badges)


def _render_role_panel(
    role: Role,
    outcome: tuple[QueryResponse | None, str | None],
) -> None:
    """Render a single role's QueryResponse card, state_trace, rows, and lineage."""
    resp, err = outcome
    with st.container(border=True):
        header_col, badge_col = st.columns([2, 2])
        with header_col:
            st.markdown(f"### `{role}`")
        with badge_col:
            if err is not None or resp is None:
                st.badge("API ERROR", color="red")
            elif resp.blocked or not resp.allowed:
                st.badge("BLOCKED (403)", color="red")
            else:
                st.badge("ALLOWED (200)", color="green")

        if err is not None or resp is None:
            st.error(err or "No response received from proxy.")
            return

        _render_state_trace_pills(resp.state_trace)

        if resp.blocked or not resp.allowed:
            st.error(f"Block Reason: {resp.block_reason or 'Blocked by AST policy guard.'}")
        else:
            formatted_rows = _format_cell_rows(resp.columns, resp.rows)
            if formatted_rows:
                st.dataframe(formatted_rows, width="stretch", hide_index=True)
            elif role != "dba":
                st.info(
                    "0 rows returned (empty result or suppressed by k-anonymity "
                    "`HAVING COUNT(*) >= 5` for groups with < 5 rows)."
                )
            else:
                st.info("Query executed cleanly and returned 0 rows.")

        m1, m2 = st.columns(2)
        m1.metric("Rows", resp.row_count)
        m2.metric("Latency (ms)", f"{resp.latency_ms:.2f}")

        masked_text = ", ".join(resp.masked_columns) if resp.masked_columns else "None"
        st.caption(f"**Masked Columns:** `{masked_text}`")
        st.caption(f"**Entry Hash:** `{_short_hash(resp.entry_hash, 18)}`")

        with st.expander("Hashes & Column Lineage", expanded=False):
            st.text(f"entry_hash:   {resp.entry_hash}")
            st.text(f"query_sha256: {resp.query_sha256}")
            st.text(f"state_trace:  {' -> '.join(resp.state_trace)}")
            if resp.lineage:
                st.dataframe(
                    _to_lineage_rows(resp.lineage),
                    width="stretch",
                    hide_index=True,
                )
            else:
                st.caption(
                    "No output projections resolved (blocked before execution or empty projection)."
                )


def render_role_switcher_tab(api_url: str, dialect: Dialect) -> None:
    """Render Tab 1: multi-role JWT-authenticated SQL editor and comparison cards."""
    st.subheader("Role Switcher & Anti-Exfiltration Comparison")
    st.caption(
        "Executes the active SQL through JWT-authenticated `POST /query` across all 4 roles "
        "(`support`, `analyst`, `auditor`, `dba`). Monetary values serialize as exact 2-decimal "
        "`Decimal` strings for `analyst`/`auditor`/`dba` vs magnitude buckets for `support`, and "
        "non-DBA grouped queries enforce `HAVING COUNT(*) >= 5` k-anonymity."
    )

    sql_input = st.text_area(
        "SQL Query (Read-Only SELECT / WITH ... SELECT)",
        key="sql_editor",
        height=150,
    )

    ctrl_col1, ctrl_col2 = st.columns([2, 2])
    with ctrl_col1:
        run_clicked = st.button(
            "Execute Across All 4 Roles",
            type="primary",
            width="stretch",
        )
    with ctrl_col2:
        layout_mode = st.radio(
            "Comparison Layout",
            options=["4 Columns Side-by-Side", "2x2 Grid"],
            horizontal=True,
            label_visibility="collapsed",
        )

    if run_clicked:
        cleaned_sql = (sql_input or "").strip()
        if not cleaned_sql:
            st.warning("Enter a SQL query before executing.")
        else:
            results: dict[Role, tuple[QueryResponse | None, str | None]] = {}
            for role in ROLES:
                results[role] = execute_query(api_url, cleaned_sql, role, dialect)
            st.session_state["role_results"] = results
            st.session_state["last_executed_sql"] = cleaned_sql
            st.session_state["last_executed_dialect"] = dialect
            st.session_state["audit_cache"] = None
            st.session_state["evidence_pack_cache"] = None
            st.session_state["metrics_cache"] = None

    stored_results: dict[Role, tuple[QueryResponse | None, str | None]] | None = (
        st.session_state.get("role_results")
    )
    if not stored_results:
        st.info(
            "Select a preset query in the sidebar or write SQL above, then click "
            "**Execute Across All 4 Roles**."
        )
        return

    st.caption(
        f"Showing results for dialect `{st.session_state['last_executed_dialect']}`"
    )

    if layout_mode == "4 Columns Side-by-Side":
        cols = st.columns(4, gap="medium")
        for idx, role in enumerate(ROLES):
            with cols[idx]:
                _render_role_panel(role, stored_results[role])
    else:
        top_cols = st.columns(2, gap="medium")
        for idx, role in enumerate(ROLES[:2]):
            with top_cols[idx]:
                _render_role_panel(role, stored_results[role])
        bottom_cols = st.columns(2, gap="medium")
        for idx, role in enumerate(ROLES[2:]):
            with bottom_cols[idx]:
                _render_role_panel(role, stored_results[role])


def _render_column_signal_inspector(catalog: SensitivityCatalog) -> None:
    """Render detailed 3-signal triangulation & override inspector for a selected column."""
    with st.expander("Column 3-Signal Triangulation Inspector", expanded=False):
        table_names = sorted(catalog.tables.keys())
        if not table_names:
            st.caption("No tables in catalog.")
            return
        c1, c2 = st.columns(2)
        chosen_table = c1.selectbox(
            "Inspect Table",
            options=table_names,
            key="inspector_table_select",
        )
        table_schema = catalog.tables[chosen_table]
        col_names = [col.column_name for col in table_schema.columns]
        chosen_col_name = c2.selectbox(
            "Inspect Column",
            options=col_names,
            key="inspector_col_select",
        )
        col_obj: ColumnClassification | None = table_schema.get_column(chosen_col_name)
        if col_obj is None:
            st.warning("Selected column not found.")
            return

        sig = col_obj.signals
        st.caption(
            f"`{col_obj.table_name}.{col_obj.column_name}` (`{col_obj.data_type}`) -> "
            f"**{col_obj.tag}** | Source: `{col_obj.pass_source}` | "
            f"Confidence: `{col_obj.confidence:.2f}`"
        )
        p1, p2, p3 = st.columns(3)
        with p1:
            st.markdown("**Pass 1: Schema / FK**")
            if sig is None:
                st.caption("No signal metadata available.")
            else:
                st.write(f"Matched: `{sig.pass1_matched}`")
                st.caption(sig.pass1_reason or "No schema rule matched.")
        with p2:
            st.markdown("**Pass 2: Regex / Luhn**")
            if sig is None:
                st.caption("No signal metadata available.")
            else:
                cats = ", ".join(sig.pass2_categories) if sig.pass2_categories else "None"
                st.write(f"Matched: `{sig.pass2_matched}`")
                st.write(f"Categories: `{cats}`")
                st.write(f"Embedded hits: `{sig.pass2_embedded_hits}`")
        with p3:
            st.markdown("**Pass 3: Text Shape**")
            if sig is None:
                st.caption("No signal metadata available.")
            else:
                st.write(f"Samples: `{sig.sample_count}`")
                st.write(f"Mean length: `{sig.pass3_mean_length:.2f}`")
                st.write(f"Shannon entropy: `{sig.pass3_shannon_entropy:.3f}`")
                st.write(f"Multi-offset density: `{sig.pass3_multi_offset_density:.3f}`")
                st.write(f"Unstructured prose: `{sig.pass3_is_unstructured_prose}`")

        if col_obj.override_applied:
            st.info(
                f"Centaur Override Active: `{col_obj.tag}` by `{col_obj.override_by or 'unknown'}` "
                f"at `{col_obj.override_at or '-'}` — Reason: {col_obj.override_reason or '-'}"
            )


def _render_lineage_graph_section(
    api_url: str,
    dialect: Dialect,
    governance_role: Role,
    refresh_requested: bool,
) -> None:
    """Render GET /catalog/graph using native st.graphviz_chart + Nodes/Edges tables."""
    graph_cache: dict[Dialect, tuple[CatalogGraphResponse | None, str | None]] = (
        st.session_state["graph_cache"]
    )
    if refresh_requested or dialect not in graph_cache:
        graph_cache[dialect] = fetch_catalog_graph(
            api_url,
            dialect,
            role=governance_role,
            refresh=refresh_requested,
        )

    graph, graph_err = graph_cache[dialect]
    with st.expander("Sensitivity Lineage Graph (FK Entity Graph)", expanded=False):
        if graph_err is not None or graph is None:
            st.error(f"Could not load catalog graph: {graph_err or 'Unknown error'}")
            return
        g1, g2, g3 = st.columns(3)
        g1.metric("Tables (Nodes)", len(graph.nodes))
        g2.metric("Foreign Key Links (Edges)", len(graph.edges))
        g3.metric(
            "Active Overrides",
            sum(node.override_count for node in graph.nodes),
        )
        dot_source = _build_catalog_dot(graph)
        st.graphviz_chart(dot_source, width="stretch")

        node_tab, edge_tab = st.tabs(["Graph Nodes (Tables)", "Foreign Key Edges"])
        with node_tab:
            st.dataframe(_to_graph_node_rows(graph), width="stretch", hide_index=True)
        with edge_tab:
            st.dataframe(_to_graph_edge_rows(graph), width="stretch", hide_index=True)


def _render_override_form(
    api_url: str,
    dialect: Dialect,
    catalog: SensitivityCatalog,
) -> None:
    """Render Centaur human-in-the-loop override form calling POST /catalog/override."""
    with st.expander(
        "Centaur Human-in-the-Loop Tag Override (`POST /catalog/override`)",
        expanded=False,
    ):
        st.caption(
            "Requires `auditor` or `dba` JWT. Overrides persist in the isolated audit store "
            "(never mutating banking DBs) and log a hash-chained audit entry."
        )
        table_names = sorted(catalog.tables.keys())
        if not table_names:
            st.caption("No tables available to override.")
            return

        sel_col1, sel_col2 = st.columns(2)
        target_table = sel_col1.selectbox(
            "Target Table",
            options=table_names,
            key="override_table_select",
        )
        table_schema = catalog.tables[target_table]
        col_names = [col.column_name for col in table_schema.columns]
        target_col = sel_col2.selectbox(
            "Target Column",
            options=col_names,
            key="override_column_select",
        )
        current_col = table_schema.get_column(target_col)
        if current_col is not None:
            st.caption(
                f"Current Tag: `{current_col.tag}` | `is_free_text={current_col.is_free_text}` | "
                f"`is_numeric_financial={current_col.is_numeric_financial}`"
            )

        with st.form("catalog_override_form", clear_on_submit=False):
            f1, f2, f3, f4 = st.columns(4)
            new_tag_str: str = f1.selectbox(
                "New Sensitivity Tag",
                options=list(SENSITIVITY_TAGS),
                index=list(SENSITIVITY_TAGS).index(
                    current_col.tag if current_col is not None else "PII_HIGH"
                ),
            )
            free_text_choice = f2.selectbox(
                "is_free_text",
                options=["Auto (infer)", "True", "False"],
                index=0,
            )
            num_fin_choice = f3.selectbox(
                "is_numeric_financial",
                options=["Auto (infer)", "True", "False"],
                index=0,
            )
            actor_choice = f4.radio(
                "Actor Role",
                options=list(GOVERNANCE_ROLES),
                index=0 if _get_governance_role() == "auditor" else 1,
                horizontal=True,
            )
            reason_text = st.text_input(
                "Mandatory Override Reason",
                placeholder="Explain why the sensitivity classification is being locked/overridden...",
                max_chars=500,
            )
            submitted = st.form_submit_button("Apply Centaur Override", type="primary")

        if submitted:
            cleaned_reason = reason_text.strip()
            if not cleaned_reason:
                st.error("Mandatory override reason cannot be empty.")
                return
            chosen_tag: SensitivityTag = (
                new_tag_str  # validated below by ColumnOverrideRequest
                if new_tag_str in SENSITIVITY_TAGS
                else "PUBLIC"
            )
            actor_role: Role = "dba" if actor_choice == "dba" else "auditor"
            try:
                override_req = ColumnOverrideRequest(
                    dialect=dialect,
                    table_name=target_table,
                    column_name=target_col,
                    tag=chosen_tag,
                    is_free_text=_parse_tri_bool(free_text_choice),
                    is_numeric_financial=_parse_tri_bool(num_fin_choice),
                    reason=cleaned_reason,
                )
            except ValidationError as exc:
                st.error(_format_exception(exc))
                return

            saved, err = submit_catalog_override(api_url, override_req, role=actor_role)
            if err is not None or saved is None:
                st.error(f"Override failed: {err or 'Unknown error'}")
                return

            st.success(
                f"Override saved (`id={saved.override_id}`, `{saved.table_name}.{saved.column_name}` -> "
                f"`{saved.tag}`, `audit_entry_hash={_short_hash(saved.audit_entry_hash or '', 16)}`)."
            )
            st.session_state["catalog_cache"][dialect] = fetch_catalog(
                api_url, dialect, role=actor_role, refresh=False
            )
            st.session_state["graph_cache"][dialect] = fetch_catalog_graph(
                api_url, dialect, role=actor_role, refresh=False
            )
            st.session_state["audit_cache"] = None
            st.session_state["evidence_pack_cache"] = None
            st.rerun()


def render_catalog_tab(api_url: str, dialect: Dialect) -> None:
    """Render Tab 2: 3-Signal Triangulated Catalog, FK Lineage Graph & Centaur Overrides."""
    st.subheader("3-Signal Triangulated Auto-Tag Catalog & Lineage Graph")
    st.caption(
        "Displays schema classifications across Pass 1 (schema/FK), Pass 2 (regex/Luhn), "
        "Pass 3 (statistical text shape), and Centaur human overrides from `GET /catalog` and `GET /catalog/graph`."
    )

    governance_role = _get_governance_role()
    btn_col1, btn_col2, _ = st.columns([1.5, 1.5, 3])
    refresh_requested = btn_col1.button(
        "Refresh Catalog (Re-scan)", type="primary", width="stretch"
    )
    reload_requested = btn_col2.button("Load Cached Catalog", width="stretch")

    catalog_cache: dict[Dialect, tuple[SensitivityCatalog | None, str | None]] = (
        st.session_state["catalog_cache"]
    )
    if refresh_requested:
        catalog_cache[dialect] = fetch_catalog(
            api_url, dialect, role=governance_role, refresh=True
        )
    elif reload_requested or dialect not in catalog_cache:
        catalog_cache[dialect] = fetch_catalog(
            api_url, dialect, role=governance_role, refresh=False
        )

    catalog, cat_err = catalog_cache[dialect]
    if cat_err is not None or catalog is None:
        st.error(f"Could not load catalog for `{dialect}`: {cat_err or 'Unknown error'}")
        return

    all_cols = [col for tbl in catalog.tables.values() for col in tbl.columns]
    pii_count = sum(1 for col in all_cols if col.tag == "PII_HIGH")
    fin_count = sum(1 for col in all_cols if col.tag == "FINANCIAL_CONFIDENTIAL")
    pseudo_count = sum(1 for col in all_cols if col.tag == "PSEUDO_KEY")
    free_text_count = sum(1 for col in all_cols if col.is_free_text)
    pass2_count = sum(1 for col in all_cols if col.pass_source == "PASS_2_CONTENT")
    pass3_count = sum(1 for col in all_cols if col.pass_source == "PASS_3_STATISTICAL")
    override_count = sum(1 for col in all_cols if col.override_applied)

    m1, m2, m3, m4, m5, m6, m7 = st.columns(7)
    m1.metric("Tables", len(catalog.tables))
    m2.metric("Columns", len(all_cols))
    m3.metric("PII_HIGH", pii_count)
    m4.metric("FINANCIAL_CONFIDENTIAL", fin_count)
    m5.metric("PSEUDO_KEY", pseudo_count)
    m6.metric("Free-Text / Pass 2", f"{free_text_count} / {pass2_count}")
    m7.metric("Pass 3 / Overrides", f"{pass3_count} / {override_count}")

    st.caption(f"Dialect: `{catalog.dialect}` | Generated At: `{catalog.generated_at}`")

    f_col1, f_col2 = st.columns(2)
    table_names = ["All", *sorted(catalog.tables.keys())]
    table_filter = f_col1.selectbox("Filter by Table", options=table_names, index=0)
    tag_filter = f_col2.selectbox(
        "Filter by Sensitivity Tag",
        options=["All", *SENSITIVITY_TAGS],
        index=0,
    )

    rows = _to_catalog_rows(catalog, table_filter, tag_filter)
    if rows:
        st.dataframe(rows, width="stretch", hide_index=True)
    else:
        st.info("No columns match the selected filter.")

    _render_column_signal_inspector(catalog)
    _render_lineage_graph_section(api_url, dialect, governance_role, refresh_requested)
    _render_override_form(api_url, dialect, catalog)


def _render_evidence_pack_section(
    pack: EvidencePackResponse | None,
    pack_err: str | None,
) -> None:
    """Render 1-click JSON download button and summary for GET /audit/evidence-pack."""
    st.subheader("Compliance Evidence Pack (`GET /audit/evidence-pack`)")
    if pack_err is not None or pack is None:
        st.error(f"Failed to load evidence pack: {pack_err or 'Unknown error'}")
        return

    dl_col, info_col = st.columns([1.8, 3.2])
    with dl_col:
        st.download_button(
            label="Download Compliance Evidence Pack (JSON)",
            data=pack.model_dump_json(indent=2),
            file_name=f"zenith_evidence_pack_{pack.env}.json",
            mime="application/json",
            width="stretch",
        )
    with info_col:
        st.caption(
            f"Backend: `{pack.audit_backend}` | Env: `{pack.env}` | "
            f"Generated By: `{pack.generated_by}` (`{pack.generated_role}`) | "
            f"Overrides: `{len(pack.overrides)}` | At: `{pack.generated_at}`"
        )

    if pack.db_checksums:
        chk_parts = [
            f"`{d}`: `{_short_hash(chk.root_sha256, 18)}`"
            for d, chk in sorted(pack.db_checksums.items())
        ]
        st.caption("Active DB `root_sha256` Checksums: " + " | ".join(chk_parts))


def _render_resilience_metrics_section(
    metrics_outcome: tuple[str | None, str | None],
    pack: EvidencePackResponse | None,
) -> None:
    """Render parsed Prometheus /metrics summary and runtime resilience snapshots."""
    st.subheader("Live Resilience & Metrics (`GET /metrics`)")
    raw_metrics, metrics_err = metrics_outcome
    if metrics_err is not None or raw_metrics is None:
        st.error(f"Failed to load /metrics: {metrics_err or 'Unknown error'}")
        return

    parsed = parse_prometheus_metrics(raw_metrics)
    k1, k2, k3, k4, k5 = st.columns(5)
    k1.metric("Total Queries", parsed.queries_total)
    k2.metric("Blocked", parsed.blocked_total)
    k3.metric("Rate Limited (429)", parsed.rate_limited_total)
    k4.metric("Avg Latency (ms)", f"{parsed.latency_avg_ms:.2f}")
    k5.metric("P95 Latency (ms)", f"{parsed.latency_p95_ms:.2f}")

    cb_cols = st.columns(len(DIALECTS))
    state_labels = {0: ("CLOSED", "green"), 1: ("HALF_OPEN", "orange"), 2: ("OPEN", "red")}
    for idx, d_name in enumerate(DIALECTS):
        code = parsed.cb_states.get(d_name, 0)
        label, color = state_labels.get(code, ("UNKNOWN", "gray"))
        with cb_cols[idx]:
            st.badge(f"Breaker {d_name}: {label}", color=color)

    if pack is not None:
        rl = pack.resilience.rate_limiter
        st.caption(
            f"Rate Limiter: `{rl.rps:.1f} rps`, burst `{rl.burst}`, active buckets `{rl.active_buckets}`"
        )
        if pack.resilience.bulkhead:
            bh_rows = [
                BulkheadDisplayRow(
                    slot=slot_key,
                    max_concurrency=slot.max_concurrency,
                    active=slot.active,
                    rejected=slot.rejected,
                ).model_dump()
                for slot_key, slot in sorted(pack.resilience.bulkhead.items())
            ]
            with st.expander("Bulkhead Utilization & Breakdown", expanded=False):
                st.dataframe(bh_rows, width="stretch", hide_index=True)

    with st.expander("Raw Prometheus /metrics", expanded=False):
        st.code(raw_metrics, language="text")


def render_audit_tab(api_url: str) -> None:
    """Render Tab 3: Tamper-evident audit chain, evidence pack download, and live metrics."""
    st.subheader("Verified Hash-Chained Audit Trail")
    st.caption(
        "Queries JWT-protected `GET /audit/verify`, `GET /audit`, and `GET /audit/evidence-pack` "
        "(`auditor`/`dba` only) plus unauthenticated `GET /metrics`."
    )

    governance_role = _get_governance_role()
    ctrl1, ctrl2, ctrl3 = st.columns([1.5, 1, 1.5])
    refresh_clicked = ctrl1.button("Refresh & Verify Chain", type="primary", width="stretch")
    limit = int(ctrl2.selectbox("Row Limit", options=[50, 100, 250, 500], index=1))
    status_filter = ctrl3.selectbox(
        "Decision Filter",
        options=["All", "Allowed Only", "Blocked Only"],
        index=0,
    )

    needs_refresh = refresh_clicked or st.session_state["audit_cache"] is None
    if not needs_refresh:
        _, _, cached_limit = st.session_state["audit_cache"]
        if cached_limit != limit:
            needs_refresh = True

    if needs_refresh:
        verify_outcome = fetch_audit_verify(api_url, role=governance_role)
        entries_outcome = fetch_audit_entries(
            api_url, limit=limit, offset=0, role=governance_role
        )
        st.session_state["audit_cache"] = (verify_outcome, entries_outcome, limit)
        st.session_state["evidence_pack_cache"] = fetch_evidence_pack(
            api_url, role=governance_role
        )
        st.session_state["metrics_cache"] = fetch_metrics_text(api_url)
    else:
        if st.session_state["evidence_pack_cache"] is None:
            st.session_state["evidence_pack_cache"] = fetch_evidence_pack(
                api_url, role=governance_role
            )
        if st.session_state["metrics_cache"] is None:
            st.session_state["metrics_cache"] = fetch_metrics_text(api_url)

    (verify_res, verify_err), (entries, entries_err), _ = st.session_state["audit_cache"]
    pack_res, pack_err = st.session_state["evidence_pack_cache"]
    metrics_outcome: tuple[str | None, str | None] = st.session_state["metrics_cache"]

    if verify_err is not None or verify_res is None:
        st.error(f"Chain verification failed: {verify_err or 'Unknown error'}")
    else:
        if verify_res.valid:
            st.badge("CHAIN VERIFIED: VALID", color="green")
        else:
            st.badge("CHAIN TAMPER DETECTED: INVALID", color="red")

        v1, v2, v3 = st.columns(3)
        v1.metric("Chain Valid", "True" if verify_res.valid else "False")
        v2.metric("Total Entries", verify_res.total_entries)
        v3.metric(
            "First Invalid Seq",
            str(verify_res.first_invalid_seq)
            if verify_res.first_invalid_seq is not None
            else "None",
        )
        if verify_res.error:
            st.error(f"Verification Error: {verify_res.error}")

    st.divider()
    _render_evidence_pack_section(pack_res, pack_err)
    st.divider()
    _render_resilience_metrics_section(metrics_outcome, pack_res)
    st.divider()

    if entries_err is not None or entries is None:
        st.error(f"Failed to load audit entries: {entries_err or 'Unknown error'}")
        return

    display_rows = _to_audit_rows(entries, status_filter)
    if display_rows:
        st.dataframe(display_rows, width="stretch", hide_index=True)
    else:
        st.info("No audit entries recorded yet for this filter.")


def main() -> None:
    """Configure page layout and render the three-tab ZENITH 2K26 V1 workbench."""
    st.set_page_config(
        page_title="ZENITH 2K26 BFSI-01 | SQL Masking Proxy",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    _init_session_state()
    api_url = get_api_url()
    selected_dialect = render_sidebar(api_url)

    st.title("ZENITH 2K26 BFSI-01 — Deterministic SQL Masking Proxy")
    tab1, tab2, tab3 = st.tabs(
        ["Role Switcher", "Auto-Tag Catalog", "Verified Audit Trail"]
    )
    with tab1:
        render_role_switcher_tab(api_url, selected_dialect)
    with tab2:
        render_catalog_tab(api_url, selected_dialect)
    with tab3:
        render_audit_tab(api_url)


if __name__ == "__main__":
    main()
