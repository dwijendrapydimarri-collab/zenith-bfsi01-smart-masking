"""Streamlit interactive workbench for the ZENITH 2K26 BFSI-01 SQL masking proxy."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import httpx
import streamlit as st
from pydantic import BaseModel, ValidationError

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from core.models import (  # noqa: E402
    AuditEntry,
    AuditVerifyResult,
    CellValue,
    Dialect,
    HealthResponse,
    ProjectedColumn,
    QueryRequest,
    QueryResponse,
    Role,
    SensitivityCatalog,
    SensitivityTag,
)

DEFAULT_API_URL: str = "http://127.0.0.1:8000"
REQUEST_TIMEOUT_SECONDS: float = 15.0
DIALECTS: tuple[Dialect, ...] = ("sqlite", "postgres", "mysql")
ROLES: tuple[Role, ...] = ("support", "analyst", "auditor", "dba")
SENSITIVITY_TAGS: tuple[SensitivityTag, ...] = (
    "PII_HIGH",
    "FINANCIAL_CONFIDENTIAL",
    "PSEUDO_KEY",
    "PUBLIC",
)


class PresetQuery(BaseModel):
    """Predefined SQL demonstration query shown in the sidebar."""

    label: str
    description: str
    sql: str


class CatalogTableRow(BaseModel):
    """Flattened catalog column entry for table rendering."""

    table_name: str
    primary_keys: str
    column_name: str
    data_type: str
    tag: SensitivityTag
    is_free_text: bool
    is_numeric_financial: bool
    pass_source: str
    confidence: float
    reason: str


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
        description="Aggregates transaction counts and totals grouped by pseudonymous account_id.",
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


def fetch_health(api_url: str) -> tuple[HealthResponse | None, str | None]:
    """Query GET /health and validate the HealthResponse contract."""
    try:
        with httpx.Client(base_url=api_url, timeout=REQUEST_TIMEOUT_SECONDS) as client:
            response = client.get("/health")
        if response.status_code != 200:
            return None, f"HTTP {response.status_code}: {response.text[:300]}"
        return HealthResponse.model_validate(response.json()), None
    except (httpx.HTTPError, ValidationError, ValueError) as exc:
        return None, _format_exception(exc)


def execute_query(
    api_url: str,
    sql: str,
    role: Role,
    dialect: Dialect,
) -> tuple[QueryResponse | None, str | None]:
    """Send POST /query and parse both HTTP 200 and HTTP 403 QueryResponse payloads."""
    try:
        payload = QueryRequest(sql=sql, role=role, dialect=dialect)
        with httpx.Client(base_url=api_url, timeout=REQUEST_TIMEOUT_SECONDS) as client:
            response = client.post("/query", json=payload.model_dump(mode="json"))
        if response.status_code in (200, 403):
            return QueryResponse.model_validate(response.json()), None
        return None, f"HTTP {response.status_code}: {response.text[:300]}"
    except (httpx.HTTPError, ValidationError, ValueError) as exc:
        return None, _format_exception(exc)


def fetch_catalog(
    api_url: str,
    dialect: Dialect,
    refresh: bool = False,
) -> tuple[SensitivityCatalog | None, str | None]:
    """Query GET /catalog for the selected dialect and validate SensitivityCatalog."""
    try:
        with httpx.Client(base_url=api_url, timeout=REQUEST_TIMEOUT_SECONDS) as client:
            response = client.get(
                "/catalog",
                params={"dialect": dialect, "refresh": refresh},
            )
        if response.status_code != 200:
            return None, f"HTTP {response.status_code}: {response.text[:300]}"
        return SensitivityCatalog.model_validate(response.json()), None
    except (httpx.HTTPError, ValidationError, ValueError) as exc:
        return None, _format_exception(exc)


def fetch_audit_entries(
    api_url: str,
    limit: int = 100,
    offset: int = 0,
) -> tuple[list[AuditEntry] | None, str | None]:
    """Query GET /audit and validate chronological AuditEntry items."""
    try:
        with httpx.Client(base_url=api_url, timeout=REQUEST_TIMEOUT_SECONDS) as client:
            response = client.get(
                "/audit",
                params={"limit": limit, "offset": offset},
            )
        if response.status_code != 200:
            return None, f"HTTP {response.status_code}: {response.text[:300]}"
        raw_items = response.json()
        if not isinstance(raw_items, list):
            return None, "Unexpected response format from /audit (expected JSON array)."
        return [AuditEntry.model_validate(item) for item in raw_items], None
    except (httpx.HTTPError, ValidationError, ValueError) as exc:
        return None, _format_exception(exc)


def fetch_audit_verify(api_url: str) -> tuple[AuditVerifyResult | None, str | None]:
    """Query GET /audit/verify and validate AuditVerifyResult."""
    try:
        with httpx.Client(base_url=api_url, timeout=REQUEST_TIMEOUT_SECONDS) as client:
            response = client.get("/audit/verify")
        if response.status_code != 200:
            return None, f"HTTP {response.status_code}: {response.text[:300]}"
        return AuditVerifyResult.model_validate(response.json()), None
    except (httpx.HTTPError, ValidationError, ValueError) as exc:
        return None, _format_exception(exc)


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
    if "health_cache" not in st.session_state:
        st.session_state["health_cache"] = None
    if "audit_cache" not in st.session_state:
        st.session_state["audit_cache"] = None


def _short_hash(digest: str, length: int = 14) -> str:
    """Shorten a SHA-256 hex digest for compact table/card display."""
    if len(digest) <= length:
        return digest
    return f"{digest[:length]}..."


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
    """Convert SensitivityCatalog tables/columns into filtered display rows."""
    rows: list[dict[str, CellValue]] = []
    for table_name in sorted(catalog.tables.keys()):
        if table_filter != "All" and table_name != table_filter:
            continue
        table_schema = catalog.tables[table_name]
        pk_text = ", ".join(table_schema.primary_keys) if table_schema.primary_keys else "-"
        for col in table_schema.columns:
            if tag_filter != "All" and col.tag != tag_filter:
                continue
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
                reason=col.reason,
            )
            rows.append(item.model_dump())
    return rows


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
    """Ensure consistent column ordering when rendering QueryResponse rows."""
    if not rows:
        return []
    if not columns:
        return rows
    ordered_rows: list[dict[str, CellValue]] = []
    for row in rows:
        ordered_rows.append({col: row.get(col) for col in columns})
    return ordered_rows


def render_sidebar(api_url: str) -> Dialect:
    """Render dialect selector, live /health status indicator, and preset SQL buttons."""
    with st.sidebar:
        st.title("ZENITH 2K26")
        st.caption("BFSI-01 Deterministic SQL Masking Proxy")
        st.code(api_url, language=None)

        selected_dialect: Dialect = st.selectbox(
            "Target Dialect",
            options=list(DIALECTS),
            index=list(DIALECTS).index(st.session_state["selected_dialect"]),
            key="dialect_selector",
        )
        st.session_state["selected_dialect"] = selected_dialect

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

            chain_label = "AUDIT CHAIN: VALID" if health_data.audit_chain_valid else "AUDIT CHAIN: INVALID"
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


def _render_role_panel(
    role: Role,
    outcome: tuple[QueryResponse | None, str | None],
) -> None:
    """Render a single role's QueryResponse card, status badge, rows, and lineage."""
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

        if resp.blocked or not resp.allowed:
            st.error(f"Block Reason: {resp.block_reason or 'Blocked by AST policy guard.'}")
        else:
            formatted_rows = _format_cell_rows(resp.columns, resp.rows)
            if formatted_rows:
                st.dataframe(formatted_rows, width="stretch", hide_index=True)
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
            if resp.lineage:
                st.dataframe(
                    _to_lineage_rows(resp.lineage),
                    width="stretch",
                    hide_index=True,
                )
            else:
                st.caption("No output projections resolved (blocked before execution or empty projection).")


def render_role_switcher_tab(api_url: str, dialect: Dialect) -> None:
    """Render Tab 1: multi-role SQL editor and side-by-side 4-role comparison."""
    st.subheader("Role Switcher & Anti-Exfiltration Comparison")
    st.caption(
        "Executes the active SQL through FastAPI `POST /query` across all 4 roles "
        "(`support`, `analyst`, `auditor`, `dba`) using the selected dialect."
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
            # Refresh audit cache after new query traffic so Tab 3 stays fresh.
            st.session_state["audit_cache"] = None

    stored_results: dict[Role, tuple[QueryResponse | None, str | None]] | None = st.session_state.get(
        "role_results"
    )
    if not stored_results:
        st.info("Select a preset query in the sidebar or write SQL above, then click **Execute Across All 4 Roles**.")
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


def render_catalog_tab(api_url: str, dialect: Dialect) -> None:
    """Render Tab 2: Dual-Pass Auto-Tag Sensitivity Catalog from GET /catalog."""
    st.subheader("Dual-Pass Auto-Tag Sensitivity Catalog")
    st.caption(
        "Displays schema classifications (Pass 1 heuristics + Pass 2 ordered sample-row inspection) "
        "from `GET /catalog`."
    )

    btn_col1, btn_col2, _ = st.columns([1.5, 1.5, 3])
    refresh_requested = btn_col1.button("Refresh Catalog (Re-scan)", type="primary", width="stretch")
    reload_requested = btn_col2.button("Load Cached Catalog", width="stretch")

    catalog_cache: dict[Dialect, tuple[SensitivityCatalog | None, str | None]] = st.session_state[
        "catalog_cache"
    ]
    if refresh_requested:
        catalog_cache[dialect] = fetch_catalog(api_url, dialect, refresh=True)
    elif reload_requested or dialect not in catalog_cache:
        catalog_cache[dialect] = fetch_catalog(api_url, dialect, refresh=False)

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

    m1, m2, m3, m4, m5, m6 = st.columns(6)
    m1.metric("Tables", len(catalog.tables))
    m2.metric("Columns", len(all_cols))
    m3.metric("PII_HIGH", pii_count)
    m4.metric("FINANCIAL_CONFIDENTIAL", fin_count)
    m5.metric("PSEUDO_KEY", pseudo_count)
    m6.metric("Free-Text / Pass 2", f"{free_text_count} / {pass2_count}")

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


def render_audit_tab(api_url: str) -> None:
    """Render Tab 3: Tamper-evident hash-chained audit trail and verification status."""
    st.subheader("Verified Hash-Chained Audit Trail")
    st.caption("Queries `GET /audit/verify` and `GET /audit` from the isolated `audit.db` store.")

    ctrl1, ctrl2, ctrl3 = st.columns([1.5, 1, 1.5])
    refresh_clicked = ctrl1.button("Refresh & Verify Chain", type="primary", width="stretch")
    limit = int(ctrl2.selectbox("Row Limit", options=[50, 100, 250, 500], index=1))
    status_filter = ctrl3.selectbox(
        "Decision Filter",
        options=["All", "Allowed Only", "Blocked Only"],
        index=0,
    )

    if refresh_clicked or st.session_state["audit_cache"] is None:
        verify_outcome = fetch_audit_verify(api_url)
        entries_outcome = fetch_audit_entries(api_url, limit=limit, offset=0)
        st.session_state["audit_cache"] = (verify_outcome, entries_outcome, limit)
    else:
        _, _, cached_limit = st.session_state["audit_cache"]
        if cached_limit != limit:
            verify_outcome = fetch_audit_verify(api_url)
            entries_outcome = fetch_audit_entries(api_url, limit=limit, offset=0)
            st.session_state["audit_cache"] = (verify_outcome, entries_outcome, limit)

    (verify_res, verify_err), (entries, entries_err), _ = st.session_state["audit_cache"]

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
            str(verify_res.first_invalid_seq) if verify_res.first_invalid_seq is not None else "None",
        )
        if verify_res.error:
            st.error(f"Verification Error: {verify_res.error}")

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
    """Configure page layout and render the three-tab ZENITH 2K26 workbench."""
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
