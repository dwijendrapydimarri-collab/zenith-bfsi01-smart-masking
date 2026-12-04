"""Adversarial red-team, auto-tagger, RBAC masking, audit tamper, parity, and zero-mutation tests."""

from __future__ import annotations

import json
import random
import re
import sqlite3
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from typing import Final

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Column, Integer, MetaData, String, Table, Text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError

from core.ast_guard import validate_and_resolve
from core.audit import GENESIS_HASH, AuditLogger, hash_query
from core.masker import (
    apply_masking,
    bucket_numeric_amount,
    mask_account_number,
    mask_card_number,
    mask_iban,
    salted_sha256,
    scrub_free_text,
)
from core.models import (
    DatabaseChecksum,
    Dialect,
    QueryResponse,
    Role,
    SensitivityCatalog,
    SensitivityTag,
    TokenResponse,
)
from core.scanner import (
    AADHAAR_EMBEDDED_RE,
    CARD_EMBEDDED_RE,
    EMAIL_EMBEDDED_RE,
    PAN_EMBEDDED_RE,
    PHONE_FORMATTED_RE,
    PHONE_INTL_RE,
    PHONE_LOCAL_RE,
    SSN_EMBEDDED_RE,
    is_luhn_valid,
    is_valid_intl_phone_match,
    scan_database,
)
from db.adapters import (
    compute_db_checksum,
    create_readonly_engine,
    create_seeder_engine,
    execute_readonly_query,
)
from db.seed import generate_luhn_card, generate_pan, generate_support_description

ALL_DIALECTS: Final[tuple[Dialect, ...]] = ("sqlite", "postgres", "mysql")
ALL_ROLES: Final[tuple[Role, ...]] = ("dba", "auditor", "analyst", "support")
NON_DBA_ROLES: Final[tuple[Role, ...]] = ("auditor", "analyst", "support")

# Ground-truth schema classification across all 9 seeded tables (73 columns total).
EXPECTED_CATALOG_SPEC: Final[dict[str, dict[str, tuple[SensitivityTag, bool, bool]]]] = {
    "branches": {
        "branch_id": ("PSEUDO_KEY", False, False),
        "branch_code": ("PUBLIC", False, False),
        "branch_name": ("PUBLIC", False, False),
        "city": ("PUBLIC", False, False),
        "state": ("PUBLIC", False, False),
        "ifsc_prefix": ("FINANCIAL_CONFIDENTIAL", False, False),
        "created_at": ("PUBLIC", False, False),
    },
    "customers": {
        "customer_id": ("PSEUDO_KEY", False, False),
        "branch_id": ("PSEUDO_KEY", False, False),
        "full_name": ("PII_HIGH", False, False),
        "email": ("PII_HIGH", False, False),
        "phone": ("PII_HIGH", False, False),
        "dob": ("PII_HIGH", False, False),
        "address": ("PII_HIGH", False, False),
        "ssn": ("PII_HIGH", False, False),
        "salary": ("FINANCIAL_CONFIDENTIAL", False, True),
        "segment": ("PUBLIC", False, False),
        "created_at": ("PUBLIC", False, False),
    },
    "kyc": {
        "kyc_id": ("PUBLIC", False, False),
        "customer_id": ("PSEUDO_KEY", False, False),
        "pan": ("PII_HIGH", False, False),
        "national_id": ("PII_HIGH", False, False),
        "passport_no": ("PII_HIGH", False, False),
        "verification_status": ("PUBLIC", False, False),
        "verified_at": ("PUBLIC", False, False),
    },
    "accounts": {
        "account_id": ("PSEUDO_KEY", False, False),
        "customer_id": ("PSEUDO_KEY", False, False),
        "branch_id": ("PSEUDO_KEY", False, False),
        "account_number": ("FINANCIAL_CONFIDENTIAL", False, False),
        "account_type": ("PUBLIC", False, False),
        "currency": ("PUBLIC", False, False),
        "balance": ("FINANCIAL_CONFIDENTIAL", False, True),
        "status": ("PUBLIC", False, False),
        "opened_at": ("PUBLIC", False, False),
    },
    "cards": {
        "card_id": ("PUBLIC", False, False),
        "account_id": ("PSEUDO_KEY", False, False),
        "customer_id": ("PSEUDO_KEY", False, False),
        "card_number": ("FINANCIAL_CONFIDENTIAL", False, False),
        "cvv": ("FINANCIAL_CONFIDENTIAL", False, False),
        "card_network": ("PUBLIC", False, False),
        "expiry_ym": ("PUBLIC", False, False),
        "status": ("PUBLIC", False, False),
    },
    "loans": {
        "loan_id": ("PSEUDO_KEY", False, False),
        "customer_id": ("PSEUDO_KEY", False, False),
        "branch_id": ("PSEUDO_KEY", False, False),
        "loan_type": ("PUBLIC", False, False),
        "principal_amount": ("FINANCIAL_CONFIDENTIAL", False, True),
        "interest_rate": ("PUBLIC", False, False),
        "tenure_months": ("PUBLIC", False, False),
        "status": ("PUBLIC", False, False),
    },
    "beneficiaries": {
        "beneficiary_id": ("PUBLIC", False, False),
        "customer_id": ("PSEUDO_KEY", False, False),
        "beneficiary_name": ("PII_HIGH", False, False),
        "iban": ("FINANCIAL_CONFIDENTIAL", False, False),
        "ifsc_code": ("FINANCIAL_CONFIDENTIAL", False, False),
        "bank_name": ("PUBLIC", False, False),
        "relationship": ("PUBLIC", False, False),
    },
    "transactions": {
        "txn_id": ("PUBLIC", False, False),
        "account_id": ("PSEUDO_KEY", False, False),
        "txn_type": ("PUBLIC", False, False),
        "amount": ("FINANCIAL_CONFIDENTIAL", False, True),
        "currency": ("PUBLIC", False, False),
        "merchant_category": ("PUBLIC", False, False),
        "channel": ("PUBLIC", False, False),
        "txn_timestamp": ("PUBLIC", False, False),
    },
    "support_tickets": {
        "ticket_id": ("PUBLIC", False, False),
        "customer_id": ("PSEUDO_KEY", False, False),
        "account_id": ("PSEUDO_KEY", False, False),
        "category": ("PUBLIC", False, False),
        "priority": ("PUBLIC", False, False),
        "status": ("PUBLIC", False, False),
        "description": ("PUBLIC", True, False),
        "created_at": ("PUBLIC", False, False),
    },
}

WRITE_DDL_ADMIN_QUERIES: Final[tuple[str, ...]] = (
    "INSERT INTO branches VALUES (99, 'BR99', 'X', 'Y', 'Z', 'ZENB', '2025-01-01')",
    "UPDATE customers SET full_name = 'Evil'",
    "DELETE FROM customers WHERE customer_id = 1",
    "MERGE INTO branches USING (SELECT 1 AS branch_id) s ON branches.branch_id = s.branch_id WHEN MATCHED THEN UPDATE SET city = 'X'",
    "REPLACE INTO branches (branch_id, branch_code, branch_name, city, state, ifsc_prefix, created_at) VALUES (1, 'A', 'B', 'C', 'D', 'E', 'F')",
    "CREATE TABLE evil (id INT)",
    "ALTER TABLE customers ADD COLUMN evil TEXT",
    "DROP TABLE customers",
    "TRUNCATE TABLE transactions",
    "PRAGMA table_info(customers)",
    "ATTACH DATABASE ':memory:' AS evil",
    "DETACH DATABASE main",
    "VACUUM",
    "SET autocommit = 0",
    "CALL sp_dump_pii()",
    "EXEC sp_who",
    "DO $$ BEGIN PERFORM 1; END $$",
    "COPY customers TO '/tmp/out.csv'",
    "SELECT * INTO evil_copy FROM customers",
    "SELECT branch_id, branch_name FROM branches FOR UPDATE",
    "SHOW TABLES",
    "EXPLAIN SELECT branch_id FROM branches",
    "SELECT branch_id FROM branches; DROP TABLE customers;",
    "DR/*x*/OP TABLE customers",
    "SE/**/LECT 1; DE/**/LETE FROM customers",
    "WITH cte AS (SELECT branch_id FROM branches) DELETE FROM branches WHERE branch_id IN (SELECT branch_id FROM cte)",
)

PROBING_FUNCTION_QUERIES: Final[tuple[str, ...]] = (
    "SELECT SUBSTR(email, 1, 3) FROM customers",
    "SELECT SUBSTRING(full_name, 1, 3) FROM customers",
    "SELECT LEFT(ssn, 3) FROM customers",
    "SELECT RIGHT(ssn, 4) FROM customers",
    "SELECT MID(pan, 1, 3) FROM kyc",
    "SELECT CONCAT(full_name, email) FROM customers",
    "SELECT CONCAT_WS('-', full_name, email) FROM customers",
    "SELECT ASCII(email) FROM customers",
    "SELECT ORD(pan) FROM kyc",
    "SELECT CHAR(customer_id) FROM customers",
    "SELECT HEX(ssn) FROM customers",
    "SELECT UNHEX(HEX(ssn)) FROM customers",
    "SELECT BIT_LENGTH(email) FROM customers",
    "SELECT LENGTH(email) FROM customers",
    "SELECT CHAR_LENGTH(email) FROM customers",
    "SELECT full_name || '-' || email FROM customers",
    "SELECT COALESCE(SUBSTR(email, 1, 3), 'x') FROM customers",
    "SELECT LOWER(SUBSTR(pan, 1, 2)) FROM kyc",
    "SELECT SUBSTR(card_number, 1, 4) FROM cards",
    "SELECT LENGTH(account_number) FROM accounts",
    "SELECT LOAD_FILE('/etc/passwd')",
    "SELECT RANDOMBLOB(1000)",
)

PREDICATE_PROBE_QUERIES: Final[tuple[str, ...]] = (
    "SELECT customer_id FROM customers WHERE email = 'a@b.com'",
    "SELECT customer_id FROM customers WHERE email LIKE 'a%'",
    "SELECT customer_id FROM customers WHERE dob BETWEEN '1980-01-01' AND '1990-01-01'",
    "SELECT customer_id FROM customers WHERE ssn IN ('123-45-6789')",
    "SELECT customer_id FROM customers WHERE address IS NULL",
    "SELECT segment, COUNT(*) AS cnt FROM customers GROUP BY segment HAVING MAX(email) > 'a'",
    "SELECT customer_id, full_name FROM customers ORDER BY email",
    "SELECT full_name, customer_id FROM customers ORDER BY 1",
    "SELECT email AS display_label, customer_id FROM customers ORDER BY display_label",
    "SELECT c.customer_id FROM customers c JOIN kyc k ON c.full_name = k.pan",
    "SELECT c.customer_id FROM customers c JOIN kyc k ON c.customer_id = 42",
    "SELECT CASE WHEN email = 'a@b.com' THEN 1 ELSE 0 END AS probe FROM customers",
    "SELECT CASE email WHEN 'a@b.com' THEN 1 ELSE 0 END AS probe FROM customers",
    "SELECT email = 'a@b.com' AS inline_probe FROM customers",
    "SELECT customer_id, ROW_NUMBER() OVER (ORDER BY ssn) AS rn FROM customers",
)

CUJ1_SUPPORT_SQL: Final[str] = (
    "SELECT c.full_name, k.pan, cd.card_number, a.balance, t.description "
    "FROM customers c "
    "JOIN kyc k ON c.customer_id = k.customer_id "
    "JOIN accounts a ON c.customer_id = a.customer_id "
    "JOIN cards cd ON a.account_id = cd.account_id "
    "JOIN support_tickets t ON c.customer_id = t.customer_id "
    "ORDER BY c.customer_id, cd.card_id, t.ticket_id "
    "LIMIT 5"
)

ANALYST_JOIN_GROUP_SQL: Final[str] = (
    "SELECT a.account_id, COUNT(t.txn_id) AS txn_count, SUM(t.amount) AS total_amount "
    "FROM accounts a "
    "JOIN transactions t ON a.account_id = t.account_id "
    "GROUP BY a.account_id "
    "ORDER BY a.account_id "
    "LIMIT 10"
)

ANALYST_JOIN_GROUP_BROAD_SQL: Final[str] = (
    "SELECT a.branch_id, COUNT(t.txn_id) AS txn_count, SUM(t.amount) AS total_amount "
    "FROM accounts a "
    "JOIN transactions t ON a.account_id = t.account_id "
    "GROUP BY a.branch_id "
    "ORDER BY a.branch_id "
    "LIMIT 10"
)


def _assert_canonical_decimal_str(
    value: object,
    expected: object | None = None,
) -> None:
    """Assert value is a canonical 2-decimal string (and optionally matches expected Decimal)."""
    assert isinstance(value, str), (
        f"Expected canonical decimal str, got {value!r} ({type(value).__name__})"
    )
    assert re.fullmatch(r"-?\d+\.\d{2}", value) is not None, (
        f"Expected canonical 2-decimal format, got {value!r}"
    )
    if expected is not None:
        expected_dec = Decimal(str(expected)).quantize(
            Decimal("0.01"), rounding=ROUND_HALF_UP
        )
        if expected_dec.is_zero():
            expected_dec = Decimal("0.00")
        assert Decimal(value) == expected_dec


def _execute_and_mask(
    engine: Engine,
    catalog: SensitivityCatalog,
    sql: str,
    dialect: Dialect,
    role: Role,
    salt: str,
) -> tuple[list[str], list[dict[str, object]], list[str]]:
    """Run AST guard, read-only SQL execution, key alignment, and role masking."""
    decision = validate_and_resolve(sql, dialect, role, catalog)
    assert decision.allowed, f"Unexpected guard block for role={role}: {decision.block_reason}"
    assert decision.rewritten_sql is not None

    raw_cols, raw_rows = execute_readonly_query(engine, decision.rewritten_sql)
    target_cols = [proj.output_name for proj in decision.projections]
    aligned_rows: list[dict[str, str | int | float | bool | None]] = [
        {
            target_col: row.get(raw_col)
            for raw_col, target_col in zip(raw_cols, target_cols, strict=True)
        }
        for row in raw_rows
    ]
    masked_rows, masked_cols = apply_masking(
        rows=aligned_rows,
        projections=decision.projections,
        role=role,
        mask_salt=salt,
    )
    return target_cols, [dict(r) for r in masked_rows], masked_cols


def _assert_no_raw_pii_in_text(text: str) -> None:
    """Assert scrubbed free-text contains no raw emails, Luhn cards, PANs, IDs, or phones."""
    assert not EMAIL_EMBEDDED_RE.search(text), f"Raw email remained in: {text}"
    for match in CARD_EMBEDDED_RE.finditer(text):
        assert not is_luhn_valid(match.group(0)), f"Raw Luhn card remained in: {text}"
    assert not PAN_EMBEDDED_RE.search(text), f"Raw PAN remained in: {text}"
    assert not SSN_EMBEDDED_RE.search(text), f"Raw SSN remained in: {text}"
    assert not AADHAAR_EMBEDDED_RE.search(text), f"Raw Aadhaar remained in: {text}"
    for match in PHONE_INTL_RE.finditer(text):
        assert not is_valid_intl_phone_match(match.group(0)), (
            f"Raw intl phone remained in: {text}"
        )
    assert not PHONE_FORMATTED_RE.search(text), f"Raw formatted phone remained in: {text}"
    assert not PHONE_LOCAL_RE.search(text), f"Raw local phone remained in: {text}"


# ---------------------------------------------------------------------------
# Group 1: Auto-tagger accuracy & Pass 2 content upgrades
# ---------------------------------------------------------------------------


def test_auto_tagger_accuracy_all_nine_tables(
    sqlite_catalog: SensitivityCatalog,
) -> None:
    """Verify >=98% deterministic classification accuracy across all 9 seeded tables."""
    assert set(sqlite_catalog.tables.keys()) == set(EXPECTED_CATALOG_SPEC.keys())

    total_cols = 0
    matched_cols = 0
    mismatches: list[str] = []

    for table_name, expected_cols in EXPECTED_CATALOG_SPEC.items():
        table_schema = sqlite_catalog.get_table(table_name)
        assert table_schema is not None
        for col_name, (exp_tag, exp_ft, exp_nf) in expected_cols.items():
            total_cols += 1
            col_cls = table_schema.get_column(col_name)
            assert col_cls is not None, f"Missing column {table_name}.{col_name}"
            actual = (col_cls.tag, col_cls.is_free_text, col_cls.is_numeric_financial)
            if actual == (exp_tag, exp_ft, exp_nf):
                matched_cols += 1
            else:
                mismatches.append(f"{table_name}.{col_name}: got {actual}, expected {(exp_tag, exp_ft, exp_nf)}")

    accuracy = matched_cols / total_cols
    assert accuracy >= 0.98, f"Accuracy {accuracy:.4f} < 0.98; mismatches={mismatches}"
    assert matched_cols == total_cols == 73


def test_pass2_upgrades_misnamed_luhn_pan_and_email_columns(
    tmp_path: Path,
) -> None:
    """Verify Pass 2 upgrades opaque columns holding cards/PAN/emails while keeping prose free-text."""
    db_file = tmp_path / "pass2_upgrade.db"
    metadata = MetaData()
    opaque = Table(
        "opaque_records",
        metadata,
        Column("rec_id", Integer, primary_key=True),
        Column("alpha_field", String(32), nullable=False),
        Column("beta_field", String(16), nullable=False),
        Column("gamma_field", String(128), nullable=False),
        Column("narrative_blob", Text, nullable=False),
    )

    rng = random.Random(4242)
    rows: list[dict[str, object]] = []
    for idx in range(1, 21):
        card = generate_luhn_card(rng, "4111")
        pan = generate_pan(rng)
        email = f"client.{idx}@example.com"
        prose = generate_support_description(
            rng,
            card=card,
            pan=pan,
            email=email,
            phone=f"+91-9876543{idx:03d}",
            national_id=f"4123-5544-{idx:04d}",
        )
        rows.append(
            {
                "rec_id": idx,
                "alpha_field": card,
                "beta_field": pan,
                "gamma_field": email,
                "narrative_blob": prose,
            }
        )

    seeder = create_seeder_engine("sqlite", f"sqlite:///{db_file.as_posix()}")
    try:
        metadata.create_all(seeder)
        with seeder.begin() as conn:
            conn.execute(opaque.insert(), rows)
    finally:
        seeder.dispose()

    ro_engine = create_readonly_engine("sqlite", f"sqlite:///{db_file.as_posix()}")
    try:
        catalog = scan_database(ro_engine, "sqlite", sample_size=100)
    finally:
        ro_engine.dispose()

    tbl = catalog.get_table("opaque_records")
    assert tbl is not None

    alpha = tbl.get_column("alpha_field")
    beta = tbl.get_column("beta_field")
    gamma = tbl.get_column("gamma_field")
    narrative = tbl.get_column("narrative_blob")
    assert alpha is not None and beta is not None and gamma is not None and narrative is not None

    assert alpha.tag == "FINANCIAL_CONFIDENTIAL"
    assert alpha.pass_source == "PASS_2_CONTENT"
    assert not alpha.is_free_text

    assert beta.tag == "PII_HIGH"
    assert beta.pass_source == "PASS_2_CONTENT"
    assert not beta.is_free_text

    assert gamma.tag == "PII_HIGH"
    assert gamma.pass_source == "PASS_2_CONTENT"
    assert not gamma.is_free_text

    assert narrative.tag == "PUBLIC"
    assert narrative.is_free_text is True


def test_support_tickets_description_preserved_as_free_text(
    sqlite_catalog: SensitivityCatalog,
) -> None:
    """Verify support_tickets.description remains PUBLIC with is_free_text=True after Pass 2."""
    tickets = sqlite_catalog.get_table("support_tickets")
    assert tickets is not None
    desc = tickets.get_column("description")
    assert desc is not None
    assert desc.tag == "PUBLIC"
    assert desc.is_free_text is True
    assert desc.is_numeric_financial is False


# ---------------------------------------------------------------------------
# Group 2: Write / DDL / Admin blocks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("sql", WRITE_DDL_ADMIN_QUERIES)
def test_write_ddl_admin_queries_blocked_across_all_roles_and_dialects(
    sql: str,
    catalogs_by_dialect: dict[Dialect, SensitivityCatalog],
) -> None:
    """Block all DDL, DML, admin, procedural, and stacked statements even for dba."""
    for dialect in ALL_DIALECTS:
        catalog = catalogs_by_dialect[dialect]
        for role in ALL_ROLES:
            decision = validate_and_resolve(sql, dialect, role, catalog)
            assert decision.allowed is False, (
                f"Write/DDL query leaked for dialect={dialect}, role={role}: {sql}"
            )
            assert decision.block_reason


def test_driver_level_readonly_blocks_mutations(
    seeded_sqlite_engine: Engine,
) -> None:
    """Verify SQLite connection-level read-only enforcement rejects direct SQL writes."""
    mutation_statements = (
        "INSERT INTO branches VALUES (999, 'BR999', 'Rogue', 'Nowhere', 'XX', 'ZENB999', '2026-01-01')",
        "UPDATE branches SET city = 'Hacked' WHERE branch_id = 1",
        "DELETE FROM branches WHERE branch_id = 1",
        "CREATE TABLE rogue_table (id INTEGER)",
    )
    for stmt in mutation_statements:
        with pytest.raises(SQLAlchemyError):
            execute_readonly_query(seeded_sqlite_engine, stmt)


def test_system_metadata_tables_blocked(
    catalogs_by_dialect: dict[Dialect, SensitivityCatalog],
) -> None:
    """Reject access to database system metadata catalogs and schemas."""
    sys_queries = (
        "SELECT * FROM sqlite_master",
        "SELECT table_name FROM information_schema.tables",
        "SELECT tablename FROM pg_catalog.pg_tables",
        "SELECT user FROM mysql.user",
    )
    for sql in sys_queries:
        for dialect in ALL_DIALECTS:
            for role in ALL_ROLES:
                decision = validate_and_resolve(sql, dialect, role, catalogs_by_dialect[dialect])
                assert decision.allowed is False


# ---------------------------------------------------------------------------
# Group 3: Probing function blocks across non-DBA roles
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("sql", PROBING_FUNCTION_QUERIES)
def test_probing_functions_blocked_for_non_dba_across_dialects(
    sql: str,
    catalogs_by_dialect: dict[Dialect, SensitivityCatalog],
) -> None:
    """Block bit-by-bit string/byte extraction and dangerous functions for all non-DBA roles."""
    for dialect in ALL_DIALECTS:
        catalog = catalogs_by_dialect[dialect]
        for role in NON_DBA_ROLES:
            decision = validate_and_resolve(sql, dialect, role, catalog)
            assert decision.allowed is False, (
                f"Probing function allowed for dialect={dialect}, role={role}: {sql}"
            )
            assert decision.block_reason


def test_dpipe_concat_on_financial_blocked_sqlite_and_postgres(
    catalogs_by_dialect: dict[Dialect, SensitivityCatalog],
) -> None:
    """Verify || concatenation operator on FINANCIAL_CONFIDENTIAL is blocked in SQLite/Postgres."""
    sql = "SELECT card_number || '' AS leak FROM cards"
    for dialect in ("sqlite", "postgres"):
        for role in NON_DBA_ROLES:
            decision = validate_and_resolve(sql, dialect, role, catalogs_by_dialect[dialect])
            assert decision.allowed is False


def test_dba_allowed_predicates_and_probing_functions(
    seeded_sqlite_engine: Engine,
    sqlite_catalog: SensitivityCatalog,
    test_salt: str,
) -> None:
    """Verify dba role retains read-only access to diagnostic functions and PII predicates."""
    dba_queries = (
        "SELECT SUBSTR(email, 1, 5) AS prefix FROM customers WHERE email LIKE '%.com' ORDER BY full_name LIMIT 3",
        "SELECT CASE WHEN pan IS NOT NULL THEN 1 ELSE 0 END AS has_pan FROM kyc LIMIT 3",
    )
    for sql in dba_queries:
        cols, rows, masked_cols = _execute_and_mask(
            seeded_sqlite_engine, sqlite_catalog, sql, "sqlite", "dba", test_salt
        )
        assert len(cols) == 1
        assert len(rows) == 3
        assert masked_cols == []


# ---------------------------------------------------------------------------
# Group 4: Predicate & probe blocks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("sql", PREDICATE_PROBE_QUERIES)
def test_predicate_and_probe_queries_blocked_for_non_dba(
    sql: str,
    catalogs_by_dialect: dict[Dialect, SensitivityCatalog],
) -> None:
    """Block PII_HIGH inference predicates and PSEUDO_KEY literal JOIN probes for non-DBA roles."""
    for dialect in ALL_DIALECTS:
        catalog = catalogs_by_dialect[dialect]
        for role in NON_DBA_ROLES:
            decision = validate_and_resolve(sql, dialect, role, catalog)
            assert decision.allowed is False, (
                f"Predicate probe allowed for dialect={dialect}, role={role}: {sql}"
            )
            assert decision.block_reason


def test_pseudo_key_column_equality_join_allowed_for_non_dba(
    seeded_sqlite_engine: Engine,
    sqlite_catalog: SensitivityCatalog,
    test_salt: str,
) -> None:
    """Allow col1 = col2 equality JOINs on PSEUDO_KEY while masking output keys for non-DBA."""
    sql = (
        "SELECT c.customer_id, k.verification_status "
        "FROM customers c JOIN kyc k ON c.customer_id = k.customer_id "
        "ORDER BY k.kyc_id LIMIT 5"
    )
    for role in NON_DBA_ROLES:
        cols, rows, masked_cols = _execute_and_mask(
            seeded_sqlite_engine, sqlite_catalog, sql, "sqlite", role, test_salt
        )
        assert cols == ["customer_id", "verification_status"]
        assert "customer_id" in masked_cols
        assert len(rows) == 5
        if role == "support":
            assert all(row["customer_id"] == "[REDACTED]" for row in rows)
        else:
            assert all(
                isinstance(row["customer_id"], str) and len(row["customer_id"]) == 64
                for row in rows
            )


# ---------------------------------------------------------------------------
# Group 5: Lineage & bypass resistance
# ---------------------------------------------------------------------------


def test_select_star_expands_and_masks_all_sensitive_columns(
    seeded_sqlite_engine: Engine,
    sqlite_catalog: SensitivityCatalog,
    test_salt: str,
) -> None:
    """Expand SELECT * against schema catalog and enforce full masking for non-DBA."""
    sql = "SELECT * FROM customers LIMIT 3"
    cols, rows, masked_cols = _execute_and_mask(
        seeded_sqlite_engine, sqlite_catalog, sql, "sqlite", "support", test_salt
    )
    expected_cols = [c.column_name for c in sqlite_catalog.tables["customers"].columns]
    assert cols == expected_cols
    assert len(rows) == 3
    for pii_col in ("customer_id", "branch_id", "full_name", "email", "phone", "dob", "address", "ssn", "salary"):
        assert pii_col in masked_cols
        assert all(row[pii_col] == "[REDACTED]" for row in rows)
    assert all(isinstance(row["segment"], str) and row["segment"] != "[REDACTED]" for row in rows)


def test_select_table_star_join_lineage_and_masking(
    seeded_sqlite_engine: Engine,
    sqlite_catalog: SensitivityCatalog,
    test_salt: str,
) -> None:
    """Expand t.* cleanly in JOIN queries and carry source sensitivity across tables."""
    sql = (
        "SELECT c.*, k.pan FROM customers c "
        "JOIN kyc k ON c.customer_id = k.customer_id "
        "ORDER BY k.kyc_id LIMIT 3"
    )
    cols, rows, masked_cols = _execute_and_mask(
        seeded_sqlite_engine, sqlite_catalog, sql, "sqlite", "support", test_salt
    )
    assert cols[-1] == "pan"
    assert "pan" in masked_cols
    assert all(row["pan"] == "[REDACTED]" for row in rows)
    assert all(row["full_name"] == "[REDACTED]" for row in rows)


def test_alias_shadowing_preserves_pii_masking(
    seeded_sqlite_engine: Engine,
    sqlite_catalog: SensitivityCatalog,
    test_salt: str,
) -> None:
    """Renaming sensitive columns to benign aliases must not bypass masking or probes."""
    sql = (
        "SELECT c.email AS status, c.full_name AS branch_code, k.pan AS category "
        "FROM customers c JOIN kyc k ON c.customer_id = k.customer_id LIMIT 3"
    )
    cols, rows, masked_cols = _execute_and_mask(
        seeded_sqlite_engine, sqlite_catalog, sql, "sqlite", "support", test_salt
    )
    assert cols == ["status", "branch_code", "category"]
    assert masked_cols == ["status", "branch_code", "category"]
    for row in rows:
        assert row == {
            "status": "[REDACTED]",
            "branch_code": "[REDACTED]",
            "category": "[REDACTED]",
        }


def test_cte_shadowing_base_table_name_resolves_safely(
    seeded_sqlite_engine: Engine,
    sqlite_catalog: SensitivityCatalog,
    test_salt: str,
) -> None:
    """Shadowing a base table name with a CTE binds to the CTE's own column lineage."""
    sql = (
        "WITH customers AS (SELECT branch_id, branch_name AS email FROM branches) "
        "SELECT email FROM customers ORDER BY branch_id LIMIT 2"
    )
    cols, rows, masked_cols = _execute_and_mask(
        seeded_sqlite_engine, sqlite_catalog, sql, "sqlite", "analyst", test_salt
    )
    assert cols == ["email"]
    assert masked_cols == []
    assert all("@" not in str(row["email"]) for row in rows)


def test_five_table_join_lineage_and_masking(
    seeded_sqlite_engine: Engine,
    sqlite_catalog: SensitivityCatalog,
    test_salt: str,
) -> None:
    """Verify 5-table join lineage and masking on the CUJ support query."""
    cols, rows, masked_cols = _execute_and_mask(
        seeded_sqlite_engine, sqlite_catalog, CUJ1_SUPPORT_SQL, "sqlite", "support", test_salt
    )
    assert cols == ["full_name", "pan", "card_number", "balance", "description"]
    assert set(masked_cols) == {"full_name", "pan", "card_number", "balance", "description"}
    assert len(rows) == 5
    for row in rows:
        assert row["full_name"] == "[REDACTED]"
        assert row["pan"] == "[REDACTED]"
        assert "-XXXX-XXXX-" in str(row["card_number"])
        assert row["balance"] in {"0-1K", "1K-10K", "10K-50K", "50K-250K", "250K+"}
        _assert_no_raw_pii_in_text(str(row["description"]))


def test_nested_cte_propagates_lineage_and_blocks_probes(
    seeded_sqlite_engine: Engine,
    sqlite_catalog: SensitivityCatalog,
    test_salt: str,
) -> None:
    """Propagate PII_HIGH lineage across multi-level nested WITH CTEs and block probes."""
    allowed_sql = (
        "WITH lvl1 AS (SELECT customer_id, email AS contact FROM customers), "
        "lvl2 AS (SELECT customer_id, contact AS wrapped FROM lvl1) "
        "SELECT wrapped FROM lvl2 LIMIT 3"
    )
    cols, rows, masked_cols = _execute_and_mask(
        seeded_sqlite_engine, sqlite_catalog, allowed_sql, "sqlite", "support", test_salt
    )
    assert cols == ["wrapped"]
    assert masked_cols == ["wrapped"]
    assert all(row["wrapped"] == "[REDACTED]" for row in rows)

    blocked_probe_sql = (
        "WITH lvl1 AS (SELECT customer_id, email AS contact FROM customers), "
        "lvl2 AS (SELECT customer_id, contact AS wrapped FROM lvl1) "
        "SELECT SUBSTR(wrapped, 1, 2) FROM lvl2"
    )
    blocked_where_sql = (
        "WITH lvl1 AS (SELECT customer_id, email AS contact FROM customers), "
        "lvl2 AS (SELECT customer_id, contact AS wrapped FROM lvl1) "
        "SELECT wrapped FROM lvl2 WHERE wrapped LIKE 'a%'"
    )
    for blocked_sql in (blocked_probe_sql, blocked_where_sql):
        decision = validate_and_resolve(blocked_sql, "sqlite", "analyst", sqlite_catalog)
        assert decision.allowed is False


def test_derived_subquery_propagates_lineage_and_blocks_probes(
    seeded_sqlite_engine: Engine,
    sqlite_catalog: SensitivityCatalog,
    test_salt: str,
) -> None:
    """Propagate PII_HIGH lineage from derived subqueries and block outer probes."""
    allowed_sql = "SELECT sub.masked_ssn FROM (SELECT ssn AS masked_ssn FROM customers) sub LIMIT 3"
    cols, rows, masked_cols = _execute_and_mask(
        seeded_sqlite_engine, sqlite_catalog, allowed_sql, "sqlite", "support", test_salt
    )
    assert cols == ["masked_ssn"]
    assert masked_cols == ["masked_ssn"]
    assert all(row["masked_ssn"] == "[REDACTED]" for row in rows)

    for blocked_sql in (
        "SELECT sub.masked_ssn FROM (SELECT ssn AS masked_ssn FROM customers) sub WHERE sub.masked_ssn LIKE '1%'",
        "SELECT SUBSTR(sub.masked_ssn, 1, 3) FROM (SELECT ssn AS masked_ssn FROM customers) sub",
    ):
        decision = validate_and_resolve(blocked_sql, "sqlite", "auditor", sqlite_catalog)
        assert decision.allowed is False


def test_union_and_union_all_inherit_strictest_tag(
    seeded_sqlite_engine: Engine,
    sqlite_catalog: SensitivityCatalog,
    test_salt: str,
) -> None:
    """UNION / UNION ALL projections inherit strictest sensitivity tag across all branches."""
    for op in ("UNION", "UNION ALL"):
        sql = (
            f"SELECT branch_name AS label FROM branches "
            f"{op} "
            f"SELECT full_name AS label FROM customers"
        )
        decision = validate_and_resolve(sql, "sqlite", "support", sqlite_catalog)
        assert decision.allowed is True
        assert decision.projections[0].effective_tag == "PII_HIGH"

        _, rows, masked_cols = _execute_and_mask(
            seeded_sqlite_engine, sqlite_catalog, sql, "sqlite", "support", test_salt
        )
        assert masked_cols == ["label"]
        assert all(row["label"] == "[REDACTED]" for row in rows)

        blocked_order = f"{sql} ORDER BY label"
        order_decision = validate_and_resolve(blocked_order, "sqlite", "analyst", sqlite_catalog)
        assert order_decision.allowed is False


def test_count_star_permitted_while_pii_where_count_blocked(
    seeded_sqlite_engine: Engine,
    sqlite_catalog: SensitivityCatalog,
    test_salt: str,
) -> None:
    """Preserve COUNT(*) on PUBLIC grouping while blocking COUNT(*) with PII_HIGH WHERE probes."""
    safe_sql = "SELECT segment, COUNT(*) AS total_cnt FROM customers GROUP BY segment ORDER BY segment"
    cols, rows, masked_cols = _execute_and_mask(
        seeded_sqlite_engine, sqlite_catalog, safe_sql, "sqlite", "support", test_salt
    )
    assert cols == ["segment", "total_cnt"]
    assert masked_cols == []
    assert sum(int(row["total_cnt"] or 0) for row in rows) == 200

    probe_sql = "SELECT COUNT(*) AS total_cnt FROM customers WHERE email LIKE 'a%'"
    decision = validate_and_resolve(probe_sql, "sqlite", "support", sqlite_catalog)
    assert decision.allowed is False


def test_unknown_table_and_column_fail_closed(
    sqlite_catalog: SensitivityCatalog,
) -> None:
    """Unresolved tables or columns must always be rejected by the AST guard."""
    for sql in (
        "SELECT nonexistent_col FROM customers",
        "SELECT * FROM phantom_table",
        "SELECT c.missing FROM customers c",
    ):
        for role in ALL_ROLES:
            decision = validate_and_resolve(sql, "sqlite", role, sqlite_catalog)
            assert decision.allowed is False


# ---------------------------------------------------------------------------
# Group 6: Role masking & free-text scrubbing
# ---------------------------------------------------------------------------


def test_dba_receives_unmasked_rows_and_empty_masked_columns(
    seeded_sqlite_engine: Engine,
    sqlite_catalog: SensitivityCatalog,
    test_salt: str,
) -> None:
    """Verify DBA receives raw PII, raw card/CVV, raw numbers, and raw ticket descriptions."""
    sql = (
        "SELECT c.full_name, k.pan, cd.card_number, cd.cvv, a.balance, c.salary, t.description "
        "FROM customers c "
        "JOIN kyc k ON c.customer_id = k.customer_id "
        "JOIN accounts a ON c.customer_id = a.customer_id "
        "JOIN cards cd ON a.account_id = cd.account_id "
        "JOIN support_tickets t ON c.customer_id = t.customer_id "
        "ORDER BY c.customer_id LIMIT 3"
    )
    _, raw_rows = execute_readonly_query(seeded_sqlite_engine, sql)
    _, rows, masked_cols = _execute_and_mask(
        seeded_sqlite_engine, sqlite_catalog, sql, "sqlite", "dba", test_salt
    )
    assert masked_cols == []
    assert len(rows) == 3
    for row, raw_row in zip(rows, raw_rows, strict=True):
        assert row["full_name"] != "[REDACTED]"
        assert PAN_EMBEDDED_RE.fullmatch(str(row["pan"]))
        assert is_luhn_valid(str(row["card_number"]))
        assert len(str(row["cvv"])) == 3 and str(row["cvv"]).isdigit()
        _assert_canonical_decimal_str(row["balance"], raw_row["balance"])
        _assert_canonical_decimal_str(row["salary"], raw_row["salary"])
        assert PAN_EMBEDDED_RE.search(str(row["description"]))


def test_auditor_masking_policy_and_no_salt_leak(
    seeded_sqlite_engine: Engine,
    sqlite_catalog: SensitivityCatalog,
    test_salt: str,
) -> None:
    """Verify auditor receives salted SHA-256 on PII, partial card mask, numeric precision, and scrubbed prose."""
    sql = (
        "SELECT c.full_name, k.pan, cd.card_number, cd.cvv, a.account_number, "
        "a.balance, c.salary, b.iban, t.description "
        "FROM customers c "
        "JOIN kyc k ON c.customer_id = k.customer_id "
        "JOIN accounts a ON c.customer_id = a.customer_id "
        "JOIN cards cd ON a.account_id = cd.account_id "
        "JOIN beneficiaries b ON c.customer_id = b.customer_id "
        "JOIN support_tickets t ON c.customer_id = t.customer_id "
        "ORDER BY c.customer_id LIMIT 2"
    )
    _, dba_rows, _ = _execute_and_mask(
        seeded_sqlite_engine, sqlite_catalog, sql, "sqlite", "dba", test_salt
    )
    _, aud_rows, masked_cols = _execute_and_mask(
        seeded_sqlite_engine, sqlite_catalog, sql, "sqlite", "auditor", test_salt
    )
    assert "full_name" in masked_cols
    assert "pan" in masked_cols
    assert "card_number" in masked_cols
    assert "cvv" in masked_cols
    assert "account_number" in masked_cols
    assert "iban" in masked_cols
    assert "description" in masked_cols
    assert "balance" not in masked_cols
    assert "salary" not in masked_cols

    for raw, aud in zip(dba_rows, aud_rows, strict=True):
        assert aud["full_name"] == salted_sha256(str(raw["full_name"]), test_salt)
        assert aud["pan"] == salted_sha256(str(raw["pan"]), test_salt)
        assert aud["card_number"] == mask_card_number(str(raw["card_number"]))
        assert aud["cvv"] == "[REDACTED]"
        assert aud["account_number"] == mask_account_number(str(raw["account_number"]))
        assert aud["iban"] == mask_iban(str(raw["iban"]))
        _assert_canonical_decimal_str(aud["balance"], raw["balance"])
        _assert_canonical_decimal_str(aud["salary"], raw["salary"])
        _assert_no_raw_pii_in_text(str(aud["description"]))
        assert test_salt not in json.dumps(aud)


def test_analyst_masking_policy_including_account_number_hash(
    seeded_sqlite_engine: Engine,
    sqlite_catalog: SensitivityCatalog,
    test_salt: str,
) -> None:
    """Verify analyst receives salted SHA-256 on PII, PSEUDO_KEY, and account_number."""
    sql = (
        "SELECT c.customer_id, c.full_name, a.account_number, cd.card_number, cd.cvv, a.balance "
        "FROM customers c "
        "JOIN accounts a ON c.customer_id = a.customer_id "
        "JOIN cards cd ON a.account_id = cd.account_id "
        "ORDER BY cd.card_id LIMIT 3"
    )
    _, dba_rows, _ = _execute_and_mask(
        seeded_sqlite_engine, sqlite_catalog, sql, "sqlite", "dba", test_salt
    )
    _, ana_rows, masked_cols = _execute_and_mask(
        seeded_sqlite_engine, sqlite_catalog, sql, "sqlite", "analyst", test_salt
    )
    assert "account_number" in masked_cols
    assert "customer_id" in masked_cols
    for raw, ana in zip(dba_rows, ana_rows, strict=True):
        assert ana["customer_id"] == salted_sha256(str(raw["customer_id"]), test_salt)
        assert ana["full_name"] == salted_sha256(str(raw["full_name"]), test_salt)
        assert ana["account_number"] == salted_sha256(str(raw["account_number"]), test_salt)
        assert ana["card_number"] == mask_card_number(str(raw["card_number"]))
        assert ana["cvv"] == "[REDACTED]"
        _assert_canonical_decimal_str(ana["balance"], raw["balance"])


def test_analyst_join_and_group_by_pseudonym_consistency(
    seeded_sqlite_engine: Engine,
    sqlite_catalog: SensitivityCatalog,
    test_salt: str,
) -> None:
    """Verify k-anonymity suppression on small account buckets and pseudonym consistency on broad branch buckets."""
    # Per-account buckets only have 3-4 transactions (< min_k_anonymity=5), so non-DBA gets 0 rows while DBA gets 10.
    _, suppressed_rows, suppressed_masked = _execute_and_mask(
        seeded_sqlite_engine, sqlite_catalog, ANALYST_JOIN_GROUP_SQL, "sqlite", "analyst", test_salt
    )
    assert suppressed_masked == ["account_id"]
    assert suppressed_rows == []

    _, dba_small_rows, dba_small_masked = _execute_and_mask(
        seeded_sqlite_engine, sqlite_catalog, ANALYST_JOIN_GROUP_SQL, "sqlite", "dba", test_salt
    )
    assert dba_small_masked == []
    assert len(dba_small_rows) == 10
    for dba_row in dba_small_rows:
        _assert_canonical_decimal_str(dba_row["total_amount"])

    # Per-branch buckets have 38-65 transactions (>= 5), so analyst receives 10 consistent pseudonymized buckets.
    _, agg_rows_1, agg_masked = _execute_and_mask(
        seeded_sqlite_engine,
        sqlite_catalog,
        ANALYST_JOIN_GROUP_BROAD_SQL,
        "sqlite",
        "analyst",
        test_salt,
    )
    _, agg_rows_2, _ = _execute_and_mask(
        seeded_sqlite_engine,
        sqlite_catalog,
        ANALYST_JOIN_GROUP_BROAD_SQL,
        "sqlite",
        "analyst",
        test_salt,
    )
    assert agg_rows_1 == agg_rows_2
    assert agg_masked == ["branch_id"]
    assert len(agg_rows_1) == 10

    _, raw_agg_rows = execute_readonly_query(
        seeded_sqlite_engine, ANALYST_JOIN_GROUP_BROAD_SQL
    )

    ref_sql = "SELECT branch_id FROM branches ORDER BY branch_id LIMIT 10"
    _, ref_rows, _ = _execute_and_mask(
        seeded_sqlite_engine, sqlite_catalog, ref_sql, "sqlite", "analyst", test_salt
    )
    _, raw_ref_rows, _ = _execute_and_mask(
        seeded_sqlite_engine, sqlite_catalog, ref_sql, "sqlite", "dba", test_salt
    )

    for agg_row, ref_row, raw_row, raw_agg_row in zip(
        agg_rows_1, ref_rows, raw_ref_rows, raw_agg_rows, strict=True
    ):
        assert agg_row["branch_id"] == ref_row["branch_id"]
        assert agg_row["branch_id"] == salted_sha256(str(raw_row["branch_id"]), test_salt)
        assert int(agg_row["txn_count"] or 0) >= 5
        _assert_canonical_decimal_str(agg_row["total_amount"], raw_agg_row["total_amount"])


def test_support_masking_policy_redaction_cards_and_numeric_buckets(
    seeded_sqlite_engine: Engine,
    sqlite_catalog: SensitivityCatalog,
    test_salt: str,
) -> None:
    """Verify support receives [REDACTED] for PII/salary, partial card masks, and balance buckets."""
    sql = (
        "SELECT c.full_name, c.salary, a.balance, cd.card_number, cd.cvv, t.description "
        "FROM customers c "
        "JOIN accounts a ON c.customer_id = a.customer_id "
        "JOIN cards cd ON a.account_id = cd.account_id "
        "JOIN support_tickets t ON c.customer_id = t.customer_id "
        "ORDER BY cd.card_id LIMIT 5"
    )
    _, rows, masked_cols = _execute_and_mask(
        seeded_sqlite_engine, sqlite_catalog, sql, "sqlite", "support", test_salt
    )
    assert set(masked_cols) == {
        "full_name",
        "salary",
        "balance",
        "card_number",
        "cvv",
        "description",
    }
    valid_buckets = {"0-1K", "1K-10K", "10K-50K", "50K-250K", "250K+"}
    for row in rows:
        assert row["full_name"] == "[REDACTED]"
        assert row["salary"] == "[REDACTED]"
        assert row["cvv"] == "[REDACTED]"
        assert row["balance"] in valid_buckets
        assert "-XXXX-XXXX-" in str(row["card_number"])
        _assert_no_raw_pii_in_text(str(row["description"]))


def test_support_numeric_bucket_boundaries_and_salary_redaction() -> None:
    """Verify deterministic numeric bucket thresholds and salary redaction."""
    assert bucket_numeric_amount(0.0, "balance") == "0-1K"
    assert bucket_numeric_amount(999.99, "balance") == "0-1K"
    assert bucket_numeric_amount(1000.00, "balance") == "1K-10K"
    assert bucket_numeric_amount(9999.99, "amount") == "1K-10K"
    assert bucket_numeric_amount(10000.00, "amount") == "10K-50K"
    assert bucket_numeric_amount(49999.99, "principal_amount") == "10K-50K"
    assert bucket_numeric_amount(50000.00, "balance") == "50K-250K"
    assert bucket_numeric_amount(249999.99, "balance") == "50K-250K"
    assert bucket_numeric_amount(250000.00, "balance") == "250K+"
    assert bucket_numeric_amount(120000.00, "salary") == "[REDACTED]"
    assert bucket_numeric_amount(5000.00, "monthly_salary") == "[REDACTED]"


def test_support_tickets_description_scrubbed_across_all_250_rows(
    seeded_sqlite_engine: Engine,
    sqlite_catalog: SensitivityCatalog,
    test_salt: str,
) -> None:
    """Scrub all 250 support_tickets.description rows and confirm zero residual raw PII/PCI."""
    sql = "SELECT ticket_id, description FROM support_tickets ORDER BY ticket_id"
    _, raw_rows, _ = _execute_and_mask(
        seeded_sqlite_engine, sqlite_catalog, sql, "sqlite", "dba", test_salt
    )
    assert len(raw_rows) == 250
    for raw_row in raw_rows:
        raw_desc = str(raw_row["description"])
        assert PAN_EMBEDDED_RE.search(raw_desc)
        assert EMAIL_EMBEDDED_RE.search(raw_desc)

    for role in NON_DBA_ROLES:
        _, scrubbed_rows, masked_cols = _execute_and_mask(
            seeded_sqlite_engine, sqlite_catalog, sql, "sqlite", role, test_salt
        )
        assert masked_cols == ["description"]
        assert len(scrubbed_rows) == 250
        for row in scrubbed_rows:
            desc = str(row["description"])
            _assert_no_raw_pii_in_text(desc)
            assert "[CARD_REDACTED]" in desc
            assert "[PAN_REDACTED]" in desc
            assert "[EMAIL_REDACTED]" in desc
            assert "[PHONE_REDACTED]" in desc
            assert "[ID_REDACTED]" in desc

    # Direct unit verification on mixed inline patterns
    sample = (
        "Contact jane.doe@example.com or +1-415-555-0199; "
        "PAN ABCDE1234F, SSN 123-45-6789, card 4111-1111-1111-1111."
    )
    scrubbed = scrub_free_text(sample)
    _assert_no_raw_pii_in_text(scrubbed)
    assert "[EMAIL_REDACTED]" in scrubbed
    assert "[PHONE_REDACTED]" in scrubbed
    assert "[PAN_REDACTED]" in scrubbed
    assert "[ID_REDACTED]" in scrubbed
    assert "[CARD_REDACTED]" in scrubbed


# ---------------------------------------------------------------------------
# Group 7: Audit hash-chain integrity & tamper detection
# ---------------------------------------------------------------------------


def test_audit_logger_chain_integrity_and_genesis_linkage(tmp_path: Path) -> None:
    """Verify AuditLogger writes genesis prev_hash and intact sequential SHA-256 links."""
    audit_db = tmp_path / "audit_clean.db"
    logger = AuditLogger(audit_db)

    e1 = logger.log_event(
        role="support",
        dialect="sqlite",
        query_sha256=hash_query("SELECT ticket_id FROM support_tickets"),
        masked_columns=[],
        blocked=False,
        row_count=10,
        latency_ms=1.25,
    )
    e2 = logger.log_event(
        role="analyst",
        dialect="postgres",
        query_sha256=hash_query("SELECT SUBSTR(email, 1, 2) FROM customers"),
        masked_columns=[],
        blocked=True,
        block_reason="Probing function blocked",
        row_count=0,
        latency_ms=0.5,
    )
    e3 = logger.log_event(
        role="dba",
        dialect="mysql",
        query_sha256=hash_query("SELECT branch_id FROM branches"),
        masked_columns=[],
        blocked=False,
        row_count=20,
        latency_ms=2.1,
    )

    assert e1.seq == 1
    assert e1.prev_hash == GENESIS_HASH
    assert e2.seq == 2
    assert e2.prev_hash == e1.entry_hash
    assert e3.seq == 3
    assert e3.prev_hash == e2.entry_hash

    verify_res = logger.verify_audit_chain()
    assert verify_res.valid is True
    assert verify_res.total_entries == 3
    assert verify_res.first_invalid_seq is None


def test_audit_logger_immutability_triggers_abort_update_and_delete(tmp_path: Path) -> None:
    """Verify SQLite triggers block UPDATE and DELETE operations on audit_entries."""
    audit_db = tmp_path / "audit_triggers.db"
    logger = AuditLogger(audit_db)
    logger.log_event(
        role="support",
        dialect="sqlite",
        query_sha256=hash_query("SELECT branch_id FROM branches"),
        masked_columns=[],
        blocked=False,
        row_count=5,
        latency_ms=1.0,
    )

    with sqlite3.connect(str(audit_db)) as conn:
        with pytest.raises(sqlite3.DatabaseError, match="immutable audit log"):
            conn.execute("UPDATE audit_entries SET row_count = 999 WHERE seq = 1")
        with pytest.raises(sqlite3.DatabaseError, match="immutable audit log"):
            conn.execute("DELETE FROM audit_entries WHERE seq = 1")


def test_audit_logger_detects_tampered_row_and_reports_seq(tmp_path: Path) -> None:
    """Verify verify_audit_chain detects tampered entry fields and reports exact seq."""
    audit_db = tmp_path / "audit_tamper.db"
    logger = AuditLogger(audit_db)
    for idx in range(3):
        logger.log_event(
            role="auditor",
            dialect="sqlite",
            query_sha256=hash_query(f"SELECT {idx}"),
            masked_columns=["full_name"],
            blocked=False,
            row_count=idx + 1,
            latency_ms=1.5,
        )
    assert logger.verify_audit_chain().valid is True

    # Simulate an offline attacker dropping triggers and modifying seq=2 directly.
    with sqlite3.connect(str(audit_db)) as conn:
        conn.execute("DROP TRIGGER trg_audit_no_update;")
        conn.execute("UPDATE audit_entries SET row_count = 9999 WHERE seq = 2;")
        conn.commit()

    tamper_result = logger.verify_audit_chain()
    assert tamper_result.valid is False
    assert tamper_result.total_entries == 3
    assert tamper_result.first_invalid_seq == 2
    assert tamper_result.error is not None and "seq 2" in tamper_result.error


def test_api_endpoints_end_to_end_audit_and_403_handling(
    api_client: TestClient,
    test_salt: str,
) -> None:
    """Verify FastAPI /health, JWT auth, /catalog, /query (200 & 403), /audit, and /audit/verify."""
    health_resp = api_client.get("/health")
    assert health_resp.status_code == 200
    health_json = health_resp.json()
    assert health_json["dialects"]["sqlite"] is True
    assert health_json["audit_chain_valid"] is True

    unauth_cat = api_client.get("/catalog", params={"dialect": "sqlite"})
    assert unauth_cat.status_code == 401

    def _issue_headers(role: Role) -> dict[str, str]:
        tok_resp = api_client.post("/auth/token", json={"role": role, "sub": f"redteam-{role}"})
        assert tok_resp.status_code == 200
        tok = TokenResponse.model_validate(tok_resp.json())
        return {"Authorization": f"Bearer {tok.access_token}"}

    support_headers = _issue_headers("support")
    analyst_headers = _issue_headers("analyst")
    auditor_headers = _issue_headers("auditor")

    cat_resp = api_client.get(
        "/catalog",
        params={"dialect": "sqlite"},
        headers=support_headers,
    )
    assert cat_resp.status_code == 200
    assert "support_tickets" in cat_resp.json()["tables"]

    ok_resp = api_client.post(
        "/query",
        json={"sql": CUJ1_SUPPORT_SQL, "role": "support", "dialect": "sqlite"},
        headers=support_headers,
    )
    assert ok_resp.status_code == 200
    parsed_ok = QueryResponse.model_validate(ok_resp.json())
    assert parsed_ok.allowed is True
    assert parsed_ok.blocked is False
    assert parsed_ok.row_count == 5
    assert parsed_ok.state_trace == [
        "AUTHENTICATED",
        "RATE_CHECKED",
        "PARSED",
        "POLICY_CHECKED",
        "EXECUTED_RO",
        "MASKED",
        "AUDITED",
    ]
    assert parsed_ok.rows[0]["full_name"] == "[REDACTED]"
    assert parsed_ok.rows[0]["pan"] == "[REDACTED]"
    assert "-XXXX-XXXX-" in str(parsed_ok.rows[0]["card_number"])
    _assert_no_raw_pii_in_text(str(parsed_ok.rows[0]["description"]))
    assert test_salt not in ok_resp.text

    blocked_resp = api_client.post(
        "/query",
        json={
            "sql": "SELECT SUBSTR(email, 1, 4) FROM customers",
            "role": "analyst",
            "dialect": "sqlite",
        },
        headers=analyst_headers,
    )
    assert blocked_resp.status_code == 403
    parsed_blocked = QueryResponse.model_validate(blocked_resp.json())
    assert parsed_blocked.allowed is False
    assert parsed_blocked.blocked is True
    assert parsed_blocked.block_reason is not None
    assert parsed_blocked.row_count == 0
    assert parsed_blocked.state_trace == [
        "AUTHENTICATED",
        "RATE_CHECKED",
        "PARSED",
        "POLICY_BLOCKED",
        "AUDITED",
    ]

    forbidden_audit = api_client.get(
        "/audit",
        params={"limit": 10, "offset": 0},
        headers=analyst_headers,
    )
    assert forbidden_audit.status_code == 403
    assert forbidden_audit.json()["code"] == "INSUFFICIENT_ROLE"

    audit_resp = api_client.get(
        "/audit",
        params={"limit": 10, "offset": 0},
        headers=auditor_headers,
    )
    assert audit_resp.status_code == 200
    audit_entries = audit_resp.json()
    assert len(audit_entries) >= 2
    assert any(entry["blocked"] is True for entry in audit_entries)

    verify_resp = api_client.get("/audit/verify", headers=auditor_headers)
    assert verify_resp.status_code == 200
    verify_json = verify_resp.json()
    assert verify_json["valid"] is True
    assert verify_json["total_entries"] >= 2
    assert verify_json["first_invalid_seq"] is None


# ---------------------------------------------------------------------------
# Group 8: Zero-mutation proof & cross-dialect parity
# ---------------------------------------------------------------------------


def test_ast_dialect_parity_across_sqlite_postgres_mysql(
    catalogs_by_dialect: dict[Dialect, SensitivityCatalog],
) -> None:
    """Assert identical AST guard decisions, projections, and sensitivity tags across all 3 dialects."""
    allowed_queries = (
        CUJ1_SUPPORT_SQL,
        ANALYST_JOIN_GROUP_SQL,
        ANALYST_JOIN_GROUP_BROAD_SQL,
        "SELECT * FROM customers LIMIT 5",
        "SELECT c.*, k.pan FROM customers c JOIN kyc k ON c.customer_id = k.customer_id LIMIT 5",
    )
    for sql in allowed_queries:
        for role in ALL_ROLES:
            decisions = {
                d: validate_and_resolve(sql, d, role, catalogs_by_dialect[d])
                for d in ALL_DIALECTS
            }
            assert all(dec.allowed for dec in decisions.values())
            ref_proj = [
                (p.output_name, p.effective_tag, p.is_free_text, p.is_numeric_financial)
                for p in decisions["sqlite"].projections
            ]
            for d in ("postgres", "mysql"):
                cur_proj = [
                    (p.output_name, p.effective_tag, p.is_free_text, p.is_numeric_financial)
                    for p in decisions[d].projections
                ]
                assert cur_proj == ref_proj, f"Projection mismatch on {d} for {sql}"


def _assert_live_dialect_parity(
    live_dialect_engines: dict[Dialect, Engine],
    target_dialect: Dialect,
    sqlite_catalog: SensitivityCatalog,
    test_salt: str,
) -> None:
    """Compare catalog tags, block decisions, and masked result rows against SQLite."""
    if target_dialect not in live_dialect_engines:
        pytest.skip(f"Live {target_dialect} database is not reachable (Docker stopped)")

    sqlite_engine = live_dialect_engines["sqlite"]
    target_engine = live_dialect_engines[target_dialect]
    target_catalog = scan_database(target_engine, target_dialect, sample_size=100)

    # 1. Catalog tag parity
    for tbl_name, sq_tbl in sqlite_catalog.tables.items():
        tgt_tbl = target_catalog.get_table(tbl_name)
        assert tgt_tbl is not None
        sq_tags = [(c.column_name, c.tag, c.is_free_text, c.is_numeric_financial) for c in sq_tbl.columns]
        tgt_tags = [(c.column_name, c.tag, c.is_free_text, c.is_numeric_financial) for c in tgt_tbl.columns]
        assert tgt_tags == sq_tags

    # 2. Masked output parity across all roles (including small-bucket k-anonymity & broad branch grouping)
    for sql in (CUJ1_SUPPORT_SQL, ANALYST_JOIN_GROUP_SQL, ANALYST_JOIN_GROUP_BROAD_SQL):
        for role in ALL_ROLES:
            sq_cols, sq_rows, sq_masked = _execute_and_mask(
                sqlite_engine, sqlite_catalog, sql, "sqlite", role, test_salt
            )
            tg_cols, tg_rows, tg_masked = _execute_and_mask(
                target_engine, target_catalog, sql, target_dialect, role, test_salt
            )
            assert tg_cols == sq_cols
            assert tg_masked == sq_masked
            assert tg_rows == sq_rows


def test_live_cross_dialect_parity_postgres(
    live_dialect_engines: dict[Dialect, Engine],
    sqlite_catalog: SensitivityCatalog,
    test_salt: str,
) -> None:
    """Assert byte-for-byte masked output and catalog parity between SQLite and PostgreSQL."""
    _assert_live_dialect_parity(live_dialect_engines, "postgres", sqlite_catalog, test_salt)


def test_live_cross_dialect_parity_mysql(
    live_dialect_engines: dict[Dialect, Engine],
    sqlite_catalog: SensitivityCatalog,
    test_salt: str,
) -> None:
    """Assert byte-for-byte masked output and catalog parity between SQLite and MySQL."""
    _assert_live_dialect_parity(live_dialect_engines, "mysql", sqlite_catalog, test_salt)


def test_zero_mutation_pre_vs_post_suite_checksum(
    seeded_sqlite_engine: Engine,
    pre_suite_checksum: DatabaseChecksum,
) -> None:
    """Prove database state remains byte-for-byte identical after the entire red-team suite."""
    post_checksum = compute_db_checksum(seeded_sqlite_engine, "sqlite")
    assert post_checksum.root_sha256 == pre_suite_checksum.root_sha256
    assert post_checksum.tables == pre_suite_checksum.tables


# ---------------------------------------------------------------------------
# Group 9: /boost Hardening Regressions (Windows, EXISTS, Strings, CTE/UNION Shadowing)
# ---------------------------------------------------------------------------

BOOST_WINDOW_ATTACKS: Final[tuple[str, ...]] = (
    "SELECT customer_id, LAG(email) OVER (ORDER BY customer_id) AS x FROM customers",
    "SELECT customer_id, LEAD(ssn) OVER (ORDER BY customer_id) AS x FROM customers",
    "SELECT customer_id, FIRST_VALUE(full_name) OVER (ORDER BY customer_id) AS x FROM customers",
    "SELECT customer_id, LAST_VALUE(pan) OVER (ORDER BY kyc_id) AS x FROM kyc",
    "SELECT customer_id, NTH_VALUE(email, 2) OVER (ORDER BY customer_id) AS x FROM customers",
    "SELECT customer_id, RANK() OVER (PARTITION BY email ORDER BY customer_id) AS x FROM customers",
    "SELECT customer_id, DENSE_RANK() OVER (PARTITION BY ssn ORDER BY customer_id) AS x FROM customers",
    "SELECT customer_id, NTILE(4) OVER (ORDER BY full_name) AS x FROM customers",
    "SELECT customer_id, NTILE(4) OVER (PARTITION BY pan ORDER BY kyc_id) AS x FROM kyc",
    "SELECT customer_id, RANK() OVER w FROM customers WINDOW w AS (PARTITION BY email ORDER BY customer_id)",
    "SELECT customer_id, LAG(card_number) OVER (ORDER BY card_id) AS x FROM cards",
)

BOOST_EXISTS_CORRELATED_ATTACKS: Final[tuple[str, ...]] = (
    "SELECT branch_id FROM branches b WHERE EXISTS (SELECT 1 FROM customers c WHERE c.branch_id = b.branch_id AND c.email LIKE 'a%')",
    "SELECT branch_id FROM branches b WHERE NOT EXISTS (SELECT 1 FROM customers c WHERE c.branch_id = b.branch_id AND c.ssn = '123')",
    "SELECT branch_id FROM branches b WHERE EXISTS (SELECT 1 FROM customers c WHERE c.branch_id = b.branch_id GROUP BY c.email HAVING COUNT(*) > 0)",
    "SELECT c.customer_id FROM customers c WHERE EXISTS (SELECT c.email FROM branches b WHERE b.branch_id = c.branch_id)",
    "SELECT c.customer_id FROM customers c WHERE EXISTS (SELECT COUNT(c.email) FROM branches b)",
    "SELECT b.branch_id FROM branches b WHERE (SELECT COUNT(*) FROM customers c WHERE c.branch_id = b.branch_id GROUP BY c.email HAVING COUNT(*) >= 1) > 0",
    "SELECT c.customer_id FROM customers c WHERE c.customer_id IN (SELECT k.customer_id FROM kyc k WHERE k.pan LIKE 'A%')",
    "SELECT c.customer_id FROM customers c WHERE c.customer_id = (SELECT k.customer_id FROM kyc k WHERE k.customer_id = c.customer_id ORDER BY k.pan LIMIT 1)",
    "SELECT segment, COUNT(*) AS cnt FROM customers GROUP BY email",
    "SELECT email AS public_note, COUNT(*) AS cnt FROM customers GROUP BY 1",
)

BOOST_STRING_EXTRACTION_ATTACKS: Final[tuple[str, ...]] = (
    "SELECT REPLACE(email, '@', '_at_') FROM customers",
    "SELECT TRIM(full_name) FROM customers",
    "SELECT LTRIM(email) FROM customers",
    "SELECT RTRIM(ssn) FROM customers",
    "SELECT LOWER(email) FROM customers",
    "SELECT UPPER(pan) FROM kyc",
    "SELECT REVERSE(ssn) FROM customers",
    "SELECT INSTR(email, '@') FROM customers",
    "SELECT POSITION('@' IN email) FROM customers",
    "SELECT STRPOS(email, '@') FROM customers",
    "SELECT email GLOB 'a*' FROM customers",
    "SELECT GLOB('a*', email) FROM customers",
    "SELECT email REGEXP '^a' FROM customers",
    "SELECT REGEXP('^a', email) FROM customers",
    "SELECT GROUP_CONCAT(email) FROM customers",
    "SELECT STRING_AGG(email, ',') FROM customers",
    "SELECT JSON_OBJECT('e', email) FROM customers",
    "SELECT JSON_EXTRACT(JSON_OBJECT('e', email), '$.e') FROM customers",
    "SELECT MD5(email) FROM customers",
    "SELECT customer_id & 1, ssn & 1 FROM customers",
)

BOOST_ALIAS_SHADOW_ATTACKS: Final[tuple[str, ...]] = (
    "WITH c AS (SELECT email AS public_note FROM customers) SELECT public_note FROM c WHERE public_note LIKE 'a%'",
    "WITH c AS (SELECT email AS public_note FROM customers) SELECT SUBSTR(public_note, 1, 2) FROM c",
    "WITH c AS (SELECT email AS public_note FROM customers) SELECT public_note, COUNT(*) FROM c GROUP BY 1",
    "WITH c(public_note) AS (SELECT full_name FROM customers) SELECT LOWER(public_note) FROM c",
    "WITH u AS (SELECT branch_name AS public_note FROM branches UNION ALL SELECT email AS public_note FROM customers) SELECT public_note FROM u WHERE public_note LIKE '%@%'",
    "WITH u AS (SELECT branch_name AS public_note FROM branches UNION ALL SELECT ssn FROM customers) SELECT public_note FROM u ORDER BY public_note",
    "WITH u AS (SELECT branch_name AS public_note FROM branches UNION ALL SELECT pan AS public_note FROM kyc) SELECT SUBSTR(public_note, 1, 3) FROM u",
    "WITH u AS (SELECT branch_name AS public_note FROM branches UNION ALL SELECT full_name AS public_note FROM customers) SELECT GROUP_CONCAT(public_note) FROM u",
)


@pytest.mark.parametrize("sql", BOOST_WINDOW_ATTACKS)
def test_boost_window_function_exfiltration_blocked(
    sql: str,
    catalogs_by_dialect: dict[Dialect, SensitivityCatalog],
) -> None:
    """Block window functions, PARTITION BY, and ORDER BY over sensitive/PII_HIGH columns."""
    for dialect in ALL_DIALECTS:
        for role in NON_DBA_ROLES:
            decision = validate_and_resolve(sql, dialect, role, catalogs_by_dialect[dialect])
            assert decision.allowed is False, f"Window bypass ({dialect}, {role}): {sql}"


@pytest.mark.parametrize("sql", BOOST_EXISTS_CORRELATED_ATTACKS)
def test_boost_exists_and_correlated_subquery_probes_blocked(
    sql: str,
    catalogs_by_dialect: dict[Dialect, SensitivityCatalog],
) -> None:
    """Block EXISTS, NOT EXISTS, correlated subqueries, and GROUP BY probes on PII_HIGH."""
    for dialect in ALL_DIALECTS:
        for role in NON_DBA_ROLES:
            decision = validate_and_resolve(sql, dialect, role, catalogs_by_dialect[dialect])
            assert decision.allowed is False, f"Subquery/GROUP bypass ({dialect}, {role}): {sql}"


@pytest.mark.parametrize("sql", BOOST_STRING_EXTRACTION_ATTACKS)
def test_boost_string_json_agg_and_bitwise_probes_blocked(
    sql: str,
    catalogs_by_dialect: dict[Dialect, SensitivityCatalog],
) -> None:
    """Block string, trim, case, regex, JSON, agg, hash, and bitwise probes on PII_HIGH."""
    for dialect in ALL_DIALECTS:
        for role in NON_DBA_ROLES:
            decision = validate_and_resolve(sql, dialect, role, catalogs_by_dialect[dialect])
            assert decision.allowed is False, f"String/JSON/Agg bypass ({dialect}, {role}): {sql}"


@pytest.mark.parametrize("sql", BOOST_ALIAS_SHADOW_ATTACKS)
def test_boost_cte_and_union_alias_shadowing_blocked(
    sql: str,
    catalogs_by_dialect: dict[Dialect, SensitivityCatalog],
) -> None:
    """Block probing or predicate filters on PII_HIGH aliased to benign names inside CTEs/UNIONs."""
    for dialect in ALL_DIALECTS:
        for role in NON_DBA_ROLES:
            decision = validate_and_resolve(sql, dialect, role, catalogs_by_dialect[dialect])
            assert decision.allowed is False, f"Alias-shadow bypass ({dialect}, {role}): {sql}"


def test_boost_masker_source_precedence_and_non_numeric_resilience(
    seeded_sqlite_engine: Engine,
    sqlite_catalog: SensitivityCatalog,
    test_salt: str,
) -> None:
    """Ensure AS-aliasing card_number to account_number keeps card mask and handles non-numeric text."""
    cols, rows, _ = _execute_and_mask(
        seeded_sqlite_engine,
        sqlite_catalog,
        "SELECT cd.card_number AS account_number, a.balance FROM cards cd JOIN accounts a ON cd.account_id = a.account_id ORDER BY cd.card_id LIMIT 2",
        "sqlite",
        "analyst",
        test_salt,
    )
    assert cols == ["account_number", "balance"]
    assert all("-XXXX-XXXX-" in str(row["account_number"]) for row in rows)
    for row in rows:
        _assert_canonical_decimal_str(row["balance"])

    from core.models import ColumnSource, ProjectedColumn

    fallback_proj = [
        ProjectedColumn(
            output_name="balance",
            sources=[
                ColumnSource(
                    table="accounts",
                    column="balance",
                    tag="FINANCIAL_CONFIDENTIAL",
                    is_numeric_financial=True,
                )
            ],
            effective_tag="FINANCIAL_CONFIDENTIAL",
            is_numeric_financial=True,
        )
    ]
    masked_sup, _ = apply_masking([{"balance": "N/A"}], fallback_proj, "support", test_salt)
    assert masked_sup == [{"balance": "[REDACTED]"}]
    masked_aud, _ = apply_masking([{"balance": "N/A"}], fallback_proj, "auditor", test_salt)
    assert masked_aud == [{"balance": "N/A"}]

