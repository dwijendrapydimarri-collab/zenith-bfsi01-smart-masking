"""Comprehensive V1 upgrade tests covering R1-R6 (Decimal precision, JWT RBAC, k-anonymity, WORM audit & idempotency, resilience, triangulation, overrides, graph, evidence pack, state_trace)."""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
import hashlib
import hmac
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Final, cast

import psycopg
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr, ValidationError
from sqlalchemy import Column, Integer, MetaData, Numeric, String, Table, Text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import OperationalError

import api.app as app_module
from api.app import create_app
from core.ast_guard import validate_and_resolve
from core.audit import (
    GENESIS_HASH,
    PG_AUDIT_LOCK_KEY,
    AuditLogger,
    IdempotencyConflictError,
    PostgresAuditBackend,
    SQLiteAuditBackend,
    create_audit_backend,
    hash_query,
)
from core.auth import (
    AuthError,
    JWTClaims,
    create_hs256_token,
    extract_bearer_token,
    verify_hs256_token,
)
from core.config import (
    _DEV_FALLBACK_JWT_SECRET,
    _DEV_FALLBACK_SALT,
    EnvironmentMode,
    ProxySettings,
    load_settings,
)
from core.masker import (
    _normalize_two_decimals,
    apply_masking,
    bucket_numeric_amount,
    salted_sha256,
)
from core.models import (
    AuditEntry,
    AuditVerifyResult,
    CatalogGraphResponse,
    CellValue,
    ColumnOverrideRecord,
    ColumnSource,
    DatabaseChecksum,
    Dialect,
    EvidencePackResponse,
    IdempotencyRecord,
    ProjectedColumn,
    QueryResponse,
    Role,
    SensitivityCatalog,
    SignalEvidence,
    TokenResponse,
)
from core.resilience import (
    BulkheadManager,
    DialectCircuitBreaker,
    MetricsRegistry,
    TokenBucketRateLimiter,
)
from core.scanner import (
    apply_catalog_overrides,
    build_catalog_graph,
    scan_database,
)
from db.adapters import (
    _quantize_decimal_str,
    compute_db_checksum,
    create_readonly_engine,
    create_seeder_engine,
    execute_readonly_query,
    inspect_foreign_keys,
    normalize_cell,
)
from db.seed import DEFAULT_TX_COUNT, seed_database
from tests.conftest import make_auth_headers

ALL_ROLES: Final[tuple[Role, ...]] = ("dba", "auditor", "analyst", "support")
NON_DBA_ROLES: Final[tuple[Role, ...]] = ("auditor", "analyst", "support")
ALL_DIALECTS: Final[tuple[Dialect, ...]] = ("sqlite", "postgres", "mysql")
_STRONG_PROD_SALT: Final[str] = "prod-strong-salt-zenith-bfsi01-2026"
_STRONG_PROD_JWT: Final[str] = "prod-strong-jwt-secret-zenith-bfsi01-2026"


def _build_isolated_settings(
    tmp_path: Path,
    *,
    test_salt: str,
    test_jwt_secret: str,
    sqlite_db_path: Path | None = None,
    env: EnvironmentMode = "test",
    rate_limit_rps: float = 30.0,
    rate_limit_burst: int = 60,
    cb_failure_threshold: int = 5,
    cb_cooldown_seconds: float = 30.0,
    bulkhead_max_concurrency: int = 16,
    postgres_url: str = "postgresql+psycopg://bank:bankpass@127.0.0.1:59999/bankdb",
    mysql_url: str = "mysql+pymysql://root:bankpass@127.0.0.1:59998/bankdb",
) -> ProxySettings:
    """Create isolated ProxySettings for standalone TestClient instances."""
    db_file = sqlite_db_path or (tmp_path / "isolated_bank.db")
    if sqlite_db_path is None:
        seeder = create_seeder_engine("sqlite", f"sqlite:///{db_file.as_posix()}")
        try:
            seed_database(seeder, tx_count=DEFAULT_TX_COUNT, seed=2026)
        finally:
            seeder.dispose()
    audit_file = tmp_path / "isolated_audit.db"
    return ProxySettings(
        env=env,
        mask_salt=SecretStr(test_salt),
        jwt_secret=SecretStr(test_jwt_secret),
        min_k_anonymity=5,
        sqlite_url=f"sqlite:///{db_file.as_posix()}",
        postgres_url=postgres_url,
        mysql_url=mysql_url,
        audit_db_path=audit_file,
        audit_backend="sqlite",
        scanner_sample_size=100,
        default_query_limit=500,
        rate_limit_rps=rate_limit_rps,
        rate_limit_burst=rate_limit_burst,
        circuit_breaker_failure_threshold=cb_failure_threshold,
        circuit_breaker_cooldown_seconds=cb_cooldown_seconds,
        bulkhead_max_concurrency=bulkhead_max_concurrency,
    )


def _make_fin_proj(name: str) -> ProjectedColumn:
    return ProjectedColumn(
        output_name=name,
        sources=[
            ColumnSource(
                table="accounts",
                column=name,
                tag="FINANCIAL_CONFIDENTIAL",
                is_numeric_financial=True,
            )
        ],
        effective_tag="FINANCIAL_CONFIDENTIAL",
        is_numeric_financial=True,
    )


# ===========================================================================
# R1: Exact Monetary Precision (Decimal Strings, Zero Float Drift)
# ===========================================================================


def test_r1_quantize_decimal_str_normalize_cell_and_buckets() -> None:
    """Verify exact Decimal quantization, ROUND_HALF_UP boundaries, and special values."""
    assert _quantize_decimal_str(Decimal("0.1") + Decimal("0.2")) == "0.30"
    assert _quantize_decimal_str(Decimal("12.345")) == "12.35"
    assert _quantize_decimal_str(Decimal("10.005")) == "10.01"
    assert _quantize_decimal_str(Decimal("10.004")) == "10.00"
    assert _quantize_decimal_str(Decimal("-0.001")) == "0.00"
    assert _quantize_decimal_str(Decimal("-0.00")) == "0.00"
    assert _quantize_decimal_str(Decimal("12345678901234567.89")) == "12345678901234567.89"
    assert _quantize_decimal_str(Decimal("NaN")) == "NaN"
    assert _quantize_decimal_str(Decimal("Infinity")) == "Infinity"

    assert normalize_cell(Decimal("0.1") + Decimal("0.2")) == "0.30"
    assert normalize_cell(Decimal("12.345")) == "12.35"
    assert normalize_cell(Decimal("-0.001")) == "0.00"
    assert normalize_cell(Decimal("NaN")) == "NaN"
    assert normalize_cell(Decimal("Infinity")) == "Infinity"
    assert normalize_cell(True) is True
    assert normalize_cell(float("nan")) == "nan"
    assert normalize_cell(float("inf")) == "inf"

    assert _normalize_two_decimals(Decimal("10.005")) == "10.01"
    assert _normalize_two_decimals(Decimal("-0.001")) == "0.00"
    assert _normalize_two_decimals("N/A") == "N/A"
    assert _normalize_two_decimals(True) == "True"

    assert bucket_numeric_amount(Decimal("-1.00"), "balance") == "<0"
    assert bucket_numeric_amount(Decimal("0.00"), "balance") == "0-1K"
    assert bucket_numeric_amount(Decimal("999.99"), "balance") == "0-1K"
    assert bucket_numeric_amount(Decimal("1000.00"), "balance") == "1K-10K"
    assert bucket_numeric_amount(Decimal("10000.00"), "balance") == "10K-50K"
    assert bucket_numeric_amount(Decimal("50000.00"), "balance") == "50K-250K"
    assert bucket_numeric_amount(Decimal("250000.00"), "balance") == "250K+"
    assert bucket_numeric_amount(Decimal("75000.00"), "salary") == "[REDACTED]"
    assert bucket_numeric_amount(Decimal("NaN"), "balance") == "[REDACTED]"
    assert bucket_numeric_amount(Decimal("Infinity"), "balance") == "[REDACTED]"
    assert bucket_numeric_amount(True, "balance") == "[REDACTED]"
    assert bucket_numeric_amount("N/A", "balance") == "[REDACTED]"


def test_r1_apply_masking_monetary_roles_and_edge_cases(test_salt: str) -> None:
    """Verify apply_masking formatting, masked_columns contract, and edge resilience across roles."""
    projs = [_make_fin_proj("balance"), _make_fin_proj("salary")]
    raw_rows: list[dict[str, object]] = [
        {"balance": Decimal("0.1") + Decimal("0.2"), "salary": Decimal("12.345")},
        {"balance": Decimal("10.005"), "salary": Decimal("-0.001")},
        {"balance": "N/A", "salary": Decimal("NaN")},
        {"balance": True, "salary": Decimal("Infinity")},
    ]

    for role in ("dba", "auditor", "analyst"):
        masked_rows, masked_cols = apply_masking(
            cast(list[dict[str, CellValue]], raw_rows),
            projs,
            role,
            test_salt,
        )
        assert masked_cols == []
        assert masked_rows[0] == {"balance": "0.30", "salary": "12.35"}
        assert masked_rows[1] == {"balance": "10.01", "salary": "0.00"}
        assert masked_rows[2] == {"balance": "N/A", "salary": "NaN"}
        assert masked_rows[3] == {"balance": True, "salary": "Infinity"}

    sup_rows, sup_cols = apply_masking(
        cast(list[dict[str, CellValue]], raw_rows),
        projs,
        "support",
        test_salt,
    )
    assert sup_cols == ["balance", "salary"]
    assert sup_rows[0] == {"balance": "0-1K", "salary": "[REDACTED]"}
    assert sup_rows[1] == {"balance": "0-1K", "salary": "[REDACTED]"}
    assert sup_rows[2] == {"balance": "[REDACTED]", "salary": "[REDACTED]"}
    assert sup_rows[3] == {"balance": "[REDACTED]", "salary": "[REDACTED]"}


def test_r1_count_exemption_vs_financial_aggregates_and_pii_count(
    seeded_sqlite_engine: Engine,
    sqlite_catalog: SensitivityCatalog,
    test_salt: str,
) -> None:
    """COUNT(balance) stays int/PUBLIC while SUM/AVG/MIN/MAX format as xx.xx and COUNT(email) stays PII_HIGH."""
    sql = (
        "SELECT COUNT(balance) AS bal_cnt, "
        "SUM(balance) AS bal_sum, "
        "AVG(balance) AS bal_avg, "
        "MIN(balance) AS bal_min, "
        "MAX(balance) AS bal_max "
        "FROM accounts"
    )
    for role in ALL_ROLES:
        decision = validate_and_resolve(sql, "sqlite", role, sqlite_catalog)
        assert decision.allowed is True
        assert decision.rewritten_sql is not None
        proj_by_name = {p.output_name: p for p in decision.projections}
        assert proj_by_name["bal_cnt"].effective_tag == "PUBLIC"
        assert proj_by_name["bal_cnt"].is_numeric_financial is False
        for agg_col in ("bal_sum", "bal_avg", "bal_min", "bal_max"):
            assert proj_by_name[agg_col].effective_tag == "FINANCIAL_CONFIDENTIAL"
            assert proj_by_name[agg_col].is_numeric_financial is True

        raw_cols, raw_rows = execute_readonly_query(
            seeded_sqlite_engine, decision.rewritten_sql
        )
        aligned = [
            {
                p.output_name: r.get(raw_col)
                for raw_col, p in zip(raw_cols, decision.projections, strict=True)
            }
            for r in raw_rows
        ]
        masked_rows, masked_cols = apply_masking(
            aligned, decision.projections, role, test_salt
        )
        assert len(masked_rows) == 1
        assert masked_rows[0]["bal_cnt"] == 300
        assert isinstance(masked_rows[0]["bal_cnt"], int)
        assert "bal_cnt" not in masked_cols

        if role == "support":
            for agg_col in ("bal_sum", "bal_avg", "bal_min", "bal_max"):
                assert agg_col in masked_cols
                assert isinstance(masked_rows[0][agg_col], str)
                assert str(masked_rows[0][agg_col]) in {
                    "<0",
                    "0-1K",
                    "1K-10K",
                    "10K-50K",
                    "50K-250K",
                    "250K+",
                }
        else:
            for agg_col in ("bal_sum", "bal_avg", "bal_min", "bal_max"):
                val = masked_rows[0][agg_col]
                assert isinstance(val, str)
                assert "." in val and len(val.split(".")[1]) == 2

    pii_count_dec = validate_and_resolve(
        "SELECT COUNT(email) AS email_cnt FROM customers",
        "sqlite",
        "analyst",
        sqlite_catalog,
    )
    assert pii_count_dec.allowed is True
    assert pii_count_dec.projections[0].effective_tag == "PII_HIGH"

    pii_having_probe = validate_and_resolve(
        "SELECT COUNT(email) AS email_cnt FROM customers HAVING COUNT(email) > 0",
        "sqlite",
        "analyst",
        sqlite_catalog,
    )
    assert pii_having_probe.allowed is False


def test_r1_offline_driver_decimal_vs_float_checksum_and_masking_parity(
    tmp_path: Path,
    test_salt: str,
) -> None:
    """Verify driver float vs Decimal inputs yield identical checksums and apply_masking outputs."""
    proj = [_make_fin_proj("balance")]
    float_rows: list[dict[str, CellValue]] = [
        {"balance": 86772.49},
        {"balance": 12500.5},
        {"balance": 0.1 + 0.2},
    ]
    decimal_rows_input: list[dict[str, object]] = [
        {"balance": Decimal("86772.49")},
        {"balance": Decimal("12500.50")},
        {"balance": Decimal("0.1") + Decimal("0.2")},
    ]

    for role in ALL_ROLES:
        m_float, cols_f = apply_masking(float_rows, proj, role, test_salt)
        m_dec, cols_d = apply_masking(
            cast(list[dict[str, CellValue]], decimal_rows_input),
            proj,
            role,
            test_salt,
        )
        assert cols_f == cols_d
        assert m_float == m_dec

    db_file = tmp_path / "checksum_parity.db"
    metadata = MetaData()
    tbl = Table(
        "ledger",
        metadata,
        Column("id", Integer, primary_key=True),
        Column("balance", Numeric(14, 2), nullable=False),
    )
    seeder = create_seeder_engine("sqlite", f"sqlite:///{db_file.as_posix()}")
    try:
        metadata.create_all(seeder)
        with seeder.begin() as conn:
            conn.execute(
                tbl.insert(),
                [
                    {"id": 1, "balance": Decimal("12500.50")},
                    {"id": 2, "balance": Decimal("0.30")},
                ],
            )
    finally:
        seeder.dispose()

    ro = create_readonly_engine("sqlite", f"sqlite:///{db_file.as_posix()}")
    try:
        chk_sqlite = compute_db_checksum(ro, "sqlite")
        chk_pg_view = compute_db_checksum(ro, "postgres")
        assert chk_sqlite.root_sha256 == chk_pg_view.root_sha256
    finally:
        ro.dispose()


@pytest.mark.parametrize("target_dialect", ["postgres", "mysql"])
def test_r1_live_cross_dialect_decimal_precision_regression(
    target_dialect: Dialect,
    live_dialect_engines: dict[Dialect, Engine],
    sqlite_catalog: SensitivityCatalog,
    test_salt: str,
) -> None:
    """Assert byte-identical Decimal 2-decimal strings across live SQLite, Postgres, and MySQL."""
    if target_dialect not in live_dialect_engines:
        pytest.skip(f"Live {target_dialect} database is not reachable")

    precision_sql = (
        "SELECT a.branch_id, COUNT(t.txn_id) AS txn_cnt, "
        "SUM(t.amount) AS sum_amt, MIN(t.amount) AS min_amt, MAX(t.amount) AS max_amt "
        "FROM accounts a "
        "JOIN transactions t ON a.account_id = t.account_id "
        "GROUP BY a.branch_id "
        "ORDER BY a.branch_id "
        "LIMIT 10"
    )
    sq_eng = live_dialect_engines["sqlite"]
    tg_eng = live_dialect_engines[target_dialect]
    tg_cat = scan_database(tg_eng, target_dialect, sample_size=100)

    for role in ALL_ROLES:
        sq_dec = validate_and_resolve(precision_sql, "sqlite", role, sqlite_catalog)
        tg_dec = validate_and_resolve(precision_sql, target_dialect, role, tg_cat)
        assert sq_dec.allowed and tg_dec.allowed
        assert sq_dec.rewritten_sql and tg_dec.rewritten_sql

        sq_cols, sq_raw = execute_readonly_query(sq_eng, sq_dec.rewritten_sql)
        tg_cols, tg_raw = execute_readonly_query(tg_eng, tg_dec.rewritten_sql)

        sq_aligned = [
            {
                p.output_name: r.get(rc)
                for rc, p in zip(sq_cols, sq_dec.projections, strict=True)
            }
            for r in sq_raw
        ]
        tg_aligned = [
            {
                p.output_name: r.get(rc)
                for rc, p in zip(tg_cols, tg_dec.projections, strict=True)
            }
            for r in tg_raw
        ]
        sq_masked, sq_mcols = apply_masking(
            sq_aligned, sq_dec.projections, role, test_salt
        )
        tg_masked, tg_mcols = apply_masking(
            tg_aligned, tg_dec.projections, role, test_salt
        )
        assert tg_mcols == sq_mcols
        assert tg_masked == sq_masked


# ===========================================================================
# R2: Signed HS256 JWT RBAC (core/auth.py, core/config.py, api/app.py)
# ===========================================================================


def test_r2_jwt_roundtrip_and_creation_validation() -> None:
    """Verify HS256 token creation and verification across all 4 roles."""
    now = 1_700_000_000
    secret = "unit-test-hs256-secret-value"
    for role in ALL_ROLES:
        tok = create_hs256_token(
            sub=f"user-{role}",
            role=role,
            secret=secret,
            ttl_seconds=900,
            now=now,
        )
        claims = verify_hs256_token(tok, secret, now=now + 10)
        assert isinstance(claims, JWTClaims)
        assert claims.sub == f"user-{role}"
        assert claims.role == role
        assert claims.iat == now
        assert claims.exp == now + 900

    with pytest.raises(ValueError, match="sub"):
        create_hs256_token(sub="   ", role="support", secret=secret)
    with pytest.raises(ValueError, match="role"):
        create_hs256_token(sub="u1", role=cast(Role, "admin"), secret=secret)
    with pytest.raises(ValueError, match="secret"):
        create_hs256_token(sub="u1", role="support", secret="")
    with pytest.raises(ValueError, match="ttl_seconds"):
        create_hs256_token(sub="u1", role="support", secret=secret, ttl_seconds=True)
    with pytest.raises(ValueError, match="ttl_seconds"):
        create_hs256_token(sub="u1", role="support", secret=secret, ttl_seconds=0)


def _forge_token(
    header: object,
    payload: object,
    secret: str = "unit-test-hs256-secret-value",
) -> str:
    h_bytes = json.dumps(header, separators=(",", ":")).encode("utf-8")
    p_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    h_b64 = base64.urlsafe_b64encode(h_bytes).rstrip(b"=").decode("ascii")
    p_b64 = base64.urlsafe_b64encode(p_bytes).rstrip(b"=").decode("ascii")
    sig = hmac.new(
        secret.encode("utf-8"), f"{h_b64}.{p_b64}".encode("ascii"), hashlib.sha256
    ).digest()
    s_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")
    return f"{h_b64}.{p_b64}.{s_b64}"


def test_r2_jwt_verify_rejects_malformed_and_attack_tokens() -> None:
    """Verify constant-time verification rejects every invalid/attack JWT vector with exact AuthError codes."""
    secret = "unit-test-hs256-secret-value"
    now = 1_700_000_000
    valid_tok = create_hs256_token("u1", "analyst", secret, ttl_seconds=600, now=now)
    h_b64, p_b64, s_b64 = valid_tok.split(".")

    # Non-canonical base64url trailing unused bits (flip lowest bit of last base64 char of header)
    non_canonical_h = h_b64[:-1] + ("B" if h_b64[-1] == "A" else "A")
    bad_canonical_sig = base64.urlsafe_b64encode(b"\x00" * 32).rstrip(b"=").decode("ascii")

    cases: list[tuple[str, str, int, str]] = [
        ("", secret, now, "MISSING_TOKEN"),
        ("   ", secret, now, "MISSING_TOKEN"),
        (valid_tok, "", now, "INVALID_SECRET"),
        ("two.parts", secret, now, "MALFORMED_TOKEN"),
        ("a.b.c.d", secret, now, "MALFORMED_TOKEN"),
        (f"{non_canonical_h}.{p_b64}.{s_b64}", secret, now, "MALFORMED_TOKEN"),
        (_forge_token({"alg": "HS256", "typ": "JOSE"}, {"sub": "u1", "role": "analyst", "iat": now, "exp": now + 60}, secret), secret, now, "MALFORMED_TOKEN"),
        (_forge_token(["not", "dict"], {"sub": "u1", "role": "analyst", "iat": now, "exp": now + 60}, secret), secret, now, "MALFORMED_TOKEN"),
        (_forge_token({"alg": "HS256", "typ": "JWT", "crit": ["exp"]}, {"sub": "u1", "role": "analyst", "iat": now, "exp": now + 60}, secret), secret, now, "UNSUPPORTED_HEADER"),
        (_forge_token({"alg": "none", "typ": "JWT"}, {"sub": "u1", "role": "dba", "iat": now, "exp": now + 60}, secret), secret, now, "UNSUPPORTED_ALGORITHM"),
        (_forge_token({"alg": "HS384", "typ": "JWT"}, {"sub": "u1", "role": "dba", "iat": now, "exp": now + 60}, secret), secret, now, "UNSUPPORTED_ALGORITHM"),
        (_forge_token({"alg": "RS256", "typ": "JWT"}, {"sub": "u1", "role": "dba", "iat": now, "exp": now + 60}, secret), secret, now, "UNSUPPORTED_ALGORITHM"),
        (f"{h_b64}.{p_b64}.{bad_canonical_sig}", secret, now, "INVALID_SIGNATURE"),
        (valid_tok, "different-secret-key-value", now, "INVALID_SIGNATURE"),
        (_forge_token({"alg": "HS256", "typ": "JWT"}, {"sub": "u1", "role": "dba", "iat": now, "exp": now + 60}, secret), secret, now + 60, "TOKEN_EXPIRED"),
        (_forge_token({"alg": "HS256", "typ": "JWT"}, {"sub": "u1", "role": "dba", "iat": now, "exp": now + 60}, secret), secret, now + 120, "TOKEN_EXPIRED"),
        (_forge_token({"alg": "HS256", "typ": "JWT"}, {"sub": "u1", "role": "dba", "iat": now, "exp": now - 1}, secret), secret, now, "INVALID_CLAIMS"),
        (_forge_token({"alg": "HS256", "typ": "JWT"}, {"sub": "u1", "role": "dba", "iat": now, "exp": now + 600, "nbf": now + 30}, secret), secret, now, "TOKEN_NOT_YET_VALID"),
        (_forge_token({"alg": "HS256", "typ": "JWT"}, {"sub": "u1", "role": "superadmin", "iat": now, "exp": now + 60}, secret), secret, now, "INVALID_ROLE"),
        (_forge_token({"alg": "HS256", "typ": "JWT"}, {"sub": "  ", "role": "analyst", "iat": now, "exp": now + 60}, secret), secret, now, "INVALID_CLAIMS"),
        (_forge_token({"alg": "HS256", "typ": "JWT"}, {"sub": "u1", "role": "analyst", "iat": True, "exp": now + 60}, secret), secret, now, "INVALID_CLAIMS"),
        (_forge_token({"alg": "HS256", "typ": "JWT"}, {"sub": "u1", "role": "analyst", "iat": now, "exp": True}, secret), secret, now, "INVALID_CLAIMS"),
    ]
    for token, sec, ts, expected_code in cases:
        with pytest.raises(AuthError) as exc_info:
            verify_hs256_token(token, sec, now=ts)
        assert exc_info.value.status_code == 401
        assert exc_info.value.code == expected_code


def test_r2_extract_bearer_token_variants() -> None:
    """Verify Bearer header parsing handles missing, malformed, and case-insensitive tokens."""
    with pytest.raises(AuthError) as missing_exc:
        extract_bearer_token(None)
    assert missing_exc.value.code == "MISSING_TOKEN"

    with pytest.raises(AuthError) as blank_exc:
        extract_bearer_token("   ")
    assert blank_exc.value.code == "MISSING_TOKEN"

    for bad_header in ("Basic abc", "Bearer", "Bearer ", "Bearer tok1 tok2", "Bearer   abc.def.ghi"):
        with pytest.raises(AuthError) as bad_exc:
            extract_bearer_token(bad_header)
        assert bad_exc.value.code == "MALFORMED_TOKEN"

    assert extract_bearer_token("bearer abc.def.ghi") == "abc.def.ghi"
    assert extract_bearer_token("  Bearer abc.def.ghi  ") == "abc.def.ghi"


def test_r2_prod_config_and_load_settings_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Ensure ProxySettings and load_settings fail closed in prod when jwt_secret is weak or default."""
    with pytest.raises(ValidationError, match="jwt_secret"):
        ProxySettings(
            env="prod",
            mask_salt=SecretStr(_STRONG_PROD_SALT),
            jwt_secret=SecretStr(_DEV_FALLBACK_JWT_SECRET),
        )
    with pytest.raises(ValidationError, match="jwt_secret"):
        ProxySettings(
            env="prod",
            mask_salt=SecretStr(_STRONG_PROD_SALT),
            jwt_secret=SecretStr("short-secret"),
        )
    with pytest.raises(ValidationError, match="mask_salt"):
        ProxySettings(
            env="prod",
            mask_salt=SecretStr(_DEV_FALLBACK_SALT),
            jwt_secret=SecretStr(_STRONG_PROD_JWT),
        )

    monkeypatch.setenv("ZENITH_ENV", "prod")
    monkeypatch.setenv("ZENITH_MASK_SALT", _STRONG_PROD_SALT)
    monkeypatch.delenv("ZENITH_JWT_SECRET", raising=False)
    with pytest.raises(ValueError, match="ZENITH_JWT_SECRET"):
        load_settings()

    monkeypatch.setenv("ZENITH_JWT_SECRET", _DEV_FALLBACK_JWT_SECRET)
    with pytest.raises(ValueError, match="ZENITH_JWT_SECRET"):
        load_settings()

    monkeypatch.setenv("ZENITH_JWT_SECRET", "too-short")
    with pytest.raises(ValueError, match="ZENITH_JWT_SECRET"):
        load_settings()

    monkeypatch.setenv("ZENITH_JWT_SECRET", _STRONG_PROD_JWT)
    loaded = load_settings()
    assert loaded.env == "prod"
    assert loaded.jwt_secret.get_secret_value() == _STRONG_PROD_JWT


def test_r2_api_401_across_all_protected_routes_and_open_health_metrics(
    api_client: TestClient,
    test_jwt_secret: str,
) -> None:
    """Verify all 7 protected routes return 401 + WWW-Authenticate: Bearer on bad/missing JWT."""
    assert api_client.get("/health").status_code == 200
    assert api_client.get("/metrics").status_code == 200

    expired_tok = create_hs256_token(
        sub="expired-user",
        role="dba",
        secret=test_jwt_secret,
        ttl_seconds=60,
        now=1_000_000,
    )
    alg_none_tok = _forge_token(
        {"alg": "none", "typ": "JWT"},
        {"sub": "attacker", "role": "dba", "iat": 1_700_000_000, "exp": 2_000_000_000},
        test_jwt_secret,
    )
    bad_sig_tok = create_hs256_token(
        sub="attacker", role="dba", secret="wrong-jwt-secret-key"
    )

    auth_variants: list[dict[str, str]] = [
        {},
        {"Authorization": "Basic dXNlcjpwYXNz"},
        {"Authorization": f"Bearer {alg_none_tok}"},
        {"Authorization": f"Bearer {expired_tok}"},
        {"Authorization": f"Bearer {bad_sig_tok}"},
    ]

    protected_calls: list[tuple[str, str, dict[str, object] | None]] = [
        ("POST", "/query", {"sql": "SELECT branch_id FROM branches", "dialect": "sqlite"}),
        ("GET", "/catalog?dialect=sqlite", None),
        ("GET", "/catalog/graph?dialect=sqlite", None),
        (
            "POST",
            "/catalog/override",
            {
                "dialect": "sqlite",
                "table_name": "branches",
                "column_name": "city",
                "tag": "PUBLIC",
                "reason": "test",
            },
        ),
        ("GET", "/audit", None),
        ("GET", "/audit/verify", None),
        ("GET", "/audit/evidence-pack", None),
    ]

    for headers in auth_variants:
        for method, path, body in protected_calls:
            resp = api_client.request(method, path, json=body, headers=headers)
            assert resp.status_code == 401, f"{method} {path} with {headers} returned {resp.status_code}"
            assert resp.headers.get("www-authenticate") == "Bearer"
            assert "code" in resp.json()


def test_r2_api_role_spoof_mismatch_audited_and_insufficient_role_rbac(
    tmp_path: Path,
    test_salt: str,
    test_jwt_secret: str,
) -> None:
    """Verify ROLE_SPOOF_MISMATCH is 403 + audited and /audit + /catalog/override reject non-auditor/dba."""
    settings = _build_isolated_settings(
        tmp_path, test_salt=test_salt, test_jwt_secret=test_jwt_secret
    )
    with TestClient(create_app(settings)) as client:
        sup_h = make_auth_headers("support", sub="sup-1", secret=test_jwt_secret)
        ana_h = make_auth_headers("analyst", sub="ana-1", secret=test_jwt_secret)
        aud_h = make_auth_headers("auditor", sub="aud-1", secret=test_jwt_secret)

        # Omitted QueryRequest.role derives role strictly from verified JWT.
        ok_omitted = client.post(
            "/query",
            json={"sql": "SELECT branch_id, city FROM branches LIMIT 2", "dialect": "sqlite"},
            headers=sup_h,
        )
        assert ok_omitted.status_code == 200
        parsed_ok = QueryResponse.model_validate(ok_omitted.json())
        assert parsed_ok.role == "support"

        # Mismatched QueryRequest.role returns 403 ROLE_SPOOF_MISMATCH and logs to audit chain.
        spoof_resp = client.post(
            "/query",
            json={
                "sql": "SELECT branch_id FROM branches",
                "role": "dba",
                "dialect": "sqlite",
            },
            headers=sup_h,
        )
        assert spoof_resp.status_code == 403
        spoof_body = QueryResponse.model_validate(spoof_resp.json())
        assert spoof_body.blocked is True
        assert spoof_body.allowed is False
        assert spoof_body.role == "support"
        assert spoof_body.block_reason is not None and "ROLE_SPOOF_MISMATCH" in spoof_body.block_reason
        assert spoof_body.state_trace == ["AUTHENTICATED", "AUDITED"]

        # support and analyst are forbidden from /audit*, /audit/evidence-pack, /catalog/override.
        for low_headers in (sup_h, ana_h):
            for path in ("/audit", "/audit/verify", "/audit/evidence-pack"):
                r = client.get(path, headers=low_headers)
                assert r.status_code == 403
                assert r.json()["code"] == "INSUFFICIENT_ROLE"
            r_ovr = client.post(
                "/catalog/override",
                json={
                    "dialect": "sqlite",
                    "table_name": "branches",
                    "column_name": "city",
                    "tag": "PII_HIGH",
                    "reason": "unauthorized",
                },
                headers=low_headers,
            )
            assert r_ovr.status_code == 403
            assert r_ovr.json()["code"] == "INSUFFICIENT_ROLE"

        # auditor can inspect audit chain and confirm spoof entry is recorded & verified.
        entries = [AuditEntry.model_validate(x) for x in client.get("/audit", headers=aud_h).json()]
        assert any(
            e.entry_hash == spoof_body.entry_hash
            and e.blocked is True
            and e.block_reason is not None
            and "ROLE_SPOOF_MISMATCH" in e.block_reason
            for e in entries
        )
        verify = AuditVerifyResult.model_validate(client.get("/audit/verify", headers=aud_h).json())
        assert verify.valid is True


def test_r2_auth_token_endpoint_disabled_in_prod(
    api_client: TestClient,
    test_jwt_secret: str,
    tmp_path: Path,
    sqlite_db_path: Path,
) -> None:
    """POST /auth/token issues JWTs in test/dev and returns 403 TOKEN_ENDPOINT_DISABLED in prod."""
    dev_resp = api_client.post(
        "/auth/token",
        json={"role": "analyst", "sub": "dev-analyst", "ttl_seconds": 600},
    )
    assert dev_resp.status_code == 200
    tok = TokenResponse.model_validate(dev_resp.json())
    assert tok.token_type == "bearer"
    assert tok.expires_in == 600
    claims = verify_hs256_token(tok.access_token, test_jwt_secret)
    assert claims.sub == "dev-analyst" and claims.role == "analyst"

    prod_settings = _build_isolated_settings(
        tmp_path,
        test_salt=_STRONG_PROD_SALT,
        test_jwt_secret=_STRONG_PROD_JWT,
        sqlite_db_path=sqlite_db_path,
        env="prod",
    )
    with TestClient(create_app(prod_settings)) as prod_client:
        resp = prod_client.post("/auth/token", json={"role": "dba", "sub": "prod-user"})
        assert resp.status_code == 403
        assert resp.json()["code"] == "TOKEN_ENDPOINT_DISABLED"


# ===========================================================================
# R3: Deterministic k-Anonymity AST Guard (core/ast_guard.py)
# ===========================================================================


def test_r3_k_anonymity_suppresses_small_buckets_and_preserves_broad_buckets(
    seeded_sqlite_engine: Engine,
    sqlite_catalog: SensitivityCatalog,
    test_salt: str,
) -> None:
    """Prove < k buckets return 0 rows (or suppressed rows) for non-DBA while dba bypasses."""
    loans_sql = "SELECT branch_id, COUNT(*) AS loan_cnt FROM loans GROUP BY branch_id ORDER BY branch_id"
    dba_dec = validate_and_resolve(loans_sql, "sqlite", "dba", sqlite_catalog)
    assert dba_dec.allowed and dba_dec.rewritten_sql is not None
    assert "HAVING" not in dba_dec.rewritten_sql.upper()
    _, dba_rows = execute_readonly_query(seeded_sqlite_engine, dba_dec.rewritten_sql)
    assert len(dba_rows) == 20

    for role in NON_DBA_ROLES:
        dec = validate_and_resolve(loans_sql, "sqlite", role, sqlite_catalog, min_k_anonymity=5)
        assert dec.allowed and dec.rewritten_sql is not None
        assert "HAVING" in dec.rewritten_sql.upper()
        _, rows = execute_readonly_query(seeded_sqlite_engine, dec.rewritten_sql)
        assert len(rows) == 14
        assert all(int(cast(int, r["loan_cnt"])) >= 5 for r in rows)

    # accounts JOIN transactions GROUP BY a.account_id has 3-4 rows per account -> 0 rows non-DBA vs 300 DBA.
    acct_sql = (
        "SELECT a.account_id, COUNT(*) AS txn_cnt "
        "FROM accounts a JOIN transactions t ON a.account_id = t.account_id "
        "GROUP BY a.account_id"
    )
    dba_acct = validate_and_resolve(acct_sql, "sqlite", "dba", sqlite_catalog)
    assert dba_acct.rewritten_sql is not None
    _, dba_acct_rows = execute_readonly_query(seeded_sqlite_engine, dba_acct.rewritten_sql)
    assert len(dba_acct_rows) == 300

    for role in NON_DBA_ROLES:
        non_dba_acct = validate_and_resolve(acct_sql, "sqlite", role, sqlite_catalog)
        assert non_dba_acct.rewritten_sql is not None
        _, sup_rows = execute_readonly_query(seeded_sqlite_engine, non_dba_acct.rewritten_sql)
        assert sup_rows == []

    # Broad >= k buckets return exact masked/pseudonymized aggregates.
    broad_sql = (
        "SELECT a.branch_id, COUNT(t.txn_id) AS txn_cnt, SUM(t.amount) AS total_amt "
        "FROM accounts a JOIN transactions t ON a.account_id = t.account_id "
        "GROUP BY a.branch_id ORDER BY a.branch_id"
    )
    ana_dec = validate_and_resolve(broad_sql, "sqlite", "analyst", sqlite_catalog)
    assert ana_dec.rewritten_sql is not None
    raw_cols, raw_rows = execute_readonly_query(seeded_sqlite_engine, ana_dec.rewritten_sql)
    aligned = [
        {
            p.output_name: r.get(rc)
            for rc, p in zip(raw_cols, ana_dec.projections, strict=True)
        }
        for r in raw_rows
    ]
    masked_rows, masked_cols = apply_masking(aligned, ana_dec.projections, "analyst", test_salt)
    assert len(masked_rows) == 20
    assert masked_cols == ["branch_id"]
    assert masked_rows[0]["branch_id"] == salted_sha256("1", test_salt)
    assert isinstance(masked_rows[0]["total_amt"], str) and "." in str(masked_rows[0]["total_amt"])


def test_r3_k_anonymity_scalar_cte_union_derived_and_parenthesized_having(
    seeded_sqlite_engine: Engine,
    sqlite_catalog: SensitivityCatalog,
) -> None:
    """Verify k-anonymity enforcement on scalar aggregates, CTEs, UNION, derived tables, and HAVING precedence."""
    # Scalar aggregate suppressed when total rows < min_k_anonymity (20 branches < 25).
    scalar_sql = "SELECT COUNT(*) AS cnt FROM branches"
    dba_scalar = validate_and_resolve(scalar_sql, "sqlite", "dba", sqlite_catalog, min_k_anonymity=25)
    assert dba_scalar.rewritten_sql is not None
    assert len(execute_readonly_query(seeded_sqlite_engine, dba_scalar.rewritten_sql)[1]) == 1

    sup_scalar = validate_and_resolve(scalar_sql, "sqlite", "support", sqlite_catalog, min_k_anonymity=25)
    assert sup_scalar.rewritten_sql is not None
    assert execute_readonly_query(seeded_sqlite_engine, sup_scalar.rewritten_sql)[1] == []

    # CTE with grouped query inside CTE definition.
    cte_sql = (
        "WITH agg AS (SELECT branch_id, COUNT(*) AS cnt FROM loans GROUP BY branch_id) "
        "SELECT branch_id, cnt FROM agg ORDER BY branch_id"
    )
    cte_dec = validate_and_resolve(cte_sql, "sqlite", "analyst", sqlite_catalog)
    assert cte_dec.allowed and cte_dec.rewritten_sql is not None
    _, cte_rows = execute_readonly_query(seeded_sqlite_engine, cte_dec.rewritten_sql)
    assert len(cte_rows) == 14

    # UNION ALL injects HAVING COUNT(*) >= 5 into both branches.
    union_sql = (
        "SELECT branch_id, COUNT(*) AS cnt FROM loans GROUP BY branch_id "
        "UNION ALL "
        "SELECT branch_id, COUNT(*) AS cnt FROM customers GROUP BY branch_id"
    )
    union_dec = validate_and_resolve(union_sql, "sqlite", "auditor", sqlite_catalog)
    assert union_dec.allowed and union_dec.rewritten_sql is not None
    assert union_dec.rewritten_sql.upper().count("HAVING") == 2
    _, union_rows = execute_readonly_query(seeded_sqlite_engine, union_dec.rewritten_sql)
    # 14 loan branches (>=5) + 20 customer branches (10 each >=5) = 34 rows
    assert len(union_rows) == 34

    # Derived table with inner GROUP BY.
    derived_sql = (
        "SELECT sub.branch_id, sub.cnt "
        "FROM (SELECT branch_id, COUNT(*) AS cnt FROM loans GROUP BY branch_id) sub "
        "ORDER BY sub.branch_id"
    )
    der_dec = validate_and_resolve(derived_sql, "sqlite", "support", sqlite_catalog)
    assert der_dec.allowed and der_dec.rewritten_sql is not None
    assert len(execute_readonly_query(seeded_sqlite_engine, der_dec.rewritten_sql)[1]) == 14

    # Parenthesized HAVING (a OR b) AND COUNT(*) >= 5 preserves precedence (must NOT drop branches or leak count=2!).
    having_or_sql = (
        "SELECT branch_id, COUNT(*) AS cnt FROM loans GROUP BY branch_id "
        "HAVING COUNT(*) = 2 OR COUNT(*) = 9 ORDER BY branch_id"
    )
    dba_or = validate_and_resolve(having_or_sql, "sqlite", "dba", sqlite_catalog)
    assert dba_or.rewritten_sql is not None
    _, dba_or_rows = execute_readonly_query(seeded_sqlite_engine, dba_or.rewritten_sql)
    assert len(dba_or_rows) == 4  # 2 branches with cnt=2 and 2 branches with cnt=9

    ana_or = validate_and_resolve(having_or_sql, "sqlite", "analyst", sqlite_catalog)
    assert ana_or.rewritten_sql is not None
    _, ana_or_rows = execute_readonly_query(seeded_sqlite_engine, ana_or.rewritten_sql)
    assert len(ana_or_rows) == 2
    assert all(int(cast(int, r["cnt"])) == 9 for r in ana_or_rows)


def test_r3_k_anonymity_validation_window_exemptions_and_cross_dialect_ast(
    seeded_sqlite_engine: Engine,
    catalogs_by_dialect: dict[Dialect, SensitivityCatalog],
) -> None:
    """Validate min_k_anonymity bounds, non-grouped/window exemptions, and cross-dialect AST rewrites."""
    sq_cat = catalogs_by_dialect["sqlite"]
    for invalid_k in (0, -1, True):
        with pytest.raises(ValueError, match="min_k_anonymity"):
            validate_and_resolve(
                "SELECT branch_id FROM branches",
                "sqlite",
                "analyst",
                sq_cat,
                min_k_anonymity=invalid_k,
            )

    exempt_queries = (
        "SELECT branch_id, city FROM branches ORDER BY branch_id LIMIT 5",
        "SELECT branch_id, ROW_NUMBER() OVER (ORDER BY branch_id) AS rn FROM branches LIMIT 5",
        "SELECT account_id, SUM(balance) OVER (PARTITION BY branch_id) AS br_bal FROM accounts LIMIT 5",
    )
    for sql in exempt_queries:
        dec = validate_and_resolve(sql, "sqlite", "analyst", sq_cat)
        assert dec.allowed and dec.rewritten_sql is not None
        assert "HAVING" not in dec.rewritten_sql.upper()
        _, rows = execute_readonly_query(seeded_sqlite_engine, dec.rewritten_sql)
        assert len(rows) == 5

    grouped_sql = "SELECT branch_id, COUNT(*) AS cnt FROM loans GROUP BY branch_id"
    for dialect in ALL_DIALECTS:
        non_dba_dec = validate_and_resolve(grouped_sql, dialect, "analyst", catalogs_by_dialect[dialect])
        dba_dec = validate_and_resolve(grouped_sql, dialect, "dba", catalogs_by_dialect[dialect])
        assert non_dba_dec.rewritten_sql is not None and "HAVING COUNT(*) >= 5" in non_dba_dec.rewritten_sql.upper()
        assert dba_dec.rewritten_sql is not None and "HAVING" not in dba_dec.rewritten_sql.upper()


# ===========================================================================
# R4: Multi-Node WORM Audit Store & X-Request-Id Idempotency
# ===========================================================================


def test_r4_sqlite_wal_busy_timeout_worm_and_factory_fail_closed(
    tmp_path: Path,
    test_salt: str,
) -> None:
    """Verify SQLite WAL, busy_timeout=5000, WORM triggers, and create_audit_backend fail-closed rules."""
    audit_db = tmp_path / "wal_audit.db"
    backend = SQLiteAuditBackend(audit_db)
    backend.log_event(
        role="support",
        dialect="sqlite",
        query_sha256=hash_query("SELECT 1"),
        masked_columns=[],
        blocked=False,
        row_count=1,
        latency_ms=1.0,
    )

    with sqlite3.connect(str(audit_db)) as conn:
        journal = conn.execute("PRAGMA journal_mode;").fetchone()
        assert journal is not None and str(journal[0]).lower() == "wal"

    # Verify backend opens connections with busy_timeout = 5000
    conn, should_close = backend._open_connection()
    try:
        bt = conn.execute("PRAGMA busy_timeout;").fetchone()
        assert bt is not None and int(bt[0]) == 5000
    finally:
        if should_close:
            conn.close()

    with sqlite3.connect(str(audit_db)) as conn:
        with pytest.raises(sqlite3.DatabaseError, match="immutable audit log"):
            conn.execute("UPDATE audit_entries SET row_count = 0 WHERE seq = 1")
        with pytest.raises(sqlite3.DatabaseError, match="immutable audit log"):
            conn.execute("DELETE FROM audit_entries WHERE seq = 1")

    with pytest.raises(ValueError, match="audit_postgres_url"):
        ProxySettings(
            env="test",
            mask_salt=SecretStr(test_salt),
            audit_backend="postgres",
            audit_postgres_url=None,
        )

    # Direct create_audit_backend fail-closed checks
    constructed_bad = ProxySettings.model_construct(
        env="test",
        mask_salt=SecretStr(test_salt),
        audit_backend="postgres",
        audit_postgres_url=None,
        postgres_url="postgresql+psycopg://bank:bankpass@localhost:5432/bankdb",
        audit_db_path=audit_db,
    )
    with pytest.raises(ValueError, match="audit_postgres_url"):
        create_audit_backend(constructed_bad)

    with pytest.raises(ValueError, match="separate database"):
        ProxySettings(
            env="test",
            mask_salt=SecretStr(test_salt),
            postgres_url="postgresql+psycopg://bank:bankpass@localhost:5432/bankdb",
            audit_postgres_url="postgresql+psycopg://bank:bankpass@127.0.0.1:5432/bankdb",
        )


def test_r4_sqlite_audit_20_thread_concurrent_write_stress(tmp_path: Path) -> None:
    """Stress SQLiteAuditBackend with 20 concurrent threads writing 200 entries with 0 prev_hash forks."""
    logger = AuditLogger(tmp_path / "stress_audit.db")
    thread_count = 20
    writes_per_thread = 10
    barrier = threading.Barrier(thread_count)

    def _worker(tid: int) -> list[AuditEntry]:
        barrier.wait()
        created: list[AuditEntry] = []
        for idx in range(writes_per_thread):
            created.append(
                logger.log_event(
                    role="analyst",
                    dialect="sqlite",
                    query_sha256=hash_query(f"SELECT {tid}, {idx}"),
                    masked_columns=["full_name"],
                    blocked=False,
                    row_count=idx,
                    latency_ms=0.5,
                )
            )
        return created

    with ThreadPoolExecutor(max_workers=thread_count) as pool:
        results = list(pool.map(_worker, range(thread_count)))

    flat = [entry for batch in results for entry in batch]
    assert len(flat) == thread_count * writes_per_thread
    entries = logger.list_entries(limit=500, offset=0)
    assert len(entries) == thread_count * writes_per_thread
    assert [e.seq for e in entries] == list(range(1, thread_count * writes_per_thread + 1))
    assert entries[0].prev_hash == GENESIS_HASH
    for prev, curr in zip(entries, entries[1:], strict=False):
        assert curr.prev_hash == prev.entry_hash
    verify = logger.verify_audit_chain()
    assert verify.valid is True
    assert verify.total_entries == thread_count * writes_per_thread


def test_r4_postgres_audit_mocked_isolation_and_advisory_lock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unit-test PostgresAuditBackend bankdb isolation and pg_advisory_xact_lock(73019283) usage."""
    with pytest.raises(ValueError, match="separate database"):
        PostgresAuditBackend(
            "postgresql+psycopg://bank:bankpass@127.0.0.1:5432/bankdb",
            bank_postgres_url="postgresql+psycopg://bank:bankpass@localhost:5432/bankdb",
        )

    executed_sql: list[str] = []

    class _FakeCursor:
        def __init__(self) -> None:
            self._last_sql: str = ""

        def execute(self, sql: str, params: tuple[object, ...] | None = None) -> None:
            _ = params
            self._last_sql = sql
            executed_sql.append(sql)

        def fetchone(self) -> tuple[object, ...] | None:
            if "ORDER BY seq DESC LIMIT 1" in self._last_sql:
                return None
            return None

        def fetchall(self) -> list[tuple[object, ...]]:
            return []

        def __enter__(self) -> _FakeCursor:
            return self

        def __exit__(self, *args: object) -> None:
            return None

    class _FakeInfo:
        transaction_status = psycopg.pq.TransactionStatus.IDLE

    class _FakeConn:
        closed = False
        broken = False
        info = _FakeInfo()

        def cursor(self) -> _FakeCursor:
            return _FakeCursor()

        def commit(self) -> None:
            return None

        def rollback(self) -> None:
            return None

        def close(self) -> None:
            self.closed = True

    def _fake_connect(*args: object, **kwargs: object) -> _FakeConn:
        _ = args, kwargs
        return _FakeConn()

    monkeypatch.setattr(psycopg, "connect", _fake_connect)
    backend = PostgresAuditBackend(
        "postgresql+psycopg://bank:bankpass@localhost:5432/auditdb",
        bank_postgres_url="postgresql+psycopg://bank:bankpass@localhost:5432/bankdb",
    )
    try:
        entry = backend.log_event(
            role="auditor",
            dialect="postgres",
            query_sha256=hash_query("SELECT 1"),
            masked_columns=[],
            blocked=False,
            row_count=1,
            latency_ms=1.0,
        )
        assert entry.seq == 1
        assert entry.prev_hash == GENESIS_HASH
        assert any(f"pg_advisory_xact_lock({PG_AUDIT_LOCK_KEY})" in s for s in executed_sql)
        backend.list_entries()
        assert any("SET TRANSACTION READ ONLY" in s for s in executed_sql)
        verify = backend.verify_audit_chain()
        assert verify.valid is True
        assert any("REPEATABLE READ READ ONLY" in s for s in executed_sql)
    finally:
        backend.close()


def test_r4_live_postgres_audit_20_thread_concurrency(
    pg_audit_backend: PostgresAuditBackend,
) -> None:
    """Run 20-thread concurrent write stress test on live PostgresAuditBackend (auditdb)."""
    logger = AuditLogger(backend=pg_audit_backend)
    thread_count = 20
    writes_per_thread = 5
    barrier = threading.Barrier(thread_count)

    def _worker(tid: int) -> list[AuditEntry]:
        barrier.wait()
        out: list[AuditEntry] = []
        for idx in range(writes_per_thread):
            out.append(
                logger.log_event(
                    role="auditor",
                    dialect="postgres",
                    query_sha256=hash_query(f"SELECT {tid}, {idx}"),
                    masked_columns=["email"],
                    blocked=False,
                    row_count=idx + 1,
                    latency_ms=1.2,
                )
            )
        return out

    with ThreadPoolExecutor(max_workers=thread_count) as pool:
        results = list(pool.map(_worker, range(thread_count)))

    total = thread_count * writes_per_thread
    assert sum(len(b) for b in results) == total
    entries = logger.list_entries(limit=500, offset=0)
    assert len(entries) == total
    assert [e.seq for e in entries] == list(range(1, total + 1))
    assert entries[0].prev_hash == GENESIS_HASH
    for prev, curr in zip(entries, entries[1:], strict=False):
        assert curr.prev_hash == prev.entry_hash
    verify = logger.verify_audit_chain()
    assert verify.valid is True
    assert verify.total_entries == total


def test_r4_live_postgres_audit_worm_triggers_and_persistence(
    pg_audit_backend: PostgresAuditBackend,
    live_audit_postgres_url: str | None,
) -> None:
    """Verify Postgres WORM triggers block UPDATE/DELETE/TRUNCATE plus idempotency & override persistence."""
    assert live_audit_postgres_url is not None
    entry = pg_audit_backend.log_event(
        role="dba",
        dialect="postgres",
        query_sha256=hash_query("SELECT branch_id FROM branches"),
        masked_columns=[],
        blocked=False,
        row_count=20,
        latency_ms=2.0,
    )

    from sqlalchemy.engine import make_url

    conninfo = (
        make_url(live_audit_postgres_url)
        .set(drivername="postgresql")
        .render_as_string(hide_password=False)
    )
    with psycopg.connect(conninfo, autocommit=True) as conn:
        for stmt in (
            "UPDATE audit_entries SET row_count = 999 WHERE seq = 1",
            "DELETE FROM audit_entries WHERE seq = 1",
            "TRUNCATE TABLE audit_entries",
        ):
            with pytest.raises(psycopg.Error, match="immutable audit log"):
                conn.execute(stmt)

    assert pg_audit_backend.verify_audit_chain().valid is True

    # Idempotency persistence + conflict detection in auditdb
    q_resp = QueryResponse(
        allowed=True,
        blocked=False,
        role="support",
        dialect="postgres",
        query_sha256=entry.query_sha256,
        columns=["branch_id"],
        masked_columns=[],
        lineage=[],
        rows=[{"branch_id": 1}],
        row_count=1,
        latency_ms=2.0,
        entry_hash=entry.entry_hash,
        state_trace=["AUTHENTICATED", "AUDITED"],
    )
    rec = IdempotencyRecord(
        request_id="pg-req-1",
        role="support",
        dialect="postgres",
        query_sha256=entry.query_sha256,
        status_code=200,
        response=q_resp,
        created_at=entry.timestamp,
    )
    pg_audit_backend.save_idempotency_record(rec)
    loaded = pg_audit_backend.get_idempotency_record("pg-req-1")
    assert loaded is not None and loaded.response.entry_hash == entry.entry_hash

    from core.audit import IdempotencyConflictError

    pg_audit_backend.save_idempotency_record(rec)
    with pytest.raises(IdempotencyConflictError):
        pg_audit_backend.save_idempotency_record(
            rec.model_copy(update={"role": "analyst"})
        )

    # Override persistence in auditdb
    ov = ColumnOverrideRecord(
        dialect="postgres",
        table_name="Branches",
        column_name="Branch_Name",
        tag="PII_HIGH",
        reason="AuditDB persistence test",
        overridden_by="auditor-1",
        overridden_role="auditor",
        updated_at=entry.timestamp,
        audit_entry_hash=entry.entry_hash,
    )
    saved_ov = pg_audit_backend.upsert_override(ov)
    assert saved_ov.override_id is not None and saved_ov.override_id >= 1
    assert saved_ov.table_name == "branches" and saved_ov.column_name == "branch_name"
    listed = pg_audit_backend.list_overrides(dialect="postgres")
    assert len(listed) == 1 and listed[0].tag == "PII_HIGH"


def test_r4_api_x_request_id_replay_and_409_conflict(
    tmp_path: Path,
    test_salt: str,
    test_jwt_secret: str,
) -> None:
    """Verify X-Request-Id replays 200/403 without duplicate audit rows, ignores whitespace, and 409s on mismatch."""
    settings = _build_isolated_settings(
        tmp_path, test_salt=test_salt, test_jwt_secret=test_jwt_secret
    )
    with TestClient(create_app(settings)) as client:
        sup_h = make_auth_headers("support", sub="idem-sup", secret=test_jwt_secret)
        ana_h = make_auth_headers("analyst", sub="idem-ana", secret=test_jwt_secret)
        aud_h = make_auth_headers("auditor", sub="idem-aud", secret=test_jwt_secret)

        # 200 replay
        ok_req = {"sql": "SELECT branch_id, city FROM branches ORDER BY branch_id LIMIT 2", "dialect": "sqlite"}
        r1 = client.post("/query", json=ok_req, headers={**sup_h, "X-Request-Id": "req-ok-1"})
        assert r1.status_code == 200
        count_after_1 = len(client.get("/audit", headers=aud_h).json())

        r2 = client.post("/query", json=ok_req, headers={**sup_h, "X-Request-Id": "  req-ok-1  "})
        assert r2.status_code == 200
        assert r2.json()["entry_hash"] == r1.json()["entry_hash"]
        assert len(client.get("/audit", headers=aud_h).json()) == count_after_1

        # 409 conflict on SQL mismatch, dialect mismatch, and JWT role mismatch
        c_sql = client.post(
            "/query",
            json={"sql": "SELECT branch_id FROM branches LIMIT 1", "dialect": "sqlite"},
            headers={**sup_h, "X-Request-Id": "req-ok-1"},
        )
        assert c_sql.status_code == 409
        assert c_sql.json()["code"] == "IDEMPOTENCY_CONFLICT"

        c_dialect = client.post(
            "/query",
            json={**ok_req, "dialect": "postgres"},
            headers={**sup_h, "X-Request-Id": "req-ok-1"},
        )
        assert c_dialect.status_code == 409
        assert c_dialect.json()["code"] == "IDEMPOTENCY_CONFLICT"

        c_role = client.post(
            "/query",
            json=ok_req,
            headers={**ana_h, "X-Request-Id": "req-ok-1"},
        )
        assert c_role.status_code == 409
        assert c_role.json()["code"] == "IDEMPOTENCY_CONFLICT"

        # 403 AST-blocked replay does not duplicate audit rows
        blk_req = {"sql": "SELECT SUBSTR(email, 1, 2) FROM customers", "dialect": "sqlite"}
        b1 = client.post("/query", json=blk_req, headers={**ana_h, "X-Request-Id": "req-blk-1"})
        assert b1.status_code == 403
        count_after_blk = len(client.get("/audit", headers=aud_h).json())

        b2 = client.post("/query", json=blk_req, headers={**ana_h, "X-Request-Id": "req-blk-1"})
        assert b2.status_code == 403
        assert b2.json()["entry_hash"] == b1.json()["entry_hash"]
        assert len(client.get("/audit", headers=aud_h).json()) == count_after_blk

        # Whitespace-only X-Request-Id is ignored and creates fresh audit entries
        client.post("/query", json=ok_req, headers={**sup_h, "X-Request-Id": "   "})
        after_ws_1 = len(client.get("/audit", headers=aud_h).json())
        client.post("/query", json=ok_req, headers={**sup_h, "X-Request-Id": "\t"})
        after_ws_2 = len(client.get("/audit", headers=aud_h).json())
        assert after_ws_2 == after_ws_1 + 1


# ===========================================================================
# R5: Production Resilience & Observability (core/resilience.py + /metrics)
# ===========================================================================


def test_r5_unit_token_bucket_rate_limiter() -> None:
    """Verify TokenBucketRateLimiter fake-clock refill, (sub, role) isolation, and snapshot."""
    now_box = [100.0]
    limiter = TokenBucketRateLimiter(rps=2.0, burst=2, clock=lambda: now_box[0])

    assert limiter.allow("alice", "support") == (True, 0.0)
    assert limiter.allow("alice", "support") == (True, 0.0)
    allowed, retry_after = limiter.allow("alice", "support")
    assert allowed is False
    assert retry_after == pytest.approx(0.5)

    # Different sub or different role has isolated bucket
    assert limiter.allow("bob", "support")[0] is True
    assert limiter.allow("alice", "analyst")[0] is True

    # Advance 0.5s at 2.0 rps -> +1 token
    now_box[0] += 0.5
    assert limiter.allow("alice", "support") == (True, 0.0)
    assert limiter.snapshot()["active_buckets"] == 3


def test_r5_unit_dialect_circuit_breaker() -> None:
    """Verify CLOSED -> OPEN -> HALF_OPEN -> CLOSED and HALF_OPEN -> OPEN with single-probe guard."""
    now_box = [10.0]
    cb = DialectCircuitBreaker(
        failure_threshold=2,
        cooldown_seconds=5.0,
        clock=lambda: now_box[0],
    )
    assert cb.get_state("postgres") == "CLOSED"
    assert cb.get_state_code("postgres") == 0
    assert cb.before_call("postgres") is True

    cb.record_failure("postgres")
    assert cb.get_state("postgres") == "CLOSED"
    cb.record_failure("postgres")
    assert cb.get_state("postgres") == "OPEN"
    assert cb.get_state_code("postgres") == 2
    assert cb.before_call("postgres") is False
    assert cb.get_state("sqlite") == "CLOSED"

    now_box[0] += 5.0
    assert cb.get_state("postgres") == "HALF_OPEN"
    assert cb.get_state_code("postgres") == 1
    assert cb.before_call("postgres") is True
    assert cb.before_call("postgres") is False  # single probe in flight

    cb.record_failure("postgres")
    assert cb.get_state("postgres") == "OPEN"

    now_box[0] += 5.0
    assert cb.before_call("postgres") is True
    cb.record_success("postgres")
    assert cb.get_state("postgres") == "CLOSED"
    assert cb.get_state_code("postgres") == 0


def test_r5_unit_bulkhead_and_metrics_registry() -> None:
    """Verify BulkheadManager non-blocking caps and MetricsRegistry Prometheus 0.0.4 rendering."""
    bh = BulkheadManager(max_concurrency=2)
    assert bh.acquire("sqlite", "analyst") is True
    assert bh.acquire("sqlite", "analyst") is True
    assert bh.acquire("sqlite", "analyst") is False
    assert bh.acquire("sqlite", "support") is True
    bh.release("sqlite", "analyst")
    assert bh.acquire("sqlite", "analyst") is True
    snap = bh.snapshot()
    assert snap["sqlite:analyst"]["rejected"] == 1
    assert snap["sqlite:analyst"]["active"] == 2

    reg = MetricsRegistry()
    reg.record_query("support", "sqlite", "allowed", 10.0)
    reg.record_query("analyst", "sqlite", "blocked", 20.0)
    reg.record_query("dba", "postgres", "allowed", 100.0)
    reg.record_blocked("analyst", "sqlite", "AST_POLICY_BLOCK")
    reg.record_rate_limited("support")
    reg.set_circuit_breaker_state("postgres", "OPEN")
    prom = reg.render_prometheus()

    for metric_name in (
        "zenith_queries_total",
        "zenith_blocked_total",
        "zenith_rate_limited_total",
        "zenith_circuit_breaker_state",
        "zenith_query_latency_ms_avg",
        "zenith_query_latency_ms_p95",
    ):
        assert metric_name in prom
    assert 'zenith_circuit_breaker_state{dialect="postgres"} 2' in prom
    assert 'zenith_rate_limited_total{role="support"} 1' in prom
    assert "zenith_query_latency_ms_p95 100.000000" in prom


def test_r5_api_rate_limit_429_and_metrics(
    tmp_path: Path,
    test_salt: str,
    test_jwt_secret: str,
) -> None:
    """Verify API returns 429 + Retry-After when TokenBucketRateLimiter is exhausted."""
    settings = _build_isolated_settings(
        tmp_path,
        test_salt=test_salt,
        test_jwt_secret=test_jwt_secret,
        rate_limit_rps=1.0,
        rate_limit_burst=2,
    )
    with TestClient(create_app(settings)) as client:
        headers = make_auth_headers("support", sub="rl-user", secret=test_jwt_secret)
        payload = {"sql": "SELECT branch_id FROM branches LIMIT 1", "dialect": "sqlite"}
        assert client.post("/query", json=payload, headers=headers).status_code == 200
        assert client.post("/query", json=payload, headers=headers).status_code == 200

        limited = client.post("/query", json=payload, headers=headers)
        assert limited.status_code == 429
        assert limited.json()["code"] == "RATE_LIMITED"
        retry_after = int(limited.headers["Retry-After"])
        assert retry_after >= 1

        metrics_resp = client.get("/metrics")
        assert metrics_resp.status_code == 200
        assert 'zenith_rate_limited_total{role="support"} 1' in metrics_resp.text


def test_r5_api_circuit_breaker_503_and_recovery(
    tmp_path: Path,
    test_salt: str,
    test_jwt_secret: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify API circuit breaker opens after threshold failures, fails fast 503, and recovers after cooldown."""
    import time

    settings = _build_isolated_settings(
        tmp_path,
        test_salt=test_salt,
        test_jwt_secret=test_jwt_secret,
        cb_failure_threshold=2,
        cb_cooldown_seconds=0.15,
    )
    orig_exec = app_module.execute_readonly_query
    call_count = [0]

    def _failing_exec(engine: Engine, sql: str) -> tuple[list[str], list[dict[str, CellValue]]]:
        _ = engine, sql
        call_count[0] += 1
        raise OperationalError("SELECT 1", {}, RuntimeError("simulated db failure"))

    with TestClient(create_app(settings)) as client:
        headers = make_auth_headers("support", sub="cb-user", secret=test_jwt_secret)
        payload = {"sql": "SELECT branch_id FROM branches LIMIT 1", "dialect": "sqlite"}

        monkeypatch.setattr(app_module, "execute_readonly_query", _failing_exec)
        r1 = client.post("/query", json=payload, headers=headers)
        r2 = client.post("/query", json=payload, headers=headers)
        assert r1.status_code == 503
        assert r2.status_code == 503
        assert QueryResponse.model_validate(r1.json()).state_trace[-2:] == [
            "EXECUTION_FAILED",
            "AUDITED",
        ]
        assert call_count[0] == 2

        # 3rd call must fail fast with 503 CIRCUIT_BREAKER_OPEN without calling DB
        r3 = client.post("/query", json=payload, headers=headers)
        assert r3.status_code == 503
        assert r3.json()["code"] == "CIRCUIT_BREAKER_OPEN"
        assert call_count[0] == 2
        assert 'zenith_circuit_breaker_state{dialect="sqlite"} 2' in client.get("/metrics").text

        # Restore execution and wait past cooldown for HALF_OPEN -> CLOSED recovery
        monkeypatch.setattr(app_module, "execute_readonly_query", orig_exec)
        time.sleep(0.2)
        r4 = client.post("/query", json=payload, headers=headers)
        assert r4.status_code == 200
        assert 'zenith_circuit_breaker_state{dialect="sqlite"} 0' in client.get("/metrics").text


def test_r5_api_bulkhead_503_saturated_and_metrics_format(
    tmp_path: Path,
    test_salt: str,
    test_jwt_secret: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify concurrent saturation returns 503 BULKHEAD_SATURATED and GET /metrics renders all 6 metrics."""
    settings = _build_isolated_settings(
        tmp_path,
        test_salt=test_salt,
        test_jwt_secret=test_jwt_secret,
        bulkhead_max_concurrency=1,
        rate_limit_burst=100,
    )
    orig_exec = app_module.execute_readonly_query
    entered = threading.Event()
    release = threading.Event()

    def _blocking_exec(engine: Engine, sql: str) -> tuple[list[str], list[dict[str, CellValue]]]:
        entered.set()
        assert release.wait(timeout=5.0)
        return orig_exec(engine, sql)

    with TestClient(create_app(settings)) as client:
        headers = make_auth_headers("analyst", sub="bh-user", secret=test_jwt_secret)
        payload = {"sql": "SELECT branch_id FROM branches LIMIT 1", "dialect": "sqlite"}

        monkeypatch.setattr(app_module, "execute_readonly_query", _blocking_exec)
        first_status: list[int] = []

        def _run_first() -> None:
            resp = client.post("/query", json=payload, headers=headers)
            first_status.append(resp.status_code)

        t = threading.Thread(target=_run_first)
        t.start()
        assert entered.wait(timeout=5.0)

        # Second concurrent request on same (sqlite, analyst) hits bulkhead cap
        sat_resp = client.post("/query", json=payload, headers=headers)
        assert sat_resp.status_code == 503
        assert sat_resp.json()["code"] == "BULKHEAD_SATURATED"

        release.set()
        t.join(timeout=5.0)
        assert first_status == [200]

        metrics_resp = client.get("/metrics")
        assert metrics_resp.status_code == 200
        assert metrics_resp.headers["content-type"].startswith("text/plain; version=0.0.4")
        for metric_name in (
            "zenith_queries_total",
            "zenith_blocked_total",
            "zenith_rate_limited_total",
            "zenith_circuit_breaker_state",
            "zenith_query_latency_ms_avg",
            "zenith_query_latency_ms_p95",
        ):
            assert metric_name in metrics_resp.text


# ===========================================================================
# R6: 3-Signal Triangulation, Overrides, Lineage Graph, Evidence Pack & Trace
# ===========================================================================


def test_r6_three_signal_triangulation_all_73_columns_and_prose_vs_wrapped(
    sqlite_catalog: SensitivityCatalog,
    tmp_path: Path,
) -> None:
    """Verify SignalEvidence across all 73 seeded columns and Shannon entropy / multi-offset separation."""
    total_cols = 0
    for tbl in sqlite_catalog.tables.values():
        for col in tbl.columns:
            total_cols += 1
            assert isinstance(col.signals, SignalEvidence)
            assert col.signals.sample_count > 0
    assert total_cols == 73

    tickets_tbl = sqlite_catalog.get_table("support_tickets")
    assert tickets_tbl is not None
    desc = tickets_tbl.get_column("description")
    assert desc is not None and desc.signals is not None
    assert desc.tag == "PUBLIC"
    assert desc.is_free_text is True
    assert desc.signals.pass1_matched is True
    assert desc.signals.pass2_matched is True
    assert desc.signals.pass2_embedded_hits > 0
    assert desc.signals.pass3_mean_length >= 40.0
    assert desc.signals.pass3_shannon_entropy >= 3.5
    assert desc.signals.pass3_multi_offset_density > 0.5
    assert desc.signals.pass3_is_unstructured_prose is True

    # Custom DB testing misnamed prose vs fixed-offset wrapped PII vs strict integer phone vs empty table
    db_file = tmp_path / "triangulation.db"
    metadata = MetaData()
    notes = Table(
        "opaque_records",
        metadata,
        Column("id", Integer, primary_key=True),
        Column("opaque_payload", Text, nullable=False),
        Column("opaque_code", String(80), nullable=False),
        Column("numeric_ref", Integer, nullable=False),
    )
    _ = Table(
        "empty_events",
        metadata,
        Column("id", Integer, primary_key=True),
        Column("label", String(64), nullable=False),
    )
    rows: list[dict[str, object]] = []
    for idx in range(1, 15):
        pad = " ".join(["customer interaction note"] * ((idx % 4) + 1))
        rows.append(
            {
                "id": idx,
                "opaque_payload": f"{pad} follow up with client{idx}@example.com and PAN ABCDE123{idx % 10}F for ticket resolution.",
                "opaque_code": f"TAX-RECORD-FIXED-PREFIX-PADDING-FIELD: ABCDE123{idx % 10}F",
                "numeric_ref": 9876543210 + idx,
            }
        )

    seeder = create_seeder_engine("sqlite", f"sqlite:///{db_file.as_posix()}")
    try:
        metadata.create_all(seeder)
        with seeder.begin() as conn:
            conn.execute(notes.insert(), rows)
    finally:
        seeder.dispose()

    ro = create_readonly_engine("sqlite", f"sqlite:///{db_file.as_posix()}")
    try:
        cat = scan_database(ro, "sqlite", sample_size=100)
    finally:
        ro.dispose()

    rec_tbl = cat.get_table("opaque_records")
    assert rec_tbl is not None
    prose_col = rec_tbl.get_column("opaque_payload")
    wrapped_col = rec_tbl.get_column("opaque_code")
    num_col = rec_tbl.get_column("numeric_ref")
    assert prose_col is not None and wrapped_col is not None and num_col is not None

    assert prose_col.tag == "PUBLIC"
    assert prose_col.is_free_text is True
    assert prose_col.pass_source == "PASS_3_STATISTICAL"
    assert prose_col.signals is not None and prose_col.signals.pass3_is_unstructured_prose is True

    assert wrapped_col.tag == "PII_HIGH"
    assert wrapped_col.is_free_text is False
    assert wrapped_col.pass_source == "PASS_2_CONTENT"
    assert wrapped_col.signals is not None and wrapped_col.signals.pass3_multi_offset_density == 0.0

    assert num_col.tag == "PUBLIC"

    emp = cat.get_table("empty_events")
    assert emp is not None
    lbl = emp.get_column("label")
    assert lbl is not None and lbl.signals is not None and lbl.signals.sample_count == 0


def test_r6_catalog_graph_nodes_edges_and_unavailable_dialect(
    api_client: TestClient,
    tmp_path: Path,
    test_salt: str,
    test_jwt_secret: str,
    role_headers: dict[Role, dict[str, str]],
    seeded_sqlite_engine: Engine,
    sqlite_catalog: SensitivityCatalog,
) -> None:
    """Verify GET /catalog/graph returns 9 nodes & 12 FK edges, requires auth, and 503s on unavailable dialect."""
    fks = inspect_foreign_keys(seeded_sqlite_engine)
    assert len(fks) == 12
    unit_graph = build_catalog_graph(sqlite_catalog, fks)
    assert len(unit_graph.nodes) == 9
    assert len(unit_graph.edges) == 12

    assert api_client.get("/catalog/graph?dialect=sqlite").status_code == 401
    resp = api_client.get("/catalog/graph?dialect=sqlite", headers=role_headers["analyst"])
    assert resp.status_code == 200
    graph = CatalogGraphResponse.model_validate(resp.json())
    assert len(graph.nodes) == 9
    assert len(graph.edges) == 12

    iso_settings = _build_isolated_settings(
        tmp_path, test_salt=test_salt, test_jwt_secret=test_jwt_secret
    )
    with TestClient(create_app(iso_settings)) as iso_client:
        h = make_auth_headers("analyst", secret=test_jwt_secret)
        unavail = iso_client.get("/catalog/graph?dialect=postgres", headers=h)
        assert unavail.status_code == 503
        assert unavail.json()["code"] == "DIALECT_UNAVAILABLE"


def test_r6_unit_apply_catalog_overrides_precedence_and_isolation(
    sqlite_catalog: SensitivityCatalog,
) -> None:
    """Unit-test apply_catalog_overrides dialect isolation, conflict precedence, and numeric inference."""
    overrides = [
        ColumnOverrideRecord(
            override_id=1,
            dialect="postgres",
            table_name="branches",
            column_name="city",
            tag="PII_HIGH",
            reason="Different dialect only",
            overridden_by="aud-1",
            overridden_role="auditor",
            updated_at="2026-12-01T00:00:00+00:00",
        ),
        ColumnOverrideRecord(
            override_id=2,
            dialect="sqlite",
            table_name="loans",
            column_name="tenure_months",
            tag="PII_HIGH",
            reason="Older decision",
            overridden_by="aud-1",
            overridden_role="auditor",
            updated_at="2026-12-01T00:00:00+00:00",
        ),
        ColumnOverrideRecord(
            override_id=3,
            dialect="sqlite",
            table_name="loans",
            column_name="tenure_months",
            tag="FINANCIAL_CONFIDENTIAL",
            reason="Newer decision wins",
            overridden_by="dba-1",
            overridden_role="dba",
            updated_at="2026-12-02T00:00:00+00:00",
        ),
    ]
    updated = apply_catalog_overrides(sqlite_catalog, overrides)
    city_col = updated.get_table("branches").get_column("city")  # type: ignore[union-attr]
    tenure_col = updated.get_table("loans").get_column("tenure_months")  # type: ignore[union-attr]
    assert city_col is not None and city_col.tag == "PUBLIC"
    assert tenure_col is not None
    assert tenure_col.tag == "FINANCIAL_CONFIDENTIAL"
    assert tenure_col.is_numeric_financial is True
    assert tenure_col.pass_source == "HUMAN_OVERRIDE"
    assert tenure_col.confidence == 1.0
    assert tenure_col.override_applied is True
    assert tenure_col.signals is not None


def test_r6_centaur_override_isolated_persistence_audit_and_zero_bankdb_mutation(
    tmp_path: Path,
    test_salt: str,
    test_jwt_secret: str,
) -> None:
    """Verify POST /catalog/override persists in audit.db, updates catalog/masking, logs audit, and preserves bankdb."""
    bank_db = tmp_path / "override_bank.db"
    seeder = create_seeder_engine("sqlite", f"sqlite:///{bank_db.as_posix()}")
    try:
        seed_database(seeder, tx_count=DEFAULT_TX_COUNT, seed=2026)
    finally:
        seeder.dispose()

    ro_bank = create_readonly_engine("sqlite", f"sqlite:///{bank_db.as_posix()}")
    try:
        pre_checksum = compute_db_checksum(ro_bank, "sqlite")
    finally:
        ro_bank.dispose()

    settings = _build_isolated_settings(
        tmp_path,
        test_salt=test_salt,
        test_jwt_secret=test_jwt_secret,
        sqlite_db_path=bank_db,
    )
    with TestClient(create_app(settings)) as client:
        sup_h = make_auth_headers("support", sub="sup-ovr", secret=test_jwt_secret)
        ana_h = make_auth_headers("analyst", sub="ana-ovr", secret=test_jwt_secret)
        aud_h = make_auth_headers("auditor", sub="aud-ovr", secret=test_jwt_secret)

        valid_payload = {
            "dialect": "sqlite",
            "table_name": "branches",
            "column_name": "branch_name",
            "tag": "PII_HIGH",
            "reason": "Treat branch name as confidential in pilot",
        }
        assert client.post("/catalog/override", json=valid_payload, headers=sup_h).status_code == 403
        assert client.post("/catalog/override", json=valid_payload, headers=ana_h).status_code == 403

        missing_col = {**valid_payload, "column_name": "does_not_exist"}
        r_404 = client.post("/catalog/override", json=missing_col, headers=aud_h)
        assert r_404.status_code == 404
        assert r_404.json()["code"] == "COLUMN_NOT_FOUND"

        blank_reason = {**valid_payload, "reason": "   "}
        assert client.post("/catalog/override", json=blank_reason, headers=aud_h).status_code == 422

        ovr_resp = client.post("/catalog/override", json=valid_payload, headers=aud_h)
        assert ovr_resp.status_code == 200
        record = ColumnOverrideRecord.model_validate(ovr_resp.json())
        assert record.override_id is not None and record.override_id >= 1
        assert record.tag == "PII_HIGH"
        assert record.audit_entry_hash is not None

        # Catalog & graph reflect override immediately
        cat = SensitivityCatalog.model_validate(
            client.get("/catalog?dialect=sqlite", headers=ana_h).json()
        )
        col = cat.get_table("branches").get_column("branch_name")  # type: ignore[union-attr]
        assert col is not None
        assert col.tag == "PII_HIGH"
        assert col.pass_source == "HUMAN_OVERRIDE"
        assert col.override_applied is True

        graph = CatalogGraphResponse.model_validate(
            client.get("/catalog/graph?dialect=sqlite", headers=ana_h).json()
        )
        branches_node = next(n for n in graph.nodes if n.table_name == "branches")
        assert branches_node.override_count == 1

        # Subsequent query masks branches.branch_name as PII_HIGH for analyst
        q_resp = QueryResponse.model_validate(
            client.post(
                "/query",
                json={"sql": "SELECT branch_id, branch_name FROM branches ORDER BY branch_id LIMIT 1", "dialect": "sqlite"},
                headers=ana_h,
            ).json()
        )
        assert "branch_name" in q_resp.masked_columns
        assert len(str(q_resp.rows[0]["branch_name"])) == 64

        # Audit log recorded override decision
        entries = [AuditEntry.model_validate(x) for x in client.get("/audit", headers=aud_h).json()]
        assert any(e.entry_hash == record.audit_entry_hash for e in entries)

    # Confirm zero bankdb mutation
    ro_bank_after = create_readonly_engine("sqlite", f"sqlite:///{bank_db.as_posix()}")
    try:
        post_checksum = compute_db_checksum(ro_bank_after, "sqlite")
        assert post_checksum.root_sha256 == pre_checksum.root_sha256
        assert post_checksum.tables == pre_checksum.tables
    finally:
        ro_bank_after.dispose()


def test_r6_audit_evidence_pack_rbac_and_contents(
    api_client: TestClient,
    role_headers: dict[Role, dict[str, str]],
    pre_suite_checksum: DatabaseChecksum,
) -> None:
    """Verify GET /audit/evidence-pack restricts to auditor/dba and returns full verification bundle."""
    for low_role in ("support", "analyst"):
        r = api_client.get("/audit/evidence-pack", headers=role_headers[low_role])
        assert r.status_code == 403
        assert r.json()["code"] == "INSUFFICIENT_ROLE"

    for auth_role in ("auditor", "dba"):
        resp = api_client.get("/audit/evidence-pack", headers=role_headers[auth_role])
        assert resp.status_code == 200
        pack = EvidencePackResponse.model_validate(resp.json())
        assert pack.generated_role == auth_role
        assert pack.audit_verification.valid is True
        assert "sqlite" in pack.db_checksums
        assert pack.db_checksums["sqlite"].root_sha256 == pre_suite_checksum.root_sha256
        assert "sqlite" in pack.catalog_summaries
        assert pack.catalog_summaries["sqlite"].table_count == 9
        assert pack.catalog_summaries["sqlite"].column_count == 73


def test_r6_query_state_trace_across_all_outcomes(
    tmp_path: Path,
    test_salt: str,
    test_jwt_secret: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify exact state_trace list on 200, 403 (spoof, parse, policy), and 503 (exec-failed, unavailable)."""
    settings = _build_isolated_settings(
        tmp_path, test_salt=test_salt, test_jwt_secret=test_jwt_secret
    )
    orig_exec = app_module.execute_readonly_query

    with TestClient(create_app(settings)) as client:
        sup_h = make_auth_headers("support", sub="trace-sup", secret=test_jwt_secret)

        # 200 allowed
        r_ok = client.post(
            "/query",
            json={"sql": "SELECT branch_id, city FROM branches LIMIT 1", "dialect": "sqlite"},
            headers=sup_h,
        )
        assert r_ok.status_code == 200
        assert QueryResponse.model_validate(r_ok.json()).state_trace == [
            "AUTHENTICATED",
            "RATE_CHECKED",
            "PARSED",
            "POLICY_CHECKED",
            "EXECUTED_RO",
            "MASKED",
            "AUDITED",
        ]

        # 403 role spoof
        r_spoof = client.post(
            "/query",
            json={"sql": "SELECT branch_id FROM branches", "role": "dba", "dialect": "sqlite"},
            headers=sup_h,
        )
        assert r_spoof.status_code == 403
        assert QueryResponse.model_validate(r_spoof.json()).state_trace == [
            "AUTHENTICATED",
            "AUDITED",
        ]

        # 403 parse block
        r_parse = client.post(
            "/query",
            json={"sql": "SELECT FROM", "dialect": "sqlite"},
            headers=sup_h,
        )
        assert r_parse.status_code == 403
        assert QueryResponse.model_validate(r_parse.json()).state_trace == [
            "AUTHENTICATED",
            "RATE_CHECKED",
            "PARSE_BLOCKED",
            "AUDITED",
        ]

        # 403 policy block
        r_policy = client.post(
            "/query",
            json={"sql": "SELECT SUBSTR(email, 1, 2) FROM customers", "dialect": "sqlite"},
            headers=sup_h,
        )
        assert r_policy.status_code == 403
        assert QueryResponse.model_validate(r_policy.json()).state_trace == [
            "AUTHENTICATED",
            "RATE_CHECKED",
            "PARSED",
            "POLICY_BLOCKED",
            "AUDITED",
        ]

        # 503 dialect unavailable
        r_unavail = client.post(
            "/query",
            json={"sql": "SELECT branch_id FROM branches", "dialect": "postgres"},
            headers=sup_h,
        )
        assert r_unavail.status_code == 503
        assert QueryResponse.model_validate(r_unavail.json()).state_trace == [
            "AUTHENTICATED",
            "RATE_CHECKED",
            "DIALECT_UNAVAILABLE",
            "AUDITED",
        ]

        # 503 execution failed
        def _fail_exec(engine: Engine, sql: str) -> tuple[list[str], list[dict[str, CellValue]]]:
            _ = engine, sql
            raise OperationalError("SELECT 1", {}, RuntimeError("db error"))

        monkeypatch.setattr(app_module, "execute_readonly_query", _fail_exec)
        try:
            r_exec_fail = client.post(
                "/query",
                json={"sql": "SELECT branch_id FROM branches LIMIT 1", "dialect": "sqlite"},
                headers=sup_h,
            )
        finally:
            monkeypatch.setattr(app_module, "execute_readonly_query", orig_exec)

        assert r_exec_fail.status_code == 503
        assert QueryResponse.model_validate(r_exec_fail.json()).state_trace == [
            "AUTHENTICATED",
            "RATE_CHECKED",
            "PARSED",
            "POLICY_CHECKED",
            "EXECUTION_FAILED",
            "AUDITED",
        ]
