"""Deterministic dual-pass sensitivity auto-tagger for BFSI database schemas."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Final

import sqlalchemy as sa
from sqlalchemy.engine import Engine

from core.models import (
    ColumnClassification,
    Dialect,
    SensitivityCatalog,
    SensitivityTag,
    TableSchema,
)

# Pass 1 exact/token column classification sets (case-insensitive)
_PSEUDO_KEY_COLUMNS: Final[frozenset[str]] = frozenset(
    {
        "customer_id",
        "account_id",
        "branch_id",
        "loan_id",
        "user_id",
        "client_id",
        "holder_id",
        "borrower_id",
    }
)
_PSEUDO_KEY_TABLES: Final[frozenset[str]] = frozenset(
    {"customers", "accounts", "branches", "loans"}
)

_PII_HIGH_EXACT: Final[frozenset[str]] = frozenset(
    {
        "full_name",
        "first_name",
        "last_name",
        "middle_name",
        "customer_name",
        "beneficiary_name",
        "holder_name",
        "applicant_name",
        "contact_name",
        "person_name",
        "email",
        "email_id",
        "email_address",
        "phone",
        "phone_number",
        "mobile",
        "mobile_number",
        "telephone",
        "dob",
        "date_of_birth",
        "birth_date",
        "birthdate",
        "address",
        "home_address",
        "street_address",
        "mailing_address",
        "residential_address",
        "postal_address",
        "ip_address",
        "ssn",
        "ssn_id",
        "social_security",
        "pan",
        "pan_id",
        "pan_number",
        "pan_no",
        "aadhaar",
        "aadhaar_id",
        "aadhar",
        "aadhar_id",
        "national_id",
        "govt_id",
        "government_id",
        "tax_id",
        "passport",
        "passport_no",
        "passport_number",
        "driver_license",
        "driving_license",
    }
)
_PII_HIGH_TOKENS: Final[frozenset[str]] = frozenset(
    {
        "email",
        "phone",
        "mobile",
        "telephone",
        "dob",
        "birthdate",
        "address",
        "ssn",
        "pan",
        "aadhaar",
        "aadhar",
        "passport",
    }
)

_FINANCIAL_STRING_EXACT: Final[frozenset[str]] = frozenset(
    {
        "card_number",
        "card_no",
        "cc_number",
        "cvv",
        "cvc",
        "cvv2",
        "security_code",
        "card_pin",
        "iban",
        "iban_number",
        "account_number",
        "acct_number",
        "acct_no",
        "ifsc_code",
        "ifsc_prefix",
        "ifsc",
        "swift_code",
        "routing_number",
    }
)
_FINANCIAL_NUMERIC_EXACT: Final[frozenset[str]] = frozenset(
    {
        "balance",
        "available_balance",
        "current_balance",
        "ledger_balance",
        "salary",
        "annual_salary",
        "monthly_salary",
        "income",
        "annual_income",
        "amount",
        "txn_amount",
        "transaction_amount",
        "principal_amount",
        "loan_amount",
        "emi_amount",
        "credit_limit",
    }
)
_FINANCIAL_NUMERIC_TOKENS: Final[frozenset[str]] = frozenset(
    {"balance", "salary", "amount", "income"}
)

_FREE_TEXT_EXACT: Final[frozenset[str]] = frozenset(
    {
        "description",
        "notes",
        "note",
        "comments",
        "comment",
        "ticket_body",
        "remarks",
        "narrative",
        "memo",
    }
)
_FREE_TEXT_TOKENS: Final[frozenset[str]] = frozenset(
    {"description", "notes", "comments", "remarks", "narrative"}
)

# Compiled regex registry for Pass 2 content inspection (shared semantics with masker)
EMAIL_EMBEDDED_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9])"
)
CARD_EMBEDDED_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![+\d])(?:\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{1,7}|\d{4}[ -]?\d{6}[ -]?\d{5}|\d{6}[ -]?\d{6}[ -]?\d{1,7}|\d{13,19})(?!\d)"
)
PAN_EMBEDDED_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9])[A-Z]{5}[0-9]{4}[A-Z](?![A-Za-z0-9])"
)
SSN_EMBEDDED_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![-\d])\d{3}-\d{2}-\d{4}(?![-\d])"
)
AADHAAR_EMBEDDED_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![+\d-])(?:\d{4}[ -]\d{4}[ -]\d{4}|[2-9]\d{11})(?![-\d])"
)
PHONE_INTL_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9+])\+\d{1,3}(?:[ .-]?\(?\d{2,5}\)?){1,5}(?:[ .-]?\d{4,10})?(?:\s*(?:x|ext\.?)\s*\d{1,6})?(?!\d)"
)
PHONE_FORMATTED_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9+.-])(?:001[ .-])?(?:\(\d{3}\)[ .-]?|\d{3}[ .-])\d{3}[ .-]\d{4}(?:\s*(?:x|ext\.?)\s*\d{1,6})?(?!\d)"
)
PHONE_LOCAL_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9+.-])(?:\d{5}[ .-]\d{5}|0\d{10}|[1-9]\d{9})(?![.\d-])"
)

_FULL_EMAIL_RE: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"
)
_FULL_CARD_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{1,7}|\d{4}[ -]?\d{6}[ -]?\d{5}|\d{6}[ -]?\d{6}[ -]?\d{1,7}|\d{13,19})$"
)
_FULL_PAN_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Z]{5}[0-9]{4}[A-Z]$")
_FULL_ID_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:\d{3}-\d{2}-\d{4}|\d{4}[ -]\d{4}[ -]\d{4}|[2-9]\d{11})$"
)
_FULL_PHONE_FORMATTED_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:\+\d{1,3}(?:[ .-]?\(?\d{2,5}\)?){1,5}(?:[ .-]?\d{4,10})?(?:\s*(?:x|ext\.?)\s*\d{1,6})?|(?:001[ .-])?(?:\(\d{3}\)[ .-]?|\d{3}[ .-])\d{3}[ .-]\d{4}(?:\s*(?:x|ext\.?)\s*\d{1,6})?|\d{5}[ .-]\d{5})$"
)
_FULL_PHONE_DIGITS_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:0\d{10}|[1-9]\d{9})$"
)

_NON_NUMERIC_DTYPE_HINTS: Final[tuple[str, ...]] = ("char", "text", "clob", "str")
_STRICT_NUMERIC_DTYPE_HINTS: Final[tuple[str, ...]] = (
    "int",
    "numeric",
    "decimal",
    "float",
    "real",
    "double",
)
_STRUCTURED_UPGRADE_THRESHOLD: Final[float] = 0.30
_FREE_TEXT_MIN_AVG_LEN: Final[float] = 40.0


def is_valid_intl_phone_match(text: str) -> bool:
    """Ensure a +-prefixed candidate contains at least 7 phone digits before extension."""
    base = re.split(r"(?:x|ext\.?)", text, maxsplit=1, flags=re.IGNORECASE)[0]
    digit_count = sum(ch.isdigit() for ch in base)
    return 7 <= digit_count <= 15


def is_luhn_valid(digits: str) -> bool:
    """Validate 13-19 digit payment card sequence using the Luhn checksum."""
    if not digits:
        return False
    stripped = digits.replace("-", "").replace(" ", "")
    if not stripped.isdigit() or not (13 <= len(stripped) <= 19):
        return False
    if all(ch == "0" for ch in stripped):
        return False

    total = 0
    for idx, ch in enumerate(reversed(stripped)):
        val = ord(ch) - 48
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def _is_text_like_dtype(data_type: str) -> bool:
    lowered = data_type.lower()
    return any(hint in lowered for hint in _NON_NUMERIC_DTYPE_HINTS)


def _is_strict_numeric_dtype(data_type: str) -> bool:
    lowered = data_type.lower()
    return any(hint in lowered for hint in _STRICT_NUMERIC_DTYPE_HINTS)


def classify_pass1(
    table_name: str,
    column_name: str,
    data_type: str,
    is_key: bool,
) -> ColumnClassification:
    """Classify a column deterministically from schema metadata (Pass 1)."""
    tbl = table_name.strip().lower()
    col = column_name.strip().lower()
    dtype = data_type.strip()
    tokens = {tok for tok in col.split("_") if tok}

    # 1. Surrogate pseudonymous join keys
    if col in _PSEUDO_KEY_COLUMNS or (is_key and col == "id" and tbl in _PSEUDO_KEY_TABLES):
        return ColumnClassification(
            table_name=tbl,
            column_name=col,
            data_type=dtype,
            tag="PSEUDO_KEY",
            is_free_text=False,
            is_numeric_financial=False,
            confidence=0.98 if is_key else 0.95,
            pass_source="PASS_1_SCHEMA",
            reason=f"Pass 1 heuristic: surrogate join identifier '{col}'",
        )

    # 2. Financial instruments and numeric amounts (checked before PII tokens so card_number stays FINANCIAL_CONFIDENTIAL)
    if col in _FINANCIAL_STRING_EXACT:
        return ColumnClassification(
            table_name=tbl,
            column_name=col,
            data_type=dtype,
            tag="FINANCIAL_CONFIDENTIAL",
            is_free_text=False,
            is_numeric_financial=False,
            confidence=0.98,
            pass_source="PASS_1_SCHEMA",
            reason=f"Pass 1 heuristic: financial instrument/code '{col}'",
        )

    if col in _FINANCIAL_NUMERIC_EXACT or (
        not is_key
        and bool(tokens & _FINANCIAL_NUMERIC_TOKENS)
        and not _is_text_like_dtype(dtype)
    ):
        return ColumnClassification(
            table_name=tbl,
            column_name=col,
            data_type=dtype,
            tag="FINANCIAL_CONFIDENTIAL",
            is_free_text=False,
            is_numeric_financial=not _is_text_like_dtype(dtype),
            confidence=0.97,
            pass_source="PASS_1_SCHEMA",
            reason=f"Pass 1 heuristic: financial numeric amount '{col}'",
        )

    # 3. Direct personal PII
    if col in _PII_HIGH_EXACT or (not is_key and bool(tokens & _PII_HIGH_TOKENS)):
        return ColumnClassification(
            table_name=tbl,
            column_name=col,
            data_type=dtype,
            tag="PII_HIGH",
            is_free_text=False,
            is_numeric_financial=False,
            confidence=0.98,
            pass_source="PASS_1_SCHEMA",
            reason=f"Pass 1 heuristic: personal PII identifier '{col}'",
        )

    # 4. Free-text narrative columns (PUBLIC + cell-level scrubbing)
    if col in _FREE_TEXT_EXACT or (not is_key and bool(tokens & _FREE_TEXT_TOKENS)):
        return ColumnClassification(
            table_name=tbl,
            column_name=col,
            data_type=dtype,
            tag="PUBLIC",
            is_free_text=True,
            is_numeric_financial=False,
            confidence=0.95,
            pass_source="PASS_1_SCHEMA",
            reason=f"Pass 1 heuristic: narrative free-text column '{col}'",
        )

    # 5. Default public column
    return ColumnClassification(
        table_name=tbl,
        column_name=col,
        data_type=dtype,
        tag="PUBLIC",
        is_free_text=False,
        is_numeric_financial=False,
        confidence=0.90,
        pass_source="PASS_1_SCHEMA",
        reason=f"Pass 1 heuristic: non-sensitive column '{col}'",
    )


def _detect_full_cell_category(
    value: str,
    *,
    allow_bare_phone: bool,
) -> tuple[SensitivityTag, str] | None:
    """Detect whether an entire trimmed cell matches a structured PII/card pattern."""
    if _FULL_CARD_RE.match(value) and is_luhn_valid(value):
        return ("FINANCIAL_CONFIDENTIAL", "Luhn-valid card number")
    if _FULL_EMAIL_RE.match(value):
        return ("PII_HIGH", "email address")
    if _FULL_PAN_RE.match(value):
        return ("PII_HIGH", "Indian PAN")
    if _FULL_ID_RE.match(value):
        return ("PII_HIGH", "national ID (SSN/Aadhaar)")
    if _FULL_PHONE_FORMATTED_RE.match(value):
        if value.startswith("+") and not is_valid_intl_phone_match(value):
            return None
        return ("PII_HIGH", "formatted phone number")
    if allow_bare_phone and _FULL_PHONE_DIGITS_RE.match(value):
        return ("PII_HIGH", "phone number")
    return None


def _embedded_pattern_offsets(value: str) -> list[int]:
    """Return match start offsets for any sensitive pattern embedded inside text."""
    offsets: list[int] = []
    for match in EMAIL_EMBEDDED_RE.finditer(value):
        offsets.append(match.start())
    for match in CARD_EMBEDDED_RE.finditer(value):
        if is_luhn_valid(match.group(0)):
            offsets.append(match.start())
    for match in PAN_EMBEDDED_RE.finditer(value):
        offsets.append(match.start())
    for match in SSN_EMBEDDED_RE.finditer(value):
        offsets.append(match.start())
    for match in AADHAAR_EMBEDDED_RE.finditer(value):
        offsets.append(match.start())
    for match in PHONE_INTL_RE.finditer(value):
        if is_valid_intl_phone_match(match.group(0)):
            offsets.append(match.start())
    for pattern in (PHONE_FORMATTED_RE, PHONE_LOCAL_RE):
        for match in pattern.finditer(value):
            offsets.append(match.start())
    return offsets


def _evaluate_column_samples(
    col_cls: ColumnClassification,
    raw_values: list[object],
) -> ColumnClassification:
    """Inspect bounded sample values to preserve free-text or upgrade misnamed PII columns."""
    if col_cls.tag != "PUBLIC":
        return col_cls

    text_samples = [
        str(val).strip()
        for val in raw_values
        if val is not None and str(val).strip() != ""
    ]
    if not text_samples:
        return col_cls

    total = len(text_samples)
    allow_bare_phone = not _is_strict_numeric_dtype(col_cls.data_type)

    card_hits = 0
    pii_hits = 0
    pii_labels: dict[str, int] = {}
    multi_word_count = 0
    embedded_offsets: list[int] = []
    embedded_rows = 0

    for text in text_samples:
        if len(text.split()) >= 3:
            multi_word_count += 1
        full_hit = _detect_full_cell_category(text, allow_bare_phone=allow_bare_phone)
        if full_hit is not None:
            hit_tag, hit_label = full_hit
            if hit_tag == "FINANCIAL_CONFIDENTIAL":
                card_hits += 1
            else:
                pii_hits += 1
                pii_labels[hit_label] = pii_labels.get(hit_label, 0) + 1
        else:
            row_offsets = _embedded_pattern_offsets(text)
            if row_offsets:
                embedded_rows += 1
                embedded_offsets.extend(row_offsets)

    avg_len = sum(len(t) for t in text_samples) / total
    multi_word_ratio = multi_word_count / total
    varied_offsets = len(set(embedded_offsets)) > 1 or any(pos > 0 for pos in embedded_offsets)

    # Free-text prose check: multi-word narrative with embedded patterns at varied offsets
    is_prose_with_embedded = (
        avg_len >= _FREE_TEXT_MIN_AVG_LEN
        and multi_word_ratio >= 0.5
        and (embedded_rows > 0 and varied_offsets)
    )
    if col_cls.is_free_text and (avg_len >= _FREE_TEXT_MIN_AVG_LEN or is_prose_with_embedded):
        return col_cls

    card_ratio = card_hits / total
    pii_ratio = pii_hits / total

    if card_ratio >= _STRUCTURED_UPGRADE_THRESHOLD and card_ratio >= pii_ratio:
        return col_cls.model_copy(
            update={
                "tag": "FINANCIAL_CONFIDENTIAL",
                "is_free_text": False,
                "is_numeric_financial": False,
                "confidence": round(min(0.99, 0.75 + 0.25 * card_ratio), 4),
                "pass_source": "PASS_2_CONTENT",
                "reason": (
                    f"Pass 2 content match: {card_hits}/{total} samples "
                    "match Luhn-valid card numbers"
                ),
            }
        )

    if pii_ratio >= _STRUCTURED_UPGRADE_THRESHOLD:
        dominant_label = max(pii_labels, key=lambda key: pii_labels[key])
        return col_cls.model_copy(
            update={
                "tag": "PII_HIGH",
                "is_free_text": False,
                "is_numeric_financial": False,
                "confidence": round(min(0.99, 0.75 + 0.25 * pii_ratio), 4),
                "pass_source": "PASS_2_CONTENT",
                "reason": (
                    f"Pass 2 content match: {pii_hits}/{total} samples "
                    f"match structured {dominant_label}"
                ),
            }
        )

    if is_prose_with_embedded and not col_cls.is_free_text:
        return col_cls.model_copy(
            update={
                "tag": "PUBLIC",
                "is_free_text": True,
                "is_numeric_financial": False,
                "confidence": 0.92,
                "pass_source": "PASS_2_CONTENT",
                "reason": (
                    "Pass 2 content match: multi-word prose with embedded PII/card "
                    f"patterns across {embedded_rows}/{total} samples"
                ),
            }
        )

    return col_cls


def inspect_pass2_samples(
    engine: Engine,
    table_name: str,
    pk_cols: list[str],
    initial: list[ColumnClassification],
    sample_size: int = 100,
) -> list[ColumnClassification]:
    """Run deterministic ORDER BY <pk> LIMIT :n Pass 2 sample inspection for a table."""
    if not initial or sample_size <= 0:
        return list(initial)

    candidates = [col for col in initial if col.tag == "PUBLIC"]
    if not candidates:
        return list(initial)

    col_exprs = [sa.column(col.column_name) for col in candidates]
    order_exprs = (
        [sa.column(pk) for pk in pk_cols]
        if pk_cols
        else [sa.column(initial[0].column_name)]
    )
    stmt = (
        sa.select(*col_exprs)
        .select_from(sa.table(table_name))
        .order_by(*order_exprs)
        .limit(sample_size)
    )

    samples_by_col: dict[str, list[object]] = {col.column_name: [] for col in candidates}
    with engine.connect() as conn:
        result = conn.execute(stmt)
        for row in result.mappings():
            for col in candidates:
                samples_by_col[col.column_name].append(row[col.column_name])

    updated: list[ColumnClassification] = []
    for col_cls in initial:
        if col_cls.column_name in samples_by_col:
            updated.append(
                _evaluate_column_samples(col_cls, samples_by_col[col_cls.column_name])
            )
        else:
            updated.append(col_cls)
    return updated


def scan_database(
    engine: Engine,
    dialect: Dialect,
    sample_size: int = 100,
) -> SensitivityCatalog:
    """Inspect live database schema and bounded sample rows into a SensitivityCatalog."""
    from db.adapters import inspect_schema

    raw_schema = inspect_schema(engine)
    tables: dict[str, TableSchema] = {}

    for table_name in sorted(raw_schema):
        pk_cols, cols_meta = raw_schema[table_name]
        pk_set = {pk.lower() for pk in pk_cols}
        pass1_cols = [
            classify_pass1(
                table_name=table_name,
                column_name=col_name,
                data_type=col_type,
                is_key=(col_name.lower() in pk_set),
            )
            for col_name, col_type in cols_meta
        ]
        pass2_cols = inspect_pass2_samples(
            engine=engine,
            table_name=table_name,
            pk_cols=pk_cols,
            initial=pass1_cols,
            sample_size=sample_size,
        )
        tables[table_name] = TableSchema(
            table_name=table_name,
            primary_keys=list(pk_cols),
            columns=pass2_cols,
        )

    return SensitivityCatalog(
        dialect=dialect,
        generated_at=datetime.now(timezone.utc).isoformat(),
        tables=tables,
    )
