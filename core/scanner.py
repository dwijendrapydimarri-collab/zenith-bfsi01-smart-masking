"""Deterministic 3-signal sensitivity auto-tagger, overrides, and lineage graph for BFSI schemas."""

from __future__ import annotations

import math
import re
from collections import Counter
from datetime import datetime, timezone
from typing import Final

import sqlalchemy as sa
from sqlalchemy.engine import Engine

from core.models import (
    CatalogGraphNode,
    CatalogGraphResponse,
    ColumnClassification,
    ColumnOverrideRecord,
    Dialect,
    ForeignKeyEdge,
    SensitivityCatalog,
    SensitivityTag,
    SignalEvidence,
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
_FREE_TEXT_MIN_ENTROPY: Final[float] = 3.5
_ALL_SENSITIVITY_TAGS: Final[tuple[SensitivityTag, ...]] = (
    "PII_HIGH",
    "FINANCIAL_CONFIDENTIAL",
    "PSEUDO_KEY",
    "PUBLIC",
)


def compute_shannon_entropy(text: str) -> float:
    """Compute deterministic Shannon entropy H = -sum(p * log2(p)) for a string."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )
    return 0.0 if entropy == 0.0 else entropy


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
    *,
    is_fk: bool = False,
    fk_target: str | None = None,
) -> ColumnClassification:
    """Classify a column deterministically from schema and FK metadata (Pass 1)."""
    tbl = table_name.strip().lower()
    col = column_name.strip().lower()
    dtype = data_type.strip()
    tokens = {tok for tok in col.split("_") if tok}

    key_meta_parts: list[str] = []
    if is_key:
        key_meta_parts.append("PK")
    if is_fk:
        key_meta_parts.append(f"FK -> {fk_target}" if fk_target else "FK")
    key_suffix = f" [{', '.join(key_meta_parts)}]" if key_meta_parts else ""

    # 1. Surrogate pseudonymous join keys
    if col in _PSEUDO_KEY_COLUMNS or (is_key and col == "id" and tbl in _PSEUDO_KEY_TABLES):
        reason = f"Pass 1 heuristic: surrogate join identifier '{col}'{key_suffix}"
        return ColumnClassification(
            table_name=tbl,
            column_name=col,
            data_type=dtype,
            tag="PSEUDO_KEY",
            is_free_text=False,
            is_numeric_financial=False,
            confidence=0.98 if is_key else 0.95,
            pass_source="PASS_1_SCHEMA",
            reason=reason,
            signals=SignalEvidence(pass1_matched=True, pass1_reason=reason),
        )

    # 2. Financial instruments and numeric amounts (checked before PII tokens so card_number stays FINANCIAL_CONFIDENTIAL)
    if col in _FINANCIAL_STRING_EXACT:
        reason = f"Pass 1 heuristic: financial instrument/code '{col}'{key_suffix}"
        return ColumnClassification(
            table_name=tbl,
            column_name=col,
            data_type=dtype,
            tag="FINANCIAL_CONFIDENTIAL",
            is_free_text=False,
            is_numeric_financial=False,
            confidence=0.98,
            pass_source="PASS_1_SCHEMA",
            reason=reason,
            signals=SignalEvidence(pass1_matched=True, pass1_reason=reason),
        )

    if col in _FINANCIAL_NUMERIC_EXACT or (
        not is_key
        and bool(tokens & _FINANCIAL_NUMERIC_TOKENS)
        and not _is_text_like_dtype(dtype)
    ):
        reason = f"Pass 1 heuristic: financial numeric amount '{col}'{key_suffix}"
        return ColumnClassification(
            table_name=tbl,
            column_name=col,
            data_type=dtype,
            tag="FINANCIAL_CONFIDENTIAL",
            is_free_text=False,
            is_numeric_financial=not _is_text_like_dtype(dtype),
            confidence=0.97,
            pass_source="PASS_1_SCHEMA",
            reason=reason,
            signals=SignalEvidence(pass1_matched=True, pass1_reason=reason),
        )

    # 3. Direct personal PII
    if col in _PII_HIGH_EXACT or (not is_key and bool(tokens & _PII_HIGH_TOKENS)):
        reason = f"Pass 1 heuristic: personal PII identifier '{col}'{key_suffix}"
        return ColumnClassification(
            table_name=tbl,
            column_name=col,
            data_type=dtype,
            tag="PII_HIGH",
            is_free_text=False,
            is_numeric_financial=False,
            confidence=0.98,
            pass_source="PASS_1_SCHEMA",
            reason=reason,
            signals=SignalEvidence(pass1_matched=True, pass1_reason=reason),
        )

    # 4. Free-text narrative columns (PUBLIC + cell-level scrubbing)
    if col in _FREE_TEXT_EXACT or (not is_key and bool(tokens & _FREE_TEXT_TOKENS)):
        reason = f"Pass 1 heuristic: narrative free-text column '{col}'{key_suffix}"
        return ColumnClassification(
            table_name=tbl,
            column_name=col,
            data_type=dtype,
            tag="PUBLIC",
            is_free_text=True,
            is_numeric_financial=False,
            confidence=0.95,
            pass_source="PASS_1_SCHEMA",
            reason=reason,
            signals=SignalEvidence(pass1_matched=True, pass1_reason=reason),
        )

    # 5. Default public column (keep pass1_matched=False, pass1_reason=None for generic PK/FK cols)
    reason = f"Pass 1 heuristic: non-sensitive column '{col}'{key_suffix}"
    return ColumnClassification(
        table_name=tbl,
        column_name=col,
        data_type=dtype,
        tag="PUBLIC",
        is_free_text=False,
        is_numeric_financial=False,
        confidence=0.90,
        pass_source="PASS_1_SCHEMA",
        reason=reason,
        signals=SignalEvidence(pass1_matched=False, pass1_reason=None),
    )


def _detect_full_cell_category(
    value: str,
    *,
    allow_bare_phone: bool,
) -> tuple[SensitivityTag, str, str] | None:
    """Detect whether an entire trimmed cell matches a structured PII/card pattern."""
    if _FULL_CARD_RE.match(value) and is_luhn_valid(value):
        return ("FINANCIAL_CONFIDENTIAL", "Luhn-valid card number", "card")
    if _FULL_EMAIL_RE.match(value):
        return ("PII_HIGH", "email address", "email")
    if _FULL_PAN_RE.match(value):
        return ("PII_HIGH", "Indian PAN", "pan")
    if _FULL_ID_RE.match(value):
        if SSN_EMBEDDED_RE.fullmatch(value):
            return ("PII_HIGH", "national ID (SSN/Aadhaar)", "ssn")
        return ("PII_HIGH", "national ID (SSN/Aadhaar)", "aadhaar")
    if _FULL_PHONE_FORMATTED_RE.match(value):
        if value.startswith("+") and not is_valid_intl_phone_match(value):
            return None
        return ("PII_HIGH", "formatted phone number", "phone")
    if allow_bare_phone and _FULL_PHONE_DIGITS_RE.match(value):
        return ("PII_HIGH", "phone number", "phone")
    return None


def _scan_embedded_categories(
    value: str,
    *,
    allow_bare_phone: bool,
) -> list[tuple[str, int]]:
    """Return (category, start_offset) tuples for sensitive patterns embedded inside text."""
    hits: list[tuple[str, int]] = []
    for match in EMAIL_EMBEDDED_RE.finditer(value):
        hits.append(("email", match.start()))
    for match in CARD_EMBEDDED_RE.finditer(value):
        if is_luhn_valid(match.group(0)):
            hits.append(("card", match.start()))
    for match in PAN_EMBEDDED_RE.finditer(value):
        hits.append(("pan", match.start()))
    for match in SSN_EMBEDDED_RE.finditer(value):
        hits.append(("ssn", match.start()))
    for match in AADHAAR_EMBEDDED_RE.finditer(value):
        hits.append(("aadhaar", match.start()))
    for match in PHONE_INTL_RE.finditer(value):
        if is_valid_intl_phone_match(match.group(0)):
            hits.append(("phone", match.start()))
    for match in PHONE_FORMATTED_RE.finditer(value):
        hits.append(("phone", match.start()))
    if allow_bare_phone:
        for match in PHONE_LOCAL_RE.finditer(value):
            hits.append(("phone", match.start()))
    return hits


def _embedded_pattern_offsets(value: str) -> list[int]:
    """Return match start offsets for any sensitive pattern embedded inside text."""
    return [offset for _, offset in _scan_embedded_categories(value, allow_bare_phone=True)]


def _evaluate_column_samples(
    col_cls: ColumnClassification,
    raw_values: list[object],
) -> ColumnClassification:
    """Run 3-signal triangulation on bounded sample values and attach SignalEvidence."""
    base_pass1_matched = (
        col_cls.signals.pass1_matched if col_cls.signals is not None else False
    )
    base_pass1_reason = (
        col_cls.signals.pass1_reason if col_cls.signals is not None else None
    )

    text_samples = [
        str(val).strip()
        for val in raw_values
        if val is not None and str(val).strip() != ""
    ]
    sample_count = len(text_samples)
    if sample_count == 0:
        empty_signals = SignalEvidence(
            pass1_matched=base_pass1_matched,
            pass1_reason=base_pass1_reason,
            sample_count=0,
        )
        return col_cls.model_copy(update={"signals": empty_signals})

    allow_bare_phone = not _is_strict_numeric_dtype(col_cls.data_type)

    full_card_hits = 0
    full_pii_hits = 0
    full_pii_labels: dict[str, int] = {}
    multi_word_count = 0
    embedded_offsets: list[int] = []
    embedded_rows = 0
    embedded_hits = 0
    embedded_cat_rows: dict[str, int] = {}
    detected_categories: set[str] = set()

    for text in text_samples:
        if len(text.split()) >= 3:
            multi_word_count += 1
        full_hit = _detect_full_cell_category(text, allow_bare_phone=allow_bare_phone)
        if full_hit is not None:
            hit_tag, hit_label, hit_category = full_hit
            detected_categories.add(hit_category)
            if hit_tag == "FINANCIAL_CONFIDENTIAL":
                full_card_hits += 1
            else:
                full_pii_hits += 1
                full_pii_labels[hit_label] = full_pii_labels.get(hit_label, 0) + 1
        else:
            row_hits = _scan_embedded_categories(text, allow_bare_phone=allow_bare_phone)
            if row_hits:
                embedded_rows += 1
                embedded_hits += len(row_hits)
                for cat in {hit_cat for hit_cat, _ in row_hits}:
                    detected_categories.add(cat)
                    embedded_cat_rows[cat] = embedded_cat_rows.get(cat, 0) + 1
                embedded_offsets.extend(offset for _, offset in row_hits)

    mean_length = round(sum(len(t) for t in text_samples) / sample_count, 4)
    mean_entropy = round(
        sum(compute_shannon_entropy(t) for t in text_samples) / sample_count,
        4,
    )
    multi_word_ratio = multi_word_count / sample_count
    unique_offsets = set(embedded_offsets)
    if len(unique_offsets) <= 1:
        multi_offset_density = 0.0
    else:
        multi_offset_density = round(
            (embedded_rows / sample_count) * (1.0 - (1.0 / len(unique_offsets))),
            4,
        )

    is_unstructured_prose = (
        mean_length >= _FREE_TEXT_MIN_AVG_LEN
        and multi_word_ratio >= 0.5
        and mean_entropy >= _FREE_TEXT_MIN_ENTROPY
    )

    signals = SignalEvidence(
        pass1_matched=base_pass1_matched,
        pass1_reason=base_pass1_reason,
        pass2_matched=(full_card_hits + full_pii_hits + embedded_hits) > 0,
        pass2_categories=sorted(detected_categories),
        pass2_embedded_hits=embedded_hits,
        pass3_mean_length=mean_length,
        pass3_shannon_entropy=mean_entropy,
        pass3_multi_offset_density=multi_offset_density,
        pass3_is_unstructured_prose=is_unstructured_prose,
        sample_count=sample_count,
    )

    # Never downgrade Pass 1 sensitive columns (PII_HIGH, FINANCIAL_CONFIDENTIAL, PSEUDO_KEY)
    if col_cls.tag != "PUBLIC":
        return col_cls.model_copy(update={"signals": signals})

    # Preserve Pass 1 free-text narrative columns as PUBLIC + is_free_text=True
    if col_cls.is_free_text and (
        is_unstructured_prose or mean_length >= _FREE_TEXT_MIN_AVG_LEN
    ):
        return col_cls.model_copy(update={"signals": signals})

    card_ratio = full_card_hits / sample_count
    full_sensitive_ratio = (full_card_hits + full_pii_hits) / sample_count
    embedded_ratio = embedded_rows / sample_count
    total_sensitive_ratio = (
        full_card_hits + full_pii_hits + embedded_rows
    ) / sample_count
    card_only_detected = detected_categories == {"card"}

    # Structured full-cell upgrade (pure cards -> FINANCIAL_CONFIDENTIAL; PII or mixed -> PII_HIGH)
    if full_sensitive_ratio >= _STRUCTURED_UPGRADE_THRESHOLD:
        if card_only_detected:
            return col_cls.model_copy(
                update={
                    "tag": "FINANCIAL_CONFIDENTIAL",
                    "is_free_text": False,
                    "is_numeric_financial": False,
                    "confidence": round(min(0.99, 0.75 + 0.25 * card_ratio), 4),
                    "pass_source": "PASS_2_CONTENT",
                    "reason": (
                        f"Pass 2 content match: {full_card_hits}/{sample_count} samples "
                        "match Luhn-valid card numbers"
                    ),
                    "signals": signals,
                }
            )
        if full_pii_labels:
            dominant_label = max(full_pii_labels, key=lambda key: full_pii_labels[key])
            detail = (
                f"structured {dominant_label}"
                if full_card_hits == 0
                else f"mixed card and {dominant_label} values"
            )
        else:
            detail = "mixed sensitive patterns"
        return col_cls.model_copy(
            update={
                "tag": "PII_HIGH",
                "is_free_text": False,
                "is_numeric_financial": False,
                "confidence": round(
                    min(0.99, 0.75 + 0.25 * full_sensitive_ratio), 4
                ),
                "pass_source": "PASS_2_CONTENT",
                "reason": (
                    f"Pass 2 content match: {full_card_hits + full_pii_hits}/{sample_count} "
                    f"samples match {detail}"
                ),
                "signals": signals,
            }
        )

    # Non-prose wrapped / mixed PII & card upgrade (single- or multi-offset)
    if (
        not is_unstructured_prose
        and total_sensitive_ratio >= _STRUCTURED_UPGRADE_THRESHOLD
    ) or (
        multi_offset_density == 0.0
        and embedded_ratio >= _STRUCTURED_UPGRADE_THRESHOLD
        and embedded_rows >= 2
    ):
        if embedded_cat_rows:
            dominant_cat = max(
                embedded_cat_rows,
                key=lambda cat: (embedded_cat_rows[cat], cat),
            )
        elif full_card_hits > 0:
            dominant_cat = "card"
        else:
            dominant_cat = next(iter(sorted(detected_categories)), "pii")
        upgraded_tag: SensitivityTag = (
            "FINANCIAL_CONFIDENTIAL" if card_only_detected else "PII_HIGH"
        )
        hit_count = full_card_hits + full_pii_hits + embedded_rows
        return col_cls.model_copy(
            update={
                "tag": upgraded_tag,
                "is_free_text": False,
                "is_numeric_financial": False,
                "confidence": round(
                    min(0.98, 0.72 + 0.25 * total_sensitive_ratio), 4
                ),
                "pass_source": "PASS_2_CONTENT",
                "reason": (
                    f"Pass 2 content match: {hit_count}/{sample_count} samples "
                    f"contain structured/wrapped '{dominant_cat}' pattern"
                ),
                "signals": signals,
            }
        )

    # Misnamed unstructured prose discovery (embedded PII in prose)
    if (
        not col_cls.is_free_text
        and is_unstructured_prose
        and embedded_hits > 0
    ):
        return col_cls.model_copy(
            update={
                "tag": "PUBLIC",
                "is_free_text": True,
                "is_numeric_financial": False,
                "confidence": 0.92,
                "pass_source": "PASS_3_STATISTICAL",
                "reason": (
                    "Pass 3 statistical match: unstructured prose "
                    f"(avg_len={mean_length:.1f}, entropy={mean_entropy:.2f}, "
                    f"multi_offset_density={multi_offset_density:.2f}) with "
                    f"{embedded_hits} embedded hits across {embedded_rows}/{sample_count} samples"
                ),
                "signals": signals,
            }
        )

    return col_cls.model_copy(update={"signals": signals})


def inspect_pass2_samples(
    engine: Engine,
    table_name: str,
    pk_cols: list[str],
    initial: list[ColumnClassification],
    sample_size: int = 100,
) -> list[ColumnClassification]:
    """Run deterministic ORDER BY <pk> LIMIT :n Pass 2/3 sample inspection for all columns."""
    if not initial:
        return []
    if sample_size <= 0:
        return [_evaluate_column_samples(col_cls, []) for col_cls in initial]

    col_exprs = [sa.column(col.column_name) for col in initial]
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

    samples_by_col: dict[str, list[object]] = {col.column_name: [] for col in initial}
    with engine.connect() as conn:
        result = conn.execute(stmt)
        for row in result.mappings():
            for col in initial:
                samples_by_col[col.column_name].append(row[col.column_name])

    return [
        _evaluate_column_samples(col_cls, samples_by_col[col_cls.column_name])
        for col_cls in initial
    ]


def _override_precedence_key(
    ov: ColumnOverrideRecord,
    index: int,
) -> tuple[int, float, str, int, int]:
    """Sort key ensuring newer updated_at / higher override_id / later index wins."""
    raw_ts = ov.updated_at.strip()
    normalized_ts = f"{raw_ts[:-1]}+00:00" if raw_ts.endswith("Z") else raw_ts
    try:
        dt = datetime.fromisoformat(normalized_ts)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        parsed_rank = (1, dt.timestamp(), "")
    except ValueError:
        parsed_rank = (0, 0.0, raw_ts)
    override_id_rank = ov.override_id if ov.override_id is not None else -1
    return (parsed_rank[0], parsed_rank[1], parsed_rank[2], override_id_rank, index)


def apply_catalog_overrides(
    catalog: SensitivityCatalog,
    overrides: list[ColumnOverrideRecord],
) -> SensitivityCatalog:
    """Return a new SensitivityCatalog with matching human-in-the-loop overrides applied."""
    if not overrides:
        return catalog.model_copy(deep=True)

    override_map: dict[tuple[str, str], tuple[tuple[int, float, str, int, int], ColumnOverrideRecord]] = {}
    for idx, ov in enumerate(overrides):
        if ov.dialect != catalog.dialect:
            continue
        key = (ov.table_name.strip().lower(), ov.column_name.strip().lower())
        rank = _override_precedence_key(ov, idx)
        existing = override_map.get(key)
        if existing is None or rank >= existing[0]:
            override_map[key] = (rank, ov)

    if not override_map:
        return catalog.model_copy(deep=True)

    updated_tables: dict[str, TableSchema] = {}
    for table_key, table_schema in catalog.tables.items():
        tbl_lower = table_schema.table_name.lower()
        updated_cols: list[ColumnClassification] = []
        for col in table_schema.columns:
            col_lower = col.column_name.lower()
            entry = override_map.get((tbl_lower, col_lower))
            if entry is None:
                updated_cols.append(col.model_copy(deep=True))
                continue
            ov = entry[1]

            resolved_free_text = (
                ov.is_free_text
                if ov.is_free_text is not None
                else (col.is_free_text if ov.tag == "PUBLIC" else False)
            )
            if ov.is_numeric_financial is not None:
                resolved_numeric_fin = ov.is_numeric_financial
            elif ov.tag == "FINANCIAL_CONFIDENTIAL":
                resolved_numeric_fin = (
                    col.is_numeric_financial
                    if col.tag == "FINANCIAL_CONFIDENTIAL"
                    else (
                        not _is_text_like_dtype(col.data_type)
                        and _is_strict_numeric_dtype(col.data_type)
                    )
                )
            else:
                resolved_numeric_fin = False

            preserved_signals = (
                col.signals.model_copy(deep=True)
                if col.signals is not None
                else None
            )
            updated_cols.append(
                col.model_copy(
                    update={
                        "tag": ov.tag,
                        "is_free_text": resolved_free_text,
                        "is_numeric_financial": resolved_numeric_fin,
                        "confidence": 1.0,
                        "pass_source": "HUMAN_OVERRIDE",
                        "reason": (
                            f"Human override by {ov.overridden_by} "
                            f"({ov.overridden_role}): {ov.reason}"
                        ),
                        "signals": preserved_signals,
                        "override_applied": True,
                        "override_reason": ov.reason,
                        "override_by": ov.overridden_by,
                        "override_at": ov.updated_at,
                    }
                )
            )

        updated_tables[table_key] = table_schema.model_copy(
            update={"columns": updated_cols}
        )

    return catalog.model_copy(update={"tables": updated_tables})


def build_catalog_graph(
    catalog: SensitivityCatalog,
    fk_edges: list[ForeignKeyEdge],
) -> CatalogGraphResponse:
    """Build a deterministic table-level sensitivity and foreign-key lineage graph."""
    nodes: list[CatalogGraphNode] = []
    for table_key in sorted(catalog.tables.keys(), key=str.lower):
        table_schema = catalog.tables[table_key]
        tag_counts: dict[SensitivityTag, int] = {
            tag: 0 for tag in _ALL_SENSITIVITY_TAGS
        }
        free_text_columns = 0
        override_count = 0
        for col in table_schema.columns:
            tag_counts[col.tag] = tag_counts.get(col.tag, 0) + 1
            if col.is_free_text:
                free_text_columns += 1
            if col.override_applied:
                override_count += 1

        nodes.append(
            CatalogGraphNode(
                table_name=table_schema.table_name.lower(),
                primary_keys=[pk.lower() for pk in table_schema.primary_keys],
                column_count=len(table_schema.columns),
                tag_counts=tag_counts,
                free_text_columns=free_text_columns,
                override_count=override_count,
            )
        )

    seen_edges: set[tuple[str, str, str, str, str | None]] = set()
    cleaned_edges: list[ForeignKeyEdge] = []
    for edge in fk_edges:
        src_tbl = edge.source_table.strip().lower()
        src_col = edge.source_column.strip().lower()
        tgt_tbl = edge.target_table.strip().lower()
        tgt_col = edge.target_column.strip().lower()
        cname = (
            edge.constraint_name.strip()
            if edge.constraint_name is not None and edge.constraint_name.strip()
            else None
        )
        if catalog.get_table(src_tbl) is None or catalog.get_table(tgt_tbl) is None:
            continue
        dedup_key = (src_tbl, src_col, tgt_tbl, tgt_col, cname)
        if dedup_key in seen_edges:
            continue
        seen_edges.add(dedup_key)
        cleaned_edges.append(
            ForeignKeyEdge(
                source_table=src_tbl,
                source_column=src_col,
                target_table=tgt_tbl,
                target_column=tgt_col,
                constraint_name=cname,
            )
        )

    sorted_edges = sorted(
        cleaned_edges,
        key=lambda e: (
            e.source_table,
            e.source_column,
            e.target_table,
            e.target_column,
            e.constraint_name or "",
        ),
    )

    return CatalogGraphResponse(
        dialect=catalog.dialect,
        generated_at=catalog.generated_at,
        nodes=nodes,
        edges=sorted_edges,
    )


def scan_database(
    engine: Engine,
    dialect: Dialect,
    sample_size: int = 100,
    overrides: list[ColumnOverrideRecord] | None = None,
) -> SensitivityCatalog:
    """Inspect live database schema, FKs, and bounded sample rows into a SensitivityCatalog."""
    from db.adapters import inspect_foreign_keys, inspect_schema

    raw_schema = inspect_schema(engine)
    fk_edges = inspect_foreign_keys(engine)
    fk_targets: dict[tuple[str, str], str] = {}
    for edge in fk_edges:
        key = (edge.source_table.lower(), edge.source_column.lower())
        target = f"{edge.target_table.lower()}.{edge.target_column.lower()}"
        if key in fk_targets:
            fk_targets[key] = f"{fk_targets[key]}, {target}"
        else:
            fk_targets[key] = target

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
                is_fk=((table_name.lower(), col_name.lower()) in fk_targets),
                fk_target=fk_targets.get((table_name.lower(), col_name.lower())),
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

    catalog = SensitivityCatalog(
        dialect=dialect,
        generated_at=datetime.now(timezone.utc).isoformat(),
        tables=tables,
    )
    if overrides:
        return apply_catalog_overrides(catalog, overrides)
    return catalog
