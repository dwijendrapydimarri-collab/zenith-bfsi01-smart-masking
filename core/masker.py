"""Deterministic role-based masking and free-text PII scrubbing."""

from __future__ import annotations

import hashlib
import re
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Final

from core.models import CellValue, ProjectedColumn, Role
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
)

_CVV_COLUMN_NAMES: Final[frozenset[str]] = frozenset(
    {"cvv", "cvc", "cvv2", "security_code", "card_pin", "pin"}
)
_CARD_COLUMN_NAMES: Final[frozenset[str]] = frozenset(
    {"card_number", "card_no", "cc_number"}
)
_IBAN_COLUMN_NAMES: Final[frozenset[str]] = frozenset({"iban", "iban_number"})
_ACCOUNT_NUMBER_COLUMN_NAMES: Final[frozenset[str]] = frozenset(
    {"account_number", "acct_number", "acct_no", "bank_account_number"}
)
_NUMERIC_FINANCIAL_COLUMN_NAMES: Final[frozenset[str]] = frozenset(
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


def salted_sha256(value: str, salt: str) -> str:
    """Return deterministic salted SHA-256 hex digest of value."""
    payload = f"{salt}:{value}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def mask_card_number(value: str) -> str:
    """Format a payment card number as a partial mask (e.g. 4111-XXXX-XXXX-1111)."""
    digits = re.sub(r"\D", "", value)
    if len(digits) == 16:
        return f"{digits[:4]}-XXXX-XXXX-{digits[-4:]}"
    if len(digits) >= 8:
        return f"{digits[:4]}-{'X' * (len(digits) - 8)}-{digits[-4:]}"
    return "XXXX"


def mask_iban(value: str) -> str:
    """Partially mask an IBAN while keeping country/check prefix and last 4 characters."""
    compact = re.sub(r"\s+", "", value.strip())
    if len(compact) <= 4:
        return "XXXX"
    if len(compact) <= 8:
        return f"{compact[:2]}{'X' * (len(compact) - 2)}"
    return f"{compact[:4]}{'X' * (len(compact) - 8)}{compact[-4:]}"


def mask_account_number(value: str) -> str:
    """Partially mask an account or routing identifier, preserving only last 4 chars."""
    cleaned = value.strip()
    if len(cleaned) <= 4:
        return "XXXX"
    return f"{'X' * (len(cleaned) - 4)}{cleaned[-4:]}"


def mask_email(value: str) -> str:
    """Partially mask an email address while retaining domain context."""
    cleaned = value.strip()
    if "@" not in cleaned:
        return "***"
    local, domain = cleaned.split("@", 1)
    if not local or not domain:
        return "***"
    return f"{local[0]}***@{domain}"


def mask_phone(value: str) -> str:
    """Mask all phone digits except the trailing 4 digits, keeping formatting."""
    total_digits = sum(ch.isdigit() for ch in value)
    if total_digits <= 4:
        return re.sub(r"\d", "X", value)
    to_mask = total_digits - 4
    chars: list[str] = []
    for ch in value:
        if ch.isdigit() and to_mask > 0:
            chars.append("X")
            to_mask -= 1
        else:
            chars.append(ch)
    return "".join(chars)


def bucket_numeric_amount(value: int | float | Decimal | str, column_name: str) -> str:
    """Bucket monetary figures deterministically using Decimal comparisons or redact salary."""
    if "salary" in column_name.lower():
        return "[REDACTED]"
    if isinstance(value, bool):
        return "[REDACTED]"
    try:
        amount = value if isinstance(value, Decimal) else Decimal(str(value))
    except (InvalidOperation, ValueError, TypeError):
        return "[REDACTED]"
    if not amount.is_finite():
        return "[REDACTED]"
    if amount < Decimal("0"):
        return "<0"
    if amount < Decimal("1000"):
        return "0-1K"
    if amount < Decimal("10000"):
        return "1K-10K"
    if amount < Decimal("50000"):
        return "10K-50K"
    if amount < Decimal("250000"):
        return "50K-250K"
    return "250K+"


def _replace_luhn_card(match: re.Match[str]) -> str:
    token = match.group(0)
    return "[CARD_REDACTED]" if is_luhn_valid(token) else token


def _replace_intl_phone(match: re.Match[str]) -> str:
    token = match.group(0)
    return "[PHONE_REDACTED]" if is_valid_intl_phone_match(token) else token


def scrub_free_text(text: str) -> str:
    """Deterministically redact emails, Luhn cards, PANs, SSN/Aadhaar, and phones from prose."""
    if not text:
        return text
    scrubbed = EMAIL_EMBEDDED_RE.sub("[EMAIL_REDACTED]", text)
    scrubbed = CARD_EMBEDDED_RE.sub(_replace_luhn_card, scrubbed)
    scrubbed = PAN_EMBEDDED_RE.sub("[PAN_REDACTED]", scrubbed)
    scrubbed = SSN_EMBEDDED_RE.sub("[ID_REDACTED]", scrubbed)
    scrubbed = AADHAAR_EMBEDDED_RE.sub("[ID_REDACTED]", scrubbed)
    scrubbed = PHONE_INTL_RE.sub(_replace_intl_phone, scrubbed)
    scrubbed = PHONE_FORMATTED_RE.sub("[PHONE_REDACTED]", scrubbed)
    scrubbed = PHONE_LOCAL_RE.sub("[PHONE_REDACTED]", scrubbed)
    return scrubbed


def _normalize_two_decimals(value: int | float | Decimal | str) -> str:
    """Quantize a numeric financial value to a canonical fixed-2-decimal string."""
    if isinstance(value, bool):
        return str(value)
    try:
        dec = value if isinstance(value, Decimal) else Decimal(str(value))
        if not dec.is_finite():
            return value if isinstance(value, str) else str(value)
        quantized = dec.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    except (InvalidOperation, ValueError, TypeError):
        return value if isinstance(value, str) else str(value)
    if quantized.is_zero():
        return "0.00"
    return f"{quantized:f}"


def _projection_col_names(projection: ProjectedColumn) -> set[str]:
    if projection.sources:
        return {src.column.lower() for src in projection.sources}
    return {projection.output_name.lower()}


def _is_numeric_financial_projection(
    projection: ProjectedColumn,
    col_names: set[str],
    value: CellValue | Decimal,
) -> bool:
    if projection.is_numeric_financial:
        return True
    if col_names & (
        _CARD_COLUMN_NAMES
        | _IBAN_COLUMN_NAMES
        | _ACCOUNT_NUMBER_COLUMN_NAMES
        | _CVV_COLUMN_NAMES
    ):
        return False
    if col_names & _NUMERIC_FINANCIAL_COLUMN_NAMES:
        return isinstance(value, (int, float, Decimal, str)) and not isinstance(value, bool)
    return False


def _is_column_masked(projection: ProjectedColumn, role: Role) -> bool:
    """Return True if the projection undergoes masking or scrubbing under the given role."""
    if role == "dba":
        return False
    if projection.effective_tag in ("PII_HIGH", "PSEUDO_KEY"):
        return True
    if projection.effective_tag == "FINANCIAL_CONFIDENTIAL":
        if role == "support":
            return True
        return not projection.is_numeric_financial
    return projection.is_free_text


def _mask_cell(
    value: CellValue | Decimal,
    projection: ProjectedColumn,
    role: Role,
    mask_salt: str,
) -> CellValue:
    """Apply role-specific masking or scrubbing to a single result cell."""
    if value is None:
        return None

    tag = projection.effective_tag
    col_names = _projection_col_names(projection)

    if role == "dba":
        if (
            tag == "FINANCIAL_CONFIDENTIAL"
            and not (
                col_names & _CVV_COLUMN_NAMES
                or any("cvv" in name or "cvc" in name for name in col_names)
            )
            and _is_numeric_financial_projection(projection, col_names, value)
            and isinstance(value, (int, float, Decimal, str))
            and not isinstance(value, bool)
        ):
            return _normalize_two_decimals(value)
        return value if not isinstance(value, Decimal) else str(value)

    if tag in ("PII_HIGH", "PSEUDO_KEY"):
        if role == "support":
            return "[REDACTED]"
        return salted_sha256(str(value), mask_salt)

    if tag == "FINANCIAL_CONFIDENTIAL":
        if col_names & _CVV_COLUMN_NAMES or any("cvv" in name or "cvc" in name for name in col_names):
            return "[REDACTED]"

        if _is_numeric_financial_projection(projection, col_names, value):
            if role == "support":
                if isinstance(value, bool) or not isinstance(value, (int, float, Decimal, str)):
                    return "[REDACTED]"
                salary_col = next(
                    (name for name in col_names if "salary" in name),
                    projection.sources[0].column if projection.sources else projection.output_name,
                )
                return bucket_numeric_amount(value, salary_col)
            if isinstance(value, (int, float, Decimal, str)) and not isinstance(value, bool):
                return _normalize_two_decimals(value)
            return value if not isinstance(value, Decimal) else str(value)

        text_val = str(value)
        if col_names & _ACCOUNT_NUMBER_COLUMN_NAMES:
            if role == "analyst":
                return salted_sha256(text_val, mask_salt)
            return mask_account_number(text_val)
        if col_names & _IBAN_COLUMN_NAMES:
            return mask_iban(text_val)
        if col_names & _CARD_COLUMN_NAMES or any("card" in name for name in col_names) or is_luhn_valid(text_val):
            return mask_card_number(text_val)
        return mask_account_number(text_val)

    if projection.is_free_text:
        return scrub_free_text(str(value))

    return value if not isinstance(value, Decimal) else str(value)


def apply_masking(
    rows: list[dict[str, CellValue]],
    projections: list[ProjectedColumn],
    role: Role,
    mask_salt: str,
) -> tuple[list[dict[str, CellValue]], list[str]]:
    """Mask and scrub query result rows according to role policy and AST lineage."""
    masked_columns: list[str] = []
    seen_masked: set[str] = set()
    for proj in projections:
        if _is_column_masked(proj, role) and proj.output_name not in seen_masked:
            masked_columns.append(proj.output_name)
            seen_masked.add(proj.output_name)

    proj_by_name: dict[str, ProjectedColumn] = {
        proj.output_name: proj for proj in projections
    }
    proj_by_lower: dict[str, ProjectedColumn] = {
        proj.output_name.lower(): proj for proj in projections
    }

    masked_rows: list[dict[str, CellValue]] = []
    for row in rows:
        new_row: dict[str, CellValue] = {}
        for key, raw_val in row.items():
            proj = proj_by_name.get(key) or proj_by_lower.get(key.lower())
            if proj is None:
                new_row[key] = raw_val
            else:
                new_row[key] = _mask_cell(raw_val, proj, role, mask_salt)
        masked_rows.append(new_row)

    return masked_rows, masked_columns
