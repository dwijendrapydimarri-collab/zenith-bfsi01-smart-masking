"""Deterministic 9-table BFSI schema definition and database seeder."""

from __future__ import annotations

import argparse
import random
import re
import string
from decimal import Decimal
from typing import cast

from faker import Faker
from sqlalchemy import (
    Column,
    ForeignKey,
    Integer,
    MetaData,
    Numeric,
    String,
    Table,
    Text,
)
from sqlalchemy.engine import Engine

from core.config import load_settings
from core.models import Dialect
from db.adapters import build_dsn, create_seeder_engine

BATCH_SIZE = 5000
DEFAULT_TX_COUNT = 1000
FULL_TX_COUNT = 100_000

METADATA = MetaData()

branches_table = Table(
    "branches",
    METADATA,
    Column("branch_id", Integer, primary_key=True),
    Column("branch_code", String(16), nullable=False, unique=True),
    Column("branch_name", String(120), nullable=False),
    Column("city", String(64), nullable=False),
    Column("state", String(64), nullable=False),
    Column("ifsc_prefix", String(16), nullable=False),
    Column("created_at", String(32), nullable=False),
)

customers_table = Table(
    "customers",
    METADATA,
    Column("customer_id", Integer, primary_key=True),
    Column("branch_id", Integer, ForeignKey("branches.branch_id"), nullable=False),
    Column("full_name", String(120), nullable=False),
    Column("email", String(160), nullable=False),
    Column("phone", String(32), nullable=False),
    Column("dob", String(16), nullable=False),
    Column("address", String(255), nullable=False),
    Column("ssn", String(16), nullable=False),
    Column("salary", Numeric(14, 2), nullable=False),
    Column("segment", String(32), nullable=False),
    Column("created_at", String(32), nullable=False),
)

kyc_table = Table(
    "kyc",
    METADATA,
    Column("kyc_id", Integer, primary_key=True),
    Column(
        "customer_id",
        Integer,
        ForeignKey("customers.customer_id"),
        nullable=False,
        unique=True,
    ),
    Column("pan", String(16), nullable=False),
    Column("national_id", String(24), nullable=False),
    Column("passport_no", String(24), nullable=False),
    Column("verification_status", String(32), nullable=False),
    Column("verified_at", String(32), nullable=False),
)

accounts_table = Table(
    "accounts",
    METADATA,
    Column("account_id", Integer, primary_key=True),
    Column("customer_id", Integer, ForeignKey("customers.customer_id"), nullable=False),
    Column("branch_id", Integer, ForeignKey("branches.branch_id"), nullable=False),
    Column("account_number", String(32), nullable=False, unique=True),
    Column("account_type", String(24), nullable=False),
    Column("currency", String(8), nullable=False),
    Column("balance", Numeric(14, 2), nullable=False),
    Column("status", String(24), nullable=False),
    Column("opened_at", String(32), nullable=False),
)

cards_table = Table(
    "cards",
    METADATA,
    Column("card_id", Integer, primary_key=True),
    Column("account_id", Integer, ForeignKey("accounts.account_id"), nullable=False),
    Column("customer_id", Integer, ForeignKey("customers.customer_id"), nullable=False),
    Column("card_number", String(24), nullable=False),
    Column("cvv", String(8), nullable=False),
    Column("card_network", String(16), nullable=False),
    Column("expiry_ym", String(8), nullable=False),
    Column("status", String(24), nullable=False),
)

loans_table = Table(
    "loans",
    METADATA,
    Column("loan_id", Integer, primary_key=True),
    Column("customer_id", Integer, ForeignKey("customers.customer_id"), nullable=False),
    Column("branch_id", Integer, ForeignKey("branches.branch_id"), nullable=False),
    Column("loan_type", String(32), nullable=False),
    Column("principal_amount", Numeric(14, 2), nullable=False),
    Column("interest_rate", Numeric(6, 2), nullable=False),
    Column("tenure_months", Integer, nullable=False),
    Column("status", String(24), nullable=False),
)

beneficiaries_table = Table(
    "beneficiaries",
    METADATA,
    Column("beneficiary_id", Integer, primary_key=True),
    Column("customer_id", Integer, ForeignKey("customers.customer_id"), nullable=False),
    Column("beneficiary_name", String(120), nullable=False),
    Column("iban", String(34), nullable=False),
    Column("ifsc_code", String(16), nullable=False),
    Column("bank_name", String(80), nullable=False),
    Column("relationship", String(32), nullable=False),
)

transactions_table = Table(
    "transactions",
    METADATA,
    Column("txn_id", Integer, primary_key=True),
    Column("account_id", Integer, ForeignKey("accounts.account_id"), nullable=False),
    Column("txn_type", String(16), nullable=False),
    Column("amount", Numeric(14, 2), nullable=False),
    Column("currency", String(8), nullable=False),
    Column("merchant_category", String(48), nullable=False),
    Column("channel", String(24), nullable=False),
    Column("txn_timestamp", String(32), nullable=False),
)

support_tickets_table = Table(
    "support_tickets",
    METADATA,
    Column("ticket_id", Integer, primary_key=True),
    Column("customer_id", Integer, ForeignKey("customers.customer_id"), nullable=False),
    Column("account_id", Integer, ForeignKey("accounts.account_id"), nullable=False),
    Column("category", String(48), nullable=False),
    Column("priority", String(16), nullable=False),
    Column("status", String(24), nullable=False),
    Column("description", Text, nullable=False),
    Column("created_at", String(32), nullable=False),
)

_CITIES_AND_STATES: tuple[tuple[str, str], ...] = (
    ("Mumbai", "MH"),
    ("Bengaluru", "KA"),
    ("Delhi", "DL"),
    ("Hyderabad", "TS"),
    ("Chennai", "TN"),
    ("Pune", "MH"),
    ("New York", "NY"),
    ("Chicago", "IL"),
    ("San Francisco", "CA"),
    ("Austin", "TX"),
)

_SEGMENTS: tuple[str, ...] = ("RETAIL", "WEALTH", "PRIORITY", "SME")
_KYC_STATUSES: tuple[str, ...] = ("VERIFIED", "VERIFIED", "VERIFIED", "PENDING", "EDD")
_ACCOUNT_TYPES: tuple[str, ...] = ("SAVINGS", "CHECKING", "SALARY", "NRI")
_ACCOUNT_STATUSES: tuple[str, ...] = ("ACTIVE", "ACTIVE", "ACTIVE", "FROZEN", "DORMANT")
_CARD_PREFIXES: tuple[tuple[str, str], ...] = (("4111", "VISA"), ("5500", "MASTERCARD"))
_CARD_STATUSES: tuple[str, ...] = ("ACTIVE", "ACTIVE", "ACTIVE", "BLOCKED", "EXPIRED")
_LOAN_TYPES: tuple[str, ...] = ("HOME", "PERSONAL", "AUTO", "EDUCATION")
_LOAN_STATUSES: tuple[str, ...] = ("CURRENT", "CURRENT", "CLOSED", "DELINQUENT")
_TENURES: tuple[int, ...] = (12, 24, 36, 60, 120, 240)
_BANKS: tuple[str, ...] = (
    "Zenith National Bank",
    "Meridian Trust",
    "Apex Commercial Bank",
    "Crestline Savings",
    "Horizon Federal",
)
_RELATIONSHIPS: tuple[str, ...] = ("FAMILY", "VENDOR", "SELF", "OTHER")
_TXN_TYPES: tuple[str, ...] = ("DEBIT", "CREDIT", "TRANSFER", "ATM")
_MERCHANT_CATEGORIES: tuple[str, ...] = (
    "GROCERIES",
    "UTILITIES",
    "TRAVEL",
    "POS",
    "PAYROLL",
    "ECOMMERCE",
    "HEALTHCARE",
)
_CHANNELS: tuple[str, ...] = ("UPI", "NEFT", "CARD", "ATM", "WEB")
_TICKET_CATEGORIES: tuple[str, ...] = (
    "CARD_DISPUTE",
    "KYC_UPDATE",
    "WIRE_DELAY",
    "LOGIN_ISSUE",
    "FEE_WAIVER",
)
_TICKET_PRIORITIES: tuple[str, ...] = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
_TICKET_STATUSES: tuple[str, ...] = ("OPEN", "IN_PROGRESS", "RESOLVED", "ESCALATED")
_SSN_AREAS: tuple[int, ...] = tuple(
    [a for a in range(100, 666)] + [a for a in range(667, 899)]
)


def _luhn_check_digit(partial_digits: str) -> int:
    """Compute the Luhn check digit for a 15-digit card prefix."""
    total = 0
    # In a 16-digit card number, even 0-based indices are doubled from the right.
    for idx, ch in enumerate(partial_digits):
        digit = int(ch)
        if idx % 2 == 0:
            doubled = digit * 2
            total += doubled - 9 if doubled > 9 else doubled
        else:
            total += digit
    return (10 - (total % 10)) % 10


def generate_luhn_card(rng: random.Random, prefix: str = "4111") -> str:
    """Generate a Luhn-valid 16-digit payment card formatted as XXXX-XXXX-XXXX-XXXX."""
    clean_prefix = "".join(ch for ch in prefix if ch.isdigit())
    if len(clean_prefix) >= 16:
        raise ValueError(f"Card prefix too long: {prefix!r}")
    body = clean_prefix + "".join(
        str(rng.randint(0, 9)) for _ in range(15 - len(clean_prefix))
    )
    full_digits = f"{body}{_luhn_check_digit(body)}"
    return f"{full_digits[0:4]}-{full_digits[4:8]}-{full_digits[8:12]}-{full_digits[12:16]}"


def generate_pan(rng: random.Random) -> str:
    """Generate a synthetic Indian PAN matching [A-Z]{5}[0-9]{4}[A-Z]."""
    first3 = "".join(rng.choice(string.ascii_uppercase) for _ in range(3))
    fourth = rng.choice("PCHFATBLJG")
    fifth = rng.choice(string.ascii_uppercase)
    digits = f"{rng.randint(1000, 9999)}"
    suffix = rng.choice(string.ascii_uppercase)
    return f"{first3}{fourth}{fifth}{digits}{suffix}"


def generate_ssn(rng: random.Random) -> str:
    """Generate a synthetic SSN formatted as XXX-XX-XXXX."""
    area = rng.choice(_SSN_AREAS)
    group = rng.randint(10, 99)
    serial = rng.randint(1000, 9999)
    return f"{area:03d}-{group:02d}-{serial:04d}"


def generate_aadhaar(rng: random.Random) -> str:
    """Generate a synthetic 12-digit Aadhaar-style national ID (XXXX-XXXX-XXXX)."""
    first = rng.randint(2, 9) * 1000 + rng.randint(100, 999)
    second = rng.randint(1000, 9999)
    third = rng.randint(1000, 9999)
    return f"{first:04d}-{second:04d}-{third:04d}"


def generate_phone(rng: random.Random) -> str:
    """Generate a synthetic deterministic US or India phone number."""
    if rng.random() < 0.5:
        return f"+91-9{rng.randint(100000000, 999999999)}"
    return f"+1-{rng.randint(201, 899)}-555-{rng.randint(1000, 9999)}"


def generate_iban(rng: random.Random) -> str:
    """Generate a synthetic IBAN string."""
    check = rng.randint(10, 99)
    bank_code = rng.randint(10000000, 99999999)
    acct_code = rng.randint(1000000000, 9999999999)
    return f"DE{check:02d}{bank_code:08d}{acct_code:010d}"


def _generate_money(rng: random.Random, low: int, high: int) -> Decimal:
    """Generate a quantized 2-decimal monetary Decimal with non-zero cents."""
    whole = rng.randint(low, high)
    cents = rng.randint(1, 99)
    return Decimal(f"{whole}.{cents:02d}")


def _generate_iso_timestamp(
    rng: random.Random, *, year_start: int = 2023, year_end: int = 2026
) -> str:
    """Generate a deterministic ISO-8601 UTC timestamp string."""
    year = rng.randint(year_start, year_end)
    month = rng.randint(1, 12)
    day = rng.randint(1, 28)
    hour = rng.randint(0, 23)
    minute = rng.randint(0, 59)
    second = rng.randint(0, 59)
    return f"{year:04d}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{second:02d}Z"


def generate_support_description(
    rng: random.Random,
    card: str,
    pan: str,
    email: str,
    phone: str,
    national_id: str,
) -> str:
    """Generate realistic multi-sentence ticket prose embedding sensitive PII/PCI."""
    templates = (
        (
            f"Customer called from {phone} regarding an unrecognized POS hold on card "
            f"{card}. Verified KYC PAN {pan} and national ID {national_id}; send "
            f"provisional dispute credit notice to {email}."
        ),
        (
            f"PAN {pan} update requested for primary profile; customer confirmed identity "
            f"using national ID {national_id}. Please reach out at {email} or {phone} "
            f"once replacement card {card} is dispatched."
        ),
        (
            f"Dispute opened via mobile banking by {email}: international merchant charged "
            f"card {card} twice during checkout. Callback number {phone} logged alongside "
            f"national ID {national_id} and tax PAN {pan}."
        ),
        (
            f"National ID {national_id} verification stalled while onboarding wire limits. "
            f"Applicant emailed {email} from phone {phone} attaching PAN {pan} and "
            f"requesting card {card} activation."
        ),
        (
            f"Card {card} was temporarily flagged for velocity review after an online "
            f"purchase. Holder verified via {phone}, confirmed PAN {pan} and ID "
            f"{national_id}, and asked for confirmation at {email}."
        ),
    )
    return rng.choice(templates)


def _slug_email(full_name: str, idx: int) -> str:
    """Create a deterministic safe synthetic email from a generated full name."""
    cleaned = re.sub(r"[^a-z0-9]+", ".", full_name.lower()).strip(".")
    if not cleaned:
        cleaned = f"customer.{idx}"
    return f"{cleaned}.{idx}@example.com"


def _resolve_table_counts(tx_count: int) -> dict[str, int]:
    """Compute proportional parent and child table counts for the requested tx_count."""
    if tx_count <= 0:
        raise ValueError(f"tx_count must be positive, got {tx_count}")
    if tx_count == DEFAULT_TX_COUNT:
        return {
            "branches": 20,
            "customers": 200,
            "kyc": 200,
            "accounts": 300,
            "cards": 250,
            "loans": 120,
            "beneficiaries": 250,
            "transactions": DEFAULT_TX_COUNT,
            "support_tickets": 250,
        }
    if tx_count == FULL_TX_COUNT:
        return {
            "branches": 50,
            "customers": 5000,
            "kyc": 5000,
            "accounts": 8000,
            "cards": 6000,
            "loans": 2500,
            "beneficiaries": 5000,
            "transactions": FULL_TX_COUNT,
            "support_tickets": 5000,
        }

    scale = tx_count / float(DEFAULT_TX_COUNT)
    customers = max(1, min(5000, round(200 * scale)))
    return {
        "branches": max(1, min(50, round(20 * scale))),
        "customers": customers,
        "kyc": customers,
        "accounts": max(customers, min(8000, round(300 * scale))),
        "cards": max(1, min(6000, round(250 * scale))),
        "loans": max(1, min(2500, round(120 * scale))),
        "beneficiaries": max(1, min(5000, round(250 * scale))),
        "transactions": tx_count,
        "support_tickets": max(1, min(5000, round(250 * scale))),
    }


def _insert_in_batches(
    engine: Engine,
    table: Table,
    rows: list[dict[str, object]],
    *,
    batch_size: int = BATCH_SIZE,
) -> None:
    """Execute chunked SQLAlchemy Core batch inserts inside a transaction."""
    if not rows:
        return
    with engine.begin() as conn:
        for start in range(0, len(rows), batch_size):
            conn.execute(table.insert(), rows[start : start + batch_size])


def seed_database(
    engine: Engine, *, tx_count: int = DEFAULT_TX_COUNT, seed: int = 2026
) -> dict[str, int]:
    """Drop, recreate, and deterministically seed all 9 BFSI tables."""
    rng = random.Random(seed)
    Faker.seed(seed)
    fake = Faker()
    fake.seed_instance(seed)

    counts = _resolve_table_counts(tx_count)

    METADATA.drop_all(engine)
    METADATA.create_all(engine)

    # 1. Branches
    branch_rows: list[dict[str, object]] = []
    branch_ifscs: dict[int, str] = {}
    for branch_id in range(1, counts["branches"] + 1):
        city, state = _CITIES_AND_STATES[(branch_id - 1) % len(_CITIES_AND_STATES)]
        ifsc_prefix = f"ZENB{branch_id:05d}"
        branch_ifscs[branch_id] = ifsc_prefix
        branch_rows.append(
            {
                "branch_id": branch_id,
                "branch_code": f"BR{branch_id:04d}",
                "branch_name": f"{city} Central Branch {branch_id}",
                "city": city,
                "state": state,
                "ifsc_prefix": ifsc_prefix,
                "created_at": _generate_iso_timestamp(
                    rng, year_start=2020, year_end=2022
                ),
            }
        )
    _insert_in_batches(engine, branches_table, branch_rows)

    # 2. Customers & 3. KYC
    customer_rows: list[dict[str, object]] = []
    kyc_rows: list[dict[str, object]] = []
    customer_branch: dict[int, int] = {}
    customer_email: dict[int, str] = {}
    customer_phone: dict[int, str] = {}
    customer_pan: dict[int, str] = {}
    customer_national_id: dict[int, str] = {}

    for customer_id in range(1, counts["customers"] + 1):
        branch_id = ((customer_id - 1) % counts["branches"]) + 1
        full_name = fake.name()
        email = _slug_email(full_name, customer_id)
        phone = generate_phone(rng)
        dob = (
            f"{rng.randint(1958, 2002):04d}-"
            f"{rng.randint(1, 12):02d}-"
            f"{rng.randint(1, 28):02d}"
        )
        address = fake.address().replace("\n", ", ")
        ssn = generate_ssn(rng)
        pan = generate_pan(rng)
        national_id = generate_aadhaar(rng)

        customer_branch[customer_id] = branch_id
        customer_email[customer_id] = email
        customer_phone[customer_id] = phone
        customer_pan[customer_id] = pan
        customer_national_id[customer_id] = national_id

        customer_rows.append(
            {
                "customer_id": customer_id,
                "branch_id": branch_id,
                "full_name": full_name,
                "email": email,
                "phone": phone,
                "dob": dob,
                "address": address[:255],
                "ssn": ssn,
                "salary": _generate_money(rng, 25000, 240000),
                "segment": rng.choice(_SEGMENTS),
                "created_at": _generate_iso_timestamp(
                    rng, year_start=2021, year_end=2024
                ),
            }
        )
        kyc_rows.append(
            {
                "kyc_id": customer_id,
                "customer_id": customer_id,
                "pan": pan,
                "national_id": national_id,
                "passport_no": f"Z{rng.randint(1000000, 9999999)}",
                "verification_status": rng.choice(_KYC_STATUSES),
                "verified_at": _generate_iso_timestamp(
                    rng, year_start=2022, year_end=2025
                ),
            }
        )
    _insert_in_batches(engine, customers_table, customer_rows)
    _insert_in_batches(engine, kyc_table, kyc_rows)

    # 4. Accounts (guarantee each customer gets >= 1 account when accounts >= customers)
    account_rows: list[dict[str, object]] = []
    account_customer: dict[int, int] = {}
    for account_id in range(1, counts["accounts"] + 1):
        if account_id <= counts["customers"]:
            customer_id = account_id
        else:
            customer_id = rng.randint(1, counts["customers"])
        branch_id = customer_branch[customer_id]
        account_customer[account_id] = customer_id
        account_rows.append(
            {
                "account_id": account_id,
                "customer_id": customer_id,
                "branch_id": branch_id,
                "account_number": f"501{account_id:08d}",
                "account_type": rng.choice(_ACCOUNT_TYPES),
                "currency": "INR" if account_id % 3 != 0 else "USD",
                "balance": _generate_money(rng, 150, 480000),
                "status": rng.choice(_ACCOUNT_STATUSES),
                "opened_at": _generate_iso_timestamp(
                    rng, year_start=2021, year_end=2025
                ),
            }
        )
    _insert_in_batches(engine, accounts_table, account_rows)

    # 5. Cards
    card_rows: list[dict[str, object]] = []
    account_card_number: dict[int, str] = {}
    for card_id in range(1, counts["cards"] + 1):
        account_id = ((card_id - 1) % counts["accounts"]) + 1
        customer_id = account_customer[account_id]
        prefix, network = rng.choice(_CARD_PREFIXES)
        card_number = generate_luhn_card(rng, prefix=prefix)
        account_card_number.setdefault(account_id, card_number)
        card_rows.append(
            {
                "card_id": card_id,
                "account_id": account_id,
                "customer_id": customer_id,
                "card_number": card_number,
                "cvv": f"{rng.randint(100, 999):03d}",
                "card_network": network,
                "expiry_ym": f"{rng.randint(2026, 2031):04d}-{rng.randint(1, 12):02d}",
                "status": rng.choice(_CARD_STATUSES),
            }
        )
    _insert_in_batches(engine, cards_table, card_rows)

    # 6. Loans
    loan_rows: list[dict[str, object]] = []
    for loan_id in range(1, counts["loans"] + 1):
        customer_id = rng.randint(1, counts["customers"])
        branch_id = customer_branch[customer_id]
        loan_rows.append(
            {
                "loan_id": loan_id,
                "customer_id": customer_id,
                "branch_id": branch_id,
                "loan_type": rng.choice(_LOAN_TYPES),
                "principal_amount": _generate_money(rng, 5000, 350000),
                "interest_rate": _generate_money(rng, 6, 15),
                "tenure_months": rng.choice(_TENURES),
                "status": rng.choice(_LOAN_STATUSES),
            }
        )
    _insert_in_batches(engine, loans_table, loan_rows)

    # 7. Beneficiaries
    beneficiary_rows: list[dict[str, object]] = []
    for beneficiary_id in range(1, counts["beneficiaries"] + 1):
        customer_id = rng.randint(1, counts["customers"])
        branch_id = customer_branch[customer_id]
        ifsc_prefix = branch_ifscs[branch_id]
        beneficiary_rows.append(
            {
                "beneficiary_id": beneficiary_id,
                "customer_id": customer_id,
                "beneficiary_name": fake.name(),
                "iban": generate_iban(rng),
                "ifsc_code": f"{ifsc_prefix}{rng.randint(10, 99):02d}",
                "bank_name": rng.choice(_BANKS),
                "relationship": rng.choice(_RELATIONSHIPS),
            }
        )
    _insert_in_batches(engine, beneficiaries_table, beneficiary_rows)

    # 8. Transactions (streamed in 5000-row batches without materializing all rows)
    tx_total = counts["transactions"]
    with engine.begin() as conn:
        for batch_start in range(1, tx_total + 1, BATCH_SIZE):
            batch_end = min(tx_total + 1, batch_start + BATCH_SIZE)
            tx_batch: list[dict[str, object]] = []
            for txn_id in range(batch_start, batch_end):
                account_id = ((txn_id - 1) % counts["accounts"]) + 1
                tx_batch.append(
                    {
                        "txn_id": txn_id,
                        "account_id": account_id,
                        "txn_type": rng.choice(_TXN_TYPES),
                        "amount": _generate_money(rng, 5, 25000),
                        "currency": "INR" if account_id % 3 != 0 else "USD",
                        "merchant_category": rng.choice(_MERCHANT_CATEGORIES),
                        "channel": rng.choice(_CHANNELS),
                        "txn_timestamp": _generate_iso_timestamp(
                            rng, year_start=2024, year_end=2026
                        ),
                    }
                )
            conn.execute(transactions_table.insert(), tx_batch)

    # 9. Support Tickets (explicitly embeds Luhn cards, PAN, email, phone, national ID)
    ticket_rows: list[dict[str, object]] = []
    accounts_with_cards = list(account_card_number.keys())
    for ticket_id in range(1, counts["support_tickets"] + 1):
        if accounts_with_cards:
            account_id = accounts_with_cards[(ticket_id - 1) % len(accounts_with_cards)]
            card_num = account_card_number[account_id]
        else:
            account_id = ((ticket_id - 1) % counts["accounts"]) + 1
            card_num = generate_luhn_card(rng, prefix="4111")
        customer_id = account_customer[account_id]
        description = generate_support_description(
            rng,
            card=card_num,
            pan=customer_pan[customer_id],
            email=customer_email[customer_id],
            phone=customer_phone[customer_id],
            national_id=customer_national_id[customer_id],
        )
        ticket_rows.append(
            {
                "ticket_id": ticket_id,
                "customer_id": customer_id,
                "account_id": account_id,
                "category": rng.choice(_TICKET_CATEGORIES),
                "priority": rng.choice(_TICKET_PRIORITIES),
                "status": rng.choice(_TICKET_STATUSES),
                "description": description,
                "created_at": _generate_iso_timestamp(
                    rng, year_start=2025, year_end=2026
                ),
            }
        )
    _insert_in_batches(engine, support_tickets_table, ticket_rows)

    return counts


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI options for database seeding."""
    parser = argparse.ArgumentParser(
        description="Seed deterministic 9-table BFSI schema for ZENITH BFSI-01."
    )
    parser.add_argument(
        "--dialect",
        choices=("all", "sqlite", "postgres", "mysql"),
        default="sqlite",
        help="Target database dialect to seed (default: sqlite).",
    )
    parser.add_argument(
        "--full",
        action="store_true",
        help="Seed full benchmark scale (100,000 transactions).",
    )
    parser.add_argument(
        "--tx-count",
        type=int,
        default=None,
        help="Optional override for transaction row count.",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=2026,
        help="Deterministic PRNG seed (default: 2026).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    """CLI entrypoint for seeding sqlite, postgres, and/or mysql targets."""
    args = _parse_args(argv)
    settings = load_settings()

    if args.tx_count is not None:
        tx_count = int(args.tx_count)
    elif args.full:
        tx_count = FULL_TX_COUNT
    else:
        tx_count = DEFAULT_TX_COUNT

    targets: tuple[Dialect, ...]
    if args.dialect == "all":
        targets = ("sqlite", "postgres", "mysql")
    else:
        targets = (cast(Dialect, args.dialect),)

    for dialect in targets:
        dsn = build_dsn(dialect, settings, read_only=False)
        engine = create_seeder_engine(dialect, dsn)
        try:
            counts = seed_database(engine, tx_count=tx_count, seed=int(args.seed))
            print(f"[{dialect}] seeded rows: {counts}")
        finally:
            engine.dispose()


if __name__ == "__main__":
    main()
