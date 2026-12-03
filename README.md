# ZENITH 2K26 BFSI-01 — Deterministic SQL Masking & Anti-Exfiltration Proxy

[![ZENITH BFSI-01 3-Backend Parity & Security CI](https://github.com/dwijendrapydimarri-collab/zenith-bfsi01-smart-masking/actions/workflows/ci.yml/badge.svg)](https://github.com/dwijendrapydimarri-collab/zenith-bfsi01-smart-masking/actions/workflows/ci.yml)

A deterministic, zero-mutation, role-aware SQL data masking and anti-exfiltration proxy for Banking, Financial Services, and Insurance (BFSI) workloads across **SQLite**, **PostgreSQL**, and **MySQL**.

Every query is parsed via `sqlglot` Abstract Syntax Tree (AST) lineage before hitting a read-only database engine, guarded against side-channel extraction probes, masked/scrubbed per role, and logged in an isolated, tamper-evident hash-chained SQLite audit store (`data/audit.db`). **Zero LLMs or external AI APIs** are used anywhere at runtime.

---

## Architecture

![ZENITH 2K26 BFSI-01 Architecture](docs/architecture.png)

```mermaid
flowchart TD
    Caller["Client (Streamlit / Bruno / REST)"] --> API["api/app.py (FastAPI + Pydantic v2)"]
    API --> Catalog["core/scanner.py (Dual-Pass Auto-Tagger)"]
    API --> Guard["core/ast_guard.py (sqlglot AST Lineage + Policy Guard)"]
    Catalog --> Guard
    Guard -- "Blocked (DDL/DML/Probe/PII Predicate)" --> Audit["core/audit.py (Isolated audit.db Hash Chain)"]
    Audit --> Reject["HTTP 403 QueryResponse (blocked=true)"]
    Guard -- "Allowed + Expanded Columns + Lineage" --> Adapter["db/adapters.py (Read-Only SQLAlchemy Engine)"]
    Adapter --> DB[("SQLite / PostgreSQL / MySQL")]
    DB --> Masker["core/masker.py (RBAC Masking + Free-Text Scrubbing)"]
    Masker --> Audit
    Masker --> Allow["HTTP 200 QueryResponse (masked rows + lineage)"]
```

---

## Role Masking Matrix

| Classification / Column Type | `dba` | `auditor` | `analyst` | `support` |
| :--- | :--- | :--- | :--- | :--- |
| **`PII_HIGH`** (`full_name`, `email`, `phone`, `dob`, `address`, `pan`, `national_id`) | Unmasked | Salted SHA-256 | Salted SHA-256 | `[REDACTED]` |
| **`PSEUDO_KEY`** (`customer_id`, `account_id`, `branch_id`, `loan_id`) | Unmasked | Salted SHA-256 | Deterministic Salted SHA-256 (`JOIN`/`GROUP BY` correlation) | `[REDACTED]` |
| **`FINANCIAL_CONFIDENTIAL`** (string secrets: `card_number`, `iban`, `account_number`, `cvv`) | Unmasked | Partial mask (`4111-XXXX-XXXX-1111`); `[REDACTED]` on `cvv` | Partial mask on cards/IBAN; Salted SHA-256 on `account_number`; `[REDACTED]` on `cvv` | Partial mask (`4111-XXXX-XXXX-1111`); `[REDACTED]` on `cvv` |
| **`FINANCIAL_CONFIDENTIAL`** (numeric: `balance`, `amount`, `principal_amount`, `salary`) | Unmasked | Quantized 2-decimal number | Quantized 2-decimal number | Deterministic bucket (`0-1K`, `1K-10K`, `10K-50K`, `50K-250K`, `250K+`); `[REDACTED]` on `salary` |
| **Free-Text Columns** (`support_tickets.description`) | Unmasked | Cell-level scrubbed (cards, PAN, IDs, emails, phones) | Cell-level scrubbed (cards, PAN, IDs, emails, phones) | Cell-level scrubbed (cards, PAN, IDs, emails, phones) |
| **`PUBLIC`** | Unmasked | Unmasked | Unmasked | Unmasked |

For all non-`dba` roles (`auditor`, `analyst`, `support`), `core/ast_guard.py` additionally blocks write/DDL/admin SQL statements, probing functions (`SUBSTR`, `SUBSTRING`, `LEFT`, `RIGHT`, `MID`, `CONCAT`, `ASCII`, `ORD`, `CHAR`, `HEX`, `LENGTH`, etc.) on sensitive columns, and `PII_HIGH` inference predicates inside `WHERE`, `HAVING`, `ORDER BY`, `JOIN ... ON`, and `CASE`.

---

## Quick Start (1-Command Run Steps)

### 1. Start PostgreSQL 16 & MySQL 8.4 (Optional for Multi-Dialect Parity)
```bash
docker compose up -d
```

### 2. Seed Deterministic BFSI Databases
Seed SQLite only (default `1,000` transactions):
```bash
uv run python -m db.seed --dialect sqlite
```
Or seed SQLite, PostgreSQL, and MySQL together (add `--full` for `100,000` transactions):
```bash
uv run python -m db.seed --dialect all
```

### 3. Start the FastAPI Masking Proxy
```bash
uv run uvicorn api.app:app --host 127.0.0.1 --port 8000
```

### 4. Launch the Streamlit Interactive Workbench
```bash
uv run streamlit run ui/streamlit_app.py
```

### 5. Run the Red-Team, Parity & Zero-Mutation Test Suite
```bash
uv run pytest -v
```

### 6. Run the Bruno API Contract Collection
From the `bruno/` directory (with the FastAPI server running on `127.0.0.1:8000`):
```bash
bru run --env local
```

---

## Configuration Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `ZENITH_ENV` | `dev` | Runtime mode (`dev`, `test`, `prod`) |
| `ZENITH_MASK_SALT` | Dev fallback | Deployment salt for deterministic SHA-256 (required >=16 chars in `prod`) |
| `ZENITH_SQLITE_URL` | `sqlite:///data/bank_sqlite.db` | Target SQLite database URL |
| `ZENITH_POSTGRES_URL` | `postgresql+psycopg://bank:bankpass@localhost:5432/bankdb` | Target PostgreSQL database URL |
| `ZENITH_MYSQL_URL` | `mysql+pymysql://root:bankpass@localhost:3306/bankdb` | Target MySQL database URL |
| `ZENITH_AUDIT_DB_PATH` | `data/audit.db` | Isolated append-only hash-chained SQLite audit store |
| `ZENITH_API_URL` | `http://127.0.0.1:8000` | Base URL used by `ui/streamlit_app.py` |

---

## Verification & Measured Benchmarks

* **Pytest Suite (`uv run pytest -v`):**
  * **GitHub Actions Live 3-Backend CI (`ubuntu-latest` + `postgres:16-alpine` + `mysql:8.4` + SQLite):** **`146 passed, 0 skipped, 0 failed`** (`2.83s`) — verified live across **all 3 database backends (`sqlite`, `postgres`, `mysql`)**, including catalog tag parity and byte-for-byte masked result parity.
  * **Local Workstation (Docker Desktop stopped):** `144 passed, 2 skipped, 0 failed` (`4.07s`), gating `test_live_cross_dialect_parity_postgres` and `test_live_cross_dialect_parity_mysql` until local Docker containers are running.
* **Bruno API Contract Collection (`bru run --env local`):** **`9/9` requests passed, `47/47` assertions passed** (`1102 ms`).
* **Semgrep Static Security Analysis (`semgrep --config auto --no-git-ignore db core api ui`):** **`0` findings** (`290` rules scanned across `28` targets).
* **Zero-Mutation Proof (`compute_db_checksum` on `data/bank_sqlite.db`):**
  * Pre-run `root_sha256`: `23c65427f239f3a32cbf98753d36ab21e4c5882db4066c3b3ec61ac324d25887`
  * Post-run `root_sha256`: `23c65427f239f3a32cbf98753d36ab21e4c5882db4066c3b3ec61ac324d25887` (`CHECKSUMS_EQUAL=True`)
* **Audit Chain Integrity (`GET /audit/verify`):** `{"valid": true, "total_entries": 6, "first_invalid_seq": null, "error": null}`

### Worked Example (`support` role via `POST /query`)

**Request SQL:**
```sql
SELECT c.full_name, k.pan, cd.card_number, a.balance, t.description
FROM customers c
JOIN kyc k ON c.customer_id = k.customer_id
JOIN accounts a ON c.customer_id = a.customer_id
JOIN cards cd ON a.account_id = cd.account_id
JOIN support_tickets t ON c.customer_id = t.customer_id
LIMIT 1
```

**Response (`HTTP 200`, `latency_ms: 3.033`):**
```json
{
  "allowed": true,
  "blocked": false,
  "block_reason": null,
  "role": "support",
  "dialect": "sqlite",
  "query_sha256": "7136ece3dfd1dfdc72c32f18bc899db80a09569c4d694d8327bcd6027f997c66",
  "columns": ["full_name", "pan", "card_number", "balance", "description"],
  "masked_columns": ["full_name", "pan", "card_number", "balance", "description"],
  "lineage": [
    {
      "output_name": "full_name",
      "sources": [{"table": "customers", "column": "full_name", "tag": "PII_HIGH", "is_free_text": false, "is_numeric_financial": false}],
      "effective_tag": "PII_HIGH",
      "is_free_text": false,
      "is_numeric_financial": false
    },
    {
      "output_name": "pan",
      "sources": [{"table": "kyc", "column": "pan", "tag": "PII_HIGH", "is_free_text": false, "is_numeric_financial": false}],
      "effective_tag": "PII_HIGH",
      "is_free_text": false,
      "is_numeric_financial": false
    },
    {
      "output_name": "card_number",
      "sources": [{"table": "cards", "column": "card_number", "tag": "FINANCIAL_CONFIDENTIAL", "is_free_text": false, "is_numeric_financial": false}],
      "effective_tag": "FINANCIAL_CONFIDENTIAL",
      "is_free_text": false,
      "is_numeric_financial": false
    },
    {
      "output_name": "balance",
      "sources": [{"table": "accounts", "column": "balance", "tag": "FINANCIAL_CONFIDENTIAL", "is_free_text": false, "is_numeric_financial": true}],
      "effective_tag": "FINANCIAL_CONFIDENTIAL",
      "is_free_text": false,
      "is_numeric_financial": true
    },
    {
      "output_name": "description",
      "sources": [{"table": "support_tickets", "column": "description", "tag": "PUBLIC", "is_free_text": true, "is_numeric_financial": false}],
      "effective_tag": "PUBLIC",
      "is_free_text": true,
      "is_numeric_financial": false
    }
  ],
  "rows": [
    {
      "full_name": "[REDACTED]",
      "pan": "[REDACTED]",
      "card_number": "4111-XXXX-XXXX-2896",
      "balance": "50K-250K",
      "description": "Customer called from [PHONE_REDACTED] regarding an unrecognized POS hold on card [CARD_REDACTED]. Verified KYC PAN [PAN_REDACTED] and national ID [ID_REDACTED]; send provisional dispute credit notice to [EMAIL_REDACTED]."
    }
  ],
  "row_count": 1,
  "latency_ms": 3.033,
  "entry_hash": "4a1dceba7ac43fc10281645416009c53a6ed75657c78ed7c3fa082d6fe3944f7"
}
```
