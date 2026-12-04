# ZENITH 2K26 BFSI-01 — Deterministic SQL Masking & Anti-Exfiltration Proxy (V1)

[![ZENITH BFSI-01 3-Backend Parity & Security CI](https://github.com/dwijendrapydimarri-collab/zenith-bfsi01-smart-masking/actions/workflows/ci.yml/badge.svg)](https://github.com/dwijendrapydimarri-collab/zenith-bfsi01-smart-masking/actions/workflows/ci.yml)

A deterministic, zero-mutation, role-aware SQL data masking and anti-exfiltration proxy for Banking, Financial Services, and Insurance (BFSI) workloads across **SQLite**, **PostgreSQL**, and **MySQL**.

Every request is authenticated with signed HS256 JWTs, guarded against rate spikes/cascade failures, parsed via `sqlglot` Abstract Syntax Tree (AST) lineage with deterministic `k`-anonymity (`HAVING COUNT(*) >= 5`) before hitting a read-only database engine, masked/scrubbed per role with exact `Decimal` 2-decimal precision, and logged in an isolated, tamper-evident hash-chained WORM audit store (`SQLiteAuditBackend` or `PostgresAuditBackend` on a separate `auditdb`). **Zero LLMs or external AI APIs** are used anywhere at runtime.

---

## Architecture

![ZENITH 2K26 BFSI-01 V1 Architecture](docs/architecture.png)

```mermaid
flowchart TD
    Caller["Client (Streamlit / Bruno / REST + Bearer JWT)"] --> Auth["core/auth.py (HS256 JWT RBAC + Role-Spoof Check)"]
    Auth -- "401 / 403 ROLE_SPOOF_MISMATCH" --> Audit["core/audit.py (SQLite WAL / Postgres auditdb WORM)"]
    Auth --> Res["core/resilience.py (Rate Limiter 429, Breaker 503, Bulkhead 503, X-Request-Id 200/409)"]
    Res --> Guard["core/ast_guard.py (sqlglot AST Lineage + Anti-Exfil + k-Anonymity >= 5)"]
    Catalog["core/scanner.py (3-Signal Triangulation + Centaur Overrides)"] --> Guard
    Guard -- "403 Policy / Probe Block" --> Audit
    Guard -- "Allowed + Lineage" --> Adapter["db/adapters.py (Read-Only SQLite / PostgreSQL / MySQL)"]
    Adapter --> DB[("bank_sqlite.db / bankdb")]
    DB --> Masker["core/masker.py (Decimal '0.01' Strings + RBAC Masking + Free-Text Scrub)"]
    Masker --> Audit
    Masker --> Allow["HTTP 200 QueryResponse (rows, lineage, state_trace, entry_hash)"]
    Audit --> Pack["GET /audit/evidence-pack + GET /metrics"]
```

---

## V1 Capabilities Summary

1. **Signed HS256 JWT RBAC (`core/auth.py`, `api/app.py`):** Stdlib-only HMAC-SHA256 JWT signing and constant-time verification (`hmac.compare_digest`). Rejects missing/malformed tokens, expired tokens, invalid signatures, and `alg != "HS256"` (explicitly blocking `alg: none`) with HTTP `401`. Derives `role` strictly from the verified JWT; mismatched `QueryRequest.role` triggers HTTP `403` (`ROLE_SPOOF_MISMATCH`) and writes an audit record. Dev/test token issuance (`POST /auth/token`) is automatically disabled (`403 TOKEN_ENDPOINT_DISABLED`) when `ZENITH_ENV=prod`.
2. **Exact Monetary Precision (`db/adapters.py`, `core/masker.py`):** All numeric `FINANCIAL_CONFIDENTIAL` outputs (`balance`, `amount`, `principal_amount`, `salary`, plus SQL aggregates over them) are quantized via `Decimal.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)` and serialized as canonical fixed-2-decimal strings (e.g., `"12500.50"`) for `dba`, `auditor`, and `analyst`. `COUNT(col)` expressions are exempted so counts remain integers.
3. **Deterministic k-Anonymity AST Guard (`core/ast_guard.py`):** For non-`dba` roles (`support`, `analyst`, `auditor`), every `SELECT` (including CTEs and `UNION` branches) using `GROUP BY` or SQL aggregates (`COUNT`, `SUM`, `AVG`, `MIN`, `MAX`) deterministically injects or merges `HAVING COUNT(*) >= min_k_anonymity` (default `5`), suppressing small-bucket re-identification while `dba` bypasses suppression.
4. **3-Signal Triangulated Tagger, Lineage Graph & Centaur Overrides (`core/scanner.py`):**
   - **Pass 1:** Deterministic schema/column/FK metadata rules.
   - **Pass 2:** Ordered sample-row regex + Luhn checksum matching (cards, PAN, SSN/Aadhaar, emails, phones).
   - **Pass 3:** Statistical text-shape analysis (`mean_length`, Shannon entropy, multi-offset PII density) distinguishing unstructured prose (e.g., `support_tickets.description`) from misnamed structured PII columns, exposed via `SignalEvidence` on every `ColumnClassification`.
   - **Sensitivity Lineage Graph (`GET /catalog/graph`):** Returns all `9` tables (`nodes` with tag counts) and `12` foreign-key edges.
   - **Centaur Overrides (`POST /catalog/override`):** Lets `auditor`/`dba` lock or override any column's sensitivity tag with a mandatory reason persisted in the isolated audit store (`audit.db` / `auditdb`) and logged into the hash chain.
5. **Pluggable Multi-Node WORM Audit Store & `X-Request-Id` Idempotency (`core/audit.py`):**
   - **`SQLiteAuditBackend` (default local):** `PRAGMA journal_mode=WAL`, `PRAGMA busy_timeout=5000`, `BEGIN IMMEDIATE`, and `BEFORE UPDATE` / `BEFORE DELETE` abort triggers.
   - **`PostgresAuditBackend` (multi-node production):** Connects to an isolated PostgreSQL audit database (`ZENITH_AUDIT_POSTGRES_URL`, e.g., `auditdb` — validated never to share a target with `bankdb`), serializes `seq`/`prev_hash` across concurrent replicas via `SELECT pg_advisory_xact_lock(73019283)`, and installs PostgreSQL `BEFORE UPDATE OR DELETE` abort triggers.
   - **`X-Request-Id` Idempotency:** Replaying `X-Request-Id` with identical `(role, dialect, query_sha256)` returns the cached `QueryResponse` without duplicating audit rows; replaying with a different payload or role returns HTTP `409` (`IDEMPOTENCY_CONFLICT`).
6. **Production Resilience, `state_trace`, Evidence Pack & Prometheus Metrics (`core/resilience.py`, `api/app.py`):**
   - Token-Bucket Rate Limiter keyed by `(jwt_sub, role)` (`429 RATE_LIMITED` + `Retry-After`).
   - Per-dialect Circuit Breaker (`CLOSED -> OPEN -> HALF_OPEN -> CLOSED`, `503 CIRCUIT_BREAKER_OPEN`).
   - Per-`(dialect, role)` `BoundedSemaphore` Bulkhead (`503 BULKHEAD_SATURATED`).
   - Explicit ordered `state_trace` on every `QueryResponse` (`["AUTHENTICATED", "RATE_CHECKED", "PARSED", "POLICY_CHECKED", "EXECUTED_RO", "MASKED", "AUDITED"]`).
   - Unauthenticated `GET /metrics` in Prometheus 0.0.4 text exposition format and `auditor`/`dba` `GET /audit/evidence-pack` bundling active DB checksums, audit chain proof, catalog summaries, override history, and resilience/metrics snapshots.

---

## Role Masking Matrix

| Classification / Column Type | `dba` | `auditor` | `analyst` | `support` |
| :--- | :--- | :--- | :--- | :--- |
| **`PII_HIGH`** (`full_name`, `email`, `phone`, `dob`, `address`, `pan`, `national_id`) | Unmasked | Salted SHA-256 | Salted SHA-256 | `[REDACTED]` |
| **`PSEUDO_KEY`** (`customer_id`, `account_id`, `branch_id`, `loan_id`) | Unmasked | Salted SHA-256 | Deterministic Salted SHA-256 (`JOIN`/`GROUP BY` correlation) | `[REDACTED]` |
| **`FINANCIAL_CONFIDENTIAL`** (string secrets: `card_number`, `iban`, `account_number`, `cvv`) | Unmasked | Partial mask (`4111-XXXX-XXXX-1111`); `[REDACTED]` on `cvv` | Partial mask on cards/IBAN; Salted SHA-256 on `account_number`; `[REDACTED]` on `cvv` | Partial mask (`4111-XXXX-XXXX-1111`); `[REDACTED]` on `cvv` |
| **`FINANCIAL_CONFIDENTIAL`** (numeric: `balance`, `amount`, `principal_amount`, `salary`, aggregates) | Canonical 2-decimal `Decimal` string (`"12500.50"`, `ROUND_HALF_UP`) | Canonical 2-decimal `Decimal` string (`"12500.50"`, `ROUND_HALF_UP`) | Canonical 2-decimal `Decimal` string (`"12500.50"`, `ROUND_HALF_UP`) | Deterministic magnitude bucket (`<0`, `0-1K`, `1K-10K`, `10K-50K`, `50K-250K`, `250K+`); `[REDACTED]` on `salary` |
| **Aggregated `COUNT(col)`** | Integer | Integer (exempt from numeric financial formatting; `HAVING COUNT(*) >= 5` enforced) | Integer (`HAVING COUNT(*) >= 5` enforced) | Integer (`HAVING COUNT(*) >= 5` enforced) |
| **Free-Text Columns** (`support_tickets.description`) | Unmasked | Cell-level scrubbed (cards, PAN, IDs, emails, phones) | Cell-level scrubbed (cards, PAN, IDs, emails, phones) | Cell-level scrubbed (cards, PAN, IDs, emails, phones) |
| **`PUBLIC`** | Unmasked | Unmasked | Unmasked | Unmasked |

For all non-`dba` roles (`auditor`, `analyst`, `support`), `core/ast_guard.py` additionally blocks write/DDL/admin SQL statements, probing functions (`SUBSTR`, `SUBSTRING`, `LEFT`, `RIGHT`, `MID`, `CONCAT`, `ASCII`, `ORD`, `CHAR`, `HEX`, `LENGTH`, etc.) on sensitive columns, `PII_HIGH` inference predicates inside `WHERE`, `HAVING`, `ORDER BY`, `JOIN ... ON`, and `CASE`, and enforces `HAVING COUNT(*) >= min_k_anonymity` (`5`) on grouped/aggregated queries.

---

## V1 HTTP API Endpoints

| Method & Path | Auth & Allowed Roles | Purpose & Key Status Codes |
| :--- | :--- | :--- |
| `POST /auth/token` | Unauthenticated (dev/test only) | Issues signed HS256 JWT (`TokenResponse`). Returns `403 TOKEN_ENDPOINT_DISABLED` when `ZENITH_ENV=prod`. |
| `POST /query` | JWT Bearer (all 4 roles) | AST-validated RO SQL execution, masking, scrubbing, k-anonymity, `X-Request-Id` idempotency (`200`/`403` replay, `409 IDEMPOTENCY_CONFLICT`), `401` invalid JWT, `403 ROLE_SPOOF_MISMATCH` / AST block, `429 RATE_LIMITED` (`Retry-After`), `503` breaker/bulkhead/dialect. |
| `GET /catalog` | JWT Bearer (any role) | Returns 3-signal triangulated `SensitivityCatalog` (`?dialect=sqlite&refresh=false`). |
| `GET /catalog/graph` | JWT Bearer (any role) | Returns FK entity `CatalogGraphResponse` (`9` table nodes, `12` FK edges). |
| `POST /catalog/override` | JWT Bearer (`auditor`, `dba`) | Applies/persists Centaur column override in audit store (`403 INSUFFICIENT_ROLE`, `404 COLUMN_NOT_FOUND`). |
| `GET /audit` | JWT Bearer (`auditor`, `dba`) | Paginated chronological hash-chained `AuditEntry` list (`?limit=100&offset=0`). |
| `GET /audit/verify` | JWT Bearer (`auditor`, `dba`) | End-to-end cryptographic hash-chain tamper verification (`AuditVerifyResult`). |
| `GET /audit/evidence-pack` | JWT Bearer (`auditor`, `dba`) | Compliance bundle (`EvidencePackResponse`): DB checksums, chain verification, catalog summaries, overrides, resilience, metrics. |
| `GET /metrics` | Unauthenticated | Prometheus 0.0.4 text exposition (`zenith_queries_total`, `zenith_blocked_total`, `zenith_rate_limited_total`, `zenith_circuit_breaker_state`, latency avg/p95). |
| `GET /health` | Unauthenticated | Dialect connectivity status and audit chain verification (`HealthResponse`). |

---

## Quick Start (JWT + Multi-Backend Run Steps)

### 1. Start PostgreSQL 16 & MySQL 8.4 (Optional for Multi-Dialect & `auditdb` Parity)
```bash
docker compose up -d
```
If using `PostgresAuditBackend` (`ZENITH_AUDIT_POSTGRES_URL`), ensure the separate `auditdb` database exists (never point `ZENITH_AUDIT_POSTGRES_URL` at `bankdb`):
```bash
uv run python -c "import psycopg; c = psycopg.connect('postgresql://bank:bankpass@localhost:5432/bankdb', autocommit=True); c.execute('CREATE DATABASE auditdb')"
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

### 4. Acquire a Dev/Test JWT & Query via `curl`
```bash
TOKEN=$(curl -s -X POST http://127.0.0.1:8000/auth/token \
  -H "Content-Type: application/json" \
  -d '{"role":"support","sub":"quickstart-user"}' | python -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

curl -s -X POST http://127.0.0.1:8000/query \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -H "X-Request-Id: demo-req-001" \
  -d '{"sql":"SELECT branch_id, branch_name FROM branches ORDER BY branch_id LIMIT 2","dialect":"sqlite"}'
```

### 5. Launch the Streamlit Interactive Workbench
```bash
uv run streamlit run ui/streamlit_app.py
```

### 6. Run the Pytest Suite & Bruno V1 API Collection
```bash
uv run pytest -v
```
From `bruno/` (with `uvicorn` running on `127.0.0.1:8000`):
```bash
bru run --env local
```

---

## Configuration Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `ZENITH_ENV` | `dev` | Runtime mode (`dev`, `test`, `prod`). Disables `/auth/token` and enforces strong secrets in `prod`. |
| `ZENITH_MASK_SALT` | Dev fallback | Deployment salt for deterministic SHA-256 (required `>=16` chars in `prod`). |
| `ZENITH_JWT_SECRET` | Dev fallback | HS256 JWT signing/verification secret (required `>=16` chars in `prod`). |
| `ZENITH_JWT_TTL_SECONDS` | `3600` | Default JWT lifetime in seconds (`60..86400`). |
| `ZENITH_MIN_K_ANONYMITY` | `5` | Minimum group threshold injected as `HAVING COUNT(*) >= k` for non-DBA grouped/aggregated queries (`2..1000`). |
| `ZENITH_SQLITE_URL` | `sqlite:///data/bank_sqlite.db` | Target SQLite banking database URL. |
| `ZENITH_POSTGRES_URL` | `postgresql+psycopg://bank:bankpass@localhost:5432/bankdb` | Target PostgreSQL banking database URL. |
| `ZENITH_MYSQL_URL` | `mysql+pymysql://root:bankpass@localhost:3306/bankdb` | Target MySQL banking database URL. |
| `ZENITH_AUDIT_DB_PATH` | `data/audit.db` | Isolated SQLite WAL WORM audit store path (`SQLiteAuditBackend`). |
| `ZENITH_AUDIT_POSTGRES_URL` | `None` | Optional isolated PostgreSQL WORM audit DB URL (e.g., `.../auditdb`; must differ from `ZENITH_POSTGRES_URL`). |
| `ZENITH_AUDIT_BACKEND` | `auto` | Audit backend selector (`auto`, `sqlite`, `postgres`). |
| `ZENITH_SCANNER_SAMPLE_SIZE` | `100` | Bounded sample rows inspected per column during Pass 2/3 scanning (`1..5000`). |
| `ZENITH_DEFAULT_QUERY_LIMIT` | `500` | Default maximum row cap injected when no `LIMIT` is supplied (`1..50000`). |
| `ZENITH_RATE_LIMIT_RPS` | `30.0` | Token-bucket steady refill rate per `(jwt_sub, role)` in requests/second (`> 0`). |
| `ZENITH_RATE_LIMIT_BURST` | `60` | Token-bucket burst capacity per `(jwt_sub, role)` (`>= 1`). |
| `ZENITH_CB_FAILURE_THRESHOLD` | `5` | Consecutive DB execution failures before dialect circuit breaker opens (`>= 1`). |
| `ZENITH_CB_COOLDOWN_SECONDS` | `30.0` | Cooldown window before circuit breaker transitions `OPEN -> HALF_OPEN` (`> 0`). |
| `ZENITH_BULKHEAD_MAX_CONCURRENCY` | `16` | Max concurrent DB executions per `(dialect, role)` slot (`>= 1`). |
| `ZENITH_API_URL` | `http://127.0.0.1:8000` | FastAPI proxy base URL consumed by `ui/streamlit_app.py`. |

---

## Verification & Measured Benchmarks

* **Bruno V1 API Contract Collection (`bru run --env local` against live `uvicorn`):** **`23/23` requests passed, `125/125` assertions passed** (`1910 ms`), covering JWT issuance, `401` missing/`alg: none` rejection, 3-signal `/catalog`, `/catalog/graph` (`9` nodes, `12` edges), `/catalog/override`, role masking + `Decimal` `"0.00"` strings + `k`-anonymity aggregation (`GROUP BY c.customer_id`), `403 ROLE_SPOOF_MISMATCH`, `X-Request-Id` (`200` replay + `409 IDEMPOTENCY_CONFLICT`), `/audit`, `/audit/verify`, `/audit/evidence-pack`, and `/metrics`.
* **Semgrep Static Security Analysis (`uv tool run semgrep --config auto --no-git-ignore --error db core api ui`):** **`0` findings** (`290` rules scanned across `32` targets).
* **Zero-Mutation Proof (`compute_db_checksum` & byte SHA-256 on `data/bank_sqlite.db`):**
  * `data/bank_sqlite.db` file SHA-256 (pre/post): `f31c78f1deb481560905588c8aa39fee0879eb9956eda620c50b7f0f87bd4d46`
  * `compute_db_checksum(sqlite).root_sha256`: `eb4524a7adeceb24c33c77d247f535bf22902e0fae427630ce32c316581560b5`
* **Pytest Suite (`uv run pytest -v`):** **`174 passed, 6 skipped`** locally with Docker DBs offline (live PostgreSQL/MySQL parity and `auditdb` tests skip cleanly when Docker services are offline); enforced at **`180 passed, 0 skipped`** in GitHub Actions CI across live SQLite, PostgreSQL (`bankdb` + `auditdb`), and MySQL (`bankdb`) covering cross-dialect `Decimal`, JWT RBAC, `k`-anonymity, 20-thread concurrency, Postgres `auditdb` WORM, resilience, and evidence-pack assertions.

### Worked Example (`support` role via JWT-Authenticated `POST /query`)

**Request (`Authorization: Bearer <support_jwt>`):**
```sql
SELECT c.full_name, k.pan, cd.card_number, a.balance, t.description
FROM customers c
JOIN kyc k ON c.customer_id = k.customer_id
JOIN accounts a ON c.customer_id = a.customer_id
JOIN cards cd ON a.account_id = cd.account_id
JOIN support_tickets t ON c.customer_id = t.customer_id
LIMIT 1
```

**Response (`HTTP 200`, `latency_ms: 8.899`):**
```json
{
  "allowed": true,
  "blocked": false,
  "block_reason": null,
  "role": "support",
  "dialect": "sqlite",
  "query_sha256": "f779393dff9692b5dde8a844029416a91d35f5b2e12ded53c4e9b3db2d8f3afe",
  "columns": [
    "full_name",
    "pan",
    "card_number",
    "balance",
    "description"
  ],
  "masked_columns": [
    "full_name",
    "pan",
    "card_number",
    "balance",
    "description"
  ],
  "lineage": [
    {
      "output_name": "full_name",
      "sources": [
        {
          "table": "customers",
          "column": "full_name",
          "tag": "PII_HIGH",
          "is_free_text": false,
          "is_numeric_financial": false
        }
      ],
      "effective_tag": "PII_HIGH",
      "is_free_text": false,
      "is_numeric_financial": false
    },
    {
      "output_name": "pan",
      "sources": [
        {
          "table": "kyc",
          "column": "pan",
          "tag": "PII_HIGH",
          "is_free_text": false,
          "is_numeric_financial": false
        }
      ],
      "effective_tag": "PII_HIGH",
      "is_free_text": false,
      "is_numeric_financial": false
    },
    {
      "output_name": "card_number",
      "sources": [
        {
          "table": "cards",
          "column": "card_number",
          "tag": "FINANCIAL_CONFIDENTIAL",
          "is_free_text": false,
          "is_numeric_financial": false
        }
      ],
      "effective_tag": "FINANCIAL_CONFIDENTIAL",
      "is_free_text": false,
      "is_numeric_financial": false
    },
    {
      "output_name": "balance",
      "sources": [
        {
          "table": "accounts",
          "column": "balance",
          "tag": "FINANCIAL_CONFIDENTIAL",
          "is_free_text": false,
          "is_numeric_financial": true
        }
      ],
      "effective_tag": "FINANCIAL_CONFIDENTIAL",
      "is_free_text": false,
      "is_numeric_financial": true
    },
    {
      "output_name": "description",
      "sources": [
        {
          "table": "support_tickets",
          "column": "description",
          "tag": "PUBLIC",
          "is_free_text": true,
          "is_numeric_financial": false
        }
      ],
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
  "latency_ms": 8.899,
  "entry_hash": "26877bb237c8f4046a89664866859ab5bbc751ba47e01f7ee8c5e3db50556f5c",
  "state_trace": [
    "AUTHENTICATED",
    "RATE_CHECKED",
    "PARSED",
    "POLICY_CHECKED",
    "EXECUTED_RO",
    "MASKED",
    "AUDITED"
  ]
}
```
