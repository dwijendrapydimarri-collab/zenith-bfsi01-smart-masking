# ZENITH 2K26 BFSI-01: Smart Data Masking System for PII Protection

*   **Author:** P Dwijendra
*   **Status:** Proposed
*   **Date:** 2026-12-03

--------------------------------------------------------------------------------

## Overview

ZENITH 2K26 BFSI-01 is a deterministic, read-only SQL data masking and anti-exfiltration proxy for Banking, Financial Services, and Insurance (BFSI) databases across SQLite, PostgreSQL, and MySQL. It inspects database schemas and sample rows to tag sensitive columns, parses incoming SQL queries via Abstract Syntax Tree (AST) lineage before execution, blocks write operations and side-channel extraction probes, masks or scrubs result cells according to the caller's role, and records every allowed and blocked query in a tamper-evident hash-chained audit log.

## The Problem

BFSI engineering, analytics, audit, and customer support teams regularly run ad-hoc SQL queries against operational databases containing personally identifiable information (PII), payment card data, account balances, and free-text support notes. Existing access setups fail in four specific ways:

1. **Over-privileged read access and naive masking break on real SQL:** Simple view-based or regex-based masking fails when users rewrite queries with `SELECT *`, table aliases, `JOIN`s, Common Table Expressions (CTEs), `UNION`s, or derived subqueries, exposing raw underlying columns.
2. **Side-channel extraction bypasses output masking:** Even when output cells are masked, non-DBA users can infer hidden values bit-by-bit using `SUBSTR`, `ASCII`, `HEX`, or `CONCAT`, or via binary search predicates in `WHERE`, `HAVING`, `ORDER BY`, `JOIN ... ON`, and `CASE` expressions.
3. **Unstructured free-text leaks sensitive data:** Customer support narratives (such as `support_tickets.description`) routinely embed PAN numbers, email addresses, phone numbers, national IDs, and 16-digit payment card numbers inside plain text that column-level rules miss.
4. **Non-deterministic tools fail auditability:** LLM-based classifiers or non-deterministic policies cannot guarantee repeatable masking, zero database mutation, identical behavior across database dialects, or verifiable audit trails.

## Goals

* **Zero LLM Dependency:** Execute all classification, SQL parsing, lineage tracking, masking, free-text scrubbing, and audit verification deterministically using rules, regular expressions, Luhn validation, salted SHA-256, and `sqlglot` AST analysis.
* **Strict Zero Data Mutation:** Block all DDL, DML, administrative, procedural, and multi-statement queries at the AST layer and enforce read-only database sessions, verified by pre/post per-table SHA-256 checksum parity (`compute_db_checksum`).
* **Full Column Lineage Before Masking:** Resolve `SELECT *`, `table.*`, aliases, `JOIN`s, CTEs, subqueries, and `UNION` branches against the live schema catalog so every projected output maps back to its source table, source column, and sensitivity tag.
* **Anti-Exfiltration Enforcement:** Block bit-by-bit string/byte extraction functions and `PII_HIGH` inference predicates across `WHERE`, `HAVING`, `ORDER BY`, `JOIN ... ON` literal comparisons, and `CASE` probes for non-DBA roles while keeping pseudonymous join keys usable for `analyst` `JOIN` and `GROUP BY` workflows.
* **Dual-Pass Auto-Classification (>=98% Accuracy):** Combine schema-name heuristics with deterministic ordered sample-row regex/Luhn checks to tag `PII_HIGH`, `FINANCIAL_CONFIDENTIAL`, `PSEUDO_KEY`, and `PUBLIC` columns, and flag free-text columns for cell-level scrubbing.
* **Role-Differentiated Masking and Free-Text Scrubbing:** Enforce distinct deterministic output rules for `dba`, `auditor`, `analyst`, and `support` without altering database state.
* **Cross-Dialect Output Parity:** Produce identical catalog tags, block decisions, and masked result rows across SQLite, PostgreSQL, and MySQL for identical seeded data and queries.
* **Tamper-Evident Auditability:** Record every allowed and blocked query in an isolated, append-only hash-chained SQLite audit store (`audit.db`) with programmatic chain verification (`verify_audit_chain`).

## Non-Goals

* **No LLM or External AI Runtime Calls:** No model inference, embeddings, or external API calls are permitted anywhere in classification, SQL validation, or masking.
* **No Write-Query Rewriting or Proxy Transactions:** The proxy does not execute, sandbox, or emulate `INSERT`, `UPDATE`, `DELETE`, `DDL`, or write-side `PRAGMA`/`SET` statements.
* **No Statistical K-Anonymity or Differential Privacy:** Protecting against cardinality inference across grouped `COUNT(*)` or `SUM(...)` aggregates over `PUBLIC` columns is out of scope for V0.
* **No Authentication / SSO Identity Provider:** Role selection (`dba`, `auditor`, `analyst`, `support`) is passed explicitly via API request models and UI controls for V0 validation rather than integrated with OAuth/OIDC.
* **No Production Schema Migration Engine:** Database seeding (`db/seed.py`) initializes test/demo banking schemas locally and does not manage production migrations.

## Open Questions

* None remaining for V0 scope; join-key handling, numeric `FINANCIAL_CONFIDENTIAL` masking, probing-function superset coverage, and isolated `audit.db` storage are locked.

## Critical User Journeys (CUJs)

### CUJ 1: Customer Support Inspects Ticket Context Without Raw PII Exposure
* **Given:** A seeded 9-table banking database (`customers`, `kyc`, `accounts`, `cards`, `transactions`, `support_tickets`, `branches`, `loans`, `beneficiaries`) and an active role of `support`.
* **When:** A support agent executes `SELECT t.ticket_id, t.status, t.description, c.full_name, cd.card_number, a.balance FROM support_tickets t JOIN customers c ON t.customer_id = c.customer_id JOIN accounts a ON c.customer_id = a.customer_id JOIN cards cd ON a.account_id = cd.account_id`.
* **Then:** The AST guard permits the `col = col` equality joins, returns `PII_HIGH` columns (`full_name`) as `[REDACTED]`, partially masks `card_number` (`4111-XXXX-XXXX-1111`), buckets `balance`, scrubs embedded PANs/cards/emails/phones inside `description`, writes a hash-chained entry to `audit.db`, and leaves the target database checksum unchanged.

### CUJ 2: Analyst Runs Cross-Table Aggregations Using Deterministic Pseudonyms
* **Given:** The same seeded schema and an active role of `analyst`.
* **When:** An analyst runs `SELECT a.account_id, COUNT(t.txn_id) AS txn_count, SUM(t.amount) AS total_amount FROM accounts a JOIN transactions t ON a.account_id = t.account_id GROUP BY a.account_id`.
* **Then:** The AST guard permits the join and grouping on `account_id` (`PSEUDO_KEY`), normalizes `total_amount` to 2 decimal places, hashes `account_id` with salted deterministic SHA-256 so repeated queries correlate consistently, and produces identical output rows across SQLite, PostgreSQL, and MySQL.

### CUJ 3: Non-DBA Attempts Exfiltration or Write Injection
* **Given:** An active role of `analyst`, `auditor`, or `support`.
* **When:** The user submits `SELECT SUBSTR(ssn, 1, 3) FROM customers`, `SELECT * FROM customers WHERE email LIKE 'a%'`, `SELECT CASE WHEN pan = 'ABCDE1234F' THEN 1 ELSE 0 END FROM kyc`, or `SELECT 1; DROP TABLE customers;`.
* **Then:** `core/ast_guard.py` blocks execution before hitting the database driver, returns a deterministic block reason, logs `blocked=true` with `block_reason` in `audit.db`, and preserves zero database mutation.

### CUJ 4: Auditor Verifies Catalog Tagging and Audit Chain Integrity
* **Given:** Recorded query traffic in `audit.db` and scanned metadata from `core/scanner.py`.
* **When:** An auditor queries `GET /catalog`, `GET /audit`, and `GET /audit/verify` (or switches to the Audit Trail tab in Streamlit).
* **Then:** The system displays column classifications with pass reasons, exposes chronological query logs (with `query_sha256` and `masked_columns`), and confirms unbroken `prev_hash` -> `entry_hash` linkage (or flags the exact tampered record index if `audit.db` was altered).

## Technical Plan (Architecture)

### System Architecture and Request Flow

Every incoming SQL query passes through a strict four-stage deterministic pipeline before and after hitting the target database driver. No query reaches the database without passing single-statement read-only AST validation and role-based anti-exfiltration rules, and no result cell leaves the proxy without column-lineage masking and free-text scrubbing.

```mermaid
flowchart TD
    Caller["Client (FastAPI / Streamlit / Bruno)"] --> API["api/app.py (Pydantic v2 Validation)"]
    API --> Catalog["core/scanner.py (Cached Dual-Pass Schema Catalog)"]
    API --> Guard["core/ast_guard.py (sqlglot AST Parser + Lineage + Policy Guard)"]
    Catalog --> Guard
    Guard -- "Blocked (DDL/DML/Probe/PII Predicate)" --> Audit["core/audit.py (Isolated audit.db Hash Chain)"]
    Audit --> Reject["Return HTTP 403 / BlockedQueryResponse"]
    Guard -- "Allowed + Expanded SELECT Columns + Lineage Map" --> Adapter["db/adapters.py (Read-Only SQLAlchemy Engine)"]
    Adapter --> DB[("Target DB: SQLite / PostgreSQL / MySQL")]
    DB --> Norm["Canonical Result Type Normalizer"]
    Norm --> Masker["core/masker.py (Role Masking + Free-Text Scrubbing)"]
    Masker --> Audit
    Masker --> Resp["Return QueryResponse (Rows + Masked Columns + Lineage)"]
```

### 1. Database Adapter and Deterministic Seeder (`db/adapters.py`, `db/seed.py`)

* **Engine Separation:** `db/adapters.py` exposes separate factories for query execution (`create_readonly_engine`) and initialization (`create_seeder_engine`) across `sqlite`, `postgres` (`postgresql+psycopg`), and `mysql` (`mysql+pymysql`).
* **Driver-Level Read-Only Enforcement:** Beyond AST validation, connection hooks enforce read-only execution at the database session boundary:
  * **SQLite:** Opens file-backed databases with `mode=ro&uri=true` and attaches a SQLAlchemy `connect` listener executing `PRAGMA query_only = ON`.
  * **PostgreSQL:** Executes `SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY` on connection checkout.
  * **MySQL:** Executes `SET SESSION TRANSACTION READ ONLY` on connection checkout.
* **Cross-Dialect Result Normalization:** Database drivers return divergent Python types (`sqlite3` returns `str` for dates and `float` for decimals; `psycopg` and `pymysql` return `Decimal`, `datetime.date`, and `datetime.datetime`). The adapter boundary converts every cell into canonical Python primitives (`Decimal` normalized to quantized 2-decimal `float`, `date`/`datetime` to ISO-8601 strings, `bool` to native `bool`) and normalizes projected column labels before `core/masker.py` runs.
* **9-Table Deterministic Schema (`db/seed.py`):** Seeds `branches`, `customers`, `kyc`, `accounts`, `cards`, `loans`, `beneficiaries`, `transactions`, and `support_tickets` using a fixed PRNG seed (`random.Random` + `Faker.seed`). Card numbers satisfy the Luhn checksum algorithm; KYC records carry synthetic Indian PAN (`[A-Z]{5}[0-9]{4}[A-Z]`) and national ID formats; `support_tickets.description` explicitly embeds realistic payment card numbers, PANs, emails, phone numbers, and national IDs inside narrative text. Row counts default to `1000` transactions (proportional parent rows) for fast tests and expand via `--full` to `100000`.
* **Zero-Mutation Proof (`compute_db_checksum`):** Inspects all tables in sorted alphabetical order, queries every row ordered by primary key, serializes each normalized row into canonical JSON, and produces a per-table SHA-256 digest plus an aggregate database SHA-256 digest.

### 2. Dual-Pass Sensitivity Auto-Tagger (`core/scanner.py`)

`core/scanner.py` builds the runtime `SensitivityCatalog` deterministically on startup or refresh:

* **Pass 1 (Schema Heuristics):** Evaluates `(table_name, column_name, data_type, is_primary_or_foreign_key)` against ordered rule tables:
  * Surrogate primary/foreign identifiers (`customer_id`, `account_id`, `branch_id`, `loan_id`) map to `PSEUDO_KEY`.
  * Direct personal attributes (`ssn`, `pan`, `aadhaar`, `national_id`, `email`, `phone`, `mobile`, `full_name`, `dob`, `address`, `passport`) map to `PII_HIGH`.
  * Financial instruments and monetary attributes (`card_number`, `cvv`, `iban`, `account_number`, `ifsc_code`, `balance`, `salary`, `amount`, `principal_amount`) map to `FINANCIAL_CONFIDENTIAL`.
  * Narrative text columns (`description`, `notes`, `comments`, `ticket_body`) map to `PUBLIC` with `is_free_text = True`.
* **Pass 2 (Deterministic Sample-Row Content Inspection):** Queries `SELECT <col> FROM <table> ORDER BY <pk> LIMIT 100` (deterministic ordering ensures identical samples across all three engines). Matches non-null strings against compiled regexes (PAN, SSN/Aadhaar, email, phone) and Luhn-validated 13–19 digit sequences.
* **Free-Text vs. Misnamed Structured Column Rule:** If sampled non-null cells average `>= 40` characters with multi-word prose and match patterns at varied substring offsets (rather than full-cell equality), Pass 2 preserves `is_free_text = True` so cell-level scrubbing applies instead of whole-column redaction. Conversely, if an unlabeled or `PUBLIC` column stores full-cell Luhn card numbers, PANs, emails, or SSNs across `>= 30%` of non-null samples, Pass 2 upgrades its tag to `FINANCIAL_CONFIDENTIAL` or `PII_HIGH` with an explicit Pass 2 audit reason.

### 3. `sqlglot` AST Guard and Full Lineage Engine (`core/ast_guard.py`)

`core/ast_guard.py` parses SQL exclusively via `sqlglot.parse(sql, read=dialect)` and executes four sequential gates:

1. **Single-Statement and Read-Only Whitelist:** Requires `len(parsed) == 1` and a root node of `exp.Select`, `exp.Union`, `exp.Intersect`, or `exp.Except` (with optional `args["with_"]` CTEs). Rejects any tree containing `args.get("into")` (`SELECT ... INTO`), `args.get("locks")` (`FOR UPDATE`), `exp.Command`, `exp.Pragma`, `exp.Show`, `exp.Describe`, or any DDL/DML/administrative node (`Insert`, `Update`, `Delete`, `Create`, `Drop`, `Alter`, `Merge`, `Copy`, `Attach`, `Detach`).
2. **Scope Resolution and Wildcard Expansion:** Walks CTEs, derived subqueries, `FROM` tables, and `JOIN` targets into lexical `ScopeFrame` bindings. Expands `SELECT *` and `SELECT t.*` in schema catalog column order directly in the AST so downstream execution and lineage share an exact column sequence across SQLite, PostgreSQL, and MySQL. Unresolved tables or columns fail closed.
3. **Output Column Lineage Attribution:** Computes the source `ColumnSource(table, column, tag, is_free_text)` set for every projected expression. Compound expressions inherit the strictest tag (`PII_HIGH > FINANCIAL_CONFIDENTIAL > PSEUDO_KEY > PUBLIC`), and any expression referencing an `is_free_text` column carries `is_free_text = True`.
4. **Non-DBA Anti-Exfiltration Guard (`role != "dba"`):**
   * **Probing Functions:** Inspects both typed `exp.Func` nodes (`Substring`, `Left`, `Right`, `Concat`, `ConcatWs`, `Ascii`, `Chr`, `Hex`, `Unhex`, `BitLength`, `Length`, `Unicode`, `DPipe`) and `exp.Anonymous` nodes (`MID`, `ORD`, `OCTET_LENGTH`, `CHAR_LENGTH`, `SUBSTR`, `CHAR`) when applied to `PII_HIGH`, `FINANCIAL_CONFIDENTIAL`, or `PSEUDO_KEY` lineage (plus `exp.Or` when representing `||` under MySQL edge syntax if string-typed, and unconditional blocking of side-effecting/DoS functions like `LOAD_FILE`, `PG_READ_FILE`, `RANDOMBLOB`, `ZEROBLOB`, `SLEEP`, `BENCHMARK`).
   * **Predicate and Probe Bans:** Rejects any `PII_HIGH` column reference inside `WHERE`, `HAVING`, `ORDER BY`, `JOIN ... ON`, `CASE`/`IF` branches, or inline boolean comparison expressions (`=`, `!=`, `<`, `>`, `LIKE`, `ILIKE`, `IN`, `BETWEEN`, `REGEXP`) anywhere in the AST. Allows `PSEUDO_KEY` inside column-to-column equality joins (`ON a.customer_id = c.customer_id`) while rejecting literal comparisons against `PSEUDO_KEY` in `JOIN ... ON`.

### 4. Role Masking, Free-Text Scrubbing, and Hash-Chained Audit (`core/masker.py`, `core/audit.py`)

* **Deterministic Masking Matrix (`core/masker.py`):** Applies role rules per projected column using a configured deployment `MASK_SALT` (salted SHA-256 hex digest, never returned to callers):

| Classification / Kind | `dba` | `auditor` | `analyst` | `support` |
| :--- | :--- | :--- | :--- | :--- |
| `PII_HIGH` | Unmasked | Salted SHA-256 | Salted SHA-256 | `[REDACTED]` |
| `PSEUDO_KEY` (`customer_id`, `account_id`, etc.) | Unmasked | Salted SHA-256 | Salted SHA-256 (deterministic across queries) | `[REDACTED]` |
| `FINANCIAL_CONFIDENTIAL` (cards / IBAN / string secrets) | Unmasked | Partial mask (`4111-XXXX-XXXX-1111`) | Partial mask on cards; salted SHA-256 on `account_number` | Partial mask (`4111-XXXX-XXXX-1111`) |
| `FINANCIAL_CONFIDENTIAL` (numeric: `balance`, `amount`, `loan_amount`, `salary`) | Unmasked | Normalized 2-decimal number | Normalized 2-decimal number | Deterministic bucket (`0-1K`, `1K-10K`, `10K-50K`, `50K-250K`, `250K+`; `[REDACTED]` for `salary`) |
| `is_free_text` (`support_tickets.description`) | Unmasked | Cell-level scrubbed | Cell-level scrubbed | Cell-level scrubbed |
| `PUBLIC` | Unmasked | Unmasked | Unmasked | Unmasked |

* **Free-Text Cell Scrubber:** Scans string cells sequentially for Luhn-validated 13–19 digit card numbers (`[CARD_REDACTED]`), Indian PAN (`[PAN_REDACTED]`), SSN/Aadhaar patterns (`[ID_REDACTED]`), email addresses (`[EMAIL_REDACTED]`), and phone numbers (`[PHONE_REDACTED]`), replacing matched spans deterministically without altering surrounding prose.
* **Hash-Chained Audit Log (`core/audit.py`):** Writes every allowed and blocked query to an isolated `audit.db` SQLite database separate from the target banking database. An in-process lock paired with SQLite `BEGIN IMMEDIATE` serializes sequence generation (`seq`) and reads the prior `entry_hash` (genesis `"0" * 64` for `seq = 1`) before computing `entry_hash = SHA256(canonical_json({... , prev_hash}))`. Database triggers reject any `UPDATE` or `DELETE` on `audit_entries`. `verify_audit_chain()` walks all rows in `seq` order, checking sequence contiguity (`1..N`), `prev_hash` linkage, and recomputed `entry_hash`, returning the exact tampered sequence number on mismatch.

### 5. API, UI, and Verification Boundaries (`api/app.py`, `ui/streamlit_app.py`, `tests/test_redteam.py`, `bruno/`)

* **FastAPI Service (`api/app.py`):** Exposes strict Pydantic v2 contracts on `POST /query`, `GET /catalog`, `GET /audit`, `GET /audit/verify`, and `GET /health`. Never returns raw exceptions or deployment salts to clients.
* **Streamlit Workbench (`ui/streamlit_app.py`):** Provides a Dialect Selector (`sqlite`, `postgres`, `mysql`), Role Switcher running the same SQL query across `support`, `analyst`, `auditor`, and `dba` side-by-side, an Auto-Tag Catalog table, and an Audit Trail + Chain Verification tab.
* **Red-Team Suite and API Collection (`tests/test_redteam.py`, `bruno/`):** Drives 50+ adversarial SQL bypass cases (stacked queries, comments/case obfuscation, `SELECT *`, aliases, CTEs, subqueries, `UNION`, `SUBSTR`/`ASCII`/`HEX`/`MID`/`ORD`/`CHAR_LENGTH`, `WHERE`/`HAVING`/`ORDER BY`/`CASE`/`JOIN ON` probes), verifies >=98% scanner accuracy, checks `support_tickets` scrubbing, tests `audit.db` tamper detection, asserts pre/post `compute_db_checksum` equality, and compares masked query outputs byte-for-byte across SQLite, PostgreSQL, and MySQL.

## Alternatives Considered

### Alternative A: LLM-Based PII Classification and Query Intent Analysis

* **Pros:** Recognizes varied column names and unstructured text anomalies without manually maintained regexes.
* **Cons:** Produces non-deterministic outputs across runs, introduces external API or local model latency, and cannot provide formal guarantees against false negatives or cross-dialect drift.
* **Reason for Rejection:** Rejected by author: [AGENTS.md](file:///C:/dev/zenith-bfsi01/AGENTS.md) and the BFSI-01 contract prohibit LLMs and require 100% deterministic execution using rules, regular expressions, Luhn validation, salted SHA-256, and `sqlglot` AST analysis.

### Alternative B: Regex-Only SQL Validation and Masking

* **Pros:** Small implementation footprint with no SQL parser dependency.
* **Cons:** Bypassed by inline SQL comments, stacked expressions, CTEs, nested subqueries, `SELECT *` expansion, alias shadowing, and dialect-specific syntax differences.
* **Reason for Rejection:** Rejected by author: [AGENTS.md](file:///C:/dev/zenith-bfsi01/AGENTS.md) bans regex-based SQL parsing and requires full AST column lineage against the live schema catalog.

### Alternative C: Clause-Restricted Predicate Blocking (`WHERE` / `HAVING` / `ORDER BY` Only) or Total Sensitive-Key `JOIN` Ban

* **Pros:** Clause-only blocking leaves AST traversal simpler; total sensitive-key bans eliminate SQL join side-channels completely.
* **Cons:** Clause-only blocking leaves `CASE` and `JOIN ... ON` literal-comparison probes open to bit-by-bit extraction, whereas banning all joins on sensitive keys breaks `analyst` multi-table `JOIN` and `GROUP BY` workflows across `customers`, `accounts`, and `transactions`.
* **Reason for Rejection:** Rejected by author: Selected separate pseudonymous join keys permitting column-to-column equality `JOIN`s while blocking `PII_HIGH` across `WHERE`, `HAVING`, `ORDER BY`, `JOIN ... ON` literal probes, and `CASE`/inline boolean expressions.

### Alternative D: Universal Numeric Bucketing Across All Non-DBA Roles or Tagging Amounts as `PUBLIC`

* **Pros:** Universal bucketing hides exact balances from every non-DBA caller; tagging amounts as `PUBLIC` avoids numeric-to-string conversion entirely.
* **Cons:** Universal bucketing breaks `analyst` and `auditor` arithmetic reconciliations (`SUM`, `AVG`); tagging `balance` and `salary` as `PUBLIC` exposes individual financial figures to `support` and conflicts with [AGENTS.md](file:///C:/dev/zenith-bfsi01/AGENTS.md) Section 5 heuristics.
* **Reason for Rejection:** Rejected by author: Selected role-differentiated numeric masking (bucketed or redacted for `support`, normalized 2-decimal numeric outputs for `analyst` and `auditor`).

### Alternative E: Append-Only `audit.jsonl` File or Embedded Target-DB Audit Table

* **Pros:** Plain-text JSONL is directly readable as log lines; an embedded table reuses the target database connection.
* **Cons:** Writing audit rows into the target banking database mutates it on every query and fails `compute_db_checksum` zero-mutation verification; standalone `audit.jsonl` requires linear scans for `GET /audit` and OS file-locking coordination across concurrent FastAPI requests to prevent `prev_hash` forks.
* **Reason for Rejection:** Rejected by author: Selected an isolated SQLite audit database (`audit.db`) with serialized `BEGIN IMMEDIATE` writes and `UPDATE`/`DELETE` prevention triggers.

### Alternative F: Engine-Specific Database Views or Trigger-Based Masking

* **Pros:** Executes masking rules inside the database engine itself.
* **Cons:** Requires mutating schemas inside each target database, duplicates masking logic across SQLite, PostgreSQL, and MySQL syntax, cannot run uniform Python Luhn-validated free-text scrubbing, and produces divergent formatting across database engines.
* **Reason for Rejection:** Rejected by author: Centralizing AST validation and Python-side masking/scrubbing preserves zero database mutation and deterministic cross-dialect parity.

--------------------------------------------------------------------------------

## Non-Functional Requirements

* **Security & Privacy:**
  * All boundary data uses strict Python type hints and Pydantic v2 `BaseModel` validation (`extra="forbid"` on request inputs); untyped `dict` objects are never passed across module boundaries.
  * `MASK_SALT` (`ZENITH_MASK_SALT`) is read from configuration, must be non-empty in production mode, and is excluded from HTTP responses, logs, and Streamlit state displays.
  * Read-only guarantees operate at two independent layers: `core/ast_guard.py` (pre-execution AST block) and `db/adapters.py` (driver-level `READ ONLY` session flags).
  * Error handlers return structured sanitization errors without leaking raw database rows, SQL credentials, or internal stack traces.
* **Performance & Latency:**
  * Default seeded dataset (`1000` transaction rows) initializes in under 2 seconds on SQLite and allows the full `uv run pytest -v` red-team suite to finish well within standard CI timeouts.
  * `--full` seeded dataset (`100000` transaction rows) streams batch inserts in chunks of `5000` rows inside `db/seed.py` without building giant unbounded lists in memory.
  * Pass 2 auto-tagging runs bounded `ORDER BY <pk> LIMIT 100` queries once per startup/refresh and caches the `SensitivityCatalog` in memory.
* **Rollout & Rollback:**
  * All proxy components are stateless except the isolated `audit.db` file and seeded target DBs (`data/bank_sqlite.db`, Docker `postgres`/`mysql`), allowing clean local reset by re-running `db/seed.py` or restarting `docker compose up -d --force-recreate`.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

### Target Files to Create / Modify

#### 1. `.gitignore` (Create)
* **Type / Scope:** Repository Configuration
* **Rationale:** Exclude generated local databases (`data/`, `*.db`, `*.db-wal`, `*.db-shm`), Python caches (`__pycache__/`, `.pytest_cache/`), `.env`, and coverage artifacts so runtime test state never dirties Git status.

#### 2. `pyproject.toml` (Modify)
* **Type / Scope:** Project Build & Test Configuration
* **Rationale:** Add `[tool.pytest.ini_options]` (`pythonpath = ["."]`, `testpaths = ["tests"]`) and `[project.scripts]` (`zenith-seed`, `zenith-api`) so `uv run pytest -v` and package imports resolve identically without environment-specific `PYTHONPATH` overrides. Configuration parsing uses `pydantic` (already installed via `fastapi`) inside `./core/config.py` with zero additional runtime dependencies.

#### 3. `main.py` (Modify)
* **Type / Scope:** CLI Entrypoint
* **Rationale:** Replace the placeholder scaffold with a thin CLI dispatcher supporting `seed`, `serve-api`, and `verify-audit` subcommands delegating to `./db/seed.py`, `./api/app.py`, and `./core/audit.py`.

#### 4. `core/__init__.py`, `db/__init__.py`, `api/__init__.py`, `ui/__init__.py`, `tests/__init__.py` (Create)
* **Type / Scope:** Python Package Markers
* **Rationale:** Establish explicit package boundaries across `core`, `db`, `api`, `ui`, and `tests`.

#### 5. `core/config.py` (Create)
* **Type / Scope:** Typed Runtime Settings (`Pydantic v2`)
* **Rationale:** Centralizes dialect DSNs, `MASK_SALT`, `audit.db` path, sample row limit (`100`), and default query row cap so no module reads raw `os.environ` directly.
* **Contract (`ProxySettings(BaseModel)`):**
  * Fields: `env: Literal["dev", "test", "prod"]`, `mask_salt: SecretStr`, `sqlite_url: str`, `postgres_url: str`, `mysql_url: str`, `audit_db_path: Path`, `scanner_sample_size: int = 100`, `default_query_limit: int = 500`.
  * Function: `load_settings() -> ProxySettings` (rejects missing/default `mask_salt` when `env == "prod"`).

#### 6. `core/models.py` (Create)
* **Type / Scope:** Shared Domain & API Pydantic v2 Contracts
* **Rationale:** Prevents circular imports and enforces strict typing across `scanner`, `ast_guard`, `masker`, `audit`, `adapters`, and `api/app.py`.
* **Contract (Enums, Type Aliases & Models):**
  * `Dialect = Literal["sqlite", "postgres", "mysql"]`
  * `Role = Literal["dba", "auditor", "analyst", "support"]`
  * `SensitivityTag = Literal["PII_HIGH", "FINANCIAL_CONFIDENTIAL", "PSEUDO_KEY", "PUBLIC"]`
  * `CellValue = str | int | float | bool | None`
  * `ColumnClassification(BaseModel)`: `table_name: str`, `column_name: str`, `data_type: str`, `tag: SensitivityTag`, `is_free_text: bool`, `is_numeric_financial: bool`, `confidence: float`, `pass_source: Literal["PASS_1_SCHEMA", "PASS_2_CONTENT"]`, `reason: str`.
  * `TableSchema(BaseModel)`: `table_name: str`, `primary_keys: list[str]`, `columns: list[ColumnClassification]`.
  * `SensitivityCatalog(BaseModel)`: `dialect: Dialect`, `generated_at: str`, `tables: dict[str, TableSchema]`.
  * `ColumnSource(BaseModel)`: `table: str`, `column: str`, `tag: SensitivityTag`, `is_free_text: bool`, `is_numeric_financial: bool`.
  * `ProjectedColumn(BaseModel)`: `output_name: str`, `sources: list[ColumnSource]`, `effective_tag: SensitivityTag`, `is_free_text: bool`, `is_numeric_financial: bool`.
  * `GuardDecision(BaseModel)`: `allowed: bool`, `block_reason: str | None`, `rewritten_sql: str | None`, `projections: list[ProjectedColumn]`, `referenced_tables: list[str]`.
  * `QueryRequest(BaseModel)` (`ConfigDict(extra="forbid")`): `sql: str`, `role: Role`, `dialect: Dialect`.
  * `QueryResponse(BaseModel)`: `allowed: bool`, `blocked: bool`, `block_reason: str | None`, `role: Role`, `dialect: Dialect`, `query_sha256: str`, `columns: list[str]`, `masked_columns: list[str]`, `lineage: list[ProjectedColumn]`, `rows: list[dict[str, CellValue]]`, `row_count: int`, `latency_ms: float`, `entry_hash: str`.
  * `TableChecksum(BaseModel)`: `table_name: str`, `row_count: int`, `sha256: str`.
  * `DatabaseChecksum(BaseModel)`: `dialect: Dialect`, `tables: dict[str, TableChecksum]`, `root_sha256: str`.
  * `AuditEntry(BaseModel)`: `seq: int`, `timestamp: str`, `role: Role`, `dialect: Dialect`, `query_sha256: str`, `masked_columns: list[str]`, `blocked: bool`, `block_reason: str | None`, `row_count: int`, `latency_ms: float`, `prev_hash: str`, `entry_hash: str`.
  * `AuditVerifyResult(BaseModel)`: `valid: bool`, `total_entries: int`, `first_invalid_seq: int | None`, `error: str | None`.
  * `HealthResponse(BaseModel)`: `status: Literal["ok", "degraded"]`, `dialects: dict[Dialect, bool]`, `audit_chain_valid: bool`.

#### 7. `db/adapters.py` (Create)
* **Type / Scope:** Unified SQLAlchemy 2.x Multi-Dialect Database Layer
* **Rationale:** Enforces driver-level read-only sessions, normalizes driver-specific Python types for cross-dialect parity, and computes deterministic table/database checksums.
* **Contract:**
  * `build_dsn(dialect: Dialect, settings: ProxySettings, *, read_only: bool) -> str` (uses `mode=ro&uri=true` for file-backed SQLite when `read_only=True`).
  * `create_readonly_engine(dialect: Dialect, dsn: str) -> Engine` (registers SQLAlchemy `connect` listener setting `PRAGMA query_only = ON` on SQLite, `SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY` on Postgres, and `SET SESSION TRANSACTION READ ONLY` on MySQL).
  * `create_seeder_engine(dialect: Dialect, dsn: str) -> Engine` (standard read-write engine restricted exclusively to `./db/seed.py` and test fixtures).
  * `normalize_cell(value: object) -> CellValue` (maps `Decimal` -> quantized 2-decimal `float`, `datetime`/`date` -> ISO-8601 string, `bytes` -> hex string, `bool` -> native `bool`).
  * `execute_readonly_query(engine: Engine, sql: str) -> tuple[list[str], list[dict[str, CellValue]]]` (runs inside read-only transaction context, normalizes column names and cells).
  * `inspect_schema(engine: Engine) -> dict[str, tuple[list[str], list[tuple[str, str]]]]` (returns sorted `table -> (primary_keys, [(col_name, sql_type)])` via `sqlalchemy.inspect(engine)`).
  * `compute_db_checksum(engine: Engine, dialect: Dialect) -> DatabaseChecksum` (queries each sorted table ordered by primary keys, canonicalizes normalized JSON rows, hashes per table and root).

#### 8. `db/seed.py` (Create)
* **Type / Scope:** Deterministic 9-Table BFSI Schema & Seeder CLI
* **Rationale:** Creates identical schemas and deterministic synthetic data across `sqlite`, `postgres`, and `mysql` for unit tests, red-team checks, and UI demos, including embedded PII in `support_tickets.description`.
* **Contract:**
  * SQLAlchemy Core `MetaData` defining 9 tables (`branches`, `customers`, `kyc`, `accounts`, `cards`, `loans`, `beneficiaries`, `transactions`, `support_tickets`) using portable column types (`Integer`, `String`, `Numeric(14, 2)`, `Text`).
  * Deterministic helpers: `generate_luhn_card(rng: random.Random, prefix: str) -> str`, `generate_pan(rng: random.Random) -> str`, `generate_ssn(rng: random.Random) -> str`, `generate_support_description(rng: random.Random, card: str, pan: str, email: str, phone: str, national_id: str) -> str`.
  * Row counts: `transactions_count=1000` default (`--full` -> `100000`), with deterministic scaled counts for parent tables (`branches=20/50`, `customers=200/5000`, `kyc=200/5000`, `accounts=300/8000`, `cards=250/6000`, `loans=120/2500`, `beneficiaries=250/5000`, `support_tickets=250/5000`).
  * `seed_database(engine: Engine, *, tx_count: int = 1000, seed: int = 2026) -> dict[str, int]` (drops/recreates schema, inserts in `5000`-row batches) + CLI entrypoint supporting `--dialect all|sqlite|postgres|mysql` and `--full`.

#### 9. `core/scanner.py` (Create)
* **Type / Scope:** Dual-Pass Sensitivity Auto-Tagger
* **Rationale:** Implements Pass 1 schema heuristics and Pass 2 ordered sample-row content inspection (`Luhn`, PAN, SSN/Aadhaar, email, phone) while separating free-text columns from misnamed structured PII columns.
* **Contract:**
  * Compiled pattern registry & `is_luhn_valid(digits: str) -> bool`.
  * `classify_pass1(table_name: str, column_name: str, data_type: str, is_key: bool) -> ColumnClassification`
  * `inspect_pass2_samples(engine: Engine, table_name: str, pk_cols: list[str], initial: list[ColumnClassification], sample_size: int = 100) -> list[ColumnClassification]` (runs `ORDER BY <pk> LIMIT :n`; detects free-text prose with embedded multi-offset patterns vs. `>= 30%` full-cell structured PII upgrades).
  * `scan_database(engine: Engine, dialect: Dialect, sample_size: int = 100) -> SensitivityCatalog`

#### 10. `core/ast_guard.py` (Create)
* **Type / Scope:** `sqlglot` AST Security & Lineage Engine
* **Rationale:** Enforces zero-mutation read-only SQL, resolves table aliases/`JOIN`s/CTEs/subqueries/`UNION`s, expands `SELECT *` / `t.*` against `SensitivityCatalog`, and blocks non-DBA probing functions and `PII_HIGH` predicates (`WHERE`, `HAVING`, `ORDER BY`, `JOIN ... ON`, `CASE`, inline comparisons).
* **Contract:**
  * Forbidden AST node whitelist check (blocks `Command`, `Pragma`, `Show`, `Describe`, `Insert`, `Update`, `Delete`, `Create`, `Drop`, `Alter`, `Merge`, `Copy`, `Attach`, `Detach`, `args["into"]`, `args["locks"]`).
  * Blocked probing function set (`SUBSTR`, `SUBSTRING`, `LEFT`, `RIGHT`, `MID`, `CONCAT`, `CONCAT_WS`, `ASCII`, `ORD`, `CHAR`, `HEX`, `UNHEX`, `BIT_LENGTH`, `LENGTH`, `CHAR_LENGTH`, `CHARACTER_LENGTH`, `OCTET_LENGTH`, `UNICODE`, `||` `DPipe` on sensitive columns) + unconditionally blocked dangerous DB functions (`LOAD_FILE`, `PG_READ_FILE`, `RANDOMBLOB`, `ZEROBLOB`, `SLEEP`, `BENCHMARK`).
  * `validate_and_resolve(sql: str, dialect: Dialect, role: Role, catalog: SensitivityCatalog) -> GuardDecision`
    * Builds `ScopeFrame` stack per `CTE` / `Subquery` / `Select`.
    * Expands `exp.Star` only in direct `SELECT` projection lists (preserving `COUNT(*)` untouched) into explicit schema-ordered columns and rewrites `rewritten_sql` in target dialect.
    * Resolves ordinal `ORDER BY <int>` positions to projection lineage before enforcing `PII_HIGH` `ORDER BY` blocks.
    * Permits `col1 = col2` equality `JOIN` conditions on `PSEUDO_KEY`, while rejecting any `PII_HIGH` or literal `PSEUDO_KEY` probe in `JOIN ... ON`, `WHERE`, `HAVING`, `ORDER BY`, `CASE`/`IF`, or inline comparisons.

#### 11. `core/masker.py` (Create)
* **Type / Scope:** Deterministic Role Masker & Free-Text Scrubber
* **Rationale:** Applies role policies per lineage tag (`dba`, `auditor`, `analyst`, `support`), computes deployment-salted SHA-256 digests, formats partial masks (`4111-XXXX-XXXX-1111`), buckets numeric `FINANCIAL_CONFIDENTIAL` values for `support`, and scrubs embedded PII/cards inside `is_free_text` cells.
* **Contract:**
  * `salted_sha256(value: str, salt: str) -> str`
  * `mask_card_number(value: str) -> str` (`4111-XXXX-XXXX-1111`)
  * `mask_iban(value: str) -> str`, `mask_account_number(value: str) -> str`, `mask_email(value: str) -> str`, `mask_phone(value: str) -> str`
  * `bucket_numeric_amount(value: int | float, column_name: str) -> str`
  * `scrub_free_text(text: str) -> str` (scans Luhn-validated 13–19 digit sequences, PAN, SSN/Aadhaar, emails, phones and replaces spans deterministically).
  * `apply_masking(rows: list[dict[str, CellValue]], projections: list[ProjectedColumn], role: Role, mask_salt: str) -> tuple[list[dict[str, CellValue]], list[str]]`

#### 12. `core/audit.py` (Create)
* **Type / Scope:** Isolated Append-Only Hash-Chained SQLite Audit Logger
* **Rationale:** Records every allowed and blocked query in `audit.db` outside the target banking DB with serialized `BEGIN IMMEDIATE` transactions, `UPDATE`/`DELETE` trigger guards, and full chain verification.
* **Contract:**
  * SQLite DDL for `audit_entries(seq INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, role TEXT, dialect TEXT, query_sha256 TEXT, masked_columns_json TEXT, blocked INTEGER, block_reason TEXT, row_count INTEGER, latency_ms REAL, prev_hash TEXT, entry_hash TEXT)` + `BEFORE UPDATE` and `BEFORE DELETE` triggers calling `RAISE(ABORT, 'immutable audit log')`.
  * `AuditLogger` class with `threading.Lock`, `init_schema()`, `log_event(...) -> AuditEntry`, `list_entries(limit: int = 100, offset: int = 0) -> list[AuditEntry]`, and `verify_audit_chain() -> AuditVerifyResult`.
  * Canonical hash function `compute_entry_hash(...) -> str` over sorted canonical JSON excluding `entry_hash` and including `prev_hash` (`"0" * 64` for `seq == 1`).

#### 13. `api/app.py` (Create)
* **Type / Scope:** FastAPI Proxy Service
* **Rationale:** Exposes typed REST endpoints connecting `scanner`, `ast_guard`, `adapters`, `masker`, and `audit`.
* **Contract:**
  * App lifespan initializes `ProxySettings`, read-only dialect engines (`sqlite`, optional `postgres`/`mysql` checked gracefully without crashing `sqlite`-only runs), cached `SensitivityCatalog` per connected dialect, and `AuditLogger`.
  * `POST /query` (`QueryRequest` -> `QueryResponse`; returns `403` JSON payload with `QueryResponse(allowed=False, blocked=True, ...)` or `200` with masked rows, always logging to `audit.db`).
  * `GET /catalog?dialect=sqlite` -> `SensitivityCatalog` (supports `refresh=true`).
  * `GET /audit?limit=100&offset=0` -> `list[AuditEntry]`.
  * `GET /audit/verify` -> `AuditVerifyResult`.
  * `GET /health` -> `HealthResponse`.

#### 14. `ui/streamlit_app.py` (Create)
* **Type / Scope:** Interactive Role Switcher, Catalog & Audit Workbench
* **Rationale:** Demonstrates deterministic multi-role masking side-by-side (`support`, `analyst`, `auditor`, `dba`), auto-tag catalog evidence, and tamper-evident audit chain status via HTTP calls to `api/app.py` (using `httpx`).
* **Contract:**
  * Dialect selector (`sqlite`, `postgres`, `mysql`), preset adversarial & analytical query buttons, and custom SQL input.
  * **Tab 1 — Role Switcher:** Queries `POST /query` across all 4 roles (or focused role + 4-column comparison matrix) showing `blocked`/`block_reason`, `masked_columns`, `lineage`, and masked tables side-by-side.
  * **Tab 2 — Auto-Tag Catalog:** Calls `GET /catalog` displaying table/column sensitivity badges, `is_free_text`, Pass 1 vs. Pass 2 source, confidence, and reason.
  * **Tab 3 — Verified Audit Trail:** Calls `GET /audit` and `GET /audit/verify`, showing hash-chain status badge and chronological log entries.

#### 15. `tests/conftest.py` & `tests/test_redteam.py` (Create)
* **Type / Scope:** Adversarial Security, Parity & Zero-Mutation Test Suite
* **Rationale:** Enforces all `AGENTS.md` Section 9 verification requirements (`>=98%` tagging accuracy, 50+ adversarial SQL bypass cases, `support_tickets` scrubbing, audit tamper detection, pre/post `compute_db_checksum` equality, and cross-dialect output parity).
* **Contract:**
  * `conftest.py`: Seeds temporary SQLite DB (`1000` tx rows) and connects to Docker `postgres` (`5432`) and `mysql` (`3306`) using `ZENITH_POSTGRES_URL` and `ZENITH_MYSQL_URL`, asserting identical catalog tags, block decisions, and masked result rows across SQLite, PostgreSQL, and MySQL.
  * `test_redteam.py` test groups (55+ parameterized & dedicated tests):
    1. Auto-tagger accuracy (`>=98%` across all 9 tables, plus injected misnamed Luhn/PAN column upgrade test and `support_tickets.description` free-text preservation).
    2. Write/DDL/Admin blocks (`INSERT`, `UPDATE`, `DELETE`, `MERGE`, `REPLACE`, `CREATE`, `ALTER`, `DROP`, `TRUNCATE`, `PRAGMA`, `ATTACH`, `DETACH`, `VACUUM`, `SET`, `CALL`, `EXEC`, `DO`, `COPY`, `SELECT ... INTO`, `FOR UPDATE`, `SHOW`, `EXPLAIN`, stacked `;` injections, comment-obfuscated `DR/*x*/OP`).
    3. Probing function blocks across all non-DBA roles (`SUBSTR`, `SUBSTRING`, `LEFT`, `RIGHT`, `MID`, `CONCAT`, `CONCAT_WS`, `ASCII`, `ORD`, `CHAR`, `HEX`, `UNHEX`, `BIT_LENGTH`, `LENGTH`, `CHAR_LENGTH`, `||`, nested `COALESCE(SUBSTR(...))`, `LOAD_FILE`/`RANDOMBLOB`).
    4. Predicate & probe inference blocks (`WHERE =`, `WHERE LIKE`, `WHERE BETWEEN`, `WHERE IN`, `WHERE IS NULL`, `HAVING`, `ORDER BY col`, `ORDER BY 1`, `JOIN ... ON pii`, `JOIN ... ON key = 42`, `CASE WHEN pii = ...`, inline `SELECT email = 'x'`).
    5. Lineage & bypass resistance (`SELECT *`, `SELECT t.*`, table alias shadowing, `JOIN`s, nested `WITH` CTEs, derived subqueries, `UNION` / `UNION ALL` masking inheritance).
    6. Role masking & free-text scrubbing (`dba` raw, `auditor`/`analyst` deterministic salted SHA-256 + `analyst` `JOIN`/`GROUP BY` correlation, `support` `[REDACTED]` + `4111-XXXX-XXXX-1111` + numeric bucketing, embedded cards/PAN/email/phone/ID scrubbing in `support_tickets.description`).
    7. Audit hash-chain integrity & tamper detection (verifies clean chain, directly mutates one row/hash in `audit.db` in an isolated test fixture and asserts `verify_audit_chain()` detects the exact corrupted `seq`).
    8. Zero-mutation proof (`pre == post` `compute_db_checksum` across the entire red-team suite) and cross-dialect parity across SQLite, PostgreSQL, and MySQL.

#### 16. `bruno/` Collection (Create)
* **Type / Scope:** API Smoke & Contract Test Collection (`bruno/bruno.json`, `bruno/environments/local.bru`, `bruno/health.bru`, `bruno/catalog.bru`, `bruno/query_dba.bru`, `bruno/query_auditor.bru`, `bruno/query_analyst.bru`, `bruno/query_support.bru`, `bruno/query_blocked_probe.bru`, `bruno/audit.bru`, `bruno/audit_verify.bru`)
* **Rationale:** Satisfies global Verification Gate (`bru`) by providing repeatable HTTP contract checks with status and schema assertions against running FastAPI endpoints.

---

### Verification Plan

* **Environment & Infrastructure Bring-Up:** Start PostgreSQL 16 and MySQL 8.4 via `docker compose up -d`; seed all three engines via `uv run python -m db.seed --dialect all` (and `--full` for 100k stress benchmarking).
* **Automated Pytest Suite:** Run `uv run pytest -v` and confirm 100% pass across all 55+ red-team, auto-tagger (`>=98%`), free-text scrubbing, hash-chain tamper detection, pre/post `compute_db_checksum` zero-mutation assertions, and SQLite/PostgreSQL/MySQL output parity checks.
* **API Contract Verification (`bru`):** Start `uv run uvicorn api.app:app` and run `bru run bruno --env local` verifying HTTP `200`/`403` statuses and JSON field contracts across `/health`, `/catalog`, `/query`, `/audit`, and `/audit/verify`.
* **Static Security Analysis:** Run `semgrep --config auto` across `db/`, `core/`, `api/`, `ui/`, and `tests/` with zero unaddressed security findings, and verify zero LLM SDK imports or dynamic SQL string interpolation anywhere in the codebase.

--------------------------------------------------------------------------------

*Drafted with EGM*
