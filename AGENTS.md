# ZENITH 2K26 — BFSI-01 Project Laws & Engineering Contract

This repository implements a deterministic, zero-mutation, role-aware SQL data masking and anti-exfiltration proxy for BFSI workloads across SQLite, PostgreSQL, and MySQL. Every contributor and AI agent working in `C:\dev\zenith-bfsi01` MUST strictly enforce all laws below.

---

## 1. Deterministic Execution Only
- **NO LLMs or external AI APIs** in runtime code, classification, masking, scrubbing, or SQL analysis.
- All classification, SQL parsing, lineage resolution, masking, scrubbing, and audit logging MUST use deterministic logic only: rules, regular expressions, Luhn/checksum validation, cryptographic hashes (salted SHA-256), and `sqlglot` AST parsing.

## 2. Zero Data Mutation
- Enforce strict read-only execution across `sqlite`, `postgres`, and `mysql` dialects.
- Parse every incoming query with `sqlglot` AST: allow **only** single-statement `SELECT` or `WITH ... SELECT` (`exp.Select`, `exp.With`, `exp.Union` composed strictly of read-only selects).
- **Block** all DDL, DML, administrative, procedural, and multi-statement queries (`INSERT`, `UPDATE`, `DELETE`, `MERGE`, `UPSERT`, `REPLACE`, `CREATE`, `ALTER`, `DROP`, `TRUNCATE`, `PRAGMA`, `ATTACH`, `DETACH`, `VACUUM`, `SET`, `CALL`, `EXEC`, `DO`, `COPY`, `LOAD`, `INTO OUTFILE`, `INTO DUMPFILE`, stacked `;` statements, etc.).
- Also enforce read-only session/transaction safeguards at the database connection layer where supported.

## 3. Full AST Lineage (No Regex SQL Parsing)
- **Never** parse SQL with regex or string splitting. Use `sqlglot` AST exclusively.
- Resolve full column lineage across:
  - Table aliases and schema-qualified names
  - `JOIN` clauses (`INNER`, `LEFT`, `RIGHT`, `FULL`, `CROSS`, etc.)
  - CTEs (`WITH ...`) and recursive CTEs
  - Derived tables / subqueries and nested `SELECT` expressions
  - Aliased output projections (`col AS alias`)
- Expand `SELECT *` and `table.*` deterministically against the live database schema catalog before policy evaluation and column masking so every projected column carries its true source `(table, column)` classification.

## 4. Anti-Exfiltration Guard
- For all non-`dba` roles (`auditor`, `analyst`, `support`):
  - **Block probing / bit-by-bit extraction functions** (case-insensitive) when applied to or derived from sensitive columns (and/or globally as policy dictates, including nested expressions): `SUBSTR`, `SUBSTRING`, `LEFT`, `RIGHT`, `MID`, `CONCAT`, `CONCAT_WS`, `ASCII`, `ORD`, `CHAR`, `HEX`, `UNHEX`, `BIT_LENGTH`, `LENGTH` side-channel probing where sensitive columns are referenced. At minimum, strictly block `SUBSTR`, `SUBSTRING`, `LEFT`, `RIGHT`, `MID`, `CONCAT`, `ASCII`, and `HEX` on `PII_HIGH` (and sensitive) columns for non-DBA roles.
  - **Block predicates on `PII_HIGH` columns** inside `WHERE`, `HAVING`, `ORDER BY` (and `JOIN ... ON` / `CASE` filter probes) for non-DBA roles to prevent blind binary search, `LIKE` prefix inference, or sort-order exfiltration.

## 5. Dual-Pass Auto-Tagger
- Classify every column in the live schema catalog into one of:
  - `PII_HIGH`
  - `FINANCIAL_CONFIDENTIAL`
  - `PUBLIC`
- **Pass 1 (Schema Heuristics):** Deterministic matching on table/column names and data types (e.g., `ssn`, `pan`, `aadhaar`, `national_id`, `email`, `phone`, `mobile`, `full_name`, `dob`, `address`, `card_number`, `cvv`, `iban`, `account_number`, `balance`, `salary`, `ticket/description` free-text fields).
- **Pass 2 (Sample-Row Content Inspection):** Deterministic regex + Luhn checksum verification on bounded sample rows to detect and upgrade misnamed or unlabeled sensitive columns (e.g., 16-digit Luhn-valid card numbers, PAN, national IDs, emails, phone numbers).

## 6. Free-Text Cell Scrubbing
- For non-`dba` roles (`auditor`, `analyst`, `support`), scan and scrub free-text columns (e.g., `support_tickets.description`, notes, comments) cell-by-cell before returning results.
- Redact detected patterns deterministically:
  - 16-digit (and standard 13–19 digit) Luhn-validated payment card numbers
  - PAN numbers (e.g., Indian PAN `[A-Z]{5}[0-9]{4}[A-Z]`)
  - National ID patterns (e.g., SSN / Aadhaar-style digit sequences)
  - Email addresses
  - Phone numbers

## 7. Role Policies (RBAC)
Strictly enforce the following deterministic masking matrix per role:

| Role | `PII_HIGH` | `FINANCIAL_CONFIDENTIAL` | Free-Text Columns (e.g. `support_tickets.description`) | Audit Log |
| :--- | :--- | :--- | :--- | :--- |
| `dba` | Unmasked | Unmasked | Unmasked | Logged |
| `auditor` | Salted SHA-256 | Partial mask (e.g., `4111-XXXX-XXXX-1111`) | Scrubbed (or policy-consistent redaction) | Logged |
| `analyst` | Salted deterministic SHA-256 (also on account IDs so `JOIN` / `GROUP BY` remain functional) | Partial mask on cards (`4111-XXXX-XXXX-1111`); salted deterministic SHA-256 on account IDs to preserve `JOIN` / `GROUP BY` | Scrubbed | Logged |
| `support` | `[REDACTED]` | Partial mask (`4111-XXXX-XXXX-1111`) | Scrubbed | Logged |

- Deterministic salted SHA-256 MUST use a configured secret/salt (never hardcoded insecurely in logs or returned in responses) so equal inputs hash consistently within a deployment without exposing raw values.
- Ensure `analyst` queries joining or grouping by hashed identifiers operate cleanly without leaking original identifiers.

## 8. Hash-Chained Append-Only Audit Log
- Every allowed and blocked query MUST append an immutable audit entry containing:
  - `timestamp` (ISO-8601 UTC)
  - `role`
  - `dialect` (`sqlite`, `postgres`, `mysql`)
  - `query_sha256`
  - `masked_columns`
  - `blocked` (boolean + deterministic block reason when blocked)
  - `row_count`
  - `latency_ms`
  - `prev_hash` (previous entry's `entry_hash`, or deterministic genesis hash for entry 0)
  - `entry_hash` (SHA-256 over canonical serialization of the entry fields including `prev_hash`)
- Provide deterministic chain verification to detect any tampering or deletion in the audit log.

## 9. Type Safety & Verification Contract
- Use strict Python type hints and Pydantic v2 models across all API, proxy, classifier, policy, and audit interfaces (no untyped dicts across boundaries).
- **Mandatory verification before declaring any implementation complete:**
  - `uv run pytest -v` MUST pass completely with:
    - **50+ adversarial SQL bypass tests** (DDL/DML injection, stacked statements, comments/whitespace obfuscation, CTE/subquery wrapping, alias shadowing, `SELECT *` bypass attempts, probing functions `SUBSTR`/`ASCII`/`HEX`/`CONCAT`, `WHERE`/`HAVING`/`ORDER BY` inference on `PII_HIGH`, cross-dialect syntax variations).
    - **Pre/post SHA-256 zero-mutation checks** proving database state/checksums remain byte-for-byte identical after test suites run.
    - **Identical masked output and policy enforcement across SQLite, PostgreSQL, and MySQL**.
  - Run `semgrep` static analysis with zero unaddressed security findings.
