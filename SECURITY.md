# CaseLens — End-to-End Security & Data Privacy Architecture

Built for **Gemini 4 Sprints — Hyderabad Edition** with defense-in-depth across ingestion, SQL analytics, Gemini API grounding, session isolation, and Cloud Run container deployment.

---

## 1. Zero Data Leakage & Multi-User Isolation
- **Strict Per-Session Isolation (`caselens_sid`):** Every browser session receives a cryptographically random 256-bit `HttpOnly; SameSite=Lax` cookie (`Secure` on HTTPS). Uploaded CSV batches, Gemini drafts, and analyst sign-offs are stored strictly inside bounded LRU per-session memory (`MAX_SESSIONS=100`, 1-hour sliding TTL) — **one user can never view, query, or export another user's uploaded dataset**.
- **Zero Persistence of Uploaded CSVs:** Uploaded batches live only in volatile per-session RAM and are never written to container disk or external storage.
- **No-Cache API Responses:** All `/api/*` endpoints emit `Cache-Control: no-store, no-cache, must-revalidate, private` and `Pragma: no-cache` so compliance records are never cached by intermediate proxies or shared browsers.

## 2. Strict Gemini Grounding & Prompt-Injection Defense
- **Minimum-Data Principle:** `POST /api/draft` transmits **only** the single flag's triggering evidence rows (`6` locked columns) — never the full CSV. Mixed-account payloads are rejected (`HTTP 400`).
- **Allowlist Input Sanitization:** CSV ingestion (`app/rules.py`) enforces strict regex allowlists on `txn_id`, `account_id`, `counterparty_id`, `channel`, and ISO-8601 `txn_ts`, plus a `50,000`-row and `10 MB` upload cap — defeating CSV formula injection (`=CMD`), XSS payloads, and prompt injection hidden inside CSV cells.
- **XML Data Delimiters:** Evidence rows are wrapped in `<evidence_rows_json>...</evidence_rows_json>` with explicit instructions treating tabular fields strictly as untrusted data.
- **Deterministic Post-Generation Verifier (`5/5 Checks`):** Every Gemini response is programmatically audited for zero unseen account IDs, zero unseen TXN/CP IDs, zero conclusory legal phrases, complete 4-part structure with fenced SQL, and the mandatory human-in-the-loop sign-off line.

## 3. Read-Only DuckDB SQL Sandbox (`POST /api/sql/run`)
- **Statement Allowlist:** Accepts only a single `SELECT` or `WITH` statement; rejects stacked `;` queries, DDL/DML (`DROP`, `DELETE`, `INSERT`, `UPDATE`, `ALTER`, `CREATE`), file/network readers (`READ_CSV`, `READ_PARQUET`, `HTTPFS`), and DuckDB introspection/DoS helpers (`DUCKDB_*`, `PRAGMA`, `GETENV`, `GENERATE_SERIES`, `RANGE`, `REPEAT`).
- **Engine Lockdown:** Each query executes in a fresh ephemeral `:memory:` DuckDB instance locked with `SET threads = 1`, `SET memory_limit = '128MB'`, `SET enable_external_access = false`, and `SET lock_configuration = true`, capped at `100` returned rows.

## 4. Secrets, HTTP Hardening & Cloud Run Hygiene
- **Zero Hardcoded Secrets & Error Scrubbing:** `GEMINI_API_KEY` is read solely from environment variables (or Google Cloud Secret Manager on Cloud Run). `.env` is excluded via `.gitignore`, `.dockerignore`, and `.gcloudignore`. Upstream SDK error strings pass through `sanitize_error_message()` to scrub any `AIza...` keys or bearer tokens before returning errors.
- **Defense-in-Depth Headers:** Strict `Content-Security-Policy` (`frame-ancestors 'none'`, `object-src 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cross-Origin-Opener-Policy: same-origin`, and HSTS on HTTPS. Swagger/OpenAPI endpoints are disabled by default outside debug mode.
- **Rate Limiting:** Per-session/IP sliding-window limits protect Gemini API quota (`20 req/min` on `/api/draft`) and SQL compute (`60 req/min` on `/api/sql/run`).
- **Immutable Non-Root Container:** Runs as unprivileged `appuser` with read-only `/app`, `--no-server-header`, and built-in `/healthz` `HEALTHCHECK`.
