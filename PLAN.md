# CaseLens — RPI Plan (`PLAN.md`)

> **Goal:** Ship a live, demo-ready Google Cloud Run web app for compliance analysts.
> **Deployment Policy:** Strictly local verification first — **do not deploy or push to cloud** until explicitly instructed by the user.

---

## Phase 1: Research & Decisions
- [x] **CSV Schema Locked:** `txn_id`, `account_id`, `txn_ts`, `amount_inr`, `channel` (`UPI`/`NEFT`), `counterparty_id`.
- [x] **Sample Dataset:** 641 deterministic synthetic rows containing 4 planted patterns (`ACC9001`, `ACC9002`, `ACC9003`, `ACC9004`).
- [x] **Stack Selection:**
  - **Backend + Frontend:** Python 3.12 **FastAPI** serving a single-page HTML/Tailwind/JS UI.
  - **Rule Engine:** In-memory **DuckDB** SQL engine paired with copy-ready **BigQuery Standard SQL** queries.
  - **AI Layer:** Current unified `google-genai` SDK reading `os.environ.get("GEMINI_API_KEY")`.

---

## Phase 2: Local Implementation Status
- [x] **Task 1 — Project Scaffold & Sample Data:** `app/main.py`, `app/rules.py`, `app/gemini_client.py`, `app/templates/index.html`, `data/sample_transactions.csv` (641 rows), `requirements.txt`, `Dockerfile`, `.dockerignore`, `.gcloudignore`, `.gitignore`, `.env.example`.
- [x] **Task 2 — SQL Rule Engine (`app/rules.py`):**
  1. `velocity_flag` → `ACC9001` (18 txns on `2026-12-20`)
  2. `structuring_flag` → `ACC9002` (7 txns in `[9000, 9999]`, ₹68,340)
  3. `large_value_burst_flag` → `ACC9003` (₹2,71,000) & `ACC9004` (₹5,00,000)
  4. `round_amount_fanout_flag` → `ACC9004` (10 distinct counterparties)
- [x] **Task 3 — Grounded Gemini Draft Endpoint (`app/gemini_client.py`):** Sends *only* single-flag evidence rows, enforces the 4-part contract + closing prompt, and handles missing `GEMINI_API_KEY` cleanly (`HTTP 503`).
- [x] **Task 4 — Compliance Analyst UI (`app/templates/index.html`):** Audited against Vercel `web-design-guidelines` (skip link, focus-visible rings, tabular numbers, `Intl.NumberFormat('en-IN')`, reduced-motion support, URL state sync, inline dismiss confirmation, Synthetic Data badge).
- [ ] **Task 5 — Cloud Run Deployment (ON HOLD PER USER):** Hold off on `gcloud run deploy` or pushing code until explicitly requested.
