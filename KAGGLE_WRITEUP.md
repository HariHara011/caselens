# Kaggle Writeup — Ready to Copy & Paste (≈ 820 Words · Well Under 1,500-Word Limit)

## Suggested Fields on Kaggle `+ New Writeup`
- **Title:** CaseLens — Evidence-First AI Investigation Copilot for Financial Compliance
- **Subtitle:** Deterministic BigQuery SQL profiling paired with strictly grounded Gemini drafts, live follow-up SQL execution, and human-in-the-loop sign-off.
- **Focus Theme / Track:** **Finance** (Automated risk modeling, fraud detection, and banking agents) · Main Track: **Gemini 4 Sprints**
- **Public GitHub Repo:** `https://github.com/HariHara011/caselens`
- **Public Project Link (Live Cloud Run):** `https://caselens-431529065879.asia-south1.run.app`
- **Public Demo Video (YouTube):** `https://youtu.be/ALRK6b0Q6aA`

---

## Writeup Body (Copy Below Into Kaggle Writeup)

- **Live Cloud Run App:** https://caselens-431529065879.asia-south1.run.app
- **Public GitHub Repo (Apache 2.0):** https://github.com/HariHara011/caselens
- **Demo Video (3:55 Walkthrough):** https://youtu.be/ALRK6b0Q6aA

### Problem Statement
Financial compliance and AML analysts reviewing high-volume UPI and NEFT payment batches face a costly bottleneck. Traditional alert engines output opaque "black-box" risk scores without showing why an account was flagged, forcing analysts to write repetitive SQL queries and stitch spreadsheets together before drafting a single case note. Conversely, pasting an entire raw transaction CSV into an LLM creates severe privacy, hallucination, and regulatory risk—models invent transaction IDs, leak unrelated customer records, or make unauthorized legal accusations.

### Solution: CaseLens
**CaseLens** is an evidence-first, human-in-the-loop compliance investigation workbench designed specifically for Indian payment rails (UPI & NEFT). Instead of asking an AI to "guess" fraud from raw files, CaseLens enforces a strict separation of duties:

1. **Deterministic Dual-Engine SQL Detection (Zero Black Box):**
   CaseLens runs four transparent BigQuery Standard SQL rules across transaction batches (`txn_id`, `account_id`, `txn_ts`, `amount_inr`, `channel`, `counterparty_id`):
   - **Velocity Spike:** 10+ transactions by one account within one calendar day (e.g., `ACC9001` — 18 txns).
   - **Structuring-Like Band:** 3+ sub-threshold transactions between ₹9,000 and ₹9,999 by one account (e.g., `ACC9002` — 7 txns totaling ₹68,340).
   - **Large-Value Daily Burst:** Single-day account outflow ≥ ₹2,00,000 (e.g., `ACC9003` ₹2,71,000 & `ACC9004` ₹5,00,000).
   - **Round-Amount Counterparty Fan-Out:** Exact multiples of ₹10,000 (`MOD(amount_inr, 10000) = 0`) distributed to 5+ distinct counterparties (e.g., `ACC9004` — 10 counterparties).

   Every flag card exposes a **View SQL** toggle and the exact triggering CSV/BigQuery rows—never an opaque score. CaseLens runs a **Dual-Engine architecture**:
   - **Live Google BigQuery (`google-cloud-bigquery`):** Queries `<project>.caselens.transactions` directly via Cloud Run Application Default Credentials (ADC) with a hard `100 MB` `maximum_bytes_billed` guardrail and full BigQuery Job ID tracking.
   - **In-Memory DuckDB:** Profiles custom uploaded CSVs, the canonical 641-row synthetic demo dataset, and an extended 1,200-row multi-fraud mule-ring batch in milliseconds.

2. **Strictly Grounded Gemini Drafting + Deterministic `5/5` Verifier:**
   When an analyst opens a flag (such as `ACC9002`), CaseLens transmits **only that single flag's evidence rows** (e.g., 7 rows—explicitly excluding the other 634 unrelated transactions) inside `<evidence_rows_json>` delimiters to **`gemini-helium`** via the unified **`google-genai`** Python SDK (`ThinkingLevel.LOW`, `max_output_tokens=8192`). Every draft follows a strict 4-part compliance contract:
   1. 5-line plain-language Case Summary
   2. 2-line objective pattern rationale with **no legal conclusion**
   3. 5-point interactive Investigation Checklist
   4. One ready-to-run follow-up **BigQuery Standard SQL** query scoped to that account
   - Ending strictly with: `Analyst decision required — approve, edit, or dismiss.`

   After generation, a deterministic Python **Grounding Verifier** programmatically audits every draft across **5 checks** (zero unseen account IDs, all cited `TXN`/`CP` IDs matched to evidence, zero conclusory legal phrases, complete 4-part structure with runnable SQL, and mandatory sign-off line) and surfaces a clickable **`Grounding Verified · 5/5`** badge in the UI.

3. **One-Click Live Execution of Gemini's Follow-Up SQL:**
   Analysts do not have to copy Gemini's Section 4 SQL into another tool. Clicking **Run in BigQuery** (or **Run on Batch** in DuckDB) validates that the query is strictly a single read-only `SELECT`/`WITH` statement, executes it live against the dataset, and renders the tabular output with row count, elapsed time, and BigQuery Job ID right inside the Investigation Workbench.

4. **Human-in-the-Loop Sign-Off & Signed Audit Pack Export:**
   Nothing is ever auto-filed. Analysts must explicitly click **Approve**, **Edit** (inline editor), or **Dismiss** (with confirmation rationale). One click on **Export Audit Pack (`.md` / `.json`)** downloads a regulator-ready dossier containing the dataset's SHA-256 fingerprint, Synthetic Data provenance, SQL rules, `5/5` grounding audit results, and timestamped analyst sign-offs.

### Architecture & End-to-End Security
- **Google Cloud Stack:** Single-container Python 3.12 **FastAPI** application deployed on **Google Cloud Run** (`asia-south1`, scale-to-zero, read-only container filesystem, non-root `appuser`), **Google BigQuery** (ADC via least-privilege `caselens-runner` service account with `roles/bigquery.jobUser` + `roles/bigquery.dataViewer`), **Google Cloud Secret Manager** (`gemini-api-key:latest`), and **Google Stitch** (*Editorial Slate & Cobalt* design system).
- **Zero-Leakage Controls:** Per-browser 256-bit `HttpOnly; SameSite=Lax; Secure` session isolation (`caselens_sid`) prevents any cross-user data leakage on multi-tenant Cloud Run; strict regex CSV allowlists block formula (`=CMD`), XSS, and prompt injection; strict CSP, HSTS, `X-Frame-Options: DENY`, `Cache-Control: no-store` on `/api/*`, upstream secret redaction, and per-session rate limiting protect both compliance data and API quotas.
- **Verification:** **33/33 automated functional, BigQuery, and AppSec penetration tests** passing (`pytest`), plus live production verification on Cloud Run.

### Transparency & Open-Source License
All included sample datasets (641-row canonical demo and 1,200-row extended multi-fraud mix) are **100% synthetic non-PII data**, clearly labeled with a persistent **Synthetic Data** badge throughout the interface. CaseLens is open-sourced under the **Apache License 2.0**.
