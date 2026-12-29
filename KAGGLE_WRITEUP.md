# Kaggle Writeup — Ready to Copy & Paste (≈ 940 Words · Well Under 1,500-Word Limit)

## Suggested Fields on Kaggle `+ New Writeup`
- **Title:** CaseLens — Evidence-First AI Investigation Copilot for Financial Compliance
- **Subtitle:** Deterministic BigQuery SQL profiling paired with strictly grounded Gemini drafts, live follow-up SQL execution, and human-in-the-loop sign-off.
- **Focus Theme / Track:** **Finance** (Automated risk modeling, fraud detection, and banking agents) · Main Track: **Gemini 4 Sprints**
- **Public GitHub Repo:** `https://github.com/HariHara011/caselens`
- **Public Project Link (Live Cloud Run):** `https://caselens-472380322795.asia-south1.run.app`
- **Public Demo Video (YouTube):** `https://youtu.be/ALRK6b0Q6aA`
- **Attached Explainer Files (Kaggle `Files`):** `CaseLens-Judge-Explainer-Brief.pdf` & `caselens-sample-audit-pack.md`

---

## Writeup Body (Copy Below Into Kaggle Writeup)

- **Demo Video (3:55 Studio Walkthrough):** https://youtu.be/ALRK6b0Q6aA
- **Public GitHub Repo (Apache 2.0):** https://github.com/HariHara011/caselens
- **Live Cloud Run App (`asia-south1`):** https://caselens-472380322795.asia-south1.run.app
- **Attached Explainer Docs (see `Files` below):** 4-page **CaseLens Judge Explainer Brief (`.pdf`)** with full Architecture Diagram & live screenshots, plus a real exported **Compliance Audit Pack (`.md`)** from our live Cloud Run + BigQuery run.

---

### Problem Statement & Target Users
Anti-money-laundering (AML) and financial compliance analysts monitoring high-volume Indian **UPI and NEFT** payment batches face two broken extremes:
1. **Opaque Black-Box Legacy Alerts:** Traditional engines output scores like *"Risk 87/100"* without revealing which exact transactions triggered the alert, forcing analysts to spend hours writing repetitive SQL and stitching spreadsheets before drafting a single case note.
2. **Unsafe Raw-CSV LLM Prompts:** Pasting an entire raw transaction CSV into a large language model risks leaking unrelated customer records, hallucinating transaction IDs, and generating unauthorized legal accusations.

---

### Solution: CaseLens (Separation of Duties)
**CaseLens** is an evidence-first, human-in-the-loop compliance investigation workbench that strictly separates **deterministic SQL detection** from **strictly grounded Gemini drafting** — keeping a human analyst in full control at every step.

#### 1. Deterministic Dual-Engine SQL Detection (Zero Black Box)
CaseLens profiles 6-column transaction batches (`txn_id`, `account_id`, `txn_ts`, `amount_inr`, `channel`, `counterparty_id`) across four transparent **BigQuery Standard SQL** rules:

| Detection Rule | Deterministic BigQuery SQL Condition | Canonical 641-Row Synthetic Trigger |
| :--- | :--- | :--- |
| **Velocity Spike** | `10+` transactions by one account in one UTC calendar day | `ACC9001` (`18` txns on `2026-12-20`) |
| **Structuring-Like Band** | `3+` transactions between `₹9,000` and `₹9,999` by one account | `ACC9002` (`7` txns · `₹68,340` across UPI & NEFT) |
| **Large-Value Daily Burst** | Cumulative account-day outflow `≥ ₹2,00,000` | `ACC9003` (`₹2,71,000`) & `ACC9004` (`₹5,00,000`) |
| **Round-Amount Fan-Out** | `MOD(amount_inr, 10000) = 0` sent to `5+` distinct counterparties | `ACC9004` (`10` distinct counterparties) |

Every flag exposes a **View SQL** drawer and the exact triggering rows — never an opaque score. CaseLens runs a **Dual-Engine SQL Architecture**:
- **Live Google BigQuery (`google-cloud-bigquery`):** Queries `<project>.caselens.transactions` directly via Cloud Run **Application Default Credentials (ADC)** across **10 real BigQuery jobs** with a hard **`100 MB` `maximum_bytes_billed`** cost guardrail and full Job ID tracking.
- **In-Memory DuckDB (`<5 ms` CSV):** Profiles custom uploaded CSVs (up to 50,000 rows), the canonical **641-row synthetic demo**, and an extended **1,200-row 6-mule-ring stress dataset** (`10` planted flags across `ACC9101–ACC9106`) with a smooth `2.45s` interactive SQL profiling transition.

#### 2. Strictly Grounded Gemini Drafting + Deterministic `5/5` Verifier
When an analyst clicks **Draft Grounded Note with Gemini** (for example on `ACC9002`), CaseLens enforces a **minimum-data lock**: it transmits **only those 7 triggering rows** (explicitly excluding the other 634 unrelated rows) wrapped inside untrusted `<evidence_rows_json>` XML delimiters to **`gemini-helium`** via the unified **`google-genai`** Python SDK (`ThinkingLevel.LOW`, `max_output_tokens=8192`). Every draft follows a strict 4-part compliance contract:
1. **5-line factual Case Summary** citing exact dates, amounts, channels, and counterparties
2. **2-line Why This Pattern Matters** section with **zero legal conclusion**
3. **5-point interactive Investigation Checklist**
4. **1 ready-to-run follow-up BigQuery Standard SQL check** scoped strictly to that `account_id`
- Ending strictly with: `Analyst decision required — approve, edit, or dismiss.`

Instead of merely claiming grounding, a deterministic Python **Grounding Verifier** programmatically audits every draft across **5 checks** (zero unseen account IDs, all cited `TXN`/`CP` IDs matched to evidence, zero conclusory legal phrases, complete 4-part SQL structure, and mandatory sign-off line) and renders an expandable **`Grounding Verified · 5/5`** badge in the UI.

#### 3. One-Click Live Execution of Gemini's Follow-Up SQL
Analysts do not have to copy Section 4's SQL into another tab. Clicking **Run in BigQuery** (or **Run on Batch** in DuckDB) validates that the query is strictly a single read-only `SELECT`/`WITH` statement, executes it live, and renders the result table inline with row count, latency, kilobytes scanned, and the real **BigQuery Job ID** (e.g., live production capture: `Job cb651d64-748e-... · 7 rows · 539.5 ms · 31 KB`).

#### 4. Human-in-the-Loop Sign-Off & Signed Audit Pack Export
Nothing is ever auto-filed. Analysts must explicitly click **Approve**, **Edit** (inline editor), or **Dismiss** (with documented rationale). One click on **Export Audit Pack (`.md` / `.json`)** downloads a regulator-ready compliance dossier containing the dataset's SHA-256 fingerprint, Synthetic Data provenance, exact BigQuery SQL rules, `5/5` grounding audit results, and UTC-timestamped analyst decisions.

---

### Google Cloud Architecture, Security & Verification Proof
- **Google Cloud Stack:** Single-container Python 3.12 **FastAPI** service on **Google Cloud Run** (`asia-south1`, scale-to-zero `min=0`, non-root `appuser`, read-only `/app`), **Google BigQuery** (ADC via least-privilege `caselens-runner` service account with `roles/bigquery.jobUser` + `roles/bigquery.dataViewer`), **Google Cloud Secret Manager** (`gemini-api-key:latest`), and **Google Stitch** (*Editorial Slate & Cobalt* UX).
- **Zero-Leakage AppSec Controls:** Per-browser 256-bit `HttpOnly; SameSite=Lax; Secure` session isolation (`caselens_sid`); strict regex CSV allowlists blocking Excel formula (`=CMD`), XSS, and prompt injection; locked read-only DuckDB & BigQuery SQL sandboxes; strict CSP, HSTS, `X-Frame-Options: DENY`, `Cache-Control: no-store` on `/api/*`; Swagger disabled (`404`); upstream API-key/Bearer redaction; and sliding-window rate limits (`20 rpm` `/api/draft`, `60 rpm` `/api/sql/*`).
- **Verification Proof:** **`33 / 33` automated functional, BigQuery, and AppSec penetration tests** passing (`pytest -v`), `0` static security findings, and full end-to-end production walkthrough recorded in the `3:55` YouTube demo and attached **Judge Explainer Brief PDF** + **Sample Audit Pack**.

### Transparency & Open-Source License
All included datasets (`641`-row canonical demo and `1,200`-row extended 6-mule-ring mix) are **100% synthetic non-PII data**, labeled with a persistent **Synthetic Data** badge throughout the interface. CaseLens is open-sourced under the **Apache License 2.0**.
