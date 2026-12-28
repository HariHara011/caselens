# CaseLens — Evidence-First AI Investigation Copilot

**Deterministic BigQuery SQL profiling paired with strictly grounded Gemini investigation drafts, live follow-up SQL execution, and mandatory human-in-the-loop sign-off for financial compliance analysts (UPI & NEFT).**

*Built for **Gemini 4 Sprints — Hyderabad Edition** (Finance Track)*

- **Live Public App (Google Cloud Run · `asia-south1`):** https://caselens-431529065879.asia-south1.run.app
- **Demo Video (3:55 Studio Walkthrough):** https://youtu.be/ALRK6b0Q6aA
- **Public GitHub Repo (Apache 2.0):** https://github.com/HariHara011/caselens
- **Design System (Google Stitch — Editorial Slate & Cobalt):** [DESIGN.md](./DESIGN.md)
- **End-to-End Security Architecture (`33/33` Tests Passing):** [SECURITY.md](./SECURITY.md)

---

## Architecture Overview

![CaseLens End-to-End Architecture](./docs/caselens-architecture.png)

CaseLens separates **deterministic SQL detection** from **strictly grounded AI drafting**:
1. **Dual-Engine SQL Profiling (Zero Black Box):** Runs 4 transparent BigQuery Standard SQL rules either directly against **Live Google BigQuery** (`google-cloud-bigquery` via Cloud Run ADC with a hard `100 MB` `maximum_bytes_billed` guardrail and real Job ID tracking) or instantaneously in-memory via **DuckDB** for uploaded CSVs and synthetic presets (`641`-row canonical demo & `1,200`-row 6-mule-ring stress mix).
2. **Minimum-Data Lock + Grounded Gemini (`google-genai`):** Sends **only the single flag's triggering rows** (e.g., 7 rows for `ACC9002`, explicitly excluding the other 634 rows) inside `<evidence_rows_json>` delimiters to **`gemini-helium`** using a server-side key from **Google Cloud Secret Manager**.
3. **Deterministic `5/5` Grounding Verifier & One-Click Live SQL:** Programmatically verifies zero unseen accounts, all cited `TXN`/`CP` IDs, objective non-legal tone, complete 4-part structure with runnable SQL, and the mandatory sign-off line — then executes Gemini's Section 4 follow-up SQL directly in **Live Google BigQuery** (or DuckDB) with read-only `SELECT`-only enforcement.
4. **Human-in-the-Loop Sign-Off & Signed Audit Pack:** Nothing is ever auto-filed. Analysts must **Approve**, **Edit**, or **Dismiss**, then export a SHA-256 signed compliance dossier (`.md` or `.json`).

---

## 4 Deterministic AML Detection Rules

| Rule | Logic (BigQuery Standard SQL) | Demo Trigger (`641`-row Synthetic Batch) |
| :--- | :--- | :--- |
| **Velocity Spike** | `10+` transactions by one account in one calendar day | `ACC9001` (`18` txns) |
| **Structuring-Like Band** | `3+` transactions between `₹9,000` and `₹9,999` by one account | `ACC9002` (`7` txns · `₹68,340`) |
| **Large-Value Daily Burst** | Cumulative account-day outflow `≥ ₹2,00,000` | `ACC9003` (`₹2,71,000`), `ACC9004` (`₹5,00,000`) |
| **Round-Amount Fan-Out** | `MOD(amount_inr, 10000) = 0` sent to `5+` distinct counterparties | `ACC9004` (`10` counterparties) |

*All built-in datasets (`data/sample_transactions.csv` & `data/extended_fraud_mix.csv`) are **100% synthetic non-PII data**, labeled with a persistent **Synthetic Data** badge throughout the app.*

---

## Setup & Run Locally

### Prerequisites
- **Python 3.12+**
- *(Optional)* A **Gemini API Key** from [Google AI Studio](https://aistudio.google.com/apikey) for live AI drafting
- *(Optional)* Google Cloud ADC (`gcloud auth application-default login`) + `BIGQUERY_TABLE` for live BigQuery mode

### 1. Clone & Install
```bash
git clone https://github.com/HariHara011/caselens.git
cd caselens
python -m venv .venv
```

Activate the virtual environment and install dependencies:
- **Windows (PowerShell):**
  ```powershell
  .\.venv\Scripts\Activate.ps1
  pip install -r requirements.txt
  ```
- **macOS / Linux:**
  ```bash
  source .venv/bin/activate
  pip install -r requirements.txt
  ```

### 2. Configure Environment (Optional)
Copy `.env.example` to `.env` and add your Gemini API key (and optional `BIGQUERY_TABLE`):
```bash
cp .env.example .env
```
> `.env` is ignored by `.gitignore`, `.dockerignore`, and `.gcloudignore`. Even without an API key, all 4 SQL rules, CSV uploads, presets, and evidence inspection work locally via DuckDB.

### 3. Run Automated Tests (`33/33` Functional, BigQuery & AppSec Tests)
```bash
pytest -v
```

### 4. Start the Local App
```bash
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```
Open **http://127.0.0.1:8000** in your browser.

---

## Optional: Load Synthetic Data to Google BigQuery & Deploy on Cloud Run

1. **Load the 641-row synthetic dataset into BigQuery:**
   ```bash
   python scripts/load_sample_to_bigquery.py
   ```
2. **Deploy to Google Cloud Run (non-root container, Secret Manager + ADC):**
   ```bash
   gcloud run deploy caselens \
     --source . \
     --region asia-south1 \
     --allow-unauthenticated \
     --set-secrets="GEMINI_API_KEY=gemini-api-key:latest" \
     --set-env-vars="BIGQUERY_TABLE=<YOUR_PROJECT_ID>.caselens.transactions"
   ```

---

## License

Licensed under the **Apache License, Version 2.0** — see [LICENSE](./LICENSE) for full terms.
