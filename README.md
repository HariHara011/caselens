# CaseLens

**Evidence-First AI Investigation Copilot for Compliance Analysts**  
*Built for **Gemini 4 Sprints — Hyderabad Edition***

CaseLens screens UPI and NEFT transaction batches using 4 transparent BigQuery-standard SQL rules, surfaces the **exact triggering CSV rows** (zero opaque risk scores), drafts a strictly grounded investigation note via the **Gemini API** (`google-genai`), verifies citations deterministically (`5/5` grounding checks), runs Gemini’s follow-up BigQuery SQL live in a read-only DuckDB sandbox, and enforces **human-in-the-loop** sign-off (`Approve`, `Edit`, or `Dismiss`) with signed audit-pack exports.

* **Live Public App (Google Cloud Run · `asia-south1`):** https://caselens-431529065879.asia-south1.run.app
* **Public GitHub Repo:** https://github.com/HariHara011/caselens
* **Design System:** [DESIGN.md](./DESIGN.md) (Editorial Slate & Cobalt via Google Stitch)
* **End-to-End Security Architecture:** [SECURITY.md](./SECURITY.md) (Per-session isolation, CSP, read-only SQL sandbox, secret redaction, rate limits — **33/33 tests passing**)

---

## Local Quickstart (Windows PowerShell)

1. **Navigate to the project folder:**
   ```powershell
   cd C:\Users\hariv\.gemini\antigravity\scratch\caselens
   ```

2. **(Optional) Configure your local Gemini API key:**
   Copy `.env.example` to `.env` and paste your restricted key from [Google AI Studio](https://aistudio.google.com/apikey):
   ```powershell
   Copy-Item .env.example .env
   notepad .env
   ```
   *(Note: `.env` is ignored by `.gitignore`, `.dockerignore`, and `.gcloudignore`. Even without an API key, all 4 SQL detection rules, CSV uploads, BigQuery SQL views, and evidence tables work locally.)*

3. **Run automated unit tests:**
   ```powershell
   .\.venv\Scripts\pytest.exe -v
   ```

4. **Start the local web server:**
   ```powershell
   .\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --reload
   ```
   Open `http://localhost:8000` in your browser.

---

## 2-Minute Demo Flow

1. Click **Load Sample Data (641 Rows)** (or drag-and-drop any valid `.csv`).
2. Confirm the **Synthetic Data** badge in the top header and KPI strip.
3. Review the flagged cases (`ACC9001` Velocity, `ACC9002` Structuring-Like, `ACC9003` & `ACC9004` Large-Value Burst, `ACC9004` Round-Amount Fan-Out) — toggle **View SQL** and **Evidence Rows**.
4. Click **Draft Gemini Note →** on **`ACC9002`** (`7 txns · ₹68,340 total`) to generate a grounded note using *only* those 7 rows.
5. Click **Approve** (or **Edit** / **Dismiss**) to record the human analyst decision.
