---
name: caselens-builder
description: Build, verify, and deploy CaseLens—an evidence-first AI investigation copilot for compliance analysts—using SQL profiling rules, the Gemini API, and Google Cloud Run.
---

# CaseLens Builder Skill

## Core Principles
1. **Evidence First, Zero Black Box:** Every flag MUST display the exact transaction rows (`txn_id`, `account_id`, `txn_ts`, `amount_inr`, `channel`, `counterparty_id`) that triggered it. No opaque risk scores.
2. **Strict Grounding on Gemini Calls:** When calling Gemini for a flag, send **only that flag's evidence rows**—never the entire CSV.
3. **Human-in-the-Loop:** Every Gemini draft must end with `Analyst decision required — approve, edit, or dismiss.` and require explicit UI action (`Approve` / `Edit` / `Dismiss`). Nothing is auto-filed.
4. **Synthetic Data Transparency:** Always display a visible badge in the UI stating that the loaded dataset is **Synthetic Data**.
5. **Security & Secrets:** Read the API key strictly from the `GEMINI_API_KEY` environment variable. Never hardcode keys in source code or commit `.env` files.

## Fixed Detection Rules (BigQuery-Style SQL)
Every rule must be executable against the uploaded CSV and viewable in the UI via a **"View SQL"** toggle per flag card:
1. **Velocity:** 10+ transactions by one account in one calendar day. (Sample hit: `ACC9001`, 18 txns)
2. **Structuring-like:** 3+ transactions between ₹9,000 and ₹9,999 by one account. (Sample hit: `ACC9002`, 7 txns, ₹68,340)
3. **Large-value burst:** Account-day total ≥ ₹2,00,000. (Sample hits: `ACC9003` ₹2,71,000, `ACC9004` ₹5,00,000)
4. **Round-amount fan-out:** Amounts divisible by ₹10,000 (`MOD(amount_inr, 10000) = 0`) sent to 5+ distinct counterparties. (Sample hit: `ACC9004`, 10 counterparties)

## Gemini Prompt Contract (Exact Output Format)
When the analyst clicks a flag to draft an investigation note, use this system/user instruction:

> Use only the evidence given. Do not invent accounts, amounts, or dates. Write:
> 1) case summary in 5 plain lines,
> 2) why this pattern matters in 2 lines with no legal conclusion,
> 3) a 5-point investigation checklist,
> 4) one ready-to-run BigQuery SQL query for the next check.
> End with: Analyst decision required — approve, edit, or dismiss.

## Cloud Run Deployment Rules
- Serve frontend and backend from a **single container** on `PORT` (default `8080`, binding `0.0.0.0`).
- Include a production `Dockerfile`, `.dockerignore`, and `.gcloudignore` (exclude `.env`, `__pycache__`, `.venv`, `node_modules`).
- Prefer `--no-invoker-iam-check` (or `--allow-unauthenticated`) and Secret Manager `--set-secrets=GEMINI_API_KEY=gemini-api-key:latest` for production deployments.
