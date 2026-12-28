"""FastAPI entrypoint serving both the CaseLens Compliance UI and JSON APIs."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from dotenv import load_dotenv
from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from app.gemini_client import (
    GeminiDraftError,
    GeminiKeyMissingError,
    generate_investigation_draft,
    is_gemini_configured,
)
from app.rules import (
    CSVValidationError,
    SQLSafetyError,
    compute_dataset_sha256,
    format_inr,
    parse_and_validate_csv,
    run_all_rules,
    run_readonly_followup_sql,
)

BASE_DIR = Path(__file__).resolve().parent.parent
# Load local .env if present (no-op in Cloud Run where env vars / Secret Manager are injected)
load_dotenv(dotenv_path=BASE_DIR / ".env")
TEMPLATE_PATH = Path(__file__).resolve().parent / "templates" / "index.html"
SAMPLE_CSV_PATH = BASE_DIR / "data" / "sample_transactions.csv"
MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB guardrail

app = FastAPI(
    title="CaseLens",
    description="Evidence-first AI investigation copilot for compliance analysts.",
    version="1.0.0",
)

# In-memory session state for active batch, drafts, and analyst review log
DECISION_STORE: dict[str, dict[str, Any]] = {}
DRAFT_STORE: dict[str, dict[str, Any]] = {}
ACTIVE_BATCH: dict[str, Any] = {
    "rows": [],
    "dataset": None,
    "flags": [],
}


class FollowUpSQLRequest(BaseModel):
    sql: str = Field(..., min_length=6, max_length=8000)


class EvidenceRowModel(BaseModel):
    txn_id: str = Field(..., min_length=1, max_length=64)
    account_id: str = Field(..., min_length=1, max_length=64)
    txn_ts: str = Field(..., min_length=10, max_length=64)
    amount_inr: float | int = Field(..., ge=0)
    channel: str = Field(..., min_length=1, max_length=32)
    counterparty_id: str = Field(..., min_length=1, max_length=64)


class DraftRequest(BaseModel):
    flag_id: str = Field(..., min_length=1, max_length=128)
    rule_name: str = Field(..., min_length=1, max_length=128)
    rule_condition: str = Field(default="", max_length=256)
    account_id: str = Field(..., min_length=1, max_length=64)
    summary_metric: str = Field(..., min_length=1, max_length=256)
    evidence_rows: list[EvidenceRowModel] = Field(..., min_length=1, max_length=200)


class DecisionRequest(BaseModel):
    flag_id: str = Field(..., min_length=1, max_length=128)
    account_id: str = Field(..., min_length=1, max_length=64)
    decision: Literal["approved", "edited_approved", "dismissed"]
    final_note: str = Field(default="", max_length=20000)
    analyst_comment: str = Field(default="", max_length=1000)


@app.get("/healthz")
async def healthcheck() -> dict[str, Any]:
    """Startup and liveness probe endpoint. Never exposes secret values."""
    return {
        "status": "ok",
        "service": "caselens",
        "synthetic_data_badge_enforced": True,
        "gemini_configured": is_gemini_configured(),
        "sample_csv_ready": SAMPLE_CSV_PATH.exists(),
    }


@app.get("/", response_class=HTMLResponse)
async def index() -> HTMLResponse:
    """Serve the single-page Compliance Analyst UI."""
    if not TEMPLATE_PATH.exists():
        raise HTTPException(status_code=500, detail="UI template index.html is missing.")
    return HTMLResponse(content=TEMPLATE_PATH.read_text(encoding="utf-8"))


@app.post("/api/analyze/sample")
async def analyze_sample() -> dict[str, Any]:
    """Load the built-in 641-row synthetic dataset and evaluate all 4 SQL rules."""
    if not SAMPLE_CSV_PATH.exists():
        raise HTTPException(status_code=404, detail="Sample CSV file not found on server.")

    csv_text = SAMPLE_CSV_PATH.read_text(encoding="utf-8")
    rows = parse_and_validate_csv(csv_text)
    DECISION_STORE.clear()
    DRAFT_STORE.clear()
    result = run_all_rules(rows, source_name="sample_transactions.csv")
    result["dataset"]["sha256"] = compute_dataset_sha256(csv_text)
    ACTIVE_BATCH["rows"] = rows
    ACTIVE_BATCH["dataset"] = result["dataset"]
    ACTIVE_BATCH["flags"] = result["flags"]
    result["gemini_configured"] = is_gemini_configured()
    result["decisions"] = DECISION_STORE
    return result


@app.post("/api/analyze/upload")
async def analyze_upload(file: UploadFile = File(...)) -> dict[str, Any]:
    """Validate an uploaded CSV file and evaluate all 4 deterministic SQL rules."""
    filename = file.filename or "uploaded_transactions.csv"
    if not filename.lower().endswith(".csv"):
        raise HTTPException(
            status_code=400,
            detail="Please upload a .csv file with columns: txn_id, account_id, txn_ts, amount_inr, channel, counterparty_id.",
        )

    raw_bytes = await file.read()
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="CSV exceeds the 10 MB upload limit.")

    try:
        csv_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        csv_text = raw_bytes.decode("latin-1")

    try:
        rows = parse_and_validate_csv(csv_text)
    except CSVValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    DECISION_STORE.clear()
    DRAFT_STORE.clear()
    result = run_all_rules(rows, source_name=filename)
    result["dataset"]["sha256"] = compute_dataset_sha256(csv_text)
    ACTIVE_BATCH["rows"] = rows
    ACTIVE_BATCH["dataset"] = result["dataset"]
    ACTIVE_BATCH["flags"] = result["flags"]
    result["gemini_configured"] = is_gemini_configured()
    result["decisions"] = DECISION_STORE
    return result


@app.post("/api/draft")
async def create_draft(payload: DraftRequest) -> JSONResponse:
    """Draft a grounded investigation note using ONLY the single flag's evidence rows."""
    # Enforce single-account grounding integrity: every evidence row must match payload.account_id
    mismatched = [r.txn_id for r in payload.evidence_rows if r.account_id != payload.account_id]
    if mismatched:
        raise HTTPException(
            status_code=400,
            detail=f"Grounding check rejected mixed accounts in evidence_rows: {mismatched[:3]}",
        )

    try:
        draft_payload = await generate_investigation_draft(
            flag_id=payload.flag_id,
            rule_name=payload.rule_name,
            rule_condition=payload.rule_condition,
            account_id=payload.account_id,
            summary_metric=payload.summary_metric,
            evidence_rows=[r.model_dump() for r in payload.evidence_rows],
        )
        DRAFT_STORE[payload.flag_id] = draft_payload
        return JSONResponse(status_code=200, content=draft_payload)
    except GeminiKeyMissingError as exc:
        return JSONResponse(
            status_code=503,
            content={
                "error_code": "GEMINI_API_KEY_MISSING",
                "detail": str(exc),
                "remediation": "Set GEMINI_API_KEY in a local .env file (excluded from git/Docker) or mount it via Google Cloud Secret Manager on Cloud Run.",
            },
        )
    except GeminiDraftError as exc:
        return JSONResponse(
            status_code=502,
            content={
                "error_code": "GEMINI_UPSTREAM_ERROR",
                "detail": str(exc),
                "remediation": "Verify that GEMINI_API_KEY is valid, active, and permitted to call the Generative Language API.",
            },
        )


@app.post("/api/decision")
async def record_decision(payload: DecisionRequest) -> dict[str, Any]:
    """Record explicit human-in-the-loop analyst action (Approve, Edit & Approve, or Dismiss)."""
    status_label_map = {
        "approved": "Approved",
        "edited_approved": "Edited & Approved",
        "dismissed": "Dismissed",
    }
    entry = {
        "flag_id": payload.flag_id,
        "account_id": payload.account_id,
        "decision": payload.decision,
        "status_label": status_label_map[payload.decision],
        "final_note": payload.final_note,
        "analyst_comment": payload.analyst_comment,
        "decided_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    DECISION_STORE[payload.flag_id] = entry
    return {"ok": True, "record": entry}


@app.get("/api/decisions")
async def list_decisions() -> dict[str, Any]:
    """Return recorded human-in-the-loop analyst decisions for the active session."""
    return {"decisions": DECISION_STORE}


@app.post("/api/sql/run")
async def run_followup_sql(payload: FollowUpSQLRequest) -> dict[str, Any]:
    """Execute a read-only SELECT follow-up SQL query locally against the active CSV batch."""
    if not ACTIVE_BATCH["rows"]:
        raise HTTPException(
            status_code=400,
            detail="No transaction batch is loaded yet. Load the sample dataset or upload a CSV first.",
        )
    try:
        return run_readonly_followup_sql(ACTIVE_BATCH["rows"], payload.sql)
    except SQLSafetyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/export/audit-pack")
async def export_audit_pack(fmt: Literal["json", "markdown"] = Query(default="markdown")) -> Any:
    """Export a self-contained compliance audit packet (dataset SHA-256, flags, evidence, drafts, decisions)."""
    if not ACTIVE_BATCH["dataset"]:
        raise HTTPException(
            status_code=400,
            detail="No active dataset to export. Load sample data or upload a CSV first.",
        )

    exported_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    dataset = ACTIVE_BATCH["dataset"]
    flags = ACTIVE_BATCH["flags"]

    packet = {
        "schema_version": "caselens-audit-pack/1.0",
        "exported_at_utc": exported_at,
        "dataset_provenance": dataset,
        "summary": {
            "flags_detected": len(flags),
            "decisions_recorded": len(DECISION_STORE),
            "pending_review": max(0, len(flags) - len(DECISION_STORE)),
        },
        "cases": [
            {
                "flag": flag,
                "gemini_draft": DRAFT_STORE.get(flag["flag_id"]),
                "analyst_decision": DECISION_STORE.get(flag["flag_id"]),
            }
            for flag in flags
        ],
    }

    if fmt == "json":
        return JSONResponse(
            content=packet,
            headers={"Content-Disposition": 'attachment; filename="caselens-audit-pack.json"'},
        )

    # Build clean regulator-ready Markdown case dossier
    lines: list[str] = [
        "# CaseLens Compliance Audit Packet",
        "",
        f"- **Exported (UTC):** `{exported_at}`",
        f"- **Dataset:** `{dataset['source_name']}` (**Synthetic Data**)",
        f"- **Dataset SHA-256:** `{dataset.get('sha256', 'n/a')}`",
        f"- **Rows Profiled:** {dataset['row_count']} ({dataset['date_range']}, Total: {format_inr(dataset['total_volume_inr'])})",
        f"- **Review Progress:** {len(DECISION_STORE)} / {len(flags)} flagged cases signed off by analyst",
        "",
        "---",
        "",
    ]

    for idx, flag in enumerate(flags, start=1):
        dec = DECISION_STORE.get(flag["flag_id"])
        draft = DRAFT_STORE.get(flag["flag_id"])
        status_str = dec["status_label"] if dec else "Pending Review"
        lines.extend(
            [
                f"## {idx}. {flag['rule_name']} — `{flag['account_id']}` ({status_str})",
                f"- **Rule Condition:** {flag['rule_condition']}",
                f"- **Summary Metric:** {flag['summary_metric']}",
                f"- **Evidence Rows:** {flag['evidence_count']} rows totaling {format_inr(flag['total_amount_inr'])}",
                "",
                "### BigQuery Detection SQL",
                "```sql",
                flag["bigquery_sql"],
                "```",
                "",
            ]
        )
        if draft and draft.get("grounding_verification"):
            gv = draft["grounding_verification"]
            lines.append(
                f"### Grounding Verification: {gv['passed_count']}/{gv['total_checks']} Checks Passed (`{draft['grounding_audit']['model_used']}`)"
            )
            for chk in gv["checks"]:
                mark = "PASS" if chk["passed"] else "WARN"
                lines.append(f"- **[{mark}]** {chk['label']} — {chk['detail']}")
            lines.append("")
        if dec:
            lines.append(f"### Analyst Decision (`{dec['decided_at_utc']}`)")
            lines.append(f"- **Status:** {dec['status_label']}")
            if dec.get("analyst_comment"):
                lines.append(f"- **Rationale:** {dec['analyst_comment']}")
            if dec.get("final_note"):
                lines.extend(["", "**Final Signed Note:**", "", dec["final_note"]])
            lines.append("")
        elif draft:
            lines.extend(["### Pending Gemini Draft (Not Yet Signed Off)", "", draft["draft_markdown"], ""])
        lines.extend(["---", ""])

    return PlainTextResponse(
        content="\n".join(lines),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="caselens-audit-pack.md"'},
    )
