"""FastAPI entrypoint serving both the CaseLens Compliance UI and JSON APIs."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from dotenv import load_dotenv
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from app.gemini_client import (
    GeminiDraftError,
    GeminiKeyMissingError,
    generate_investigation_draft,
    is_gemini_configured,
)
from app.rules import CSVValidationError, parse_and_validate_csv, run_all_rules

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

# In-memory analyst review log for human-in-the-loop demo tracking
DECISION_STORE: dict[str, dict[str, Any]] = {}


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
    result = run_all_rules(rows, source_name="sample_transactions.csv")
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
    result = run_all_rules(rows, source_name=filename)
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
