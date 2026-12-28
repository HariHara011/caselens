"""FastAPI entrypoint serving both the CaseLens Compliance UI and hardened JSON APIs.

End-to-End Security Controls:
- Per-browser session isolation via HttpOnly SameSite=Lax random cookie (zero cross-user leakage).
- Strict HTTP security headers (CSP, X-Frame-Options: DENY, nosniff, Referrer-Policy, no-store on APIs).
- Sliding-window per-session/IP rate limiting on Gemini drafting and SQL execution endpoints.
- Strict Pydantic & allowlist validation on every input; zero API key or secret exposure.
"""

from __future__ import annotations

import os
import secrets
import time
from collections import OrderedDict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from dotenv import load_dotenv
from fastapi import FastAPI, File, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from app.bigquery_client import (
    BigQueryExecutionError,
    BigQueryNotConfiguredError,
    get_bigquery_config,
    is_bigquery_configured,
    run_all_rules_in_bigquery,
    run_followup_sql_in_bigquery,
)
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
EXTENDED_CSV_PATH = BASE_DIR / "data" / "extended_fraud_mix.csv"
MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB upload cap

SAMPLE_PRESETS: dict[str, tuple[Path, str]] = {
    "standard": (SAMPLE_CSV_PATH, "sample_transactions.csv"),
    "extended": (EXTENDED_CSV_PATH, "extended_fraud_mix.csv"),
}
SAMPLE_CACHE: dict[str, dict[str, Any]] = {}


def _get_bigquery_console_url() -> str | None:
    proj = os.environ.get("BIGQUERY_PROJECT_ID", "").strip()
    if proj:
        return f"https://console.cloud.google.com/bigquery?project={proj}"
    return None


def _load_cached_sample(preset: str = "standard") -> dict[str, Any]:
    """Load and cache built-in synthetic datasets in RAM for <2ms zero-error verifier response."""
    if preset not in SAMPLE_PRESETS:
        raise HTTPException(status_code=400, detail=f"Unknown sample preset '{preset}'.")
    if preset in SAMPLE_CACHE:
        return SAMPLE_CACHE[preset]

    csv_path, source_name = SAMPLE_PRESETS[preset]
    if not csv_path.exists():
        raise HTTPException(status_code=404, detail=f"Built-in sample file '{source_name}' not found on server.")

    csv_text = csv_path.read_text(encoding="utf-8")
    rows = parse_and_validate_csv(csv_text)
    analysis = run_all_rules(rows, source_name=source_name)
    analysis["dataset"]["sha256"] = compute_dataset_sha256(csv_text)
    analysis["dataset"]["preset"] = preset
    cached = {
        "rows": rows,
        "dataset": analysis["dataset"],
        "flags": analysis["flags"],
    }
    SAMPLE_CACHE[preset] = cached
    return cached

# Session Isolation & Memory DoS Guardrails
SESSION_COOKIE_NAME = "caselens_sid"
MAX_SESSIONS = 100
SESSION_TTL_SECONDS = 3600  # 1 hour sliding TTL

# Rate Limiting Guardrails (protects Gemini API quota & CPU on public Cloud Run demo)
DRAFT_RATE_LIMIT = int(os.environ.get("CASE_LENS_DRAFT_RPM", "20"))
SQL_RATE_LIMIT = int(os.environ.get("CASE_LENS_SQL_RPM", "60"))
RATE_WINDOW_SECONDS = 60

DEBUG_MODE = os.environ.get("CASE_LENS_DEBUG", "").lower() == "true"

app = FastAPI(
    title="CaseLens",
    description="Evidence-first AI investigation copilot for compliance analysts.",
    version="1.1.0",
    docs_url="/docs" if DEBUG_MODE else None,
    redoc_url="/redoc" if DEBUG_MODE else None,
    openapi_url="/openapi.json" if DEBUG_MODE else None,
)

# Bounded LRU per-session store: sid -> {last_seen, rows, dataset, flags, decisions, drafts}
SESSION_STORE: OrderedDict[str, dict[str, Any]] = OrderedDict()
RATE_BUCKETS: dict[str, deque[float]] = {}

CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


def _prune_expired_sessions(now: float) -> None:
    expired = [sid for sid, data in SESSION_STORE.items() if now - data["last_seen"] > SESSION_TTL_SECONDS]
    for sid in expired:
        SESSION_STORE.pop(sid, None)
    while len(SESSION_STORE) > MAX_SESSIONS:
        SESSION_STORE.popitem(last=False)


def _is_https_request(request: Request) -> bool:
    forwarded_proto = request.headers.get("x-forwarded-proto", "").lower()
    return forwarded_proto == "https" or request.url.scheme == "https"


def _get_or_create_session(request: Request, response: Response) -> tuple[str, dict[str, Any]]:
    """Return an isolated per-browser session bucket using an HttpOnly cookie."""
    now = time.monotonic()
    _prune_expired_sessions(now)

    sid = request.cookies.get(SESSION_COOKIE_NAME, "")
    if sid and sid in SESSION_STORE:
        session = SESSION_STORE[sid]
        session["last_seen"] = now
        SESSION_STORE.move_to_end(sid)
        return sid, session

    new_sid = secrets.token_urlsafe(32)
    session = {
        "last_seen": now,
        "rows": [],
        "dataset": None,
        "flags": [],
        "decisions": {},
        "drafts": {},
    }
    SESSION_STORE[new_sid] = session
    _prune_expired_sessions(now)

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=new_sid,
        httponly=True,
        samesite="lax",
        secure=_is_https_request(request),
        max_age=SESSION_TTL_SECONDS,
        path="/",
    )
    return new_sid, session


def _enforce_rate_limit(bucket_key: str, limit: int) -> None:
    now = time.monotonic()
    bucket = RATE_BUCKETS.setdefault(bucket_key, deque())
    while bucket and now - bucket[0] > RATE_WINDOW_SECONDS:
        bucket.popleft()
    if len(bucket) >= limit:
        retry_after = max(1, int(RATE_WINDOW_SECONDS - (now - bucket[0])))
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded ({limit} requests/min). Please retry in {retry_after}s.",
            headers={"Retry-After": str(retry_after)},
        )
    bucket.append(now)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next: Any) -> Response:
    """Attach defense-in-depth HTTP security headers and disable caching on API responses."""
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Content-Security-Policy"] = CSP_HEADER
    if _is_https_request(request):
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
        response.headers["Pragma"] = "no-cache"
    return response


class EvidenceRowModel(BaseModel):
    txn_id: str = Field(..., min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
    account_id: str = Field(..., min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
    txn_ts: str = Field(..., min_length=10, max_length=64)
    amount_inr: float | int = Field(..., ge=0, le=1_000_000_000_000)
    channel: str = Field(..., min_length=1, max_length=32, pattern=r"^[A-Za-z0-9_-]{2,16}$")
    counterparty_id: str = Field(..., min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")


class DraftRequest(BaseModel):
    flag_id: str = Field(..., min_length=1, max_length=128)
    rule_name: str = Field(..., min_length=1, max_length=128)
    rule_condition: str = Field(default="", max_length=256)
    account_id: str = Field(..., min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
    summary_metric: str = Field(..., min_length=1, max_length=256)
    evidence_rows: list[EvidenceRowModel] = Field(..., min_length=1, max_length=200)


class DecisionRequest(BaseModel):
    flag_id: str = Field(..., min_length=1, max_length=128)
    account_id: str = Field(..., min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
    decision: Literal["approved", "edited_approved", "dismissed"]
    final_note: str = Field(default="", max_length=20000)
    analyst_comment: str = Field(default="", max_length=1000)


class FollowUpSQLRequest(BaseModel):
    sql: str = Field(..., min_length=6, max_length=8000)


@app.get("/healthz")
@app.get("/api/health")
async def healthcheck() -> dict[str, Any]:
    """Startup and liveness probe endpoint. Never exposes secret values."""
    _, bq_table = get_bigquery_config()
    return {
        "status": "ok",
        "service": "caselens",
        "synthetic_data_badge_enforced": True,
        "gemini_configured": is_gemini_configured(),
        "bigquery_configured": is_bigquery_configured(),
        "bigquery_table": bq_table or None,
        "sample_csv_ready": SAMPLE_CSV_PATH.exists(),
        "extended_csv_ready": EXTENDED_CSV_PATH.exists(),
        "bigquery_console_url": _get_bigquery_console_url(),
    }


@app.get("/", response_class=HTMLResponse)
async def index(request: Request, response: Response) -> HTMLResponse:
    """Serve the single-page Compliance Analyst UI and initialize an isolated session cookie."""
    if not TEMPLATE_PATH.exists():
        raise HTTPException(status_code=500, detail="UI template index.html is missing.")
    html_response = HTMLResponse(content=TEMPLATE_PATH.read_text(encoding="utf-8"))
    _get_or_create_session(request, html_response)
    return html_response


@app.post("/api/analyze/sample")
async def analyze_sample(
    request: Request,
    response: Response,
    preset: Literal["standard", "extended"] = Query(default="standard"),
) -> dict[str, Any]:
    """Load a cached built-in synthetic dataset (641-row standard or 1,200-row multi-fraud mix) into this isolated session."""
    _, session = _get_or_create_session(request, response)
    cached = _load_cached_sample(preset)

    session["decisions"] = {}
    session["drafts"] = {}
    session["rows"] = cached["rows"]
    session["dataset"] = dict(cached["dataset"])
    session["flags"] = cached["flags"]
    session["dataset"]["engine"] = "DuckDB (In-Memory)"
    return {
        "dataset": session["dataset"],
        "flags": session["flags"],
        "gemini_configured": is_gemini_configured(),
        "bigquery_configured": is_bigquery_configured(),
        "bigquery_console_url": _get_bigquery_console_url(),
        "decisions": session["decisions"],
    }


@app.post("/api/analyze/bigquery")
async def analyze_bigquery(request: Request, response: Response) -> Response:
    """Execute all 4 compliance rules directly inside Google BigQuery via ADC."""
    sid, session = _get_or_create_session(request, response)
    client_ip = request.client.host if request.client else "unknown"
    _enforce_rate_limit(f"sql:{sid}:{client_ip}", SQL_RATE_LIMIT)

    try:
        result = run_all_rules_in_bigquery()
    except BigQueryNotConfiguredError as exc:
        return JSONResponse(
            status_code=503,
            content={
                "error_code": "BIGQUERY_NOT_CONFIGURED",
                "detail": str(exc),
                "remediation": "Run 'gcloud auth application-default login', upload sample data via scripts/load_sample_to_bigquery.py, and set BIGQUERY_PROJECT_ID & BIGQUERY_TABLE in .env.",
            },
        )
    except BigQueryExecutionError as exc:
        return JSONResponse(
            status_code=502,
            content={
                "error_code": "BIGQUERY_EXECUTION_ERROR",
                "detail": str(exc),
                "remediation": "Verify ADC login and read-only BigQuery roles (roles/bigquery.jobUser + roles/bigquery.dataViewer).",
            },
        )

    session["decisions"] = {}
    session["drafts"] = {}
    # Keep evidence rows available locally if needed; primary execution engine is Google BigQuery
    session["rows"] = [row for flag in result["flags"] for row in flag.get("evidence_rows", [])]
    session["dataset"] = result["dataset"]
    session["flags"] = result["flags"]

    out = JSONResponse(
        status_code=200,
        content={
            "dataset": session["dataset"],
            "flags": session["flags"],
            "gemini_configured": is_gemini_configured(),
            "bigquery_configured": True,
            "bigquery_console_url": _get_bigquery_console_url(),
            "decisions": session["decisions"],
        },
    )
    for header_name, header_val in response.raw_headers:
        out.raw_headers.append((header_name, header_val))
    return out


@app.post("/api/analyze/upload")
async def analyze_upload(request: Request, response: Response, file: UploadFile = File(...)) -> dict[str, Any]:
    """Validate an uploaded CSV file strictly and evaluate all 4 SQL rules inside this isolated session."""
    _, session = _get_or_create_session(request, response)
    raw_name = Path(file.filename or "uploaded_transactions.csv").name
    if not raw_name.lower().endswith(".csv"):
        raise HTTPException(
            status_code=400,
            detail="Please upload a .csv file with columns: txn_id, account_id, txn_ts, amount_inr, channel, counterparty_id.",
        )

    raw_bytes = await file.read(MAX_UPLOAD_BYTES + 1)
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

    session["decisions"] = {}
    session["drafts"] = {}
    result = run_all_rules(rows, source_name=raw_name)
    result["dataset"]["sha256"] = compute_dataset_sha256(csv_text)
    session["rows"] = rows
    result["dataset"]["engine"] = "DuckDB (In-Memory)"
    session["dataset"] = result["dataset"]
    session["flags"] = result["flags"]
    result["gemini_configured"] = is_gemini_configured()
    result["bigquery_configured"] = is_bigquery_configured()
    result["bigquery_console_url"] = _get_bigquery_console_url()
    result["decisions"] = session["decisions"]
    return result


@app.post("/api/draft")
async def create_draft(request: Request, response: Response, payload: DraftRequest) -> Response:
    """Draft a grounded investigation note using ONLY the single flag's evidence rows."""
    sid, session = _get_or_create_session(request, response)
    client_ip = request.client.host if request.client else "unknown"
    _enforce_rate_limit(f"draft:{sid}:{client_ip}", DRAFT_RATE_LIMIT)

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
        session["drafts"][payload.flag_id] = draft_payload
        out = JSONResponse(status_code=200, content=draft_payload)
        for header_name, header_val in response.raw_headers:
            out.raw_headers.append((header_name, header_val))
        return out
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
async def record_decision(request: Request, response: Response, payload: DecisionRequest) -> dict[str, Any]:
    """Record explicit human-in-the-loop analyst action inside this isolated session."""
    _, session = _get_or_create_session(request, response)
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
    session["decisions"][payload.flag_id] = entry
    return {"ok": True, "record": entry}


@app.get("/api/decisions")
async def list_decisions(request: Request, response: Response) -> dict[str, Any]:
    """Return recorded human-in-the-loop analyst decisions for THIS session only."""
    _, session = _get_or_create_session(request, response)
    return {"decisions": session["decisions"]}


@app.post("/api/sql/run")
async def run_followup_sql(request: Request, response: Response, payload: FollowUpSQLRequest) -> dict[str, Any]:
    """Execute a read-only SELECT follow-up SQL query locally against this session's CSV batch."""
    sid, session = _get_or_create_session(request, response)
    client_ip = request.client.host if request.client else "unknown"
    _enforce_rate_limit(f"sql:{sid}:{client_ip}", SQL_RATE_LIMIT)

    if not session["rows"]:
        raise HTTPException(
            status_code=400,
            detail="No transaction batch is loaded in your session. Load sample data or upload a CSV first.",
        )
    try:
        return run_readonly_followup_sql(session["rows"], payload.sql)
    except SQLSafetyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/sql/run-bigquery")
async def run_followup_sql_bq(request: Request, response: Response, payload: FollowUpSQLRequest) -> Response:
    """Execute a read-only SELECT follow-up SQL query directly in Google BigQuery (100 MB cap)."""
    sid, _ = _get_or_create_session(request, response)
    client_ip = request.client.host if request.client else "unknown"
    _enforce_rate_limit(f"sql:{sid}:{client_ip}", SQL_RATE_LIMIT)

    try:
        result = run_followup_sql_in_bigquery(payload.sql)
        out = JSONResponse(status_code=200, content=result)
        for header_name, header_val in response.raw_headers:
            out.raw_headers.append((header_name, header_val))
        return out
    except BigQueryNotConfiguredError as exc:
        return JSONResponse(
            status_code=503,
            content={"error_code": "BIGQUERY_NOT_CONFIGURED", "detail": str(exc)},
        )
    except BigQueryExecutionError as exc:
        return JSONResponse(
            status_code=400,
            content={"error_code": "BIGQUERY_SQL_ERROR", "detail": str(exc)},
        )


@app.get("/api/export/audit-pack")
async def export_audit_pack(
    request: Request,
    response: Response,
    fmt: Literal["json", "markdown"] = Query(default="markdown"),
) -> Any:
    """Export a self-contained compliance audit packet scoped strictly to THIS session."""
    _, session = _get_or_create_session(request, response)
    if not session["dataset"]:
        raise HTTPException(
            status_code=400,
            detail="No active dataset in your session to export. Load sample data or upload a CSV first.",
        )

    exported_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    dataset = session["dataset"]
    flags = session["flags"]
    decisions = session["decisions"]
    drafts = session["drafts"]

    packet = {
        "schema_version": "caselens-audit-pack/1.0",
        "exported_at_utc": exported_at,
        "dataset_provenance": dataset,
        "summary": {
            "flags_detected": len(flags),
            "decisions_recorded": len(decisions),
            "pending_review": max(0, len(flags) - len(decisions)),
        },
        "cases": [
            {
                "flag": flag,
                "gemini_draft": drafts.get(flag["flag_id"]),
                "analyst_decision": decisions.get(flag["flag_id"]),
            }
            for flag in flags
        ],
    }

    if fmt == "json":
        return JSONResponse(
            content=packet,
            headers={"Content-Disposition": 'attachment; filename="caselens-audit-pack.json"'},
        )

    lines: list[str] = [
        "# CaseLens Compliance Audit Packet",
        "",
        f"- **Exported (UTC):** `{exported_at}`",
        f"- **Dataset:** `{dataset['source_name']}` (**Synthetic Data**)",
        f"- **Dataset SHA-256:** `{dataset.get('sha256', 'n/a')}`",
        f"- **Rows Profiled:** {dataset['row_count']} ({dataset['date_range']}, Total: {format_inr(dataset['total_volume_inr'])})",
        f"- **Review Progress:** {len(decisions)} / {len(flags)} flagged cases signed off by analyst",
        "",
        "---",
        "",
    ]

    for idx, flag in enumerate(flags, start=1):
        dec = decisions.get(flag["flag_id"])
        draft = drafts.get(flag["flag_id"])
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
