"""Live Google BigQuery Dual-Engine client for CaseLens.

Security & Cost Guardrails:
1. Authenticates strictly via Application Default Credentials (ADC) — zero hardcoded keys or JSON files.
2. Enforces a hard 100 MB maximum_bytes_billed cap on every BigQuery job.
3. Accepts strictly single read-only SELECT / WITH queries for follow-up SQL checks (blocks DML/DDL/scripting).
4. Returns real BigQuery Job IDs and bytes processed for full compliance auditability.
"""

from __future__ import annotations

import os
import re
import time
from typing import Any

from app.gemini_client import sanitize_error_message
from app.rules import format_inr, get_bigquery_sql_map

MAX_BYTES_BILLED = 100 * 1024 * 1024  # 100 MB hard cost ceiling

SAFE_BQ_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
FORBIDDEN_BQ_SQL_PATTERN = re.compile(
    r"\b(DROP|DELETE|INSERT|UPDATE|MERGE|ALTER|CREATE|TRUNCATE|GRANT|REVOKE|"
    r"CALL|EXECUTE|EXPORT|LOAD|BEGIN|DECLARE|SET|ASSERT|RAISE)\b",
    re.IGNORECASE,
)


class BigQueryNotConfiguredError(RuntimeError):
    """Raised when BIGQUERY_PROJECT_ID or BIGQUERY_TABLE is not configured."""


class BigQueryExecutionError(RuntimeError):
    """Raised when a live BigQuery query fails or violates safety rules."""


def get_bigquery_config() -> tuple[str, str]:
    """Return validated (project_id, table_fqn) or empty strings if not configured."""
    project_id = os.environ.get("BIGQUERY_PROJECT_ID", "").strip()
    table_fqn = os.environ.get("BIGQUERY_TABLE", "").strip().strip("`")
    if project_id and not SAFE_BQ_IDENTIFIER_RE.match(project_id):
        return "", ""
    if table_fqn and not SAFE_BQ_IDENTIFIER_RE.match(table_fqn):
        return "", ""
    return project_id, table_fqn


def is_bigquery_configured() -> bool:
    """Return True when both BIGQUERY_PROJECT_ID and BIGQUERY_TABLE are validly configured."""
    project_id, table_fqn = get_bigquery_config()
    return bool(project_id and table_fqn)


def validate_and_rewrite_bq_sql(raw_sql: str, table_fqn: str) -> str:
    """Ensure read-only SELECT/WITH SQL and map placeholder table names to the configured BigQuery table."""
    no_block = re.sub(r"/\*[\s\S]*?\*/", " ", raw_sql)
    no_line = re.sub(r"--[^\n]*", " ", no_block)
    cleaned = no_line.strip().rstrip(";").strip()
    if not cleaned:
        raise BigQueryExecutionError("SQL query is empty.")
    if ";" in cleaned:
        raise BigQueryExecutionError("Multiple BigQuery statements are blocked; submit one read-only SELECT query.")
    if not re.match(r"^(SELECT|WITH)\b", cleaned, re.IGNORECASE):
        raise BigQueryExecutionError("Only read-only SELECT or WITH queries are permitted in BigQuery.")
    if FORBIDDEN_BQ_SQL_PATTERN.search(cleaned):
        raise BigQueryExecutionError("Query contains a blocked DDL/DML keyword; only read-only SELECT queries are allowed.")

    rewritten = re.sub(
        r"`[^`]*(?:project_id|caselens\.synthetic_txns|dataset_id)[^`]*`",
        f"`{table_fqn}`",
        cleaned,
        flags=re.IGNORECASE,
    )
    return rewritten


def _serialize_bq_value(val: Any) -> Any:
    if isinstance(val, float) and val.is_integer():
        return int(val)
    if hasattr(val, "isoformat"):
        return val.isoformat()
    if hasattr(val, "__float__") and type(val).__name__ == "Decimal":
        fval = float(val)
        return int(fval) if fval.is_integer() else round(fval, 2)
    return val


def _create_bq_client(project_id: str) -> Any:
    try:
        from google.auth.exceptions import DefaultCredentialsError
        from google.cloud import bigquery
    except ImportError as exc:
        raise BigQueryExecutionError(
            "google-cloud-bigquery package is not installed. Run: pip install google-cloud-bigquery"
        ) from exc

    try:
        return bigquery.Client(project=project_id), bigquery
    except DefaultCredentialsError as exc:
        raise BigQueryExecutionError(
            "Google Cloud Application Default Credentials (ADC) not found. "
            "Run 'gcloud auth application-default login' locally or attach a service account on Cloud Run."
        ) from exc
    except Exception as exc:
        raise BigQueryExecutionError(f"Could not initialize BigQuery client: {sanitize_error_message(exc)}") from exc


def _run_bq_query(client: Any, bigquery_mod: Any, sql: str, params: list[Any] | None = None) -> tuple[list[str], list[dict[str, Any]], str, int]:
    job_config = bigquery_mod.QueryJobConfig(
        maximum_bytes_billed=MAX_BYTES_BILLED,
        use_legacy_sql=False,
        query_parameters=params or [],
    )
    try:
        job = client.query(sql, job_config=job_config)
        rows_iter = job.result(max_results=500)
        columns = [field.name for field in rows_iter.schema] if rows_iter.schema else []
        rows: list[dict[str, Any]] = []
        for row in rows_iter:
            rows.append({col: _serialize_bq_value(row[col]) for col in columns})
        return columns, rows, str(job.job_id or ""), int(job.total_bytes_processed or 0)
    except Exception as exc:
        raise BigQueryExecutionError(f"BigQuery query failed: {sanitize_error_message(exc)}") from exc


def run_all_rules_in_bigquery() -> dict[str, Any]:
    """Execute all 4 deterministic compliance rules directly inside Google BigQuery."""
    project_id, table_fqn = get_bigquery_config()
    if not project_id or not table_fqn:
        raise BigQueryNotConfiguredError(
            "BigQuery is not configured yet. Set BIGQUERY_PROJECT_ID and BIGQUERY_TABLE in your local .env or Cloud Run environment."
        )

    client, bq = _create_bq_client(project_id)
    sql_map = get_bigquery_sql_map()
    job_ids: list[str] = []
    total_bytes = 0
    flags: list[dict[str, Any]] = []

    def fetch_evidence(where_clause: str, params: list[Any]) -> list[dict[str, Any]]:
        nonlocal total_bytes
        ev_sql = f"""
        SELECT
          txn_id,
          account_id,
          FORMAT_TIMESTAMP('%Y-%m-%dT%H:%M:%SZ', TIMESTAMP(txn_ts)) AS txn_ts,
          CAST(amount_inr AS FLOAT64) AS amount_inr,
          UPPER(channel) AS channel,
          counterparty_id
        FROM `{table_fqn}`
        WHERE {where_clause}
        ORDER BY TIMESTAMP(txn_ts) ASC, txn_id ASC
        LIMIT 200
        """
        _, ev_rows, jid, b_proc = _run_bq_query(client, bq, ev_sql, params)
        if jid:
            job_ids.append(jid)
        total_bytes += b_proc
        return ev_rows

    # 1. Velocity Flag
    _, vel_rows, jid, b_proc = _run_bq_query(client, bq, sql_map["velocity_flag"])
    if jid:
        job_ids.append(jid)
    total_bytes += b_proc
    for hit in vel_rows:
        acc = str(hit["account_id"])
        txn_date = str(hit["txn_date"])
        cnt = int(hit["txn_count"])
        total = hit["daily_total_inr"]
        evidence = fetch_evidence(
            "account_id = @acc AND DATE(TIMESTAMP(txn_ts)) = @txn_date",
            [
                bq.ScalarQueryParameter("acc", "STRING", acc),
                bq.ScalarQueryParameter("txn_date", "DATE", txn_date),
            ],
        )
        flags.append(
            {
                "flag_id": f"velocity_flag__{acc}__{txn_date}",
                "rule_id": "velocity_flag",
                "rule_name": "Velocity Spike",
                "rule_condition": "10+ transactions by one account in one calendar day",
                "account_id": acc,
                "window_label": txn_date,
                "summary_metric": f"{cnt} txns on {txn_date} · {format_inr(total)}",
                "headline_stat": f"{cnt} txns / day",
                "total_amount_inr": total,
                "evidence_count": len(evidence),
                "distinct_counterparties": len({r["counterparty_id"] for r in evidence}),
                "bigquery_sql": sql_map["velocity_flag"],
                "evidence_rows": evidence,
            }
        )

    # 2. Structuring-Like Flag
    _, struct_rows, jid, b_proc = _run_bq_query(client, bq, sql_map["structuring_flag"])
    if jid:
        job_ids.append(jid)
    total_bytes += b_proc
    for hit in struct_rows:
        acc = str(hit["account_id"])
        cnt = int(hit["structuring_txn_count"])
        total = hit["structuring_total_inr"]
        evidence = fetch_evidence(
            "account_id = @acc AND amount_inr BETWEEN 9000 AND 9999",
            [bq.ScalarQueryParameter("acc", "STRING", acc)],
        )
        dates = sorted({str(r["txn_ts"])[:10] for r in evidence})
        win = dates[0] if len(dates) == 1 else f"{dates[0]} → {dates[-1]}" if dates else "n/a"
        flags.append(
            {
                "flag_id": f"structuring_flag__{acc}",
                "rule_id": "structuring_flag",
                "rule_name": "Structuring-Like Band",
                "rule_condition": "3+ transactions between ₹9,000 and ₹9,999 by one account",
                "account_id": acc,
                "window_label": win,
                "summary_metric": f"{cnt} txns · {format_inr(total)} total",
                "headline_stat": f"{cnt} txns · {format_inr(total)}",
                "total_amount_inr": total,
                "evidence_count": len(evidence),
                "distinct_counterparties": len({r["counterparty_id"] for r in evidence}),
                "bigquery_sql": sql_map["structuring_flag"],
                "evidence_rows": evidence,
            }
        )

    # 3. Large-Value Burst Flag
    _, burst_rows, jid, b_proc = _run_bq_query(client, bq, sql_map["large_value_burst_flag"])
    if jid:
        job_ids.append(jid)
    total_bytes += b_proc
    for hit in burst_rows:
        acc = str(hit["account_id"])
        txn_date = str(hit["txn_date"])
        cnt = int(hit["txn_count"])
        total = hit["daily_total_inr"]
        evidence = fetch_evidence(
            "account_id = @acc AND DATE(TIMESTAMP(txn_ts)) = @txn_date",
            [
                bq.ScalarQueryParameter("acc", "STRING", acc),
                bq.ScalarQueryParameter("txn_date", "DATE", txn_date),
            ],
        )
        flags.append(
            {
                "flag_id": f"large_value_burst_flag__{acc}__{txn_date}",
                "rule_id": "large_value_burst_flag",
                "rule_name": "Large-Value Daily Burst",
                "rule_condition": "Account-day total ≥ ₹2,00,000",
                "account_id": acc,
                "window_label": txn_date,
                "summary_metric": f"{format_inr(total)} across {cnt} txns on {txn_date}",
                "headline_stat": format_inr(total),
                "total_amount_inr": total,
                "evidence_count": len(evidence),
                "distinct_counterparties": len({r["counterparty_id"] for r in evidence}),
                "bigquery_sql": sql_map["large_value_burst_flag"],
                "evidence_rows": evidence,
            }
        )

    # 4. Round-Amount Fan-Out Flag
    _, fanout_rows, jid, b_proc = _run_bq_query(client, bq, sql_map["round_amount_fanout_flag"])
    if jid:
        job_ids.append(jid)
    total_bytes += b_proc
    for hit in fanout_rows:
        acc = str(hit["account_id"])
        cnt = int(hit["round_txn_count"])
        distinct_cp = int(hit["distinct_counterparties"])
        total = hit["round_total_inr"]
        evidence = fetch_evidence(
            "account_id = @acc AND MOD(CAST(amount_inr AS INT64), 10000) = 0 AND amount_inr > 0",
            [bq.ScalarQueryParameter("acc", "STRING", acc)],
        )
        dates = sorted({str(r["txn_ts"])[:10] for r in evidence})
        win = dates[0] if len(dates) == 1 else f"{dates[0]} → {dates[-1]}" if dates else "n/a"
        flags.append(
            {
                "flag_id": f"round_amount_fanout_flag__{acc}",
                "rule_id": "round_amount_fanout_flag",
                "rule_name": "Round-Amount Fan-Out",
                "rule_condition": "MOD(amount_inr, 10000) = 0 sent to 5+ distinct counterparties",
                "account_id": acc,
                "window_label": win,
                "summary_metric": f"{distinct_cp} counterparties · {cnt} round txns ({format_inr(total)})",
                "headline_stat": f"{distinct_cp} counterparties",
                "total_amount_inr": total,
                "evidence_count": len(evidence),
                "distinct_counterparties": distinct_cp,
                "bigquery_sql": sql_map["round_amount_fanout_flag"],
                "evidence_rows": evidence,
            }
        )

    # Dataset Summary
    summary_sql = f"""
    SELECT
      COUNT(*) AS row_count,
      COUNT(DISTINCT account_id) AS account_count,
      SUM(amount_inr) AS total_volume_inr,
      MIN(DATE(TIMESTAMP(txn_ts))) AS min_date,
      MAX(DATE(TIMESTAMP(txn_ts))) AS max_date
    FROM `{table_fqn}`
    """
    _, sum_rows, jid, b_proc = _run_bq_query(client, bq, summary_sql)
    if jid:
        job_ids.append(jid)
    total_bytes += b_proc
    s = sum_rows[0] if sum_rows else {"row_count": 0, "account_count": 0, "total_volume_inr": 0, "min_date": "n/a", "max_date": "n/a"}

    return {
        "dataset": {
            "source_name": f"BigQuery · {table_fqn}",
            "engine": "Google BigQuery",
            "is_synthetic": True,
            "row_count": int(s["row_count"] or 0),
            "account_count": int(s["account_count"] or 0),
            "total_volume_inr": s["total_volume_inr"] or 0,
            "date_range": f"{s['min_date']} → {s['max_date']}",
            "rules_evaluated": 4,
            "bigquery_table": table_fqn,
            "bigquery_job_ids": job_ids,
            "total_bytes_processed": total_bytes,
        },
        "flags": flags,
    }


def run_followup_sql_in_bigquery(raw_sql: str, max_rows: int = 100) -> dict[str, Any]:
    """Execute a validated read-only SELECT follow-up query directly in Google BigQuery."""
    project_id, table_fqn = get_bigquery_config()
    if not project_id or not table_fqn:
        raise BigQueryNotConfiguredError(
            "BigQuery is not configured yet. Set BIGQUERY_PROJECT_ID and BIGQUERY_TABLE in your local .env or Cloud Run environment."
        )

    safe_sql = validate_and_rewrite_bq_sql(raw_sql, table_fqn)
    t0 = time.perf_counter()
    client, bq = _create_bq_client(project_id)
    columns, rows, job_id, bytes_processed = _run_bq_query(client, bq, safe_sql)
    truncated = len(rows) > max_rows
    trimmed = rows[:max_rows]
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)

    return {
        "engine": "Google BigQuery",
        "columns": columns,
        "rows": trimmed,
        "row_count": len(trimmed),
        "truncated": truncated,
        "elapsed_ms": elapsed_ms,
        "bigquery_job_id": job_id,
        "bytes_processed": bytes_processed,
        "executed_sql": safe_sql,
    }
