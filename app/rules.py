"""Deterministic SQL profiling rule engine for CaseLens.

Executes the 4 fixed AML/compliance detection rules against uploaded CSV rows
using an in-memory DuckDB SQL relation, while pairing every flag with its
exact BigQuery Standard SQL query and the exact triggering CSV rows.
"""

from __future__ import annotations

import csv
import hashlib
import io
import os
import re
import time
from typing import Any

import duckdb

REQUIRED_COLUMNS: tuple[str, ...] = (
    "txn_id",
    "account_id",
    "txn_ts",
    "amount_inr",
    "channel",
    "counterparty_id",
)


def get_bigquery_table_name() -> str:
    """Return configured BigQuery table FQN or the clean default placeholder."""
    val = os.environ.get("BIGQUERY_TABLE", "").strip().strip("`")
    if val and re.match(r"^[A-Za-z0-9_.:-]+$", val):
        return val
    return "project_id.compliance.transactions"


def get_bigquery_sql_map() -> dict[str, str]:
    """Return the 4 BigQuery Standard SQL queries targeting the configured table."""
    tbl = get_bigquery_table_name()
    return {
        "velocity_flag": f"""-- Rule 1: High-Frequency Daily Velocity (10+ txns / account / calendar day)
SELECT
  account_id,
  DATE(TIMESTAMP(txn_ts)) AS txn_date,
  COUNT(*) AS txn_count,
  SUM(amount_inr) AS daily_total_inr
FROM `{tbl}`
GROUP BY account_id, txn_date
HAVING COUNT(*) >= 10
ORDER BY txn_count DESC, daily_total_inr DESC;""",
        "structuring_flag": f"""-- Rule 2: Structuring-Like Sub-Threshold Band (3+ txns between ₹9,000 and ₹9,999)
SELECT
  account_id,
  COUNT(*) AS structuring_txn_count,
  SUM(amount_inr) AS structuring_total_inr,
  MIN(amount_inr) AS min_amount_inr,
  MAX(amount_inr) AS max_amount_inr
FROM `{tbl}`
WHERE amount_inr BETWEEN 9000 AND 9999
GROUP BY account_id
HAVING COUNT(*) >= 3
ORDER BY structuring_txn_count DESC, structuring_total_inr DESC;""",
        "large_value_burst_flag": f"""-- Rule 3: Single-Day Large-Value Burst (Account-day sum >= ₹2,00,000)
SELECT
  account_id,
  DATE(TIMESTAMP(txn_ts)) AS txn_date,
  COUNT(*) AS txn_count,
  SUM(amount_inr) AS daily_total_inr
FROM `{tbl}`
GROUP BY account_id, txn_date
HAVING SUM(amount_inr) >= 200000
ORDER BY daily_total_inr DESC;""",
        "round_amount_fanout_flag": f"""-- Rule 4: Round-Amount Counterparty Fan-Out (MOD 10,000 = 0 to 5+ counterparties)
SELECT
  account_id,
  COUNT(*) AS round_txn_count,
  COUNT(DISTINCT counterparty_id) AS distinct_counterparties,
  SUM(amount_inr) AS round_total_inr
FROM `{tbl}`
WHERE MOD(CAST(amount_inr AS INT64), 10000) = 0
  AND amount_inr > 0
GROUP BY account_id
HAVING COUNT(DISTINCT counterparty_id) >= 5
ORDER BY distinct_counterparties DESC, round_total_inr DESC;""",
    }


BIGQUERY_SQL: dict[str, str] = get_bigquery_sql_map()


class CSVValidationError(ValueError):
    """Raised when an uploaded CSV fails schema or data validation."""


class SQLSafetyError(ValueError):
    """Raised when a follow-up SQL query violates read-only execution rules."""


MAX_CSV_ROWS = 50_000
MAX_AMOUNT_INR = 1_000_000_000_000.0  # 1 trillion INR sanity ceiling
SAFE_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
SAFE_CHANNEL_RE = re.compile(r"^[A-Z0-9_-]{2,16}$")
SAFE_ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?$")

FORBIDDEN_SQL_PATTERN = re.compile(
    r"\b(DROP|DELETE|INSERT|UPDATE|ALTER|CREATE|ATTACH|DETACH|COPY|EXPORT|IMPORT|"
    r"PRAGMA|CALL|LOAD|INSTALL|SET|TRUNCATE|GRANT|REVOKE|READ_CSV|READ_CSV_AUTO|"
    r"READ_PARQUET|READ_JSON|READ_TEXT|READ_BLOB|SNIFF_CSV|GLOB|SYSTEM|"
    r"DUCKDB_[A-Z0-9_]*|PRAGMA_[A-Z0-9_]*|CURRENT_SETTING|GETENV|RANGE|"
    r"GENERATE_SERIES|REPEAT|PG_CATALOG|INFORMATION_SCHEMA|HTTPFS)\b",
    re.IGNORECASE,
)


def compute_dataset_sha256(csv_text: str) -> str:
    """Compute a deterministic SHA-256 fingerprint for dataset provenance."""
    return hashlib.sha256(csv_text.encode("utf-8")).hexdigest()


def adapt_bigquery_to_duckdb(raw_sql: str) -> str:
    """Translate common BigQuery Standard SQL expressions to local DuckDB SQL."""
    # Remove single-line -- comments and /* */ block comments
    no_block = re.sub(r"/\*[\s\S]*?\*/", " ", raw_sql)
    no_line = re.sub(r"--[^\n]*", " ", no_block)
    cleaned = no_line.strip().rstrip(";").strip()
    if not cleaned:
        raise SQLSafetyError("SQL query is empty.")
    if ";" in cleaned:
        raise SQLSafetyError("Multiple SQL statements are not allowed; run one SELECT query at a time.")
    if not re.match(r"^(SELECT|WITH)\b", cleaned, re.IGNORECASE):
        raise SQLSafetyError("Only read-only SELECT or WITH queries are permitted.")
    if FORBIDDEN_SQL_PATTERN.search(cleaned):
        raise SQLSafetyError("Query contains a blocked keyword; only read-only analytical SELECT queries are allowed.")

    sql = cleaned
    # Map BigQuery backticked table placeholders to our local in-memory transactions table
    sql = re.sub(
        r"`[^`]*(?:transactions|synthetic_txns|txns)[^`]*`",
        "transactions",
        sql,
        flags=re.IGNORECASE,
    )
    sql = re.sub(
        r"\b[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.(?:transactions|synthetic_txns)\b",
        "transactions",
        sql,
        flags=re.IGNORECASE,
    )
    # Translate common BigQuery date/timestamp/aggregate idioms for DuckDB
    sql = re.sub(
        r"\bDATE\s*\(\s*TIMESTAMP\s*\(\s*([^)]+?)\s*\)\s*\)",
        r"CAST(\1 AS DATE)",
        sql,
        flags=re.IGNORECASE,
    )
    sql = re.sub(
        r"\bTIMESTAMP\s*\(\s*([^)]+?)\s*\)",
        r"CAST(\1 AS TIMESTAMP)",
        sql,
        flags=re.IGNORECASE,
    )
    sql = re.sub(
        r"\bDATETIME\s*\(\s*([^)]+?)\s*\)",
        r"CAST(\1 AS TIMESTAMP)",
        sql,
        flags=re.IGNORECASE,
    )
    sql = re.sub(
        r"\bDATE\s*\(\s*([^)]+?)\s*\)",
        r"CAST(\1 AS DATE)",
        sql,
        flags=re.IGNORECASE,
    )
    sql = re.sub(
        r"\bCOUNTIF\s*\(\s*([^)]+?)\s*\)",
        r"COUNT(*) FILTER (WHERE \1)",
        sql,
        flags=re.IGNORECASE,
    )
    sql = re.sub(
        r"\bSAFE_DIVIDE\s*\(\s*([^,]+?)\s*,\s*([^)]+?)\s*\)",
        r"((\1) / NULLIF((\2), 0))",
        sql,
        flags=re.IGNORECASE,
    )
    sql = re.sub(
        r"\bTIMESTAMP_SUB\s*\(\s*([^,]+?)\s*,\s*INTERVAL\s+(\d+)\s+(\w+)\s*\)",
        r"((\1) - INTERVAL \2 \3)",
        sql,
        flags=re.IGNORECASE,
    )
    sql = re.sub(
        r"\bTIMESTAMP_ADD\s*\(\s*([^,]+?)\s*,\s*INTERVAL\s+(\d+)\s+(\w+)\s*\)",
        r"((\1) + INTERVAL \2 \3)",
        sql,
        flags=re.IGNORECASE,
    )
    sql = re.sub(
        r"\bDATE_SUB\s*\(\s*([^,]+?)\s*,\s*INTERVAL\s+(\d+)\s+(\w+)\s*\)",
        r"((\1) - INTERVAL \2 \3)",
        sql,
        flags=re.IGNORECASE,
    )
    sql = re.sub(r"\bINT64\b", "BIGINT", sql, flags=re.IGNORECASE)
    sql = re.sub(r"\bFLOAT64\b", "DOUBLE", sql, flags=re.IGNORECASE)
    sql = re.sub(r"\bSTRING\b", "VARCHAR", sql, flags=re.IGNORECASE)
    # Strip any leftover backticks around identifiers
    sql = sql.replace("`", "")
    return sql


def run_readonly_followup_sql(rows: list[dict[str, Any]], raw_sql: str, max_rows: int = 100) -> dict[str, Any]:
    """Execute a validated read-only SELECT query against the loaded batch in DuckDB."""
    duckdb_sql = adapt_bigquery_to_duckdb(raw_sql)
    t0 = time.perf_counter()
    con = duckdb.connect(":memory:")
    try:
        con.execute(
            """
            CREATE TABLE transactions (
                txn_id VARCHAR,
                account_id VARCHAR,
                txn_ts TIMESTAMP,
                txn_date DATE,
                amount_inr DOUBLE,
                channel VARCHAR,
                counterparty_id VARCHAR
            )
            """
        )
        con.executemany(
            "INSERT INTO transactions VALUES (?, ?, CAST(? AS TIMESTAMP), CAST(? AS DATE), ?, ?, ?)",
            [
                (
                    r["txn_id"],
                    r["account_id"],
                    r["txn_ts"].replace("Z", ""),
                    r["txn_ts"][:10],
                    float(r["amount_inr"]),
                    r["channel"],
                    r["counterparty_id"],
                )
                for r in rows
            ],
        )
        # Harden DuckDB sandbox: single thread, 128 MB cap, zero external file/network access, locked config
        con.execute("SET threads = 1;")
        con.execute("SET memory_limit = '128MB';")
        con.execute("SET enable_external_access = false;")
        con.execute("SET lock_configuration = true;")
        cur = con.execute(duckdb_sql)
        columns = [desc[0] for desc in cur.description] if cur.description else []
        fetched = cur.fetchmany(max_rows + 1)
        truncated = len(fetched) > max_rows
        records = fetched[:max_rows]

        serialized_rows: list[dict[str, Any]] = []
        for rec in records:
            item: dict[str, Any] = {}
            for col, val in zip(columns, rec):
                if isinstance(val, float) and val.is_integer():
                    item[col] = int(val)
                elif hasattr(val, "isoformat"):
                    item[col] = val.isoformat()
                else:
                    item[col] = val
            serialized_rows.append(item)

        elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
        return {
            "columns": columns,
            "rows": serialized_rows,
            "row_count": len(serialized_rows),
            "truncated": truncated,
            "elapsed_ms": elapsed_ms,
            "executed_sql": duckdb_sql,
        }
    except duckdb.Error as exc:
        raise SQLSafetyError(f"SQL execution error: {exc}") from exc
    finally:
        con.close()


def format_inr(amount: float | int) -> str:
    """Format a number using the Indian numbering system (e.g., ₹2,71,000)."""
    rounded = int(round(float(amount)))
    sign = "-" if rounded < 0 else ""
    digits = str(abs(rounded))
    if len(digits) <= 3:
        return f"{sign}₹{digits}"
    last3 = digits[-3:]
    rest = digits[:-3]
    groups: list[str] = []
    while len(rest) > 2:
        groups.append(rest[-2:])
        rest = rest[:-2]
    if rest:
        groups.append(rest)
    groups.reverse()
    return f"{sign}₹{','.join(groups)},{last3}"


def parse_and_validate_csv(csv_text: str) -> list[dict[str, Any]]:
    """Parse CSV content and enforce the locked CaseLens 6-column schema."""
    cleaned = csv_text.lstrip("\ufeff").strip()
    if not cleaned:
        raise CSVValidationError("The uploaded CSV file is empty. Include header and transaction rows.")

    reader = csv.DictReader(io.StringIO(cleaned))
    if not reader.fieldnames:
        raise CSVValidationError("Missing CSV header row.")

    normalized_headers = [h.strip() for h in reader.fieldnames if h is not None]
    missing = [col for col in REQUIRED_COLUMNS if col not in normalized_headers]
    if missing:
        raise CSVValidationError(
            f"Missing required column(s): {', '.join(missing)}. "
            f"Expected exact schema: {', '.join(REQUIRED_COLUMNS)}."
        )

    rows: list[dict[str, Any]] = []
    for line_idx, raw_row in enumerate(reader, start=2):
        row = {k.strip(): (v.strip() if isinstance(v, str) else "") for k, v in raw_row.items() if k}
        if not any(row.values()):
            continue

        if len(rows) >= MAX_CSV_ROWS:
            raise CSVValidationError(f"CSV exceeds the maximum limit of {MAX_CSV_ROWS:,} rows per batch.")

        for col in REQUIRED_COLUMNS:
            if not row.get(col):
                raise CSVValidationError(f"Row {line_idx}: missing value for '{col}'.")

        # Strict allowlist validation defeats CSV formula injection (=CMD), XSS, and prompt injection
        for id_col in ("txn_id", "account_id", "counterparty_id"):
            if not SAFE_IDENTIFIER_RE.match(row[id_col]):
                raise CSVValidationError(
                    f"Row {line_idx}: invalid characters in '{id_col}'. "
                    "Only alphanumeric characters and . _ : - are allowed (no formulas or scripts)."
                )

        channel_val = row["channel"].upper()
        if not SAFE_CHANNEL_RE.match(channel_val):
            raise CSVValidationError(f"Row {line_idx}: invalid payment channel '{row['channel']}'.")

        if not SAFE_ISO_TS_RE.match(row["txn_ts"]):
            raise CSVValidationError(
                f"Row {line_idx}: invalid ISO-8601 timestamp '{row['txn_ts']}' (expected YYYY-MM-DDTHH:MM:SSZ)."
            )

        try:
            amt_float = float(row["amount_inr"])
        except ValueError as exc:
            raise CSVValidationError(
                f"Row {line_idx}: invalid numeric amount_inr '{row['amount_inr']}'."
            ) from exc

        if amt_float < 0 or amt_float != amt_float or amt_float > MAX_AMOUNT_INR:
            raise CSVValidationError(
                f"Row {line_idx}: amount_inr must be a finite non-negative number below ₹1 trillion."
            )

        amt_val: int | float = int(amt_float) if amt_float.is_integer() else round(amt_float, 2)

        rows.append(
            {
                "txn_id": row["txn_id"],
                "account_id": row["account_id"],
                "txn_ts": row["txn_ts"],
                "amount_inr": amt_val,
                "channel": channel_val,
                "counterparty_id": row["counterparty_id"],
            }
        )

    if not rows:
        raise CSVValidationError("CSV header is valid, but zero transaction rows were found.")

    return rows


def _rows_to_dicts(cursor: duckdb.DuckDBPyConnection) -> list[dict[str, Any]]:
    cols = [desc[0] for desc in cursor.description]
    result: list[dict[str, Any]] = []
    for record in cursor.fetchall():
        item = dict(zip(cols, record))
        amt = item.get("amount_inr")
        if isinstance(amt, float) and amt.is_integer():
            item["amount_inr"] = int(amt)
        result.append(item)
    return result


def run_all_rules(rows: list[dict[str, Any]], source_name: str = "sample_transactions.csv") -> dict[str, Any]:
    """Run all 4 fixed SQL detection rules in DuckDB and attach exact evidence rows."""
    sql_map = get_bigquery_sql_map()
    con = duckdb.connect(":memory:")
    try:
        con.execute(
            """
            CREATE TABLE transactions (
                txn_id VARCHAR,
                account_id VARCHAR,
                txn_ts VARCHAR,
                txn_date VARCHAR,
                amount_inr DOUBLE,
                channel VARCHAR,
                counterparty_id VARCHAR
            )
            """
        )
        con.executemany(
            "INSERT INTO transactions VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    r["txn_id"],
                    r["account_id"],
                    r["txn_ts"],
                    r["txn_ts"][:10],
                    float(r["amount_inr"]),
                    r["channel"],
                    r["counterparty_id"],
                )
                for r in rows
            ],
        )

        flags: list[dict[str, Any]] = []

        # 1. Velocity Flag: 10+ txns by one account in one calendar day
        vel_hits = con.execute(
            """
            SELECT account_id, txn_date, COUNT(*) AS txn_count, SUM(amount_inr) AS daily_total
            FROM transactions
            GROUP BY account_id, txn_date
            HAVING COUNT(*) >= 10
            ORDER BY txn_count DESC, account_id ASC
            """
        ).fetchall()

        for account_id, txn_date, txn_count, daily_total in vel_hits:
            ev_cur = con.execute(
                """
                SELECT txn_id, account_id, txn_ts, amount_inr, channel, counterparty_id
                FROM transactions
                WHERE account_id = ? AND txn_date = ?
                ORDER BY txn_ts ASC, txn_id ASC
                """,
                [account_id, txn_date],
            )
            evidence = _rows_to_dicts(ev_cur)
            distinct_cp = len({r["counterparty_id"] for r in evidence})
            flags.append(
                {
                    "flag_id": f"velocity_flag__{account_id}__{txn_date}",
                    "rule_id": "velocity_flag",
                    "rule_name": "Velocity Spike",
                    "rule_condition": "10+ transactions by one account in one calendar day",
                    "account_id": account_id,
                    "window_label": txn_date,
                    "summary_metric": f"{txn_count} txns on {txn_date} · {format_inr(daily_total)}",
                    "headline_stat": f"{txn_count} txns / day",
                    "total_amount_inr": int(daily_total) if float(daily_total).is_integer() else round(daily_total, 2),
                    "evidence_count": len(evidence),
                    "distinct_counterparties": distinct_cp,
                    "bigquery_sql": sql_map["velocity_flag"],
                    "evidence_rows": evidence,
                }
            )

        # 2. Structuring-like Flag: 3+ txns between ₹9,000 and ₹9,999 by one account
        struct_hits = con.execute(
            """
            SELECT account_id, COUNT(*) AS txn_count, SUM(amount_inr) AS band_total,
                   MIN(txn_date) AS start_date, MAX(txn_date) AS end_date
            FROM transactions
            WHERE amount_inr BETWEEN 9000 AND 9999
            GROUP BY account_id
            HAVING COUNT(*) >= 3
            ORDER BY txn_count DESC, band_total DESC, account_id ASC
            """
        ).fetchall()

        for account_id, txn_count, band_total, start_date, end_date in struct_hits:
            ev_cur = con.execute(
                """
                SELECT txn_id, account_id, txn_ts, amount_inr, channel, counterparty_id
                FROM transactions
                WHERE account_id = ? AND amount_inr BETWEEN 9000 AND 9999
                ORDER BY txn_ts ASC, txn_id ASC
                """,
                [account_id],
            )
            evidence = _rows_to_dicts(ev_cur)
            distinct_cp = len({r["counterparty_id"] for r in evidence})
            win = start_date if start_date == end_date else f"{start_date} → {end_date}"
            flags.append(
                {
                    "flag_id": f"structuring_flag__{account_id}",
                    "rule_id": "structuring_flag",
                    "rule_name": "Structuring-Like Band",
                    "rule_condition": "3+ transactions between ₹9,000 and ₹9,999 by one account",
                    "account_id": account_id,
                    "window_label": win,
                    "summary_metric": f"{txn_count} txns · {format_inr(band_total)} total",
                    "headline_stat": f"{txn_count} txns · {format_inr(band_total)}",
                    "total_amount_inr": int(band_total) if float(band_total).is_integer() else round(band_total, 2),
                    "evidence_count": len(evidence),
                    "distinct_counterparties": distinct_cp,
                    "bigquery_sql": sql_map["structuring_flag"],
                    "evidence_rows": evidence,
                }
            )

        # 3. Large-Value Burst Flag: Account-day total >= ₹2,00,000
        burst_hits = con.execute(
            """
            SELECT account_id, txn_date, COUNT(*) AS txn_count, SUM(amount_inr) AS daily_total
            FROM transactions
            GROUP BY account_id, txn_date
            HAVING SUM(amount_inr) >= 200000
            ORDER BY account_id ASC, daily_total DESC
            """
        ).fetchall()

        for account_id, txn_date, txn_count, daily_total in burst_hits:
            ev_cur = con.execute(
                """
                SELECT txn_id, account_id, txn_ts, amount_inr, channel, counterparty_id
                FROM transactions
                WHERE account_id = ? AND txn_date = ?
                ORDER BY txn_ts ASC, txn_id ASC
                """,
                [account_id, txn_date],
            )
            evidence = _rows_to_dicts(ev_cur)
            distinct_cp = len({r["counterparty_id"] for r in evidence})
            flags.append(
                {
                    "flag_id": f"large_value_burst_flag__{account_id}__{txn_date}",
                    "rule_id": "large_value_burst_flag",
                    "rule_name": "Large-Value Daily Burst",
                    "rule_condition": "Account-day total ≥ ₹2,00,000",
                    "account_id": account_id,
                    "window_label": txn_date,
                    "summary_metric": f"{format_inr(daily_total)} across {txn_count} txns on {txn_date}",
                    "headline_stat": format_inr(daily_total),
                    "total_amount_inr": int(daily_total) if float(daily_total).is_integer() else round(daily_total, 2),
                    "evidence_count": len(evidence),
                    "distinct_counterparties": distinct_cp,
                    "bigquery_sql": sql_map["large_value_burst_flag"],
                    "evidence_rows": evidence,
                }
            )

        # 4. Round-Amount Fan-Out Flag: MOD(amount_inr, 10000) = 0 to 5+ distinct counterparties
        fanout_hits = con.execute(
            """
            SELECT account_id,
                   COUNT(*) AS round_txn_count,
                   COUNT(DISTINCT counterparty_id) AS distinct_cp,
                   SUM(amount_inr) AS round_total,
                   MIN(txn_date) AS start_date,
                   MAX(txn_date) AS end_date
            FROM transactions
            WHERE CAST(amount_inr AS BIGINT) % 10000 = 0
              AND amount_inr = FLOOR(amount_inr)
              AND amount_inr > 0
            GROUP BY account_id
            HAVING COUNT(DISTINCT counterparty_id) >= 5
            ORDER BY distinct_cp DESC, round_total DESC, account_id ASC
            """
        ).fetchall()

        for account_id, round_txn_count, distinct_cp, round_total, start_date, end_date in fanout_hits:
            ev_cur = con.execute(
                """
                SELECT txn_id, account_id, txn_ts, amount_inr, channel, counterparty_id
                FROM transactions
                WHERE account_id = ?
                  AND CAST(amount_inr AS BIGINT) % 10000 = 0
                  AND amount_inr = FLOOR(amount_inr)
                  AND amount_inr > 0
                ORDER BY txn_ts ASC, txn_id ASC
                """,
                [account_id],
            )
            evidence = _rows_to_dicts(ev_cur)
            win = start_date if start_date == end_date else f"{start_date} → {end_date}"
            flags.append(
                {
                    "flag_id": f"round_amount_fanout_flag__{account_id}",
                    "rule_id": "round_amount_fanout_flag",
                    "rule_name": "Round-Amount Fan-Out",
                    "rule_condition": "MOD(amount_inr, 10000) = 0 sent to 5+ distinct counterparties",
                    "account_id": account_id,
                    "window_label": win,
                    "summary_metric": f"{distinct_cp} counterparties · {round_txn_count} round txns ({format_inr(round_total)})",
                    "headline_stat": f"{distinct_cp} counterparties",
                    "total_amount_inr": int(round_total) if float(round_total).is_integer() else round(round_total, 2),
                    "evidence_count": len(evidence),
                    "distinct_counterparties": distinct_cp,
                    "bigquery_sql": sql_map["round_amount_fanout_flag"],
                    "evidence_rows": evidence,
                }
            )

        summary = con.execute(
            """
            SELECT COUNT(*) AS row_count,
                   COUNT(DISTINCT account_id) AS account_count,
                   SUM(amount_inr) AS total_volume_inr,
                   MIN(txn_date) AS min_date,
                   MAX(txn_date) AS max_date
            FROM transactions
            """
        ).fetchone()

        return {
            "dataset": {
                "source_name": source_name,
                "is_synthetic": True,
                "row_count": summary[0],
                "account_count": summary[1],
                "total_volume_inr": int(summary[2]) if float(summary[2]).is_integer() else round(summary[2], 2),
                "date_range": f"{summary[3]} → {summary[4]}",
                "rules_evaluated": 4,
            },
            "flags": flags,
        }
    finally:
        con.close()
