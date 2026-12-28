"""One-command loader to upload CaseLens synthetic CSV data into Google BigQuery.

Usage (after `gcloud auth application-default login` and setting BIGQUERY_PROJECT_ID in .env):
    python scripts/load_sample_to_bigquery.py --preset standard --location asia-south1
    python scripts/load_sample_to_bigquery.py --preset extended --location asia-south1
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from dotenv import load_dotenv
from google.cloud import bigquery

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(dotenv_path=BASE_DIR / ".env")

PRESET_FILES = {
    "standard": BASE_DIR / "data" / "sample_transactions.csv",
    "extended": BASE_DIR / "data" / "extended_fraud_mix.csv",
}


def main() -> int:
    parser = argparse.ArgumentParser(description="Upload CaseLens synthetic dataset to Google BigQuery.")
    parser.add_argument("--project", default=os.environ.get("BIGQUERY_PROJECT_ID", ""), help="GCP Project ID")
    parser.add_argument("--dataset", default="caselens", help="BigQuery dataset ID (default: caselens)")
    parser.add_argument("--table", default="transactions", help="BigQuery table name (default: transactions)")
    parser.add_argument("--location", default="asia-south1", help="BigQuery dataset location (default: asia-south1)")
    parser.add_argument("--preset", choices=("standard", "extended"), default="standard", help="Dataset preset to load")
    args = parser.parse_args()

    if not args.project:
        print("ERROR: Provide --project <GCP_PROJECT_ID> or set BIGQUERY_PROJECT_ID in .env", file=sys.stderr)
        return 1

    csv_path = PRESET_FILES[args.preset]
    if not csv_path.exists():
        print(f"ERROR: CSV file not found at {csv_path}", file=sys.stderr)
        return 1

    client = bigquery.Client(project=args.project)
    dataset_ref = bigquery.Dataset(f"{args.project}.{args.dataset}")
    dataset_ref.location = args.location
    client.create_dataset(dataset_ref, exists_ok=True)
    print(f"Dataset ready: {args.project}.{args.dataset} ({args.location})")

    table_id = f"{args.project}.{args.dataset}.{args.table}"
    schema = [
        bigquery.SchemaField("txn_id", "STRING", mode="REQUIRED"),
        bigquery.SchemaField("account_id", "STRING", mode="REQUIRED"),
        bigquery.SchemaField("txn_ts", "TIMESTAMP", mode="REQUIRED"),
        bigquery.SchemaField("amount_inr", "FLOAT64", mode="REQUIRED"),
        bigquery.SchemaField("channel", "STRING", mode="REQUIRED"),
        bigquery.SchemaField("counterparty_id", "STRING", mode="REQUIRED"),
    ]
    job_config = bigquery.LoadJobConfig(
        schema=schema,
        skip_leading_rows=1,
        source_format=bigquery.SourceFormat.CSV,
        write_disposition=bigquery.WriteDisposition.WRITE_TRUNCATE,
    )

    with csv_path.open("rb") as f:
        load_job = client.load_table_from_file(f, table_id, job_config=job_config)
    load_job.result()

    dest_table = client.get_table(table_id)
    print(f"Loaded {dest_table.num_rows} rows into `{table_id}` (Job ID: {load_job.job_id})")
    print(f"\nAdd these two lines to your .env (or Cloud Run env vars):\n  BIGQUERY_PROJECT_ID={args.project}\n  BIGQUERY_TABLE={table_id}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
