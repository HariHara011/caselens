"""Automated verification suite for CaseLens SQL rules, grounding lock, and FastAPI routes."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from app.gemini_client import CLOSING_LINE, build_grounded_prompt
from app.main import SAMPLE_CSV_PATH, app
from app.rules import parse_and_validate_csv, run_all_rules

client = TestClient(app)


def test_sample_csv_exact_641_rows_and_planted_hits() -> None:
    csv_text = Path(SAMPLE_CSV_PATH).read_text(encoding="utf-8")
    rows = parse_and_validate_csv(csv_text)
    assert len(rows) == 641

    result = run_all_rules(rows)
    assert result["dataset"]["row_count"] == 641
    assert result["dataset"]["is_synthetic"] is True

    flags = {f["flag_id"]: f for f in result["flags"]}

    # 1. Velocity: ACC9001 -> 18 txns
    vel = [f for f in result["flags"] if f["rule_id"] == "velocity_flag"]
    assert len(vel) == 1
    assert vel[0]["account_id"] == "ACC9001"
    assert vel[0]["evidence_count"] == 18

    # 2. Structuring-like: ACC9002 -> 7 txns, ₹68,340
    struct = [f for f in result["flags"] if f["rule_id"] == "structuring_flag"]
    assert len(struct) == 1
    assert struct[0]["account_id"] == "ACC9002"
    assert struct[0]["evidence_count"] == 7
    assert struct[0]["total_amount_inr"] == 68340
    assert "structuring_flag__ACC9002" in flags

    # 3. Large-value burst: ACC9003 (₹2,71,000) & ACC9004 (₹5,00,000)
    burst = {f["account_id"]: f for f in result["flags"] if f["rule_id"] == "large_value_burst_flag"}
    assert set(burst.keys()) == {"ACC9003", "ACC9004"}
    assert burst["ACC9003"]["total_amount_inr"] == 271000
    assert burst["ACC9004"]["total_amount_inr"] == 500000

    # 4. Round-amount fan-out: ACC9004 -> 10 distinct counterparties
    fanout = [f for f in result["flags"] if f["rule_id"] == "round_amount_fanout_flag"]
    assert len(fanout) == 1
    assert fanout[0]["account_id"] == "ACC9004"
    assert fanout[0]["distinct_counterparties"] == 10


def test_strict_grounding_prompt_contains_only_flag_rows() -> None:
    sample_resp = client.post("/api/analyze/sample")
    assert sample_resp.status_code == 200
    data = sample_resp.json()

    acc9002_flag = next(f for f in data["flags"] if f["flag_id"] == "structuring_flag__ACC9002")
    prompt = build_grounded_prompt(
        flag_id=acc9002_flag["flag_id"],
        rule_name=acc9002_flag["rule_name"],
        rule_condition=acc9002_flag["rule_condition"],
        account_id=acc9002_flag["account_id"],
        summary_metric=acc9002_flag["summary_metric"],
        evidence_rows=acc9002_flag["evidence_rows"],
    )
    assert "ACC9002" in prompt
    assert "68340" in prompt
    assert "ACC9001" not in prompt
    assert "ACC9003" not in prompt
    assert "ACC9004" not in prompt
    assert CLOSING_LINE in prompt


def test_missing_api_key_handled_gracefully(monkeypatch) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_GENAI_USE_ENTERPRISE", raising=False)

    sample_resp = client.post("/api/analyze/sample").json()
    acc9002_flag = next(f for f in sample_resp["flags"] if f["flag_id"] == "structuring_flag__ACC9002")

    resp = client.post(
        "/api/draft",
        json={
            "flag_id": acc9002_flag["flag_id"],
            "rule_name": acc9002_flag["rule_name"],
            "rule_condition": acc9002_flag["rule_condition"],
            "account_id": acc9002_flag["account_id"],
            "summary_metric": acc9002_flag["summary_metric"],
            "evidence_rows": acc9002_flag["evidence_rows"],
        },
    )
    assert resp.status_code == 503
    body = resp.json()
    assert body["error_code"] == "GEMINI_API_KEY_MISSING"


def test_mixed_account_evidence_rejected() -> None:
    resp = client.post(
        "/api/draft",
        json={
            "flag_id": "structuring_flag__ACC9002",
            "rule_name": "Structuring-Like Band",
            "rule_condition": "3+ txns",
            "account_id": "ACC9002",
            "summary_metric": "7 txns",
            "evidence_rows": [
                {
                    "txn_id": "TXN1",
                    "account_id": "ACC9999",
                    "txn_ts": "2026-12-20T10:00:00Z",
                    "amount_inr": 9500,
                    "channel": "UPI",
                    "counterparty_id": "CP1",
                }
            ],
        },
    )
    assert resp.status_code == 400


def test_mocked_draft_and_human_decision_flow() -> None:
    sample_resp = client.post("/api/analyze/sample").json()
    acc9002_flag = next(f for f in sample_resp["flags"] if f["flag_id"] == "structuring_flag__ACC9002")

    mock_return = {
        "flag_id": acc9002_flag["flag_id"],
        "account_id": "ACC9002",
        "draft_markdown": f"1) Case Summary\n7 transactions totaling ₹68,340.\n\n{CLOSING_LINE}",
        "closing_line": CLOSING_LINE,
        "grounding_audit": {
            "account_id": "ACC9002",
            "evidence_rows_sent": 7,
            "evidence_total_inr": 68340,
            "full_csv_excluded": True,
            "model_used": "gemini-helium",
        },
    }
    with patch("app.main.generate_investigation_draft", new=AsyncMock(return_value=mock_return)):
        draft_resp = client.post(
            "/api/draft",
            json={
                "flag_id": acc9002_flag["flag_id"],
                "rule_name": acc9002_flag["rule_name"],
                "rule_condition": acc9002_flag["rule_condition"],
                "account_id": acc9002_flag["account_id"],
                "summary_metric": acc9002_flag["summary_metric"],
                "evidence_rows": acc9002_flag["evidence_rows"],
            },
        )
        assert draft_resp.status_code == 200
        assert draft_resp.json()["draft_markdown"].endswith(CLOSING_LINE)

    dec_resp = client.post(
        "/api/decision",
        json={
            "flag_id": acc9002_flag["flag_id"],
            "account_id": "ACC9002",
            "decision": "approved",
            "final_note": mock_return["draft_markdown"],
        },
    )
    assert dec_resp.status_code == 200
    assert dec_resp.json()["record"]["status_label"] == "Approved"


def test_homepage_contains_synthetic_badge_and_no_secrets() -> None:
    resp = client.get("/")
    assert resp.status_code == 200
    html = resp.text
    assert "Synthetic Data" in html
    assert "Load Sample Data (641 Rows)" in html
    assert "AIza" not in html
