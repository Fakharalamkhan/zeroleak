"""Tests for pandas batch ingestion pipeline and Automated Red-Team 0%-Leak Benchmark."""

import pandas as pd

from zeroleak.eval.redteam import run_redteam_benchmark
from zeroleak.service import ZeroLeakService


def test_pandas_batch_ingestion_scrubs_all_pii() -> None:
    service = ZeroLeakService(database_url="")
    raw_df = pd.DataFrame(
        [
            {"doc_id": "d1", "text": "Patient Max Müller, KVNR A123456780, nimmt Ramipril."},
            {"doc_id": "d2", "text": None},  # dirty row should be dropped cleanly
            {"doc_id": "d3", "text": "Frau Anna Weber, Steuer-ID 86095742719, Diagnose: Migräne."},
        ]
    )
    summary_df = service.ingest_dataframe("batch_tenant", raw_df)
    assert len(summary_df) == 2
    assert int(summary_df["pii_redacted"].sum()) == 4

    stored_all = " ".join(service.store.list_tenant_chunks("batch_tenant"))
    assert "Max Müller" not in stored_all
    assert "A123456780" not in stored_all
    assert "86095742719" not in stored_all


def test_redteam_benchmark_achieves_zero_leaks() -> None:
    results_df, summary = run_redteam_benchmark()
    assert len(results_df) == 200
    assert summary["total_db_leaks"] == 0
    assert summary["total_llm_outbound_leaks"] == 0
    assert summary["leak_rate_pct"] == 0.0
    assert summary["zeroleak_false_positive_rate_pct"] == 0.0
    assert summary["regex_only_false_positive_rate_pct"] > 50.0
    assert summary["all_cases_zero_leak"] is True
    assert summary["dsgvo_art35_status"] == "PASS"
