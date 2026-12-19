"""End-to-end FastAPI tests (Health, Redact, Pre-Embedding Ingest, Query, Crypto-Shred)."""

from fastapi.testclient import TestClient

from zeroleak.api import create_app
from zeroleak.service import ZeroLeakService


def _make_client() -> TestClient:
    service = ZeroLeakService(database_url="", ollama_base_url="offline")
    return TestClient(create_app(service))


def test_live_inspector_ui_served_at_root() -> None:
    client = _make_client()
    res = client.get("/")
    assert res.status_code == 200
    assert "ZeroLeak" in res.text
    assert "Crypto-Shred" in res.text


def test_health_endpoint() -> None:
    client = _make_client()
    res = client.get("/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["storage_backend"] == "in-memory-hybrid"
    assert body["llm_model"] == "llama3.2"
    assert body["llm_connected"] is False


def test_pydantic_rejects_invalid_redact_request() -> None:
    client = _make_client()
    res = client.post("/api/v1/redact", json={"tenant_id": "t1", "text": "", "language": "fr"})
    assert res.status_code == 422


def test_full_dehydrate_ingest_query_rehydrate_and_crypto_shred_flow() -> None:
    client = _make_client()

    # 1. Ingest German Arztbrief (Dehydrate #1 BEFORE DB storage)
    ingest_res = client.post(
        "/api/v1/ingest",
        json={
            "tenant_id": "klinik_01",
            "doc_id": "arztbrief_001",
            "text": (
                "Patient Max Müller (KVNR A123456780, IBAN DE89370400440532013000) "
                "erhält Ramipril 5mg täglich."
            ),
            "language": "de",
        },
    )
    assert ingest_res.status_code == 200
    ingest_data = ingest_res.json()
    assert ingest_data["pii_redacted_before_embedding"] == 3
    assert "Max Müller" not in ingest_data["sample_stored_chunk"]
    assert "A123456780" not in ingest_data["sample_stored_chunk"]
    assert "DE89370400440532013000" not in ingest_data["sample_stored_chunk"]
    assert "Ramipril 5mg" in ingest_data["sample_stored_chunk"]

    # 2. Query using real name (Dehydrate #2 -> Hybrid Search -> ZeroLeak Guard -> Rehydrate)
    query_res = client.post(
        "/api/v1/query",
        json={
            "tenant_id": "klinik_01",
            "question": "Welche Medikamente nimmt Max Müller?",
            "top_k": 2,
            "rehydrate_answer": True,
        },
    )
    assert query_res.status_code == 200
    q_data = query_res.json()
    assert q_data["zero_leak_verified"] is True
    assert "Max Müller" not in q_data["dehydrated_question"]
    assert "Max Müller" not in q_data["outbound_llm_prompt"]
    assert "A123456780" not in q_data["outbound_llm_prompt"]
    # Final answer is locally rehydrated for the doctor!
    assert "Max Müller" in q_data["final_answer"]
    assert "Ramipril 5mg" in q_data["final_answer"]

    # 3. DSGVO Art. 17 Crypto-Shredding
    shred_res = client.delete("/api/v1/vault/klinik_01")
    assert shred_res.status_code == 200
    assert shred_res.json()["shredded"] is True

    # 4. Subsequent query on shredded tenant returns HTTP 410 Gone
    after_shred = client.post(
        "/api/v1/query",
        json={"tenant_id": "klinik_01", "question": "Max Müller?"},
    )
    assert after_shred.status_code == 410

    # 5. DSGVO Art. 35 Audit Report reflects ingestion, query, and crypto-shredding
    audit_res = client.get("/api/v1/audit/klinik_01")
    assert audit_res.status_code == 200
    audit = audit_res.json()
    assert audit["documents_ingested"] == 1
    assert audit["queries_served"] == 1
    assert audit["vault_crypto_shredded"] is True
    assert audit["compliance_status"] == "CRYPTO_SHREDDED"
    assert "DSGVO Art. 35 Audit Report" in audit["markdown_report"]
