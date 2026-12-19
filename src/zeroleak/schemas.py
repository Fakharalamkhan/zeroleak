"""Pydantic v2 data schemas for strict API request/response validation."""

from typing import Literal

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    status: Literal["ok"] = "ok"
    app: str
    version: str
    storage_backend: str
    llm_model: str
    llm_connected: bool


class PIIEntity(BaseModel):
    entity_type: str = Field(..., description="Detected PII type, e.g. KVNR, STEUER_ID, DE_IBAN, PERSON")
    placeholder: str = Field(..., description="Pseudonym tag stored in DB/LLM, e.g. <KVNR_1>")
    start: int = Field(..., ge=0)
    end: int = Field(..., ge=0)
    method: Literal["checksum", "regex", "ner"] = Field(
        ..., description="How this entity was detected (deterministic checksum, regex, or local NER)"
    )


class RedactRequest(BaseModel):
    tenant_id: str = Field(..., min_length=1, max_length=64, examples=["hospital_munich_01"])
    text: str = Field(..., min_length=1, description="Raw German or English text containing PII")
    language: Literal["de", "en"] = "de"


class RedactResponse(BaseModel):
    tenant_id: str
    redacted_text: str
    entities: list[PIIEntity]
    pii_count: int


class IngestDocumentRequest(BaseModel):
    tenant_id: str = Field(..., min_length=1, max_length=64)
    doc_id: str = Field(..., min_length=1, max_length=128)
    text: str = Field(..., min_length=1)
    language: Literal["de", "en"] = "de"


class IngestDocumentResponse(BaseModel):
    tenant_id: str
    doc_id: str
    chunks_stored: int
    pii_redacted_before_embedding: int
    sample_stored_chunk: str


class QueryRequest(BaseModel):
    tenant_id: str = Field(..., min_length=1, max_length=64)
    question: str = Field(..., min_length=1)
    top_k: int = Field(default=3, ge=1, le=10)
    rehydrate_answer: bool = True


class QueryResponse(BaseModel):
    tenant_id: str
    dehydrated_question: str
    retrieved_safe_chunks: list[str]
    outbound_llm_prompt: str
    llm_raw_safe_answer: str
    final_answer: str
    zero_leak_verified: bool
    llm_provider: str


class CryptoShredResponse(BaseModel):
    tenant_id: str
    shredded: bool
    message: str
    dsgvo_article: str = "DSGVO Art. 17 (Right to Erasure via Crypto-Shredding)"


class AuditReportResponse(BaseModel):
    tenant_id: str
    dsgvo_article: str = "DSGVO Art. 35 (Datenschutz-Folgenabschätzung / DPIA)"
    documents_ingested: int
    queries_served: int
    total_pii_redacted: int
    zero_leak_checks_passed: int
    raw_pii_leaks_detected: int
    vault_crypto_shredded: bool
    compliance_status: Literal["COMPLIANT", "CRYPTO_SHREDDED"]
    markdown_report: str

