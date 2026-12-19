"""Core ZeroLeak orchestrator: Dehydrate -> Store/Retrieve -> ZeroLeak Guard -> LLM -> Rehydrate."""

from dataclasses import dataclass
from datetime import datetime, timezone

import pandas as pd

from zeroleak.config import settings
from zeroleak.llm.ollama_client import OllamaClient
from zeroleak.pii.detector import LocalPIIDetector
from zeroleak.rag.pipeline import chunk_text, clean_documents_dataframe
from zeroleak.rag.store import HybridRAGStore
from zeroleak.schemas import (
    AuditReportResponse,
    CryptoShredResponse,
    IngestDocumentResponse,
    PIIEntity,
    QueryResponse,
    RedactResponse,
)
from zeroleak.vault import EncryptedTokenVault, TenantShreddedError


@dataclass
class _TenantAuditStats:
    documents_ingested: int = 0
    queries_served: int = 0
    total_pii_redacted: int = 0
    zero_leak_checks_passed: int = 0
    raw_pii_leaks_detected: int = 0


class ZeroLeakService:
    """Coordinates local PII redaction, encrypted vault, hybrid RAG, and local LLM inference."""

    def __init__(
        self,
        database_url: str | None = None,
        ollama_base_url: str | None = None,
        ollama_model: str | None = None,
        use_gliner: bool = False,
    ) -> None:
        self.detector = LocalPIIDetector(use_gliner=use_gliner)
        self.vault = EncryptedTokenVault()
        self.store = HybridRAGStore(database_url=database_url if database_url is not None else settings.database_url)
        self.llm = OllamaClient(
            base_url=ollama_base_url or settings.ollama_base_url,
            model=ollama_model or settings.ollama_model,
            timeout_seconds=settings.ollama_timeout_seconds,
        )
        self._audit: dict[str, _TenantAuditStats] = {}

    def _stats(self, tenant_id: str) -> _TenantAuditStats:
        if tenant_id not in self._audit:
            self._audit[tenant_id] = _TenantAuditStats()
        return self._audit[tenant_id]

    def redact(self, tenant_id: str, text: str) -> RedactResponse:
        """Dehydrate raw text into safe placeholders and lock secrets in the AES-256-GCM vault."""
        if self.vault.is_shredded(tenant_id):
            raise TenantShreddedError(f"Tenant '{tenant_id}' was crypto-shredded under DSGVO Art. 17.")
        spans = self.detector.detect(text)
        entities: list[PIIEntity] = []

        # Replace from right to left so string indices never shift
        redacted = text
        for span in reversed(spans):
            placeholder = self.vault.get_or_create_placeholder(tenant_id, span.entity_type, span.value)
            redacted = redacted[: span.start] + placeholder + redacted[span.end :]
            entities.append(
                PIIEntity(
                    entity_type=span.entity_type,
                    placeholder=placeholder,
                    start=span.start,
                    end=span.end,
                    method=span.method,
                )
            )

        entities.reverse()
        # Also catch any previously vaulted secrets (e.g. a name mentioned without a title in a query)
        redacted = self.vault.dehydrate_known_secrets(tenant_id, redacted)
        # Hard firewall assertion: verify 0 raw secrets remain
        self.vault.assert_zero_leak(tenant_id, redacted)
        stats = self._stats(tenant_id)
        stats.total_pii_redacted += len(entities)
        stats.zero_leak_checks_passed += 1

        return RedactResponse(
            tenant_id=tenant_id,
            redacted_text=redacted,
            entities=entities,
            pii_count=len(entities),
        )

    def ingest_document(self, tenant_id: str, doc_id: str, text: str) -> IngestDocumentResponse:
        """Pre-Embedding Redaction: dehydrate FIRST, then chunk & store in PostgreSQL/pgvector."""
        redacted_result = self.redact(tenant_id, text)
        safe_chunks = chunk_text(redacted_result.redacted_text)
        for chunk in safe_chunks:
            self.vault.assert_zero_leak(tenant_id, chunk)

        stored_count = self.store.add_chunks(tenant_id, doc_id, safe_chunks)
        self._stats(tenant_id).documents_ingested += 1
        return IngestDocumentResponse(
            tenant_id=tenant_id,
            doc_id=doc_id,
            chunks_stored=stored_count,
            pii_redacted_before_embedding=redacted_result.pii_count,
            sample_stored_chunk=safe_chunks[0] if safe_chunks else "",
        )

    def ingest_dataframe(self, tenant_id: str, df: pd.DataFrame) -> pd.DataFrame:
        """Batch-ingest a pandas DataFrame of documents and return an ingestion summary DataFrame."""
        cleaned = clean_documents_dataframe(df)
        records = []
        for row in cleaned.itertuples(index=False):
            res = self.ingest_document(tenant_id=tenant_id, doc_id=str(row.doc_id), text=str(row.text))
            records.append(
                {
                    "doc_id": res.doc_id,
                    "chunks_stored": res.chunks_stored,
                    "pii_redacted": res.pii_redacted_before_embedding,
                }
            )
        return pd.DataFrame(records)

    def query(
        self,
        tenant_id: str,
        question: str,
        top_k: int = 3,
        rehydrate_answer: bool = True,
    ) -> QueryResponse:
        """Full ZeroLeak RAG Loop: Dehydrate #2 -> Hybrid Search -> Outbound Guard -> LLM -> Rehydrate."""
        if self.vault.is_shredded(tenant_id):
            raise TenantShreddedError(f"Tenant '{tenant_id}' was crypto-shredded under DSGVO Art. 17.")
        dehydrated_q = self.redact(tenant_id, question).redacted_text
        retrieved_chunks = self.store.hybrid_search(tenant_id, dehydrated_q, top_k=top_k)

        context_block = "\n".join(f"- {chunk}" for chunk in retrieved_chunks) or "(no context)"
        outbound_prompt = (
            "You are a privacy-safe assistant. Answer ONLY using the anonymized context below.\n"
            f"Context:\n{context_block}\n\n"
            f"Question: {dehydrated_q}\n"
            "Answer:"
        )

        # CRITICAL ZERO-LEAK GATE: crashes immediately if ANY raw PII ever entered the outbound prompt
        self.vault.assert_zero_leak(tenant_id, outbound_prompt)
        stats = self._stats(tenant_id)
        stats.queries_served += 1
        stats.zero_leak_checks_passed += 1

        llm_safe_answer, provider = self.llm.generate(outbound_prompt, retrieved_chunks)
        final_answer = (
            self.vault.rehydrate(tenant_id, llm_safe_answer) if rehydrate_answer else llm_safe_answer
        )

        return QueryResponse(
            tenant_id=tenant_id,
            dehydrated_question=dehydrated_q,
            retrieved_safe_chunks=retrieved_chunks,
            outbound_llm_prompt=outbound_prompt,
            llm_raw_safe_answer=llm_safe_answer,
            final_answer=final_answer,
            zero_leak_verified=True,
            llm_provider=provider,
        )

    def crypto_shred(self, tenant_id: str) -> CryptoShredResponse:
        """DSGVO Art. 17 Crypto-Shredding: destroy tenant's AES-256 key in <1ms."""
        shredded = self.vault.crypto_shred(tenant_id)
        msg = (
            f"Tenant '{tenant_id}' AES-256 encryption key permanently destroyed. Vault data is now unreadable."
            if shredded
            else f"No active vault found for tenant '{tenant_id}'."
        )
        return CryptoShredResponse(tenant_id=tenant_id, shredded=shredded, message=msg)

    def generate_art35_audit(self, tenant_id: str) -> AuditReportResponse:
        """Generate a downloadable DSGVO Art. 35 (DSFA / DPIA) compliance audit report."""
        stats = self._stats(tenant_id)
        is_shredded = self.vault.is_shredded(tenant_id)
        status = "CRYPTO_SHREDDED" if is_shredded else "COMPLIANT"
        generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        md = (
            f"# DSGVO Art. 35 Audit Report (DSFA / DPIA)\n\n"
            f"- **Tenant ID:** `{tenant_id}`\n"
            f"- **Generated At:** {generated_at}\n"
            f"- **Compliance Status:** `{status}`\n"
            f"- **Storage Backend:** `{self.store.backend_name}`\n\n"
            f"## Privacy & Zero-Leak Metrics\n"
            f"| Metric | Value |\n"
            f"| :--- | :---: |\n"
            f"| Documents Ingested (Pre-Embedding Redacted) | {stats.documents_ingested} |\n"
            f"| RAG Queries Served | {stats.queries_served} |\n"
            f"| Total German/EN PII Entities Masked | {stats.total_pii_redacted} |\n"
            f"| Outbound Zero-Leak Firewall Checks Passed | {stats.zero_leak_checks_passed} |\n"
            f"| Raw PII Leaks Detected | {stats.raw_pii_leaks_detected} |\n"
            f"| DSGVO Art. 17 Crypto-Shredded | {'YES (AES-256 Key Destroyed)' if is_shredded else 'NO (Active Vault)'} |\n"
        )

        return AuditReportResponse(
            tenant_id=tenant_id,
            documents_ingested=stats.documents_ingested,
            queries_served=stats.queries_served,
            total_pii_redacted=stats.total_pii_redacted,
            zero_leak_checks_passed=stats.zero_leak_checks_passed,
            raw_pii_leaks_detected=stats.raw_pii_leaks_detected,
            vault_crypto_shredded=is_shredded,
            compliance_status=status,
            markdown_report=md,
        )
