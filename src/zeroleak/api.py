"""FastAPI REST API for ZeroLeak Privacy Firewall & Hybrid RAG."""

from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse

from zeroleak.config import settings
from zeroleak.schemas import (
    AuditReportResponse,
    CryptoShredResponse,
    HealthResponse,
    IngestDocumentRequest,
    IngestDocumentResponse,
    QueryRequest,
    QueryResponse,
    RedactRequest,
    RedactResponse,
)
from zeroleak.service import ZeroLeakService
from zeroleak.vault import TenantShreddedError, ZeroLeakViolationError


def create_app(service: ZeroLeakService | None = None) -> FastAPI:
    """App factory pattern (allows clean isolated instances inside pytest)."""
    zl = service or ZeroLeakService()

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "GDPR/DSGVO-safe Hybrid RAG & Local PII Redaction Firewall with "
            "German Checksum Validators, AES-256-GCM Vault, and Art. 17 Crypto-Shredding."
        ),
    )

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def live_inspector_ui() -> HTMLResponse:
        ui_path = Path(__file__).parent / "static" / "index.html"
        if ui_path.exists():
            return HTMLResponse(content=ui_path.read_text(encoding="utf-8"))
        return HTMLResponse("<h1>ZeroLeak API</h1><p>Open <a href='/docs'>/docs</a> for Swagger UI.</p>")

    @app.get("/health", response_model=HealthResponse, tags=["System"])
    def health() -> HealthResponse:
        return HealthResponse(
            app=settings.app_name,
            version=settings.app_version,
            storage_backend=zl.store.backend_name,
            llm_model=zl.llm.model,
            llm_connected=zl.llm.is_available(),
        )

    @app.post("/api/v1/redact", response_model=RedactResponse, tags=["PII Firewall"])
    def redact_text(req: RedactRequest) -> RedactResponse:
        try:
            return zl.redact(tenant_id=req.tenant_id, text=req.text)
        except TenantShreddedError as exc:
            raise HTTPException(status_code=410, detail=str(exc)) from exc
        except ZeroLeakViolationError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/api/v1/ingest", response_model=IngestDocumentResponse, tags=["Hybrid RAG"])
    def ingest_document(req: IngestDocumentRequest) -> IngestDocumentResponse:
        try:
            return zl.ingest_document(tenant_id=req.tenant_id, doc_id=req.doc_id, text=req.text)
        except TenantShreddedError as exc:
            raise HTTPException(status_code=410, detail=str(exc)) from exc
        except ZeroLeakViolationError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/api/v1/query", response_model=QueryResponse, tags=["Hybrid RAG"])
    def query_rag(req: QueryRequest) -> QueryResponse:
        try:
            return zl.query(
                tenant_id=req.tenant_id,
                question=req.question,
                top_k=req.top_k,
                rehydrate_answer=req.rehydrate_answer,
            )
        except TenantShreddedError as exc:
            raise HTTPException(status_code=410, detail=str(exc)) from exc
        except ZeroLeakViolationError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.delete("/api/v1/vault/{tenant_id}", response_model=CryptoShredResponse, tags=["DSGVO Art. 17"])
    def crypto_shred_tenant(tenant_id: str) -> CryptoShredResponse:
        return zl.crypto_shred(tenant_id)

    @app.get("/api/v1/audit/{tenant_id}", response_model=AuditReportResponse, tags=["DSGVO Art. 35"])
    def get_art35_audit(tenant_id: str) -> AuditReportResponse:
        return zl.generate_art35_audit(tenant_id)

    return app


app = create_app()
