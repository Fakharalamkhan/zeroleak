"""Model Context Protocol (MCP) Server exposing ZeroLeak safely to AI assistants.

Run locally with:
    python -m zeroleak.mcp_server
"""

from mcp.server.fastmcp import FastMCP

from zeroleak.service import ZeroLeakService

mcp = FastMCP("ZeroLeak Privacy Firewall")
_service = ZeroLeakService()


@mcp.tool()
def redact_text(tenant_id: str, text: str) -> dict:
    """Dehydrate German/English PII (KVNR, Steuer-ID, DE-IBAN, names) into safe placeholders."""
    return _service.redact(tenant_id=tenant_id, text=text).model_dump()


@mcp.tool()
def ingest_safe_document(tenant_id: str, doc_id: str, text: str) -> dict:
    """Pre-embedding redaction: scrub PII locally BEFORE chunking & indexing into Hybrid RAG."""
    return _service.ingest_document(tenant_id=tenant_id, doc_id=doc_id, text=text).model_dump()


@mcp.tool()
def query_safe_rag(tenant_id: str, question: str, top_k: int = 3) -> dict:
    """Run Dehydrate -> Hybrid Search -> ZeroLeak Guard -> Ollama -> Local Rehydrate."""
    return _service.query(tenant_id=tenant_id, question=question, top_k=top_k).model_dump()


@mcp.tool()
def crypto_shred_tenant(tenant_id: str) -> dict:
    """DSGVO Art. 17 Crypto-Shredding: destroy tenant's AES-256 key in <1ms."""
    return _service.crypto_shred(tenant_id=tenant_id).model_dump()


if __name__ == "__main__":
    mcp.run()
