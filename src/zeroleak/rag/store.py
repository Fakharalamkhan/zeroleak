"""Hybrid RAG Store supporting PostgreSQL + pgvector AND a fast in-memory fallback.

Hybrid Search combines:
  1. Keyword Search (PostgreSQL full-text tsvector / token overlap) -> exact IDs & drug names
  2. Vector Search (pgvector cosine similarity) -> semantic & German compound word matching
  3. Reciprocal Rank Fusion (RRF) -> merges both rankings into one clean top-k list.
"""

from dataclasses import dataclass
import re

from zeroleak.rag.embeddings import EMBEDDING_DIM, cosine_similarity, embed_text

_WORD_RE = re.compile(r"[a-zA-ZäöüÄÖÜß0-9_<>]+")


@dataclass
class StoredChunk:
    tenant_id: str
    doc_id: str
    chunk_index: int
    safe_text: str
    embedding: list[float]


class HybridRAGStore:
    """Stores ONLY pre-redacted (0% raw PII) document chunks and runs Hybrid Search."""

    def __init__(self, database_url: str = "") -> None:
        self.database_url = database_url.strip()
        self._memory_chunks: list[StoredChunk] = []
        self._use_postgres = self.database_url.startswith("postgresql")

        if self._use_postgres:
            self._init_postgres_schema()

    @property
    def backend_name(self) -> str:
        return "postgresql+pgvector" if self._use_postgres else "in-memory-hybrid"

    def _connect_pg(self):
        import psycopg
        from pgvector.psycopg import register_vector

        conn = psycopg.connect(self.database_url, autocommit=True)
        conn.execute("CREATE EXTENSION IF NOT EXISTS vector")
        register_vector(conn)
        return conn

    def _init_postgres_schema(self) -> None:
        with self._connect_pg() as conn:
            conn.execute(
                f"""
                CREATE TABLE IF NOT EXISTS safe_chunks (
                    id SERIAL PRIMARY KEY,
                    tenant_id VARCHAR(64) NOT NULL,
                    doc_id VARCHAR(128) NOT NULL,
                    chunk_index INT NOT NULL,
                    safe_text TEXT NOT NULL,
                    embedding vector({EMBEDDING_DIM}) NOT NULL
                );
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_safe_chunks_tenant ON safe_chunks (tenant_id);"
            )

    def add_chunks(self, tenant_id: str, doc_id: str, safe_chunks: list[str]) -> int:
        """Embed and store already-redacted text chunks."""
        if not safe_chunks:
            return 0

        if self._use_postgres:
            with self._connect_pg() as conn:
                with conn.cursor() as cur:
                    for idx, text in enumerate(safe_chunks):
                        vec = embed_text(text)
                        cur.execute(
                            """
                            INSERT INTO safe_chunks (tenant_id, doc_id, chunk_index, safe_text, embedding)
                            VALUES (%s, %s, %s, %s, %s)
                            """,
                            (tenant_id, doc_id, idx, text, vec),
                        )
            return len(safe_chunks)

        for idx, text in enumerate(safe_chunks):
            self._memory_chunks.append(
                StoredChunk(
                    tenant_id=tenant_id,
                    doc_id=doc_id,
                    chunk_index=idx,
                    safe_text=text,
                    embedding=embed_text(text),
                )
            )
        return len(safe_chunks)

    def hybrid_search(self, tenant_id: str, dehydrated_query: str, top_k: int = 3) -> list[str]:
        """Run Hybrid Keyword + Vector Search with Reciprocal Rank Fusion (RRF)."""
        query_vec = embed_text(dehydrated_query)

        if self._use_postgres:
            return self._postgres_hybrid_search(tenant_id, dehydrated_query, query_vec, top_k)

        candidates = [c for c in self._memory_chunks if c.tenant_id == tenant_id]
        if not candidates:
            return []

        query_tokens = {tok.lower() for tok in _WORD_RE.findall(dehydrated_query)}

        # Rank 1: Keyword overlap score
        kw_ranked = sorted(
            range(len(candidates)),
            key=lambda i: len(query_tokens & {t.lower() for t in _WORD_RE.findall(candidates[i].safe_text)}),
            reverse=True,
        )
        # Rank 2: Dense vector cosine similarity
        vec_ranked = sorted(
            range(len(candidates)),
            key=lambda i: cosine_similarity(query_vec, candidates[i].embedding),
            reverse=True,
        )

        # Combine with Reciprocal Rank Fusion (k = 60)
        rrf_scores: dict[int, float] = {}
        for rank, idx in enumerate(kw_ranked, start=1):
            rrf_scores[idx] = rrf_scores.get(idx, 0.0) + 1.0 / (60 + rank)
        for rank, idx in enumerate(vec_ranked, start=1):
            rrf_scores[idx] = rrf_scores.get(idx, 0.0) + 1.0 / (60 + rank)

        best_indices = sorted(rrf_scores, key=lambda i: rrf_scores[i], reverse=True)[:top_k]
        return [candidates[i].safe_text for i in best_indices]

    def _postgres_hybrid_search(
        self, tenant_id: str, query_text: str, query_vec: list[float], top_k: int
    ) -> list[str]:
        """PostgreSQL native Hybrid Search: tsvector full-text + pgvector <=> cosine + RRF."""
        sql = """
        WITH keyword_search AS (
            SELECT id, safe_text,
                   ROW_NUMBER() OVER (
                       ORDER BY ts_rank_cd(to_tsvector('simple', safe_text), plainto_tsquery('simple', %s)) DESC
                   ) AS kw_rank
            FROM safe_chunks
            WHERE tenant_id = %s
            LIMIT 20
        ),
        vector_search AS (
            SELECT id, safe_text,
                   ROW_NUMBER() OVER (ORDER BY embedding <=> %s::vector) AS vec_rank
            FROM safe_chunks
            WHERE tenant_id = %s
            LIMIT 20
        )
        SELECT COALESCE(k.safe_text, v.safe_text) AS safe_text
        FROM keyword_search k
        FULL OUTER JOIN vector_search v ON k.id = v.id
        ORDER BY COALESCE(1.0 / (60 + k.kw_rank), 0.0) + COALESCE(1.0 / (60 + v.vec_rank), 0.0) DESC
        LIMIT %s;
        """
        with self._connect_pg() as conn:
            with conn.cursor() as cur:
                cur.execute(sql, (query_text, tenant_id, query_vec, tenant_id, top_k))
                return [row[0] for row in cur.fetchall()]

    def list_tenant_chunks(self, tenant_id: str) -> list[str]:
        """Helper used by tests & audits to prove 0 raw PII exists in the database."""
        if self._use_postgres:
            with self._connect_pg() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT safe_text FROM safe_chunks WHERE tenant_id = %s", (tenant_id,))
                    return [row[0] for row in cur.fetchall()]
        return [c.safe_text for c in self._memory_chunks if c.tenant_id == tenant_id]
