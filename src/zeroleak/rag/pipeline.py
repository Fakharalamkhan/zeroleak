"""pandas data cleaning, chunking, and batch ingestion pipeline."""

import pandas as pd


def chunk_text(text: str, max_chars: int = 350) -> list[str]:
    """Split text cleanly into sentence/paragraph chunks for RAG indexing."""
    cleaned = " ".join(text.split())
    if not cleaned:
        return []
    if len(cleaned) <= max_chars:
        return [cleaned]

    chunks: list[str] = []
    words = cleaned.split(" ")
    current: list[str] = []
    current_len = 0
    for word in words:
        if current and current_len + len(word) + 1 > max_chars:
            chunks.append(" ".join(current))
            current = [word]
            current_len = len(word)
        else:
            current.append(word)
            current_len += len(word) + (1 if current_len else 0)
    if current:
        chunks.append(" ".join(current))
    return chunks


def clean_documents_dataframe(df: pd.DataFrame) -> pd.DataFrame:
    """Clean a raw pandas DataFrame of documents (requires `doc_id` and `text` columns)."""
    required = {"doc_id", "text"}
    missing = required - set(df.columns)
    if missing:
        raise ValueError(f"Missing required DataFrame columns: {sorted(missing)}")

    cleaned = df.copy()
    cleaned = cleaned.dropna(subset=["doc_id", "text"])
    cleaned["doc_id"] = cleaned["doc_id"].astype(str).str.strip()
    cleaned["text"] = cleaned["text"].astype(str).str.strip()
    cleaned = cleaned[(cleaned["doc_id"] != "") & (cleaned["text"] != "")]
    cleaned = cleaned.drop_duplicates(subset=["doc_id"], keep="last").reset_index(drop=True)
    return cleaned
