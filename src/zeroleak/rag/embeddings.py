"""Lightweight local text embeddings for pgvector & cosine similarity.

Uses a deterministic 128-dim character/word n-gram projection so ZeroLeak works
100% offline with zero large model downloads (and matches pgvector's vector(128) column).
"""

import hashlib
import math
import re

EMBEDDING_DIM = 128
_TOKEN_RE = re.compile(r"[a-zA-ZäöüÄÖÜß0-9_<>]+")


def embed_text(text: str, dim: int = EMBEDDING_DIM) -> list[float]:
    """Convert text into an L2-normalized dense vector of length `dim`."""
    vec = [0.0] * dim
    tokens = [tok.lower() for tok in _TOKEN_RE.findall(text)]
    if not tokens:
        return vec

    # Include both full tokens and 3-char subword n-grams (great for German Komposita!)
    features: list[str] = []
    for tok in tokens:
        features.append(tok)
        if len(tok) >= 4:
            for i in range(len(tok) - 2):
                features.append(tok[i : i + 3])

    for feat in features:
        digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=4).digest()
        idx = int.from_bytes(digest, "big") % dim
        sign = 1.0 if (digest[0] & 1) == 0 else -1.0
        vec[idx] += sign

    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [v / norm for v in vec]


def cosine_similarity(a: list[float], b: list[float]) -> float:
    return sum(x * y for x, y in zip(a, b))
