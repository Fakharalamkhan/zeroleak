"""Dual-stage local PII detector for German & English documents.

Stage A: Deterministic regex candidates verified with mathematical German checksums
         (KVNR, Steuer-ID, DE-IBAN) + structured patterns (email, German phone).
Stage B: Lightweight German/English person name detection (title-aware patterns +
         optional local GLiNER model when installed) with a medical/domain allowlist.
"""

from dataclasses import dataclass
import re
from typing import Literal

from zeroleak.pii.validators import is_valid_de_iban, is_valid_kvnr, is_valid_rvnr, is_valid_steuer_id


@dataclass(frozen=True)
class DetectedSpan:
    entity_type: str
    value: str
    start: int
    end: int
    method: Literal["checksum", "regex", "ner"]


# Clinical & technical terms that must NEVER be falsely masked as person names
MEDICAL_ALLOWLIST = {
    "ramipril",
    "metformin",
    "ibuprofen",
    "insulin",
    "paracetamol",
    "aspirin",
    "diagnose",
    "therapie",
    "befund",
    "arztbrief",
    "klinikum",
    "krankenhaus",
}

# Patterns for Stage A & Stage B
DE_IBAN_RE = re.compile(r"\bDE[0-9]{2}(?:\s?[0-9]{4}){4}\s?[0-9]{2}\b", re.IGNORECASE)
RVNR_RE = re.compile(r"\b[0-9]{2}\s?[0-9]{6}\s?[A-Z]\s?[0-9]{3}\b")
KVNR_RE = re.compile(r"\b[A-Z][0-9]{9}\b")
STEUER_ID_RE = re.compile(r"\b[1-9][0-9]{10}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_RE = re.compile(r"(?:\+49|0049|0)[\s\-]?[1-9][0-9\s/\-]{6,14}[0-9]")

# Captures German/English names following common titles or labels (e.g., "Patient Max Müller", "Frau Dr. Anna Weber")
PERSON_CONTEXT_RE = re.compile(
    r"\b(?:Patient(?:in)?|Herr|Frau|Mr\.?|Mrs\.?|Ms\.?|Dr\.?|Prof\.?(?:\s+Dr\.?)?)\s+"
    r"((?:Dr\.?\s+)?[A-ZÄÖÜ][a-zäöüß]+(?:\s+[A-ZÄÖÜ][a-zäöüß]+){1,2})\b"
)


class LocalPIIDetector:
    """Detects German and English PII 100% locally without calling any external API."""

    def __init__(self, use_gliner: bool = False) -> None:
        self._gliner_model = None
        if use_gliner:
            try:
                from gliner import GLiNER  # type: ignore[import-not-found]

                self._gliner_model = GLiNER.from_pretrained("urchade/gliner_multi_pii-v1")
            except Exception:
                # Gracefully fall back to deterministic + regex stage if gliner isn't installed
                self._gliner_model = None

    def detect(self, text: str) -> list[DetectedSpan]:
        """Return non-overlapping detected PII spans sorted by start offset."""
        spans: list[DetectedSpan] = []

        # --- Stage A: Checksum-verified German official IDs ---
        for match in DE_IBAN_RE.finditer(text):
            if is_valid_de_iban(match.group(0)):
                spans.append(DetectedSpan("DE_IBAN", match.group(0), match.start(), match.end(), "checksum"))

        for match in RVNR_RE.finditer(text):
            if is_valid_rvnr(match.group(0)):
                spans.append(DetectedSpan("RVNR", match.group(0), match.start(), match.end(), "checksum"))

        for match in KVNR_RE.finditer(text):
            if is_valid_kvnr(match.group(0)):
                spans.append(DetectedSpan("KVNR", match.group(0), match.start(), match.end(), "checksum"))

        for match in STEUER_ID_RE.finditer(text):
            if is_valid_steuer_id(match.group(0)):
                spans.append(DetectedSpan("STEUER_ID", match.group(0), match.start(), match.end(), "checksum"))

        # --- Stage A2: Structured regex (Email & Phone) ---
        for match in EMAIL_RE.finditer(text):
            spans.append(DetectedSpan("EMAIL", match.group(0), match.start(), match.end(), "regex"))

        for match in PHONE_RE.finditer(text):
            raw = match.group(0).strip()
            # Avoid overlapping with already detected IDs
            if len(re.sub(r"\D", "", raw)) >= 9:
                spans.append(DetectedSpan("PHONE", raw, match.start(), match.end(), "regex"))

        # --- Stage B: Person names (title/context patterns + optional GLiNER) ---
        for match in PERSON_CONTEXT_RE.finditer(text):
            name = match.group(1).strip()
            if name.lower() not in MEDICAL_ALLOWLIST:
                spans.append(DetectedSpan("PERSON", name, match.start(1), match.end(1), "regex"))

        if self._gliner_model is not None:
            labels = ["person", "street address", "organization"]
            predictions = self._gliner_model.predict_entities(text, labels, threshold=0.55)
            for pred in predictions:
                val = text[pred["start"] : pred["end"]].strip()
                if val.lower() in MEDICAL_ALLOWLIST:
                    continue
                label_map = {"person": "PERSON", "street address": "ADDRESS", "organization": "ORG"}
                etype = label_map.get(pred["label"], "PII")
                spans.append(DetectedSpan(etype, val, pred["start"], pred["end"], "ner"))

        return self._resolve_overlaps(spans)

    @staticmethod
    def _resolve_overlaps(spans: list[DetectedSpan]) -> list[DetectedSpan]:
        """Keep highest-priority non-overlapping spans (checksum > regex > ner, then longest)."""
        priority = {"checksum": 3, "regex": 2, "ner": 1}
        ordered = sorted(
            spans,
            key=lambda s: (-priority[s.method], -(s.end - s.start), s.start),
        )
        accepted: list[DetectedSpan] = []
        for candidate in ordered:
            overlaps = any(not (candidate.end <= kept.start or candidate.start >= kept.end) for kept in accepted)
            if not overlaps:
                accepted.append(candidate)
        return sorted(accepted, key=lambda s: s.start)
