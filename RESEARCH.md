# ZeroLeak — Prior Art, Research Papers, Benchmarks & Regulatory Analysis

> **Project Goal:** Build a production-grade, open-source **GDPR/DSGVO-Safe Hybrid RAG & Local PII Redaction Firewall** for German & English enterprise and healthcare documents — proving **0% raw PII leakage** to external LLMs or vector stores while preserving retrieval & reasoning quality.

---

## 1. Existing Open-Source Prior Art & Real Market Gaps

| Tool / Project | Strengths | Verified Gaps for German + English Enterprise RAG |
| :--- | :--- | :--- |
| **Microsoft Presidio** | Modular regex + spaCy NER SDK | English-centric defaults; struggles with German *Komposita* & capitalized common nouns (high false positives). Missing deterministic checksum validators for **KVNR**, **Steuer-ID**, and **RVNR**. No built-in RAG chunking or multi-turn token vault. |
| **GLiNER / GLiNER-PII** (`urchade/gliner_multi_pii-v1`) | Strong zero-shot multilingual NER | Detection-only library; no deterministic German checksum validation, no stateful dehydrate/rehydrate vault, no RAG integration. |
| **LLM Guard** (Protect AI) | Plug-and-play prompt/output scanners | Relies on Presidio/ONNX with the same German locale gaps; stateless across multi-chunk RAG entity coreference. |
| **LiteLLM Proxy (Presidio)** | Gateway-level PII hook | Scrubs prompts at gateway, but **leaves raw PII inside the vector database** (vulnerable to embedding inversion attacks) and lacks consistent cross-chunk/multi-turn pseudonymization. |
| **NVIDIA NeMo Guardrails** | Programmable guardrails | Heavy orchestration layer; inherits German identifier gaps and lacks pre-embedding redaction + crypto-shredding vault. |
| **PrivateGPT** | 100% local RAG | Forces weaker/slower local LLMs instead of safely unlocking frontier cloud LLMs via certified local dehydration + re-hydration. |

### Exact Technical Gaps `ZeroLeak` Solves
1. **Two-Stage Deterministic German PII Validators (Regex + Check-Digit Math):**
   - **KVNR** (*Krankenversichertennummer*, eGK): 10 chars `[A-Z][0-9]{9}`, letter $\rightarrow$ 2 digits (`A=01..Z=26`), alternating weights `[1,2]`, cross-sum if $\ge 10$, `sum % 10 == check digit`.
   - **Steuer-ID** (*Steueridentifikationsnummer*): 11 digits `[1-9][0-9]{10}`, frequency rule + **ISO/IEC 7064 Mod 11,10** check digit.
   - **RVNR / SVNR** (*Rentenversicherungsnummer*): 12 chars (`area + DDMMYY + initial + serial + check digit`), weighted Mod-10 `[2,1,2,5,7,1,2,1,2,1,2,1]`.
   - **German IBAN (`DE`, 22 chars):** ISO 7064 Mod 97-10 validation + German street/PLZ patterns.
2. **Pre-Embedding Redaction:** Scrubs PII *before* chunking and vector indexing, neutralizing embedding inversion attacks (Vec2Text / ALGEN).
3. **Locally Certified Dehydrate–Rehydrate Vault:** Tenant/session-scoped AES-GCM encrypted mapping (`<PERSON_1>`, `<KVNR_1>`, `<IBAN_1>`) ensuring consistent coreference across chunks & multi-turn chat, plus **DSGVO Art. 17 Crypto-Shredding** (deleting the vault key severs linkability without re-indexing the vector DB).
4. **Hybrid Detection Ensemble:** Two-stage German checksum validators + `GLiNER-PII` + medical/domain allowlist so clinical/technical terms aren't wrongly masked.

---

## 2. Verified 2023–2026 Research Papers to Cite & Implement

1. **Zeng et al. (ACL 2024)** — *The Good and The Bad: Exploring Privacy Issues in Retrieval-Augmented Generation (RAG)* (`arXiv:2402.16893`). Proves aligned LLMs still leak verbatim private RAG corpus text under extraction prompts.
2. **Morris et al. (EMNLP 2023)** — *Text Embeddings Reveal (Almost) As Much As Text (Vec2Text)* (`arXiv:2310.06816`) + **ALGEN (2025)**. Proves raw dense embeddings can be inverted back to plaintext PII $\rightarrow$ motivates pre-embedding redaction.
3. **SECRET (Oct 2025)** — *External Data Extraction Attacks against Retrieval-Augmented Large Language Models* (`arXiv:2510.02964`). Shows frontier commercial LLMs leak retrieved external context under structured extraction prompts.
4. **Zhu et al. (Mar 2026)** — *Not All Entities are Created Equal: A Dynamic Anonymization Framework for Privacy-Preserving RAG* (`arXiv:2603.26074`). Sensitivity-aware masking preserves retrieval utility over blanket redaction.
5. **Anonymization Along the RAG Pipeline (Apr 2026)** — *A Case Study on the Impact of Anonymization Along the RAG Pipeline* (`arXiv:2604.15958`). Benchmarks ingestion-time vs. retrieval-time vs. generation-time redaction tradeoffs.
6. **Hu, Yu, Wang (Sep 2026)** — *Reversibility-Verified De-identification for Cloud-Local LLM Inference: A Locally Certified Dehydrate-Rehydrate Loop with Layered Assurance (DR-SL)* (`arXiv:2609.14883`). Formal blueprint for our certified local dehydrate–rehydrate loop.

---

## 3. Public Benchmarks & Datasets

- **`ai4privacy/pii-masking-400k`** (Hugging Face): 406k samples including **79,880 German samples** — primary benchmark for Token/Span Precision, Recall, F1.
- **`GraSCCo` / `GraSCCo_PII_V2`** (Zenodo / GeMTeX): Shareable synthetic German hospital discharge letters (*Arztbriefe*) with manual PII/PHI spans.
- **`GGPONC 2.0`** (`bigbio/ggponc2`): German oncology clinical guidelines (no PHI) — used to measure **False-Positive Rate** on medical terminology.
- **`GermEval 2014`**: German nested NER benchmark for *Komposita* & capitalization stress testing.
- **ZeroLeak Red-Team Suite (200+ prompts):** Custom DE/EN enterprise + clinical extraction/jailbreak/multi-turn leakage benchmark injected with checksum-valid KVNR, Steuer-ID, RVNR, and DE-IBAN.

---

## 4. German / EU Regulatory Alignment (2025–2026)

- **DSGVO (GDPR) + BDSG:** Art. 5 (Data Minimization), Art. 9 (Special Category Health Data), **Art. 17 (Right to Erasure via Crypto-Shredding)**, **Art. 35 (DPIA / DSFA Audit Report)**.
- **EU AI Act (incl. Digital Omnibus Reg. (EU) 2026/1744):** Art. 50 Transparency (in effect Aug 2026), Annex III High-Risk AI (Dec 2027), Annex I Medical Device AI / BfArM (Aug 2028).
