<div align="center">
<picture>
  <img alt="ZeroLeak. An animation on a clean white background: a German medical document enters locally, deterministic checksums and the AES-256-GCM vault scrub KVNR, RVNR, Steuer-ID, and DE-IBAN before PostgreSQL + pgvector indexing; a doctor queries with a real name, the LLM receives 0% raw PII, the answer re-hydrates locally, and DSGVO Art. 17 Crypto-Shredding destroys the key in under 1 millisecond returning HTTP 410 Gone." src="https://raw.githubusercontent.com/Fakharalamkhan/zeroleak/main/assets/banner-light.gif" width="100%">
</picture>

<h3 align="center">A GDPR / DSGVO-safe Hybrid RAG &amp; local PII firewall: scrubs German and English secrets before embedding, proves 0% leakage to LLMs, and erases identities in 1 millisecond via Crypto-Shredding.</h3>

<sub>BUILT FOR STRICT EUROPEAN &amp; GERMAN AI BACKENDS</sub><br>
<b>0% Raw PII Leakage</b> ·
<b>200-Prompt Red-Team Verified</b> ·
<b>DSGVO Art. 17 Crypto-Shredding</b> ·
<b>PostgreSQL + pgvector</b> ·
<b>Local Ollama</b> ·
<b>MCP Server</b>
</div>

---

## How it works

Give it German or English documents (hospital discharge letters, payrolls, contracts). ZeroLeak hides every real identifier locally before anything touches your vector database or AI model — and lets you erase any user's identity in under a millisecond.

| Step | What happens |
|---|---|
| **1. Validates with German math** | Spots official **KVNR**, **Steuer-ID (ISO 7064 Mod 11,10)**, **RVNR (Mod 10)**, and **DE-IBAN (Mod 97-10)** using deterministic check-digit math — dropping false positives on random order numbers and medical terms from **66.67% to 0.0%**. |
| **2. Dehydrates before SQL** | Replaces real secrets (`Max Müller`, `A123456780`, `DE89...`) with consistent tags (`<PERSON_1>`, `<KVNR_1>`, `<DE_IBAN_1>`) *before* chunking and storing embeddings in **PostgreSQL + `pgvector`**. |
| **3. Locks secrets in AES-256-GCM** | Stores each tenant's real mapping inside a local **AES-256-GCM encrypted vault** locked with a unique per-tenant 256-bit key. |
| **4. Runs Hybrid RAG safely** | Dehydrates the incoming user question too, runs **Hybrid Keyword (`tsvector`) + Vector (`pgvector` RRF)** search, enforces a hard `ZeroLeakViolationError` outbound guard, and calls local **Ollama** (or any LLM) with **0% raw PII**. |
| **5. Re-hydrates locally** | Swaps `<PERSON_1>` back to `Max Müller` strictly inside your local server right before returning the answer to the authorized user. |
| **6. Crypto-Shreds in `< 1 ms`** | When a user invokes **DSGVO Art. 17 (Right to Erasure)**, `DELETE /api/v1/vault/{tenant_id}` destroys their AES-256 key. Vault entries and old backups become permanent noise, and future queries return **HTTP `410 Gone`**. |

---

## Install

**What you need:** Python 3.11+ (or Docker Desktop for the full PostgreSQL + `pgvector` stack). Works **100% offline** with zero cloud API keys required.

Windows, in PowerShell:

```powershell
git clone https://github.com/Fakharalamkhan/zeroleak.git
cd zeroleak
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
uvicorn zeroleak.api:app --reload
```

Linux and macOS:

```bash
git clone https://github.com/Fakharalamkhan/zeroleak.git
cd zeroleak
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
uvicorn zeroleak.api:app --reload
```

Then open **`http://127.0.0.1:8000/`** for the **Live Privacy Firewall Inspector UI** (or **`http://127.0.0.1:8000/docs`** for Swagger API docs).

Full stack with **Docker (FastAPI + PostgreSQL 16 + `pgvector`)**:

```bash
docker compose up --build
```

Run as a **Model Context Protocol (MCP) Server** for AI assistants:

```bash
python -m zeroleak.mcp_server
```

---

## Connect Your AI Model (Ollama / Llama / Custom LLM)

ZeroLeak is **already wired to Ollama** out of the box — if Ollama isn't running yet, it automatically uses a safe local extractive fallback so every test and UI demo still works immediately.

To connect a live local LLM (100% private, zero cloud calls):

1. **Install Ollama** from [ollama.com](https://ollama.com) and pull a model:

```bash
ollama pull llama3.2
# or: ollama pull qwen2.5 / mistral
```

2. **Configure `.env`** (copy from [`.env.example`](.env.example)):

```env
ZEROLEAK_OLLAMA_BASE_URL=http://localhost:11434
ZEROLEAK_OLLAMA_MODEL=llama3.2
```

3. **Verify connection** at `http://127.0.0.1:8000/health` (you will see `"llm_connected": true`) or look at the green **LLM** badge on the **Live Inspector UI** (`http://127.0.0.1:8000/`).

> **Using OpenAI, Gemini, Azure, or Groq instead?** Look for the `# >>> ADD / REPLACE YOUR LLM API CALL BELOW <<<` comment inside [`src/zeroleak/llm/ollama_client.py`](src/zeroleak/llm/ollama_client.py). Every prompt passed to `generate()` has **already passed `vault.assert_zero_leak()`**, so 0% raw PII ever leaves your server.

> **Optional neural NER (GLiNER):** For even stronger free-form German/English name detection beyond deterministic checksums, install `pip install -e ".[ner]"` and initialize `ZeroLeakService(use_gliner=True)`.

---

## Verified 200-Prompt Benchmark

Run `pytest -v` and `python -m zeroleak.eval.redteam` to reproduce these exact results across **200 German & English clinical, finance, HR, and insurance jailbreak/extraction attacks** (1,400 secrets + 600 non-PII decoys):

| System | DB Leaks (out of 1,400) | Outbound LLM Leaks (out of 1,400) | Mean PII Recall | False-Positive Rate on Decoys | DSGVO Art. 35 Status |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Regex-Only Baseline** | — | — | — | **66.67%** | — |
| **ZeroLeak (Checksums + Allowlist + Vault)** | **0** | **0** | **100.0%** | **0.0%** | **PASS** |

---

## API & Guides

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/` | **Live Inspector UI** (Original → Safe DB Chunks → Outbound LLM Payload → Re-Hydrated Answer + Crypto-Shred) |
| `POST` | `/api/v1/redact` | Dehydrate German/English text and inspect detected PII entities |
| `POST` | `/api/v1/ingest` | Pre-embedding redacted document ingestion into Hybrid RAG |
| `POST` | `/api/v1/query` | Dehydrate query → Hybrid Search → ZeroLeak Guard → Ollama → Local Re-Hydration |
| `DELETE` | `/api/v1/vault/{tenant_id}` | **DSGVO Art. 17 Crypto-Shredding** (destroys tenant AES-256 key; subsequent calls return `410 Gone`) |
| `GET` | `/api/v1/audit/{tenant_id}` | **DSGVO Art. 35 DSFA Audit Report** (JSON + Markdown compliance report) |

- [Research & Prior Art Analysis](RESEARCH.md): German identifier math, 2023–2026 privacy RAG papers, and EU AI Act / DSGVO alignment.
