"""Local LLM client powered by Ollama (with clean offline fallback for CI/testing)."""

import httpx


class OllamaClient:
    """Calls a local Ollama server (100% private, zero external internet calls).

    >>> CONNECT YOUR OWN AI MODEL HERE <<<
    ZeroLeak works out of the box with:
      1. Local Ollama (default): start Ollama (`ollama serve`), pull a model
         (`ollama pull llama3.2`), and set `ZEROLEAK_OLLAMA_BASE_URL` /
         `ZEROLEAK_OLLAMA_MODEL` in your `.env` file.
      2. Offline / CI Fallback: if Ollama is not running (or base_url="offline"),
         ZeroLeak automatically falls back to a safe local extractive summary so
         every test and demo still works cleanly.
      3. Cloud LLM (OpenAI / Gemini / Groq / Azure): because `safe_prompt` has
         already passed `vault.assert_zero_leak()`, you can swap the HTTP call
         inside `generate()` to any provider SDK — 0% raw PII ever leaves locally.
    """

    def __init__(
        self,
        base_url: str = "http://localhost:11434",
        model: str = "llama3.2",
        timeout_seconds: float = 15.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout_seconds = timeout_seconds

    def is_available(self) -> bool:
        """Return True if the configured Ollama server responds on /api/tags."""
        if not self.base_url or self.base_url == "offline":
            return False
        try:
            res = httpx.get(f"{self.base_url}/api/tags", timeout=1.5)
            return res.status_code == 200
        except Exception:
            return False

    def generate(self, safe_prompt: str, retrieved_chunks: list[str]) -> tuple[str, str]:
        """Return (answer_text, provider_name). Never receives raw PII!"""
        # >>> ADD / REPLACE YOUR LLM API CALL BELOW <<<
        if self.base_url and self.base_url != "offline":
            try:
                response = httpx.post(
                    f"{self.base_url}/api/generate",
                    json={
                        "model": self.model,
                        "prompt": safe_prompt,
                        "stream": False,
                    },
                    timeout=self.timeout_seconds,
                )
                response.raise_for_status()
                data = response.json()
                answer = str(data.get("response", "")).strip()
                if answer:
                    return answer, f"ollama:{self.model}"
            except Exception:
                pass

        # Clean offline fallback when Ollama daemon isn't running (e.g., pytest / CI)
        if not retrieved_chunks:
            return "No relevant safe context found in the knowledge base.", "local-extractive-fallback"
        summary = " ".join(retrieved_chunks[:2])
        return f"Based on retrieved safe records: {summary}", "local-extractive-fallback"
