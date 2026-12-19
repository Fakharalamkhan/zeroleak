"""Application configuration loaded cleanly from environment variables (.env)."""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for ZeroLeak (all configurable via environment variables)."""

    app_name: str = "ZeroLeak Privacy Firewall & Hybrid RAG"
    app_version: str = "0.1.0"
    # Database: set to postgresql://user:pass@host:5432/zeroleak for pgvector.
    # Leave empty for fast zero-setup in-memory testing mode.
    database_url: str = ""

    # >>> CONNECT YOUR AI MODEL (OLLAMA / LLAMA) HERE <<<
    # 1. Install Ollama: https://ollama.com
    # 2. Pull a model:   ollama pull llama3.2   (or qwen2.5 / mistral)
    # 3. Override anytime in .env using ZEROLEAK_OLLAMA_BASE_URL and ZEROLEAK_OLLAMA_MODEL
    #    (Set ZEROLEAK_OLLAMA_BASE_URL=offline to force the extractive fallback in CI/tests.)
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.2"
    ollama_timeout_seconds: float = 15.0

    model_config = SettingsConfigDict(env_file=".env", env_prefix="ZEROLEAK_", extra="ignore")


settings = Settings()
