from functools import lru_cache
from urllib.parse import urlparse
from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    app_env: str = "development"
    api_host: str = "127.0.0.1"
    api_port: int = 8000
    database_url: str = "postgresql+psycopg://sentinelforge:sentinelforge@localhost:5432/sentinelforge"
    db_pool_size: int = 10
    db_max_overflow: int = 20
    db_pool_timeout_seconds: int = 30
    db_pool_recycle_seconds: int = 1800
    valkey_url: str = "redis://localhost:6379/0"
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "qwen2.5-coder:7b"
    ollama_generation_timeout_seconds: int = 180
    ollama_generation_max_attempts: int = 2
    ollama_generation_retry_backoff_seconds: float = 0.5
    frontend_origin: str = "http://localhost:3000"
    # Optional narrowly-scoped regex for trusted preview deployments. The
    # default matches only this Vercel project; deployments can override it.
    frontend_origin_regex: str | None = r"https://frontend-[a-z0-9-]+-harshads-projects-7220a8da\.vercel\.app"
    jwt_secret: str | None = None
    access_token_minutes: int = 15
    refresh_token_days: int = 7
    login_rate_limit: int = 20
    login_rate_window_seconds: int = 60
    failed_password_threshold: int = 5
    login_lockout_minutes: int = 15
    require_email_verification: bool = False
    email_verification_minutes: int = 60
    password_reset_minutes: int = 30
    oidc_enabled: bool = False
    oidc_issuer_url: str | None = None
    oidc_client_id: str | None = None
    oidc_client_secret: str | None = None
    oidc_redirect_uri: str | None = None
    oidc_scopes: str = "openid email profile"
    oidc_auto_provision: bool = False
    email_provider: str = "disabled"
    email_from: str | None = None
    email_reply_to: str | None = None
    email_action_base_url: str | None = None
    email_timeout_seconds: int = 10
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_username: str | None = None
    smtp_password: str | None = None
    smtp_use_tls: bool = True
    ses_region: str | None = None
    max_request_bytes: int = 1_048_576
    security_headers_enabled: bool = True
    ollama_embedding_model: str = "nomic-embed-text"
    ollama_embedding_timeout_seconds: int = 30
    ollama_embedding_max_attempts: int = 3
    ollama_embedding_retry_backoff_seconds: float = 0.25
    rag_enabled: bool = False
    rag_embedding_dimensions: int = 768
    rag_top_k: int = 8
    rag_chunk_size: int = 1200
    rag_chunk_overlap: int = 200
    rate_limit_redis_url: str = "redis://localhost:6379/0"
    otel_service_name: str = "sentinelforge-api"
    otel_exporter_otlp_endpoint: str | None = None
    evidence_retention_days: int = 90
    audit_retention_days: int = 180
    repository_secret_provider: str = "external"
    aws_secrets_manager_region: str | None = None
    execution_max_timeout_seconds: int = 300
    execution_backend: str = "host"
    execution_container_runtime: str = "podman"
    execution_container_python_image: str = "python:3.11-slim"
    execution_container_node_image: str = "node:22-bookworm-slim"
    execution_container_memory_limit: str = "1g"
    execution_container_cpu_limit: str = "1.0"
    execution_container_pids_limit: int = 128
    execution_container_tmpfs_size: str = "256m"
    rag_async_ingestion: bool = False
    rag_job_max_attempts: int = 5
    rag_job_retry_backoff_seconds: int = 30
    analysis_job_max_attempts: int = 3
    analysis_job_retry_backoff_seconds: int = 30
    analysis_job_stale_timeout_seconds: int = 900
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @model_validator(mode="after")
    def validate_security_settings(self):
        if self.app_env.strip().lower() == "production":
            if not self.jwt_secret or len(self.jwt_secret) < 32:
                raise ValueError("JWT_SECRET must be set to at least 32 characters in production")
            if self.oidc_enabled and (not self.oidc_issuer_url or not self.oidc_client_id or not self.oidc_client_secret or not self.oidc_redirect_uri):
                raise ValueError("OIDC production configuration requires issuer, client ID, client secret, and redirect URI")
            if self.email_provider not in {"smtp", "ses"} or not self.email_from or not self.email_action_base_url:
                raise ValueError("Production email requires EMAIL_PROVIDER=smtp|ses, EMAIL_FROM, and EMAIL_ACTION_BASE_URL")
            if self.email_provider == "smtp" and not self.smtp_host:
                raise ValueError("SMTP production email requires SMTP_HOST")
            if self.email_provider == "ses" and not self.ses_region:
                raise ValueError("SES production email requires SES_REGION")
            if not self.frontend_origin.startswith("https://"):
                raise ValueError("FRONTEND_ORIGIN must use HTTPS in production")
            if not self.email_action_base_url.startswith("https://"):
                raise ValueError("EMAIL_ACTION_BASE_URL must use HTTPS in production")
        if self.max_request_bytes < 1024 or self.max_request_bytes > 10_485_760:
            raise ValueError("MAX_REQUEST_BYTES must be between 1024 and 10485760")
        if self.db_pool_size < 1 or self.db_pool_size > 200:
            raise ValueError("DB_POOL_SIZE must be between 1 and 200")
        if self.db_max_overflow < 0 or self.db_max_overflow > 500:
            raise ValueError("DB_MAX_OVERFLOW must be between 0 and 500")
        if self.db_pool_timeout_seconds < 1 or self.db_pool_timeout_seconds > 300:
            raise ValueError("DB_POOL_TIMEOUT_SECONDS must be between 1 and 300")
        if self.db_pool_recycle_seconds < 60 or self.db_pool_recycle_seconds > 86400:
            raise ValueError("DB_POOL_RECYCLE_SECONDS must be between 60 and 86400")
        if self.audit_retention_days < 1 or self.audit_retention_days > 3650:
            raise ValueError("AUDIT_RETENTION_DAYS must be between 1 and 3650")
        if self.rag_embedding_dimensions != 768:
            raise ValueError("RAG_EMBEDDING_DIMENSIONS must be 768 for the configured pgvector schema")
        if self.ollama_embedding_max_attempts < 1 or self.ollama_embedding_max_attempts > 5:
            raise ValueError("OLLAMA_EMBEDDING_MAX_ATTEMPTS must be between 1 and 5")
        if self.ollama_embedding_timeout_seconds < 1 or self.ollama_embedding_timeout_seconds > 120:
            raise ValueError("OLLAMA_EMBEDDING_TIMEOUT_SECONDS must be between 1 and 120")
        if self.ollama_embedding_retry_backoff_seconds < 0 or self.ollama_embedding_retry_backoff_seconds > 10:
            raise ValueError("OLLAMA_EMBEDDING_RETRY_BACKOFF_SECONDS must be between 0 and 10")
        if self.ollama_generation_timeout_seconds < 1 or self.ollama_generation_timeout_seconds > 900:
            raise ValueError("OLLAMA_GENERATION_TIMEOUT_SECONDS must be between 1 and 900")
        if self.ollama_generation_max_attempts < 1 or self.ollama_generation_max_attempts > 3:
            raise ValueError("OLLAMA_GENERATION_MAX_ATTEMPTS must be between 1 and 3")
        if self.ollama_generation_retry_backoff_seconds < 0 or self.ollama_generation_retry_backoff_seconds > 10:
            raise ValueError("OLLAMA_GENERATION_RETRY_BACKOFF_SECONDS must be between 0 and 10")
        if self.execution_backend not in {"host", "container"}:
            raise ValueError("EXECUTION_BACKEND must be host or container")
        if self.execution_container_pids_limit < 16 or self.execution_container_pids_limit > 4096:
            raise ValueError("EXECUTION_CONTAINER_PIDS_LIMIT must be between 16 and 4096")
        if self.app_env.strip().lower() == "production" and self.execution_backend != "container":
            raise ValueError("Production execution requires EXECUTION_BACKEND=container")
        if self.app_env.strip().lower() == "production" and self.rag_enabled and not self.rag_async_ingestion:
            raise ValueError("Production RAG requires RAG_ASYNC_INGESTION=true")
        if self.app_env.strip().lower() == "production" and self.rag_enabled:
            ollama_url = urlparse(self.ollama_base_url)
            if ollama_url.scheme not in {"http", "https"} or not ollama_url.hostname:
                raise ValueError("Production RAG requires OLLAMA_BASE_URL to be a valid reachable HTTP(S) URL")
            if ollama_url.hostname.lower() in {"localhost", "127.0.0.1", "::1"}:
                raise ValueError("Production RAG cannot use a localhost OLLAMA_BASE_URL; configure a reachable model service")
        if self.rag_top_k < 1 or self.rag_top_k > 50:
            raise ValueError("RAG_TOP_K must be between 1 and 50")
        if self.rag_chunk_overlap < 0 or self.rag_chunk_overlap >= self.rag_chunk_size:
            raise ValueError("RAG_CHUNK_OVERLAP must be less than RAG_CHUNK_SIZE")
        if self.rag_job_max_attempts < 1 or self.rag_job_max_attempts > 20:
            raise ValueError("RAG_JOB_MAX_ATTEMPTS must be between 1 and 20")
        if self.rag_job_retry_backoff_seconds < 1 or self.rag_job_retry_backoff_seconds > 3600:
            raise ValueError("RAG_JOB_RETRY_BACKOFF_SECONDS must be between 1 and 3600")
        if self.analysis_job_max_attempts < 1 or self.analysis_job_max_attempts > 10:
            raise ValueError("ANALYSIS_JOB_MAX_ATTEMPTS must be between 1 and 10")
        if self.analysis_job_retry_backoff_seconds < 1 or self.analysis_job_retry_backoff_seconds > 3600:
            raise ValueError("ANALYSIS_JOB_RETRY_BACKOFF_SECONDS must be between 1 and 3600")
        if self.analysis_job_stale_timeout_seconds < 60 or self.analysis_job_stale_timeout_seconds > 86400:
            raise ValueError("ANALYSIS_JOB_STALE_TIMEOUT_SECONDS must be between 60 and 86400")
        elif not self.jwt_secret:
            raise ValueError("JWT_SECRET must be set; generate one with: python -c \"import secrets; print(secrets.token_urlsafe(48))\"")
        return self

@lru_cache
def get_settings() -> Settings:
    return Settings()
