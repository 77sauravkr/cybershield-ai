"""Application settings. Every value comes from the environment; production refuses unsafe defaults."""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

INSECURE_MARKERS = ("CHANGE_ME", "local-dev")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_env: Literal["development", "test", "staging", "production"] = "development"
    log_level: str = "INFO"
    api_base_url: str = "http://localhost:8000"
    frontend_origin: str = "http://localhost:5173"
    trusted_proxy_count: int = 0  # number of reverse proxies whose X-Forwarded-For entry can be trusted

    database_url: str = "postgresql+asyncpg://cybershield_app:CHANGE_ME_LOCAL@localhost:5432/cybershield"
    database_migration_url: str = "postgresql+asyncpg://cybershield_migrator:CHANGE_ME_LOCAL@localhost:5432/cybershield"
    db_pool_size: int = 10
    db_max_overflow: int = 10

    redis_url: str = "redis://localhost:6379/0"
    event_bus_backend: Literal["redis_streams", "kafka"] = "redis_streams"
    kafka_bootstrap_servers: str = ""
    ingest_batch_size: int = 200
    ingest_max_stream_len: int = 5_000_000
    tasks_eager: bool = False  # run background jobs inline (tests, single-process demos)

    jwt_algorithm: Literal["EdDSA", "RS256"] = "EdDSA"
    jwt_private_key_pem_path: str = "var/keys/jwt_private.pem"
    jwt_public_key_pem_path: str = "var/keys/jwt_public.pem"
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7
    cookie_secure: bool = True

    kms_provider: Literal["local", "aws"] = "local"
    kms_envelope_key_id: str = "local-dev"
    local_master_key_path: str = "var/keys/master.key"
    local_master_key_read_paths: str = ""  # other master keys that may still open old values, comma separated; used while rotating

    storage_backend: Literal["s3", "local"] = "local"
    storage_local_path: str = "var/storage"
    s3_endpoint_url: str | None = None
    s3_public_endpoint_url: str | None = None
    s3_region: str = "ap-south-1"
    s3_bucket_evidence: str = "cybershield-evidence"
    s3_bucket_reports: str = "cybershield-reports"
    s3_bucket_ml_models: str = "cybershield-ml-models"
    s3_object_lock_days: int = 0

    opensearch_enabled: bool = False
    opensearch_url: str = "http://localhost:9200"
    opensearch_username: str = ""
    opensearch_password: str = ""

    email_backend: Literal["smtp", "outbox"] = "outbox"
    email_from: str = "CYBERSHIELD AI <no-reply@cybershield.example>"
    smtp_host: str = "localhost"
    smtp_port: int = 1025
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_starttls: bool = False

    llm_summarizer_enabled: bool = False
    llm_api_url: str = ""  # any OpenAI-compatible chat completions endpoint
    llm_api_key: str = ""
    llm_model: str = ""

    geoip_city_db_path: str = ""
    geoip_asn_db_path: str = ""
    hibp_api_key: str = ""
    abuseipdb_api_key: str = ""
    nvd_api_key: str = ""
    kev_feed_url: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    osv_api_url: str = "https://api.osv.dev"
    nvd_api_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    trivy_path: str = "trivy"
    trivy_cache_dir: str = ""
    trivy_offline: bool = False

    ml_model_dir: str = "app/ml/artifacts"
    otel_exporter_otlp_endpoint: str = ""
    # Test-only escape hatch: exact host:port pairs the SSRF guard may reach. Rejected outside development/test.
    ssrf_test_allow_hosts: str = ""
    platform_admin_email: str = ""

    @property
    def is_prod(self) -> bool:
        return self.app_env in ("staging", "production")

    @model_validator(mode="after")
    def refuse_unsafe_production(self) -> "Settings":
        if not self.is_prod:
            return self
        problems = []
        for name in ("database_url", "redis_url", "kms_envelope_key_id"):
            if any(marker in getattr(self, name) for marker in INSECURE_MARKERS):
                problems.append(f"{name} still holds a development value")
        if not self.cookie_secure:
            problems.append("cookie_secure must be true")
        if self.kms_provider != "aws":
            problems.append("kms_provider must be aws")
        if self.storage_backend != "s3":
            problems.append("storage_backend must be s3")
        if self.email_backend != "smtp":
            problems.append("email_backend must be smtp")
        if self.opensearch_enabled and not (self.opensearch_url.startswith("https://") and self.opensearch_username and self.opensearch_password):
            problems.append("opensearch must use https and a login")
        if self.ssrf_test_allow_hosts:
            problems.append("ssrf_test_allow_hosts must be empty")
        if self.tasks_eager:
            problems.append("tasks_eager must be false")
        if not self.frontend_origin.startswith("https://"):
            problems.append("frontend_origin must use https")
        if not Path(self.jwt_private_key_pem_path).exists():
            problems.append("JWT private key file is missing")
        if problems:
            raise ValueError("Unsafe production configuration: " + "; ".join(problems))
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
