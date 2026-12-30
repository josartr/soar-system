from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    ingest_api_url: str = "http://localhost:8080"
    soar_internal_api_key: str = "dev-soar-internal-key-change-in-prod"
    cors_allowed_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    soar_protected_ips: str = "127.0.0.1,::1,0.0.0.0,8.8.8.8,8.8.4.4,1.1.1.1"
    threat_intel_mode: str = "hybrid"  # hybrid | live | mock
    threat_intel_cache_ttl_seconds: int = 300
    abuseipdb_api_key: str = ""
    virustotal_api_key: str = ""
    discord_webhook_url: str = ""
    slack_webhook_url: str = ""
    playbooks_dir: str = str(Path(__file__).resolve().parents[2] / "playbooks")
    containment_log_path: str = str(Path(__file__).resolve().parents[1] / "containment_rules.log")


settings = Settings()
