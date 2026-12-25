from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    ingest_api_url: str = "http://localhost:8080"
    soar_internal_api_key: str = "dev-soar-internal-key-change-in-prod"
    threat_intel_mode: str = "mock"  # mock | live | hybrid
    abuseipdb_api_key: str = ""
    virustotal_api_key: str = ""
    discord_webhook_url: str = ""
    slack_webhook_url: str = ""
    playbooks_dir: str = str(Path(__file__).resolve().parents[2] / "playbooks")
    containment_log_path: str = str(Path(__file__).resolve().parents[1] / "containment_rules.log")


settings = Settings()
