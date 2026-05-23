from functools import lru_cache
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "anticiber API"
    app_env: Literal["development", "production"] = "development"
    api_prefix: str = "/api"
    database_url: str = "sqlite:///./anticiber.db"
    cors_origins: str = "http://localhost:3000"
    allowed_hosts: str = "localhost,127.0.0.1"
    demo_mode: bool = True
    initial_sync_on_startup: bool = True

    abuseipdb_api_key: str = ""
    otx_api_key: str = ""
    virustotal_api_key: str = ""
    malwarebazaar_api_key: str = ""
    threatfox_api_key: str = ""
    groq_api_key: str = ""
    groq_model: str = "llama-3.3-70b-versatile"

    nginx_log_path: str = ""

    request_timeout_seconds: int = 12
    rate_limit_per_minute: int = Field(default=120, ge=10, le=5000)
    max_upload_size_mb: int = Field(default=10, ge=1, le=100)

    @property
    def cors_origins_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def allowed_hosts_list(self) -> list[str]:
        hosts = [host.strip() for host in self.allowed_hosts.split(",") if host.strip()]
        return hosts or ["localhost", "127.0.0.1"]


@lru_cache
def get_settings() -> Settings:
    return Settings()
