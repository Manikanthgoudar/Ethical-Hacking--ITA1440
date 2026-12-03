"""Application configuration loaded from environment variables."""
from pydantic_settings import BaseSettings
from typing import List


class Settings(BaseSettings):
    # Database
    database_url: str = "sqlite+aiosqlite:///./dnsguard.db"

    # DNS
    dns_resolver: str = "8.8.8.8"
    axfr_timeout: int = 8
    scan_concurrency: int = 5
    max_zone_records_stored: int = 50

    # API
    cors_origins: List[str] = ["http://localhost:5173", "http://localhost:3000"]
    rate_limit_scans: str = "10/minute"

    # Security
    secret_key: str = "change-me-in-production"

    class Config:
        env_file = ".env"


settings = Settings()

"hello world"
