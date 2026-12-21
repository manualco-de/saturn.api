import os
import socket
from functools import lru_cache
from typing import Literal, Self

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

TEST_SECRET_KEY = "test-secret-key-that-is-long-enough-for-hs256"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    environment: Literal["development", "test", "production"] = "development"
    public_base_url: str = "http://localhost:5173"
    database_url: str = "postgresql+asyncpg://saturn:saturn@localhost:5432/saturn"
    secret_key: str = ""
    access_token_minutes: int = 15
    refresh_token_days: int = 30
    email_token_hours: int = 24
    cookie_secure: bool = True
    email_backend: Literal["console", "smtp"] = "console"
    smtp_host: str = "localhost"
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_from: str = "Saturn <no-reply@localhost>"
    smtp_starttls: bool = True
    job_max_attempts: int = 3
    worker_id: str = f"{socket.gethostname()}-{os.getpid()}"
    worker_poll_seconds: float = 2
    worker_concurrency: int = 1
    scan_total_seconds: int = 300
    check_timeout_seconds: float = 15
    scan_check_concurrency: int = 5
    dns_timeout_seconds: float = 5
    http_max_bytes: int = 2 * 1024 * 1024
    http_timeout_seconds: float = 10
    http_max_redirects: int = 5
    regex_timeout_seconds: float = 1
    body_max_scripts: int = 20
    login_pair_limit: int = 10
    login_ip_limit: int = 50
    login_window_seconds: int = 15 * 60
    register_ip_limit: int = 5
    register_window_seconds: int = 60 * 60
    email_request_ip_limit: int = 10
    email_request_address_limit: int = 3
    email_request_window_seconds: int = 60 * 60
    password_reset_token_minutes: int = 60
    reset_ip_limit: int = 10
    reset_window_seconds: int = 60 * 60
    enquiries_email: str = ""
    enquiry_ip_limit: int = 5
    enquiry_window_seconds: int = 60 * 60
    free_scans_per_month: int | None = None
    blocked_hostnames: list[str] = []

    @model_validator(mode="after")
    def require_secret_key_outside_tests(self) -> Self:
        if not self.secret_key:
            if self.environment != "test":
                raise ValueError("SECRET_KEY is required")
            self.secret_key = TEST_SECRET_KEY
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
