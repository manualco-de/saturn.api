from functools import lru_cache
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    environment: Literal["development", "test", "production"] = "development"
    public_base_url: str = "http://localhost:5173"
    database_url: str = "postgresql+asyncpg://saturn:saturn@localhost:5432/saturn"


@lru_cache
def get_settings() -> Settings:
    return Settings()
