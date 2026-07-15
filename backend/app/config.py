"""Environment-backed application settings."""

from __future__ import annotations

import os


class Settings:
    REDIS_URL: str = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    PUBLIC_BASE_URL: str = os.getenv(
        "PUBLIC_BASE_URL",
        "http://localhost:8001",
    ).rstrip("/")

    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO").upper()
    METRICS_ENABLED: bool = os.getenv("METRICS_ENABLED", "true").lower() in {
        "1",
        "true",
        "yes",
        "on",
    }

    MAX_PASSWORD_ATTEMPTS: int = int(os.getenv("MAX_PASSWORD_ATTEMPTS", "5"))
    RATE_LIMIT_CREATE_PER_MIN: int = int(
        os.getenv("RATE_LIMIT_CREATE_PER_MIN", "10")
    )
    RATE_LIMIT_OPEN_PER_MIN: int = int(os.getenv("RATE_LIMIT_OPEN_PER_MIN", "30"))
    RATE_LIMIT_WINDOW_SECONDS: int = int(
        os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60")
    )

    # The management mapping and canary events remain available after the
    # encrypted payload disappears, so the sender can still inspect activity.
    CANARY_RETENTION_SECONDS: int = int(
        os.getenv("CANARY_RETENTION_SECONDS", "86400")
    )
    CANARY_EVENT_TTL_SECONDS: int = int(
        os.getenv("CANARY_EVENT_TTL_SECONDS", "172800")
    )


settings = Settings()
