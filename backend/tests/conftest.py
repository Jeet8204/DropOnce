import os

import pytest

# Configure the application before importing any app module.
os.environ.setdefault("REDIS_URL", "redis://localhost:6379/1")
os.environ.setdefault("PUBLIC_BASE_URL", "http://localhost:8001")
os.environ.setdefault("METRICS_ENABLED", "true")
os.environ.setdefault("MAX_PASSWORD_ATTEMPTS", "5")

from app.redis_client import redis_client


@pytest.fixture(autouse=True)
async def clean_test_redis():
    await redis_client.flushdb()
    yield
    await redis_client.flushdb()
