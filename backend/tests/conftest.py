import os

import pytest

# Configure the application before importing any app module.
os.environ.setdefault(
    "REDIS_URL",
    "redis://localhost:6379/1",
)
os.environ.setdefault(
    "PUBLIC_BASE_URL",
    "http://localhost:8001",
)
os.environ.setdefault(
    "METRICS_ENABLED",
    "true",
)
os.environ.setdefault(
    "MAX_PASSWORD_ATTEMPTS",
    "5",
)

from app.redis_client import redis_client


@pytest.fixture(scope="session", autouse=True)
async def redis_test_session():
    """
    Verify Redis once before the test suite and close its shared
    asynchronous connection pool after every test has completed.
    """
    await redis_client.ping()

    yield

    await redis_client.aclose()


@pytest.fixture(autouse=True)
async def clean_test_redis():
    """
    Give every test an empty Redis database.

    pytest.ini ensures this fixture and all asynchronous tests use the
    same session-scoped asyncio loop as the shared Redis client.
    """
    await redis_client.flushdb()

    yield

    await redis_client.flushdb()