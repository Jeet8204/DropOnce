"""
One shared Redis connection (actually a small connection pool under the
hood) that every part of the app imports and reuses. We use the async
client because FastAPI is async — this means Redis calls don't block
other requests from being handled while they wait on the network.
"""
import redis.asyncio as redis

from app.config import settings


redis_client = redis.from_url(
    settings.REDIS_URL,
    encoding="utf-8",
    decode_responses=True,
)