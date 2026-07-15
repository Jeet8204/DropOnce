"""Per-secret activity events shown to the sender."""

import json
from datetime import datetime, timezone

from app.config import settings
from app.redis_client import redis_client


async def log_canary_event(token: str, event: str) -> None:
    key = f"canary:{token}"
    entry = json.dumps(
        {
            "event": event,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    )

    pipeline = redis_client.pipeline(transaction=True)
    pipeline.rpush(key, entry)
    pipeline.expire(key, settings.CANARY_EVENT_TTL_SECONDS)
    await pipeline.execute()


async def get_canary_events(token: str) -> list[dict]:
    raw_events = await redis_client.lrange(f"canary:{token}", 0, -1)
    return [json.loads(event) for event in raw_events]
