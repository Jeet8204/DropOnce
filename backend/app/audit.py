"""
"Audit events" = a tiny tamper-evident-ish log of WHAT HAPPENED, with
zero information about the secret's actual content. This is what lets
you (or the sender, for a "canary" feature) see "someone tried to open
this" without ever exposing the note itself.

We use a Redis Stream (XADD), which is basically an append-only log —
a good fit because we only ever add events, never edit or query
individual ones in the MVP.
"""
import hashlib
from datetime import datetime, timezone

from app.redis_client import redis_client

STREAM_KEY = "audit:events"
MAX_STREAM_LENGTH = 10_000  # keep the log from growing forever


def _hash_token(token: str) -> str:
    """We log a hash of the token, never the token itself — the token
    IS the access credential, so it must never end up in logs."""
    return hashlib.sha256(token.encode()).hexdigest()[:16]


async def log_event(event: str, token: str, success: bool = True) -> None:
    payload = {
        "event": event,
        "secret_id_hash": _hash_token(token),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "success": "true" if success else "false",
    }
    await redis_client.xadd(STREAM_KEY, payload, maxlen=MAX_STREAM_LENGTH, approximate=True)
