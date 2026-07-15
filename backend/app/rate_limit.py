"""Redis-backed atomic fixed-window rate limiting."""

import hashlib

from fastapi import HTTPException, Request

from app.config import settings
from app.lua_scripts import rate_limit_script


def _client_identifier(request: Request) -> str:
    """Return a non-reversible short identifier instead of storing raw IPs."""

    client_ip = request.client.host if request.client else "unknown"
    return hashlib.sha256(client_ip.encode("utf-8")).hexdigest()[:20]


async def enforce_rate_limit(
    request: Request,
    bucket: str,
    limit_per_minute: int,
) -> None:
    key = f"rate:{bucket}:{_client_identifier(request)}"

    result = await rate_limit_script(
        keys=[key],
        args=[limit_per_minute, settings.RATE_LIMIT_WINDOW_SECONDS],
    )

    allowed = int(result[0]) == 1
    current_count = int(result[1])
    remaining_ttl = max(int(result[2]), 1)

    if allowed:
        return

    raise HTTPException(
        status_code=429,
        detail="Too many requests. Please slow down.",
        headers={
            "Retry-After": str(remaining_ttl),
            "X-RateLimit-Limit": str(limit_per_minute),
            "X-RateLimit-Remaining": "0",
            "X-RateLimit-Observed": str(current_count),
        },
    )
