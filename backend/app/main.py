"""DropOnce zero-knowledge FastAPI application.

The browser encrypts and decrypts secret content with Web Crypto. The backend
stores and atomically releases only an opaque AES-GCM envelope; it never
accepts plaintext, a password, or a decryption key.
"""

from __future__ import annotations

import hashlib
import json
import logging
import secrets as secrets_module
from datetime import datetime, timedelta, timezone
from pathlib import Path
from time import perf_counter
from typing import Any, Optional
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.audit import log_event
from app.canary import get_canary_events, log_canary_event
from app.config import settings
from app.crypto import hash_verifier, verify_verifier
from app.logging_config import configure_logging
from app.lua_scripts import consume_script, record_failed_attempt_script
from app.metrics import METRICS_CONTENT_TYPE, observe_http_request, render_metrics
from app.models import (
    CanaryEventsResponse,
    CreateSecretRequest,
    CreateSecretResponse,
    ManageStatusResponse,
    SecretStatusResponse,
    UnlockRequest,
    UnlockResponse,
)
from app.rate_limit import enforce_rate_limit
from app.redis_client import redis_client


configure_logging(settings.LOG_LEVEL)
logger = logging.getLogger("droponce")

app = FastAPI(
    title="DropOnce",
    description=(
        "Zero-knowledge one-time secret sharing. The API accepts and returns "
        "only browser-encrypted envelopes."
    ),
)

APP_DIRECTORY = Path(__file__).resolve().parent
PROJECT_ROOT_CANDIDATES = (APP_DIRECTORY.parent.parent, APP_DIRECTORY.parent)
PROJECT_ROOT = next(
    (candidate for candidate in PROJECT_ROOT_CANDIDATES if (candidate / "templates").exists()),
    APP_DIRECTORY.parent,
)

templates = Jinja2Templates(directory=str(PROJECT_ROOT / "templates"))
app.mount(
    "/static",
    StaticFiles(directory=str(PROJECT_ROOT / "static")),
    name="static",
)

ALLOWED_TTLS = {600, 3600, 86400}


def redis_text(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.decode("utf-8")
    return str(value)


def redis_json(value: Any) -> dict[str, Any]:
    text = redis_text(value)
    if text is None:
        raise ValueError("Cannot parse an empty Redis value.")
    return json.loads(text)


def _route_template(request: Request) -> str:
    """Use the route template so secret tokens never become metric labels."""

    route = request.scope.get("route")
    route_path = getattr(route, "path", None)
    return route_path if route_path else "unmatched"


def _client_ip_hash(request: Request) -> str:
    client_ip = request.client.host if request.client else "unknown"
    return hashlib.sha256(client_ip.encode("utf-8")).hexdigest()[:16]


def _apply_security_headers(request: Request, response: Response) -> None:
    """Apply browser hardening without relying on a reverse proxy."""

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
    )
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "font-src 'self' https://fonts.gstatic.com; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "form-action 'self'; "
        "frame-ancestors 'none'"
    )

    # Never cache pages or API responses that concern secret lifecycle.
    if (
        request.url.path == "/"
        or request.url.path.startswith("/s/")
        or request.url.path.startswith("/manage/")
        or request.url.path.startswith("/api/")
    ):
        response.headers["Cache-Control"] = "no-store, max-age=0"
        response.headers["Pragma"] = "no-cache"

    if request.url.scheme == "https":
        response.headers["Strict-Transport-Security"] = (
            "max-age=31536000; includeSubDomains"
        )


@app.middleware("http")
async def observability_and_security_middleware(request: Request, call_next):
    supplied_request_id = request.headers.get("X-Request-ID")
    request_id = supplied_request_id[:128] if supplied_request_id else uuid4().hex
    request.state.request_id = request_id

    started_at = perf_counter()
    status_code = 500

    try:
        response = await call_next(request)
        status_code = response.status_code
        response.headers["X-Request-ID"] = request_id
        _apply_security_headers(request, response)
    except Exception:
        duration_seconds = perf_counter() - started_at
        route = _route_template(request)

        if settings.METRICS_ENABLED and route != "/metrics":
            observe_http_request(
                method=request.method,
                route=route,
                status_code=500,
                duration_seconds=duration_seconds,
            )

        logger.exception(
            "Unhandled HTTP request",
            extra={
                "event": "http_request",
                "request_id": request_id,
                "method": request.method,
                "route": route,
                "status_code": 500,
                "duration_ms": round(duration_seconds * 1000, 3),
                "client_ip_hash": _client_ip_hash(request),
            },
        )
        raise

    duration_seconds = perf_counter() - started_at
    route = _route_template(request)

    if settings.METRICS_ENABLED and route != "/metrics":
        observe_http_request(
            method=request.method,
            route=route,
            status_code=status_code,
            duration_seconds=duration_seconds,
        )

    log_level = logging.INFO
    if status_code >= 500:
        log_level = logging.ERROR
    elif status_code >= 400:
        log_level = logging.WARNING

    logger.log(
        log_level,
        "HTTP request completed",
        extra={
            "event": "http_request",
            "request_id": request_id,
            "method": request.method,
            "route": route,
            "status_code": status_code,
            "duration_ms": round(duration_seconds * 1000, 3),
            "client_ip_hash": _client_ip_hash(request),
        },
    )

    return response


@app.get("/health")
async def health():
    await redis_client.ping()
    return {"status": "ok", "zero_knowledge": True}


@app.get("/metrics", include_in_schema=False)
async def metrics():
    if not settings.METRICS_ENABLED:
        raise HTTPException(status_code=404, detail="Metrics are disabled.")

    return Response(
        content=render_metrics(),
        headers={"Content-Type": METRICS_CONTENT_TYPE},
    )


@app.get("/", response_class=HTMLResponse)
async def create_page(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})


@app.get("/s/{token}", response_class=HTMLResponse)
async def view_page(request: Request, token: str):
    return templates.TemplateResponse(
        "view_secret.html",
        {"request": request, "token": token},
    )


@app.get("/manage/{management_token}", response_class=HTMLResponse)
async def manage_page(request: Request, management_token: str):
    return templates.TemplateResponse(
        "manage.html",
        {"request": request, "management_token": management_token},
    )


@app.post("/api/secrets", response_model=CreateSecretResponse)
async def create_secret(payload: CreateSecretRequest, request: Request):
    """Store a browser-encrypted envelope without ever receiving plaintext."""

    await enforce_rate_limit(
        request,
        "create",
        settings.RATE_LIMIT_CREATE_PER_MIN,
    )

    if payload.ttl_seconds not in ALLOWED_TTLS:
        raise HTTPException(
            status_code=400,
            detail="ttl_seconds must be 600, 3600, or 86400",
        )

    token = secrets_module.token_urlsafe(24)
    management_token = secrets_module.token_urlsafe(24)

    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(seconds=payload.ttl_seconds)

    record: dict[str, Any] = {
        "version": payload.version,
        "algorithm": payload.algorithm,
        "encryption_mode": payload.encryption_mode,
        "ciphertext": payload.ciphertext,
        "iv": payload.iv,
        "key_confirmation": payload.key_confirmation,
        "kdf_salt": payload.kdf_salt,
        "kdf_iterations": payload.kdf_iterations,
        "verifier_hash": (
            hash_verifier(payload.password_verifier)
            if payload.password_verifier is not None
            else None
        ),
        "management_token": management_token,
        "created_at": now.isoformat(),
        "expires_at": expires_at.isoformat(),
    }

    secret_key = f"secret:{token}"
    management_key = f"mgmt:{management_token}"

    await redis_client.set(
        secret_key,
        json.dumps(record, separators=(",", ":")),
        ex=payload.ttl_seconds,
    )

    await redis_client.set(
        management_key,
        token,
        ex=payload.ttl_seconds + settings.CANARY_RETENTION_SECONDS,
    )

    await log_event("SECRET_CREATED", token)

    return CreateSecretResponse(
        token=token,
        management_token=management_token,
        expires_at=expires_at.isoformat(),
        view_url=f"{settings.PUBLIC_BASE_URL}/s/{token}",
        manage_url=f"{settings.PUBLIC_BASE_URL}/manage/{management_token}",
    )


@app.get("/api/secrets/{token}", response_model=SecretStatusResponse)
async def get_secret_status(token: str):
    """Return only public crypto metadata, never the ciphertext itself."""

    secret_key = f"secret:{token}"
    raw = await redis_client.get(secret_key)

    if raw is None:
        return SecretStatusResponse(exists=False)

    data = redis_json(raw)
    ttl = await redis_client.ttl(secret_key)
    password_required = data.get("encryption_mode") == "password"

    return SecretStatusResponse(
        exists=True,
        password_required=password_required,
        expires_in_seconds=ttl if ttl is not None and ttl > 0 else None,
        version=data.get("version"),
        algorithm=data.get("algorithm"),
        encryption_mode=data.get("encryption_mode"),
        key_confirmation=(
            None if password_required else data.get("key_confirmation")
        ),
        kdf_salt=data.get("kdf_salt") if password_required else None,
        kdf_iterations=(
            data.get("kdf_iterations") if password_required else None
        ),
    )


@app.post("/api/secrets/{token}/unlock", response_model=UnlockResponse)
async def unlock_secret(token: str, payload: UnlockRequest, request: Request):
    """Authorize, atomically consume, and return an encrypted envelope."""

    await enforce_rate_limit(
        request,
        "open",
        settings.RATE_LIMIT_OPEN_PER_MIN,
    )

    secret_key = f"secret:{token}"
    attempts_key = f"attempts:{token}"

    await log_canary_event(token, "OPEN_ATTEMPT")

    raw = await redis_client.get(secret_key)
    if raw is None:
        await log_canary_event(token, "SECRET_NOT_FOUND")
        raise HTTPException(
            status_code=404,
            detail="This secret does not exist, was already opened, or expired.",
        )

    data = redis_json(raw)
    verifier_hash = data.get("verifier_hash")

    if verifier_hash is not None:
        if not payload.password_verifier:
            await log_canary_event(token, "PASSWORD_PROOF_MISSING")
            raise HTTPException(
                status_code=401,
                detail="This secret requires the separately shared password.",
            )

        if not verify_verifier(verifier_hash, payload.password_verifier):
            result = await record_failed_attempt_script(
                keys=[secret_key, attempts_key],
                args=[settings.MAX_PASSWORD_ATTEMPTS],
            )
            status = redis_text(result[0]) if result else None

            if status == "NOT_FOUND":
                await log_canary_event(token, "SECRET_NOT_FOUND")
                raise HTTPException(
                    status_code=404,
                    detail=(
                        "This secret does not exist, was already opened, "
                        "or expired."
                    ),
                )

            if status == "LOCKED":
                await log_event(
                    "SECRET_LOCKED_TOO_MANY_ATTEMPTS",
                    token,
                    success=False,
                )
                await log_canary_event(token, "LOCKED_TOO_MANY_ATTEMPTS")
                raise HTTPException(
                    status_code=403,
                    detail=(
                        "Too many failed password attempts. "
                        "The encrypted secret has been destroyed."
                    ),
                    headers={"X-Attempts-Remaining": "0"},
                )

            remaining = int(result[2]) if result and len(result) > 2 else 0
            await log_event("SECRET_WRONG_PASSWORD_PROOF", token, success=False)
            await log_canary_event(token, "WRONG_PASSWORD")
            raise HTTPException(
                status_code=401,
                detail="Incorrect password.",
                headers={"X-Attempts-Remaining": str(max(remaining, 0))},
            )

    consumed_raw = await consume_script(keys=[secret_key, attempts_key])

    if consumed_raw is None:
        await log_event("SECRET_ALREADY_OPENED", token, success=False)
        await log_canary_event(token, "ALREADY_OPENED_BY_SOMEONE_ELSE")
        raise HTTPException(
            status_code=410,
            detail="This secret was just opened by someone else.",
        )

    consumed = redis_json(consumed_raw)

    await log_event("SECRET_OPENED", token)
    await log_canary_event(token, "OPENED")

    return UnlockResponse(
        version=consumed["version"],
        algorithm=consumed["algorithm"],
        encryption_mode=consumed["encryption_mode"],
        ciphertext=consumed["ciphertext"],
        iv=consumed["iv"],
    )


@app.get("/api/manage/{management_token}", response_model=ManageStatusResponse)
async def manage_status(management_token: str):
    token = redis_text(await redis_client.get(f"mgmt:{management_token}"))

    if token is None:
        return ManageStatusResponse(status="destroyed")

    ttl = await redis_client.ttl(f"secret:{token}")
    if ttl is None or ttl <= 0:
        return ManageStatusResponse(status="opened_or_expired")

    return ManageStatusResponse(status="active", expires_in_seconds=ttl)


@app.get(
    "/api/manage/{management_token}/events",
    response_model=CanaryEventsResponse,
)
async def manage_events(management_token: str):
    token = redis_text(await redis_client.get(f"mgmt:{management_token}"))

    if token is None:
        raise HTTPException(
            status_code=404,
            detail="This management link is no longer valid.",
        )

    return CanaryEventsResponse(events=await get_canary_events(token))


@app.delete("/api/manage/{management_token}")
async def destroy_early(management_token: str):
    token = redis_text(await redis_client.get(f"mgmt:{management_token}"))

    if token is None:
        raise HTTPException(
            status_code=404,
            detail="Nothing to destroy — already gone.",
        )

    secret_key = f"secret:{token}"
    attempts_key = f"attempts:{token}"

    if not await redis_client.exists(secret_key):
        raise HTTPException(
            status_code=404,
            detail="Nothing to destroy — the secret was already opened or expired.",
        )

    await log_event("SECRET_DESTROYED_BY_SENDER", token)
    await log_canary_event(token, "DESTROYED_BY_SENDER")
    await redis_client.delete(secret_key, attempts_key)

    # Keep the management mapping until its TTL expires so the sender can
    # continue seeing status and canary activity.
    return {"status": "destroyed"}
