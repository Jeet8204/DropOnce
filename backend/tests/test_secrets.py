"""Integration tests. CI provides a real Redis service container."""

from __future__ import annotations

import asyncio
import json

import pytest
from httpx import ASGITransport, AsyncClient

from app.main import app
from app.redis_client import redis_client


FRAGMENT_CIPHERTEXT = "Q2lwaGVydGV4dC1mcmFnbWVudC1tb2RlLXRlc3QtMTIzNDU2"
FRAGMENT_IV = "MTIzNDU2Nzg5MDEy"
FRAGMENT_CONFIRMATION = "Y29uZmlybWF0aW9uLXRhZy10aGF0LWlzLWxvbmc"

PASSWORD_CIPHERTEXT = "Q2lwaGVydGV4dC1wYXNzd29yZC1tb2RlLXRlc3QtMTIzNDU2"
PASSWORD_IV = "YWJjZGVmZ2hpamts"
PASSWORD_SALT = "c2FsdC1mb3ItdGVzdGluZw"
CORRECT_VERIFIER = "dmVyaWZpZXItY29ycmVjdC0xMjM0NTY3ODkwYWJjZGVm"
WRONG_VERIFIER = "dmVyaWZpZXItd3JvbmctMTIzNDU2Nzg5MGFiY2RlZg"


def fragment_payload(index: int = 0) -> dict:
    return {
        "version": 1,
        "algorithm": "AES-256-GCM",
        "encryption_mode": "fragment_key",
        "ciphertext": f"{FRAGMENT_CIPHERTEXT}{index}",
        "iv": FRAGMENT_IV,
        "key_confirmation": FRAGMENT_CONFIRMATION,
        "ttl_seconds": 600,
    }


def password_payload() -> dict:
    return {
        "version": 1,
        "algorithm": "AES-256-GCM",
        "encryption_mode": "password",
        "ciphertext": PASSWORD_CIPHERTEXT,
        "iv": PASSWORD_IV,
        "kdf_salt": PASSWORD_SALT,
        "kdf_iterations": 600000,
        "password_verifier": CORRECT_VERIFIER,
        "ttl_seconds": 600,
    }


@pytest.mark.asyncio
async def test_create_and_consume_encrypted_secret_once():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        create_response = await client.post("/api/secrets", json=fragment_payload())
        assert create_response.status_code == 200
        assert create_response.json()["view_url"].startswith("http://localhost:8001/")
        assert "content" not in create_response.json()
        token = create_response.json()["token"]

        status_response = await client.get(f"/api/secrets/{token}")
        assert status_response.status_code == 200
        status = status_response.json()
        assert status["exists"] is True
        assert status["password_required"] is False
        assert status["key_confirmation"] == FRAGMENT_CONFIRMATION
        assert "ciphertext" not in status

        unlock_response = await client.post(
            f"/api/secrets/{token}/unlock",
            json={},
        )
        assert unlock_response.status_code == 200
        assert unlock_response.json() == {
            "version": 1,
            "algorithm": "AES-256-GCM",
            "encryption_mode": "fragment_key",
            "ciphertext": FRAGMENT_CIPHERTEXT + "0",
            "iv": FRAGMENT_IV,
        }
        assert "content" not in unlock_response.json()

        second_open = await client.post(f"/api/secrets/{token}/unlock", json={})
        assert second_open.status_code == 404


@pytest.mark.asyncio
async def test_plaintext_password_and_decryption_key_are_rejected_by_api():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        payload = fragment_payload()
        payload.update(
            {
                "content": "server must never receive this",
                "password": "server-must-not-see-this",
                "decryption_key": "not-accepted",
            }
        )

        response = await client.post("/api/secrets", json=payload)
        assert response.status_code == 422
        assert await redis_client.keys("secret:*") == []


@pytest.mark.asyncio
async def test_redis_contains_only_ciphertext_and_hashed_verifier():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post("/api/secrets", json=password_payload())
        assert response.status_code == 200

        keys = await redis_client.keys("secret:*")
        assert len(keys) == 1
        raw = await redis_client.get(keys[0])
        stored = json.loads(raw)

        assert stored["ciphertext"] == PASSWORD_CIPHERTEXT
        assert stored["verifier_hash"].startswith("$argon2id$")
        assert CORRECT_VERIFIER not in raw
        assert "plaintext" not in raw.lower()
        assert "password" not in stored
        assert "decryption_key" not in stored


@pytest.mark.asyncio
async def test_wrong_verifier_is_rejected_but_correct_verifier_works():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        create_response = await client.post("/api/secrets", json=password_payload())
        token = create_response.json()["token"]

        status_response = await client.get(f"/api/secrets/{token}")
        status = status_response.json()
        assert status["password_required"] is True
        assert status["kdf_salt"] == PASSWORD_SALT
        assert status["kdf_iterations"] == 600000
        assert status["key_confirmation"] is None

        wrong = await client.post(
            f"/api/secrets/{token}/unlock",
            json={"password_verifier": WRONG_VERIFIER},
        )
        assert wrong.status_code == 401
        assert wrong.headers["X-Attempts-Remaining"] == "4"

        right = await client.post(
            f"/api/secrets/{token}/unlock",
            json={"password_verifier": CORRECT_VERIFIER},
        )
        assert right.status_code == 200
        assert right.json()["ciphertext"] == PASSWORD_CIPHERTEXT
        assert "content" not in right.json()


@pytest.mark.asyncio
async def test_fifth_wrong_verifier_atomically_destroys_secret():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        create_response = await client.post("/api/secrets", json=password_payload())
        token = create_response.json()["token"]

        for expected_remaining in (4, 3, 2, 1):
            result = await client.post(
                f"/api/secrets/{token}/unlock",
                json={"password_verifier": WRONG_VERIFIER},
            )
            assert result.status_code == 401
            assert result.headers["X-Attempts-Remaining"] == str(expected_remaining)

        locked = await client.post(
            f"/api/secrets/{token}/unlock",
            json={"password_verifier": WRONG_VERIFIER},
        )
        assert locked.status_code == 403
        assert locked.headers["X-Attempts-Remaining"] == "0"

        too_late = await client.post(
            f"/api/secrets/{token}/unlock",
            json={"password_verifier": CORRECT_VERIFIER},
        )
        assert too_late.status_code == 404


@pytest.mark.asyncio
async def test_canary_events_remain_available_after_consumption():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        create_response = await client.post("/api/secrets", json=fragment_payload())
        data = create_response.json()
        token = data["token"]
        management_token = data["management_token"]

        before = await client.get(f"/api/manage/{management_token}/events")
        assert before.json()["events"] == []

        unlock = await client.post(f"/api/secrets/{token}/unlock", json={})
        assert unlock.status_code == 200

        status_after = await client.get(f"/api/manage/{management_token}")
        assert status_after.json()["status"] == "opened_or_expired"

        after = await client.get(f"/api/manage/{management_token}/events")
        event_names = [event["event"] for event in after.json()["events"]]
        assert "OPEN_ATTEMPT" in event_names
        assert "OPENED" in event_names
        assert FRAGMENT_CIPHERTEXT not in after.text


@pytest.mark.asyncio
async def test_concurrent_consumers_only_one_receives_ciphertext():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        create_response = await client.post("/api/secrets", json=fragment_payload())
        token = create_response.json()["token"]

        results = await asyncio.gather(
            client.post(f"/api/secrets/{token}/unlock", json={}),
            client.post(f"/api/secrets/{token}/unlock", json={}),
        )
        status_codes = sorted(result.status_code for result in results)

        assert status_codes[0] == 200
        assert status_codes[1] in (404, 410)


@pytest.mark.asyncio
async def test_atomic_rate_limit_returns_429_and_retry_after():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        for index in range(10):
            response = await client.post("/api/secrets", json=fragment_payload(index))
            assert response.status_code == 200

        blocked = await client.post("/api/secrets", json=fragment_payload(99))
        assert blocked.status_code == 429
        assert int(blocked.headers["Retry-After"]) >= 1
        assert blocked.headers["X-RateLimit-Limit"] == "10"


@pytest.mark.asyncio
async def test_metrics_request_id_and_security_headers_are_exposed():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        health = await client.get(
            "/health",
            headers={"X-Request-ID": "test-request-id"},
        )
        assert health.status_code == 200
        assert health.headers["X-Request-ID"] == "test-request-id"
        assert health.headers["X-Content-Type-Options"] == "nosniff"
        assert health.headers["X-Frame-Options"] == "DENY"
        assert "default-src 'self'" in health.headers["Content-Security-Policy"]

        metrics = await client.get("/metrics")
        assert metrics.status_code == 200
        assert "droponce_http_requests_total" in metrics.text
        assert "droponce_http_errors_total" in metrics.text
        assert "droponce_http_request_duration_seconds" in metrics.text
