"""Regression checks for documented redaction and bot responses using fake secrets."""

import asyncio
import logging

import httpx

from lenapi import BotDetectionMiddleware, LENAPI, PIIRedactionMiddleware, Request
from lenapi.captcha import Captcha


def test_bot_challenge_does_not_echo_credentials():
    app = LENAPI()
    captcha = Captcha(app=app, type="arithmetic", secret="s" * 32)

    @app.post("/login")
    async def login():
        return {"ok": True}

    app.add_middleware(BotDetectionMiddleware, captcha=captcha, protected_paths=["/login"],
                       windows=[(60, 1, 40)], hard_limits={}, strict_limits={})

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            response = await client.post("/login", json={"email": "private@example.test",
                                                          "password": "synthetic-password"})
            assert response.status_code == 403
            assert "private@example.test" not in response.text
            assert "synthetic-password" not in response.text
            assert captcha.secret.decode() not in response.text

    asyncio.run(run())


def test_pii_logging_redacts_configured_fields(caplog):
    app = LENAPI()
    received = []

    @app.post("/login")
    async def login(request: Request):
        received.append(await request.json())
        return {"ok": True}

    app.add_middleware(PIIRedactionMiddleware, log_json=True, sensitive_keys=["client_secret"])
    payload = {"email": "private@example.test", "password": "synthetic-password",
               "nested": [{"client_secret": "synthetic-client-secret", "access_token": "synthetic-token"}]}

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            assert (await client.post("/login", json=payload)).status_code == 200

    with caplog.at_level(logging.INFO, logger="lenapi.production"):
        asyncio.run(run())
    assert received == [payload]  # Logging must not modify the request.
    assert "[REDACTED]" in caplog.text
    for secret in ("private@example.test", "synthetic-password", "synthetic-client-secret", "synthetic-token"):
        assert secret not in caplog.text
