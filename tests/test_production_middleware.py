import asyncio
import functools
import json
import logging

import httpx
import pytest

from lenapi import (
    LENAPI, JWTAuth, MemoryMiddlewareStore, IdempotencyMiddleware, TimeoutMiddleware,
    ConcurrencyLimitMiddleware, TokenRevocationMiddleware, AuditMiddleware,
    AccessLogMiddleware, PIIRedactionMiddleware, MetricsMiddleware,
    jwt_identity, revoke_token, redact_pii,
)


async def ok(scope, receive, send):
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"ok"})


def run(coro):
    return asyncio.run(coro)


def client(app):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


def test_idempotency_replay_conflict_and_identity():
    async def scenario():
        store = MemoryMiddlewareStore()
        calls = []
        async def endpoint(scope, receive, send):
            calls.append(1)
            await ok(scope, receive, send)
        app = IdempotencyMiddleware(endpoint, store=store, identify=lambda scope: "user")
        async with client(app) as c:
            headers = {"Idempotency-Key": "abc"}
            assert (await c.post("/", content=b"a", headers=headers)).status_code == 200
            assert (await c.post("/", content=b"a", headers=headers)).status_code == 200
            assert (await c.post("/", content=b"b", headers=headers)).status_code == 409
        assert len(calls) == 1
        denied = IdempotencyMiddleware(endpoint, store=store, identify=lambda scope: None)
        async with client(denied) as c:
            assert (await c.post("/", headers=headers)).status_code == 401
    run(scenario())


def test_idempotency_concurrent():
    async def scenario():
        entered, release = asyncio.Event(), asyncio.Event()
        async def endpoint(scope, receive, send):
            entered.set()
            await release.wait()
            await ok(scope, receive, send)
        app = IdempotencyMiddleware(endpoint, store=MemoryMiddlewareStore(), identify=lambda s: "u")
        async with client(app) as c:
            first = asyncio.create_task(c.post("/", headers={"Idempotency-Key": "x"}))
            await entered.wait()
            second = await c.post("/", headers={"Idempotency-Key": "x"})
            assert second.status_code == 409
            release.set()
            assert (await first).status_code == 200
    run(scenario())


def test_timeout_and_limit():
    async def scenario():
        async def slow(scope, receive, send):
            await asyncio.sleep(1)
        async with client(TimeoutMiddleware(slow, seconds=.01)) as c:
            assert (await c.get("/")).status_code == 504
        entered, release = asyncio.Event(), asyncio.Event()
        async def blocked(scope, receive, send):
            entered.set()
            await release.wait()
            await ok(scope, receive, send)
        async with client(ConcurrencyLimitMiddleware(blocked, max_requests=1)) as c:
            first = asyncio.create_task(c.get("/"))
            await entered.wait()
            assert (await c.get("/")).status_code == 503
            release.set()
            assert (await first).status_code == 200
            assert (await c.get("/")).status_code == 200
    run(scenario())


def test_revocation_and_refresh():
    async def scenario():
        store = MemoryMiddlewareStore()
        auth = JWTAuth("a" * 32, security_store=store)
        tokens = await auth.issue_tokens("42")
        access = tokens["access_token"]
        identity = functools.partial(jwt_identity, auth=auth, store=store)
        scope = {"headers": [(b"authorization", ("Bearer " + access).encode())]}
        assert await identity(scope) == "42"
        app = TokenRevocationMiddleware(ok, auth=auth, store=store)
        async with client(app) as c:
            headers = {"Authorization": "Bearer " + access}
            assert (await c.get("/", headers=headers)).status_code == 200
            await revoke_token(access, auth=auth, store=store)
            assert (await c.get("/", headers=headers)).status_code == 401
        assert await identity(scope) is None
        await revoke_token(tokens["refresh_token"], auth=auth, store=store)
        with pytest.raises(ValueError, match="revoked"):
            await auth.refresh_access_token(tokens["refresh_token"])
    run(scenario())


def test_audit_metrics_logs_and_redaction(caplog):
    async def scenario():
        events = []
        metrics = MetricsMiddleware(ok)
        app = AuditMiddleware(AccessLogMiddleware(PIIRedactionMiddleware(metrics)), sink=events.append)
        with caplog.at_level(logging.INFO, logger="lenapi.production"):
            async with client(app) as c:
                assert (await c.get("/?token=secret-value", headers={"Authorization": "Bearer secret-value"})).status_code == 200
        assert events[0]["status"] == 200
        assert metrics.snapshot()[0]["count"] == 1
        assert "secret-value" not in caplog.text
        assert redact_pii({"nested": [{"password": "secret"}]}) == {"nested": [{"password": "[REDACTED]"}]}
    run(scenario())


def test_lenapi_middleware_registration():
    app = LENAPI()
    app.add_middleware(TimeoutMiddleware, seconds=2)
    app.add_middleware(ConcurrencyLimitMiddleware, max_requests=10)
    app.add_middleware(AccessLogMiddleware)
    app.add_middleware(MetricsMiddleware)
    @app.get("/")
    def index():
        return {"ok": True}
    async def scenario():
        async with client(app) as c:
            assert (await c.get("/")).json() == {"ok": True}
    run(scenario())
