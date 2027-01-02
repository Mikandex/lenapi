import asyncio
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from lenapi import BotDetectionMiddleware, Database, IPDirectory, IPReputationMiddleware, LENAPI, Request


def test_directory_and_reputation_middleware(tmp_path):
    database = Database(f"sqlite:///{tmp_path / 'ip.sqlite3'}")
    directory = IPDirectory(database, namespace="sample")
    directory.table.create(database.engine)
    app = LENAPI()

    @app.get("/")
    async def home(request: Request):
        return {"risk": request.state.get("ip_security_risk")}

    app.add_middleware(IPReputationMiddleware, directory=directory)

    async def run():
        await directory.add("::ffff:192.0.2.10", reason="Repeated abuse", ttl_seconds=60)
        assert (await directory.get("192.0.2.10"))["risk_score"] == 100
        assert len(await directory.list(limit=1)) == 1
        with pytest.raises(ValueError):
            await directory.add("not-an-ip")
        transport = httpx.ASGITransport(app=app, client=("192.0.2.10", 1234))
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            response = await client.get("/")
            assert response.status_code == 403 and "Repeated abuse" not in response.text
            with database.engine.begin() as connection:
                expired = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(seconds=1)
                connection.execute(directory.table.update().values(expires_at=expired))
            assert (await client.get("/")).status_code == 200
        assert await directory.remove("192.0.2.10")
        assert not await directory.remove("192.0.2.10")

    try:
        asyncio.run(run())
    finally:
        database.close()


def test_bot_uses_directory_risk_and_fails_closed(tmp_path):
    database = Database(f"sqlite:///{tmp_path / 'bot-ip.sqlite3'}")
    directory = IPDirectory(database)
    app = LENAPI()

    @app.post("/login")
    async def login():
        return {"ok": True}

    app.add_middleware(BotDetectionMiddleware, protected_paths=["/login"], ip_directory=directory)

    async def run():
        transport = httpx.ASGITransport(app=app, client=("192.0.2.20", 1234))
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            assert (await client.post("/login")).status_code == 503
            directory.table.create(database.engine)
            await directory.add("192.0.2.20")
            assert (await client.post("/login")).status_code == 429

    try:
        asyncio.run(run())
    finally:
        database.close()


def test_automatic_flags_preserve_manual_entries(tmp_path):
    database = Database(f"sqlite:///{tmp_path / 'flags.sqlite3'}")
    directory = IPDirectory(database)
    directory.table.create(database.engine)

    async def run():
        await directory.add("192.0.2.1", reason="Manual", risk_score=80)
        assert not await directory.flag("192.0.2.1", reason="Automatic")
        assert (await directory.get("192.0.2.1"))["reason"] == "Manual"
        assert await directory.flag("192.0.2.2", reason="Automatic", ttl_seconds=60)
        assert not await directory.flag("192.0.2.2", reason="Again", ttl_seconds=600)
        assert (await directory.get("192.0.2.2"))["reason"] == "Automatic"

    try:
        asyncio.run(run())
    finally:
        database.close()


def test_bot_and_ip_middleware_can_auto_flag(tmp_path):
    database = Database(f"sqlite:///{tmp_path / 'auto.sqlite3'}")
    directory = IPDirectory(database)
    directory.table.create(database.engine)
    bot_app = LENAPI()
    bot_app.add_middleware(BotDetectionMiddleware, protected_paths=["/login"],
                           ip_directory=directory, auto_add=True, windows=[(60, 1, 90)],
                           hard_limits={}, strict_limits={})

    @bot_app.post("/login")
    async def login():
        return {"ok": True}

    ip_app = LENAPI()
    ip_app.add_middleware(IPReputationMiddleware, directory=directory, auto_add=True)

    @ip_app.get("/")
    async def index(request: Request):
        request.state["risk_score"] = {"score": 95}
        return {"ok": True}

    async def run():
        transport = httpx.ASGITransport(app=bot_app, client=("192.0.2.30", 1234))
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            assert (await client.post("/login")).status_code == 429
        assert (await directory.get("192.0.2.30"))["reason"] == "Automatic bot risk assessment"
        transport = httpx.ASGITransport(app=ip_app, client=("192.0.2.31", 1234))
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            assert (await client.get("/")).status_code == 200
            assert (await client.get("/")).status_code == 403
        assert (await directory.get("192.0.2.31"))["risk_score"] == 95

    try:
        asyncio.run(run())
    finally:
        database.close()
