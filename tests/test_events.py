import asyncio
import json
from datetime import datetime, timezone

import pytest

from lenapi import AsyncDatabase, EventSourceResponse, LENAPI, Model, SSEEvent, StringField
from lenapi.events import EventHub


class StreamNotice(Model):
    owner = StringField()
    title = StringField()


class FakeRedis:
    def __init__(self):
        self.subscribers = {}
        self.closed = False

    def pubsub(self):
        return FakePubSub(self)

    async def publish(self, channel, value):
        subscribers = self.subscribers.get(channel, [])
        for subscriber in list(subscribers):
            subscriber.queue.put_nowait({"data": value})
        return len(subscribers)

    async def aclose(self):
        self.closed = True


class FakePubSub:
    def __init__(self, client):
        self.client = client
        self.queue = asyncio.Queue()
        self.channel = None
        self.closed = False

    async def subscribe(self, channel):
        self.channel = channel
        self.client.subscribers.setdefault(channel, []).append(self)

    async def unsubscribe(self, channel):
        self.client.subscribers[channel].remove(self)

    async def aclose(self):
        self.closed = True

    async def get_message(self, **kwargs):
        try:
            return await asyncio.wait_for(self.queue.get(), 0.02)
        except asyncio.TimeoutError:
            return None


def test_sse_format_and_validation():
    encoded = SSEEvent({"when": datetime(2026, 1, 1, tzinfo=timezone.utc)},
                       event="notification", id="12", retry=3000).encode()
    assert b"id: 12\n" in encoded
    assert b"event: notification\n" in encoded
    assert b"2026-01-01T00:00:00+00:00" in encoded
    assert SSEEvent("a\nb").encode() == b"data: a\ndata: b\n\n"
    with pytest.raises(ValueError):
        SSEEvent("x", event="bad\nid: 4").encode()


def test_redis_lifecycle():
    async def run():
        client = FakeRedis()
        hub = EventHub(client=client)
        subscription = await hub.subscribe(channel="notifications:1", event_start=False)
        assert not client.subscribers
        await subscription.start()
        assert await hub.publish(channel="notifications:1", event="notification", id="1",
                                 data={"message": "hello"}) == 1
        event = await subscription.__anext__()
        assert event.event == "notification" and event.data["message"] == "hello"
        await subscription.stop()
        assert not client.subscribers["notifications:1"]
        await subscription.start()
        await subscription.unsubscribe()
        with pytest.raises(RuntimeError):
            await subscription.start()
        await hub.close()
        assert client.closed
    asyncio.run(run())


def test_model_stream_and_resume(tmp_path):
    async def run():
        db = AsyncDatabase(f"sqlite+aiosqlite:///{tmp_path / 'events.db'}")
        try:
            async with db.engine.begin() as conn:
                await conn.run_sync(StreamNotice.__table__.create)
            async with db.session() as session:
                session.add_all([StreamNotice(owner="a", title="one"),
                                 StreamNotice(owner="b", title="private"),
                                 StreamNotice(owner="a", title="two")])
                await session.commit()
            response = EventSourceResponse.from_model(
                StreamNotice, database=db, filters={"owner": "a"},
                fields={"id": "id", "title": "title"}, event="notification", batch_size=1)
            iterator = response._source.__aiter__()
            first = await iterator.__anext__()
            second = await iterator.__anext__()
            assert first.data["title"] == "one" and second.data["title"] == "two"
            await iterator.aclose()
        finally:
            await db.close()
    asyncio.run(run())


def test_stream_disconnect_closes_generator():
    async def run():
        closed = asyncio.Event()
        delivered = asyncio.Event()
        async def source():
            try:
                yield SSEEvent({"ok": True}, event="notification")
                await asyncio.Event().wait()
            finally:
                closed.set()
        async def receive():
            await delivered.wait()
            return {"type": "http.disconnect"}
        messages = []
        async def send(message):
            messages.append(message)
            if message.get("body", b"").startswith(b"id:") or b"event: notification" in message.get("body", b""):
                delivered.set()
        await asyncio.wait_for(EventSourceResponse(source())({}, receive, send), 2)
        assert closed.is_set()
        assert any(b"retry: 3000" in m.get("body", b"") for m in messages)
    asyncio.run(run())


def test_route_uses_application_hub():
    app = LENAPI()
    assert app.events is app.events
    assert app.events.redis_url == app.redis_url


def test_real_redis_pubsub(tmp_path, monkeypatch):
    import shutil
    import subprocess
    import time
    pytest.importorskip("redis")
    executable = shutil.which("redis-server")
    if not executable:
        pytest.skip("redis-server is not installed")
    monkeypatch.chdir(tmp_path)
    socket_path = tmp_path / "r.sock"
    socket = "r.sock"
    process = subprocess.Popen(
        [executable, "--port", "0", "--unixsocket", socket, "--save", "",
         "--appendonly", "no", "--loglevel", "warning"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(100):
            if socket_path.exists():
                break
            if process.poll() is not None:
                pytest.fail("redis-server exited before opening its socket")
            time.sleep(0.02)
        else:
            pytest.fail("redis-server did not start")

        async def run():
            from redis.asyncio import Redis
            hub = EventHub(client=Redis(unix_socket_path=socket, decode_responses=True))
            try:
                async with hub.subscribe(channel="test:1") as subscription:
                    # Redis processes SUBSCRIBE on the same connection before reading messages.
                    await hub.publish(channel="test:1", event="notification", id="42",
                                      data={"message": "hello"})
                    event = await asyncio.wait_for(subscription.__anext__(), 3)
                    assert event.id == "42" and event.data["message"] == "hello"
            finally:
                await hub.close()
        asyncio.run(run())
    finally:
        process.terminate()
        process.wait(timeout=5)


def test_route_model_stream_uses_app_database_and_last_id(tmp_path):
    async def run():
        db = AsyncDatabase(f"sqlite+aiosqlite:///{tmp_path / 'route.db'}")
        try:
            async with db.engine.begin() as conn:
                await conn.run_sync(StreamNotice.__table__.create)
            async with db.session() as session:
                session.add_all([StreamNotice(owner="a", title="old"),
                                 StreamNotice(owner="b", title="private"),
                                 StreamNotice(owner="a", title="new")])
                await session.commit()
            app = LENAPI(async_database=db)

            @app.get("/stream")
            async def stream():
                return EventSourceResponse.from_model(
                    StreamNotice, filters={"owner": "a"},
                    fields={"title": "title"}, event="notification", interval=1,
                )

            sent = []
            delivered = asyncio.Event()
            async def receive():
                await delivered.wait()
                return {"type": "http.disconnect"}
            async def send(message):
                sent.append(message)
                if b"event: notification" in message.get("body", b""):
                    delivered.set()
            scope = {"type": "http", "asgi": {"version": "3.0"}, "method": "GET",
                     "path": "/stream", "raw_path": b"/stream", "query_string": b"",
                     "headers": [(b"last-event-id", b"1")], "scheme": "http",
                     "server": ("test", 80), "client": ("test", 1)}
            await asyncio.wait_for(app(scope, receive, send), 3)
            body = b"".join(m.get("body", b"") for m in sent)
            assert b'"title":"new"' in body
            assert b"private" not in body and b"old" not in body
            assert b"id: 3" in body
        finally:
            await db.close()
    asyncio.run(run())


def test_redis_model_replay_and_disconnect(tmp_path):
    async def run():
        db = AsyncDatabase(f"sqlite+aiosqlite:///{tmp_path / 'replay.db'}")
        client = FakeRedis()
        hub = EventHub(client=client)
        try:
            async with db.engine.begin() as conn:
                await conn.run_sync(StreamNotice.__table__.create)
            async with db.session() as session:
                session.add_all([StreamNotice(owner="a", title="old"),
                                 StreamNotice(owner="a", title="missed"),
                                 StreamNotice(owner="b", title="private")])
                await session.commit()
            app = LENAPI(async_database=db)
            app._event_hub = hub
            @app.get("/live")
            async def live():
                return EventSourceResponse.from_model(
                    StreamNotice, transport="redis", channel="notices:a",
                    filters={"owner": "a"}, fields={"title": "title"},
                    event="notification", replay=True,
                )
            delivered = asyncio.Event()
            sent = []
            async def receive():
                await delivered.wait()
                return {"type": "http.disconnect"}
            async def send(message):
                sent.append(message)
                if b'"missed"' in message.get("body", b""):
                    delivered.set()
            scope = {"type": "http", "asgi": {"version": "3.0"}, "method": "GET",
                     "path": "/live", "raw_path": b"/live", "query_string": b"",
                     "headers": [(b"last-event-id", b"1")], "scheme": "http",
                     "server": ("test", 80), "client": ("test", 1)}
            await asyncio.wait_for(app(scope, receive, send), 3)
            body = b"".join(m.get("body", b"") for m in sent)
            assert b'"missed"' in body and b"private" not in body
            assert not client.subscribers["notices:a"]
        finally:
            await hub.close()
            await db.close()
    asyncio.run(run())


def test_sse_survives_timeout_and_gzip_middleware():
    from lenapi import GZipMiddleware, TimeoutMiddleware
    async def run():
        done = asyncio.Event()
        async def events():
            await asyncio.sleep(0.04)
            yield SSEEvent({"ok": True})
        async def endpoint(scope, receive, send):
            await EventSourceResponse(events())(scope, receive, send)
        async def receive():
            await done.wait()
            return {"type": "http.disconnect"}
        messages = []
        async def send(message):
            messages.append(message)
        wrapped = TimeoutMiddleware(GZipMiddleware(endpoint), seconds=0.01)
        scope = {"type": "http", "method": "GET", "headers": [(b"accept-encoding", b"gzip")]}
        await asyncio.wait_for(wrapped(scope, receive, send), 2)
        assert any(b'"ok":true' in m.get("body", b"") for m in messages)
        assert not any(k == b"content-encoding" for m in messages for k, _ in m.get("headers", []))
    asyncio.run(run())
