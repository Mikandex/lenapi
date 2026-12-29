"""Server-Sent Events and optional Redis Pub/Sub support."""
import asyncio
import json
import math
import time as clock
from dataclasses import dataclass
from datetime import date, datetime, time
from uuid import UUID

from sqlalchemy import select

from .response import HTTPException, JSONResponse, Response


def _json_default(value):
    if isinstance(value, (date, datetime, time)):
        return value.isoformat()
    if isinstance(value, UUID):
        return str(value)
    raise TypeError(f"Cannot serialize {type(value).__name__}")


def _json(value):
    return json.dumps(value, default=_json_default, ensure_ascii=False, separators=(",", ":"))


def _line(value, name):
    if value is not None and (not isinstance(value, str) or any(c in value for c in "\r\n\0")):
        raise ValueError(f"{name} must be a single line")
    return value


def _positive(value, name):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be positive")
    return value


@dataclass
class SSEEvent:
    data: object
    event: str | None = None
    id: str | None = None
    retry: int | None = None

    def encode(self):
        lines = []
        for name, value in (("id", self.id), ("event", self.event)):
            if _line(value, name) is not None:
                lines.append(f"{name}: {value}")
        if self.retry is not None:
            if isinstance(self.retry, bool) or not isinstance(self.retry, int) or self.retry < 0:
                raise ValueError("retry must be a nonnegative integer")
            lines.append(f"retry: {self.retry}")
        data = self.data if isinstance(self.data, str) else _json(self.data)
        for line in data.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
            lines.append(f"data: {line}")
        return ("\n".join(lines) + "\n\n").encode()


@dataclass
class EventComment:
    text: str = "heartbeat"

    def encode(self):
        return (": " + (_line(self.text, "comment") or "") + "\n\n").encode()


class StreamingResponse(Response):
    """Stream an async iterable of bytes or strings."""
    def __init__(self, content, *, media_type="application/octet-stream", status_code=200,
                 headers=None, cleanup=True):
        super().__init__(status_code=status_code, media_type=media_type, headers=headers)
        self.content = content
        self.cleanup = cleanup

    def _encode(self, item):
        return item if isinstance(item, bytes) else str(item).encode()

    async def __call__(self, scope, receive, send):
        headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in self.headers.items()]
        headers.extend((b"set-cookie", v.encode("latin-1")) for v in self._cookies)
        await send({"type": "http.response.start", "status": self.status_code, "headers": headers})
        iterator = self.content.__aiter__()

        async def stream():
            async for item in iterator:
                await send({"type": "http.response.body", "body": self._encode(item), "more_body": True})
            await send({"type": "http.response.body", "body": b"", "more_body": False})

        async def disconnect():
            while (await receive())["type"] != "http.disconnect":
                pass

        sender = asyncio.create_task(stream())
        watcher = asyncio.create_task(disconnect())
        try:
            done, _ = await asyncio.wait((sender, watcher), return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
        finally:
            for task in (sender, watcher):
                task.cancel()
            await asyncio.gather(sender, watcher, return_exceptions=True)
            if self.cleanup and hasattr(iterator, "aclose"):
                await iterator.aclose()


def _current_app():
    from .request import get_current_request
    app = get_current_request().scope.get("lenapi.app")
    if app is None:
        raise RuntimeError("Pass the application resources explicitly outside a LenAPI route")
    return app


class RedisSubscription:
    """An independently owned Redis Pub/Sub subscription."""
    def __init__(self, hub, channel, event_start=True):
        self.hub = hub
        self.channel = _line(channel, "channel")
        if not self.channel:
            raise ValueError("channel is required")
        self.event_start = event_start
        self._pubsub = None
        self._closed = False
        self._lock = asyncio.Lock()

    def __await__(self):
        async def initialize():
            if self.event_start:
                await self.start()
            return self
        return initialize().__await__()

    async def start(self):
        async with self._lock:
            if self._closed:
                raise RuntimeError("Subscription is closed")
            if self._pubsub is None:
                pubsub = self.hub.client.pubsub()
                try:
                    await pubsub.subscribe(self.channel)
                except BaseException:
                    await pubsub.aclose()
                    raise
                self._pubsub = pubsub
        return self

    async def stop(self):
        async with self._lock:
            await self._stop()

    async def _stop(self):
        if self._pubsub is not None:
            pubsub, self._pubsub = self._pubsub, None
            try:
                await pubsub.unsubscribe(self.channel)
            finally:
                await pubsub.aclose()

    async def unsubscribe(self):
        async with self._lock:
            self._closed = True
            await self._stop()

    async def __aenter__(self):
        if self.event_start:
            await self.start()
        return self

    async def __aexit__(self, *exc):
        await self.unsubscribe()

    def __aiter__(self):
        return self

    async def __anext__(self):
        while not self._closed and self._pubsub is not None:
            pubsub = self._pubsub
            try:
                message = await pubsub.get_message(ignore_subscribe_messages=True, timeout=1)
            except Exception:
                if pubsub is not self._pubsub:
                    continue
                raise
            if message and pubsub is self._pubsub:
                raw = json.loads(message["data"])
                return SSEEvent(data=raw["data"], event=raw.get("event"), id=raw.get("id"))
        raise StopAsyncIteration


class EventHub:
    def __init__(self, redis_url=None, *, client=None):
        self.redis_url = redis_url
        self._client = client

    @property
    def client(self):
        if self._client is None:
            try:
                from redis.asyncio import Redis
            except ImportError as exc:
                raise RuntimeError("Install lenapi[redis] to use Redis events") from exc
            self._client = Redis.from_url(self.redis_url or "redis://127.0.0.1:6379/0",
                                          decode_responses=True)
        return self._client

    async def publish(self, *, channel, data, event=None, id=None):
        if not _line(channel, "channel"):
            raise ValueError("channel is required")
        _line(event, "event")
        _line(id, "id")
        return await self.client.publish(channel, _json({"event": event, "id": id, "data": data}))

    def subscribe(self, *, channel, transport="redis", event_start=True):
        if transport != "redis":
            raise ValueError("Manual subscriptions require Redis. Use from_model for database streams.")
        return RedisSubscription(self, channel, event_start)

    async def close(self):
        if self._client is not None:
            await self._client.aclose()
            self._client = None


class EventSourceResponse(StreamingResponse):
    """Send named SSE events, optionally from Redis or a SQL model."""
    def __init__(self, content=None, *, transport=None, channel=None, event=None, hub=None,
                 heartbeat_seconds=15, retry_ms=3000, event_start=True, cleanup=True,
                 max_stream_seconds=300, auth_check_seconds=15, max_streams=100):
        if transport not in (None, "redis"):
            raise ValueError("Use from_model for database transport")
        if (content is None) == (transport is None):
            raise ValueError("Provide content or transport='redis'")
        if transport == "redis" and hub is None:
            hub = _current_app().events
        if transport == "redis" and (not channel or hub is None):
            raise ValueError("Redis streams require a channel and event hub")
        _line(event, "event")
        _positive(heartbeat_seconds, "heartbeat_seconds")
        if isinstance(retry_ms, bool) or not isinstance(retry_ms, int) or retry_ms < 0:
            raise ValueError("retry_ms must be a nonnegative integer")
        _positive(max_stream_seconds, "max_stream_seconds")
        _positive(auth_check_seconds, "auth_check_seconds")
        if isinstance(max_streams, bool) or not isinstance(max_streams, int) or max_streams < 1:
            raise ValueError("max_streams must be a positive integer")
        self._max_streams = max_streams
        self._max_stream_seconds = max_stream_seconds
        self._auth_check_seconds = auth_check_seconds
        self._gate = asyncio.Event()
        if event_start:
            self._gate.set()
        self._source = content
        self._hub = hub
        self._channel = channel
        self._event = event
        self._heartbeat = heartbeat_seconds
        self._retry = retry_ms
        self._transport = transport
        self._source_cleanup = cleanup
        super().__init__(self._events(), media_type="text/event-stream; charset=utf-8",
                         headers={"cache-control": "no-cache", "x-accel-buffering": "no"},
                         cleanup=True)

    async def __call__(self, scope, receive, send):
        # Revalidate protected streams without attempting to change already-sent headers.
        checks = list(scope.get("lenapi.stream_checks", ()))
        last_check = None

        class StreamEnded(Exception):
            pass

        async def guarded_send(message):
            nonlocal last_check
            if message["type"] == "http.response.body" and message.get("more_body") and checks:
                now = clock.monotonic()
                if last_check is None or now - last_check >= self._auth_check_seconds:
                    try:
                        for check in checks:
                            await check()
                    except Exception as exc:
                        raise StreamEnded() from exc
                    last_check = now
            await send(message)

        state = scope.get("lenapi.event_stream_state")
        if state is not None:
            if state["active"] >= self._max_streams:
                return await JSONResponse({"detail": "Too many event streams"}, status_code=503)(scope, receive, send)
            state["active"] += 1
        try:
            try:
                async with asyncio.timeout(self._max_stream_seconds):
                    await super().__call__(scope, receive, guarded_send)
            except (TimeoutError, StreamEnded):
                await send({"type": "http.response.body", "body": b"", "more_body": False})
        finally:
            if state is not None:
                state["active"] -= 1

    async def start(self):
        self._gate.set()
        return self

    async def stop(self):
        self._gate.clear()

    def _encode(self, item):
        if isinstance(item, bytes):
            return item
        if isinstance(item, (SSEEvent, EventComment)):
            return item.encode()
        return SSEEvent(item, event=self._event).encode()

    async def _events(self):
        await self._gate.wait()
        yield f"retry: {self._retry}\n\n".encode()
        if self._transport == "redis":
            async with self._hub.subscribe(channel=self._channel) as subscription:
                while True:
                    await self._gate.wait()
                    try:
                        event = await asyncio.wait_for(subscription.__anext__(), self._heartbeat)
                    except asyncio.TimeoutError:
                        yield EventComment()
                        continue
                    await self._gate.wait()
                    yield SSEEvent(event.data, event.event or self._event, event.id)
        else:
            iterator = self._source.__aiter__()
            pending = None
            try:
                while True:
                    await self._gate.wait()
                    if pending is None:
                        pending = asyncio.create_task(iterator.__anext__())
                    done, _ = await asyncio.wait((pending,), timeout=self._heartbeat)
                    if not done:
                        yield EventComment()
                        continue
                    try:
                        item = pending.result()
                    except StopAsyncIteration:
                        break
                    pending = None
                    await self._gate.wait()
                    yield item
            finally:
                if pending is not None:
                    pending.cancel()
                    await asyncio.gather(pending, return_exceptions=True)
                if self._source_cleanup and hasattr(iterator, "aclose"):
                    await iterator.aclose()

    @classmethod
    def from_model(cls, model, *, database=None, filters, fields=None, event=None,
                   transport="database", interval=5, batch_size=100, cursor_field="id",
                   event_start=True, cleanup=True, heartbeat_seconds=15, retry_ms=3000,
                   channel=None, replay=False, hub=None, max_stream_seconds=300, auth_check_seconds=15, max_streams=100):
        if transport not in ("database", "redis"):
            raise ValueError("transport must be database or redis")
        if transport == "redis" and not channel:
            raise ValueError("Redis model streams require a channel")
        if replay and transport != "redis":
            raise ValueError("replay is for Redis streams; database streams resume by cursor")
        if database is None:
            database = _current_app().async_database
        if database is None or not hasattr(database, "session"):
            raise ValueError("Pass an AsyncDatabase as database")
        _positive(interval, "interval")
        if isinstance(batch_size, bool) or not isinstance(batch_size, int) or batch_size < 1:
            raise ValueError("batch_size must be a positive integer")
        columns = model.__table__.columns
        if cursor_field not in columns or any(k not in columns for k in filters):
            raise ValueError("Unknown cursor or filter field")
        fields = dict(fields or {c.key: c.key for c in columns})
        if any(v not in columns for v in fields.values()):
            raise ValueError("Unknown output field")
        cursor_column = getattr(model, cursor_field)
        filters = dict(filters)
        from .request import get_current_request
        try:
            last_id = get_current_request().headers.get("last-event-id")
        except RuntimeError:
            last_id = None
        cursor_value = None
        if last_id:
            try:
                cursor_value = columns[cursor_field].type.python_type(last_id)
            except (ValueError, TypeError, NotImplementedError):
                raise HTTPException(400, "Invalid Last-Event-ID")
        if transport == "redis" and hub is None:
            hub = _current_app().events

        async def records():
            cursor = cursor_value
            while True:
                query = select(model).where(*(getattr(model, k) == v for k, v in filters.items()))
                if cursor is not None:
                    query = query.where(cursor_column > cursor)
                query = query.order_by(cursor_column.asc()).limit(batch_size)
                async with database.session() as session:
                    rows = (await session.execute(query)).scalars().all()
                    batch = [(getattr(row, cursor_field),
                              {key: getattr(row, value) for key, value in fields.items()})
                             for row in rows]
                for cursor, data in batch:
                    yield SSEEvent(data=data, event=event, id=str(cursor))
                if len(batch) < batch_size:
                    yield EventComment()
                    await asyncio.sleep(interval)

        async def redis_records():
            # Subscribe before replay so Redis can buffer events arriving during the query.
            cursor = cursor_value
            async with hub.subscribe(channel=channel) as subscription:
                if replay and cursor is not None:
                    while True:
                        query = select(model).where(
                            *(getattr(model, k) == v for k, v in filters.items()),
                            cursor_column > cursor,
                        ).order_by(cursor_column.asc()).limit(batch_size)
                        async with database.session() as session:
                            rows = (await session.execute(query)).scalars().all()
                            batch = [(getattr(row, cursor_field),
                                      {key: getattr(row, value) for key, value in fields.items()})
                                     for row in rows]
                        for cursor, data in batch:
                            yield SSEEvent(data, event=event, id=str(cursor))
                        if len(batch) < batch_size:
                            break
                async for item in subscription:
                    # Never trust the channel payload to satisfy the model's filters.
                    if item.id is None:
                        continue
                    try:
                        item_cursor = columns[cursor_field].type.python_type(item.id)
                    except (ValueError, TypeError, NotImplementedError):
                        continue
                    if cursor is not None and item_cursor <= cursor:
                        continue
                    query = select(model).where(
                        *(getattr(model, k) == v for k, v in filters.items()),
                        cursor_column == item_cursor,
                    ).limit(1)
                    async with database.session() as session:
                        row = (await session.execute(query)).scalars().first()
                        data = None if row is None else {
                            key: getattr(row, value) for key, value in fields.items()
                        }
                    if data is None:
                        continue
                    cursor = item_cursor
                    yield SSEEvent(data, event=event, id=str(item_cursor))

        # Framework-owned iterators must always close to release subscriptions.
        return cls(redis_records() if transport == "redis" else records(),
                   heartbeat_seconds=heartbeat_seconds, retry_ms=retry_ms,
                   event_start=event_start, cleanup=True, max_stream_seconds=max_stream_seconds,
                   auth_check_seconds=auth_check_seconds, max_streams=max_streams)
