"""Opt-in ASGI controls for production applications."""
import asyncio
import hashlib
import json
import logging
import threading
import time
from collections import Counter

from .concurrency import call_sync_or_async
from .security_store import SecurityStoreUnavailable
from .ttl_store import BoundedTTLDict
from .storage_config import MEMORY_MAX_ENTRIES

log = logging.getLogger("lenapi.production")


def _header(scope, name):
    return next((v.decode("latin-1") for k, v in scope.get("headers", []) if k.lower() == name), "")


async def _json(send, status, message):
    body = json.dumps({"detail": message}).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"),
                            (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})


class IdempotencyMiddleware:
    """Replay successful bounded responses using a shared security store."""
    def __init__(self, app, *, store, identify, ttl=86400, lock_ttl=300,
                 max_body=1048576, max_response=1048576):
        if min(ttl, lock_ttl, max_body, max_response) <= 0:
            raise ValueError("Limits must be positive")
        self.app, self.store, self.identify = app, store, identify
        self.ttl, self.lock_ttl = ttl, lock_ttl
        self.max_body, self.max_response = max_body, max_response

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] not in {"POST", "PATCH", "PUT", "DELETE"}:
            return await self.app(scope, receive, send)
        key = _header(scope, b"idempotency-key")
        if not key:
            return await self.app(scope, receive, send)
        if len(key) > 128 or not all(33 <= ord(c) <= 126 for c in key):
            return await _json(send, 400, "Invalid idempotency key")
        # Resolve and authorize the caller on every attempt, including replays.
        principal = await call_sync_or_async(self.identify, scope)
        if principal is None:
            return await _json(send, 401, "Authenticated identity required")
        namespace = json.dumps([str(principal), scope["method"], scope["path"], key]).encode()
        digest = hashlib.sha256(namespace).hexdigest()
        result_key, lock_key = "idem:result:" + digest, "idem:lock:" + digest
        chunks, size = [], 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > self.max_body:
                return await _json(send, 413, "Request body too large for idempotency")
            chunks.append(chunk)
            if not message.get("more_body", False):
                break
        body = b"".join(chunks)
        fingerprint = hashlib.sha256(scope.get("query_string", b"") + b"\0" + body).hexdigest()
        try:
            saved = await self.store.get(result_key)
            if saved is None:
                busy = await self.store.claim(lock_key, self.lock_ttl)
                # A previous request may have completed between get and claim.
                saved = await self.store.get(result_key)
                if saved is None and busy:
                    return await _json(send, 409, "Request is already in progress")
            if saved is not None:
                record = json.loads(saved)
                if record["fingerprint"] != fingerprint:
                    return await _json(send, 409, "Idempotency key used for a different request")
                import base64
                await send({"type": "http.response.start", "status": record["status"],
                            "headers": [(bytes.fromhex(k), bytes.fromhex(v)) for k, v in record["headers"]]})
                return await send({"type": "http.response.body", "body": base64.b64decode(record["body"])})
        except SecurityStoreUnavailable:
            return await _json(send, 503, "Idempotency storage unavailable")
        delivered = False
        async def replay_receive():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        status, headers, parts, total, cacheable = 0, [], [], 0, True
        async def capture(message):
            nonlocal status, headers, total, cacheable
            if message["type"] == "http.response.start":
                status, headers = message["status"], message.get("headers", [])
                cacheable = 200 <= status < 300 and not any(k.lower() == b"set-cookie" for k, _ in headers)
            elif message["type"] == "http.response.body" and cacheable:
                part = message.get("body", b"")
                total += len(part)
                if total > self.max_response:
                    cacheable = False
                    parts.clear()
                else:
                    parts.append(part)
            # Persist before sending the final body to the client.
            if message["type"] == "http.response.body" and not message.get("more_body", False) and cacheable:
                import base64
                record = {"fingerprint": fingerprint, "status": status,
                          "headers": [(k.hex(), v.hex()) for k, v in headers],
                          "body": base64.b64encode(b"".join(parts)).decode()}
                await self.store.set(result_key, json.dumps(record), ttl=self.ttl)
            await send(message)
        # Keep the lease on failures, oversized responses and crashes to prevent
        # immediate duplicate side effects. Its expiry allows a later retry.
        await self.app(scope, replay_receive, capture)


class TimeoutMiddleware:
    def __init__(self, app, *, seconds=30):
        if seconds <= 0:
            raise ValueError("seconds must be positive")
        self.app, self.seconds = app, seconds

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        started = False
        async def track(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                headers = {k.lower(): v for k, v in message.get("headers", [])}
                if headers.get(b"content-type", b"").split(b";", 1)[0].strip().lower() == b"text/event-stream":
                    timer.reschedule(None)
            await send(message)
        timer = asyncio.timeout(self.seconds)
        try:
            async with timer:
                await self.app(scope, receive, track)
        except TimeoutError:
            if not timer.expired() or started:
                raise
            await _json(send, 504, "Request timed out")


class ConcurrencyLimitMiddleware:
    def __init__(self, app, *, max_requests=100):
        if isinstance(max_requests, bool) or not isinstance(max_requests, int) or max_requests < 1:
            raise ValueError("max_requests must be a positive integer")
        self.app, self.limit, self.active = app, max_requests, 0

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        # No await between checking and incrementing on the event loop.
        if self.active >= self.limit:
            return await _json(send, 503, "Too many concurrent requests")
        self.active += 1
        try:
            await self.app(scope, receive, send)
        finally:
            self.active -= 1


def _revocation_key(token):
    return "revoked:" + hashlib.sha256(token.encode()).hexdigest()


async def revoke_token(token, *, auth, store):
    """Revoke a verified JWT until its expiration."""
    payload = auth.decode_token(token, allow_refresh=True)
    ttl = max(1, int(payload["exp"] - time.time()) + 1)
    await store.set(_revocation_key(token), "1", ttl=ttl)


async def is_token_revoked(token, store):
    return await store.get(_revocation_key(token)) is not None


class MemoryMiddlewareStore:
    """Process-local TTL store for development and single-worker deployments."""
    def __init__(self, *, max_entries=MEMORY_MAX_ENTRIES):
        self._values = BoundedTTLDict(max_entries)
        self._lock = threading.Lock()

    def _read(self, key):
        entry = self._values.get(key)
        if entry is None:
            return None
        expires, value = entry
        if expires is not None and expires <= time.monotonic():
            self._values.pop(key, None)
            return None
        return value

    async def get(self, key):
        with self._lock:
            return self._read(key)

    async def set(self, key, value, *, ttl=None):
        with self._lock:
            self._values[key] = (None if ttl is None else time.monotonic() + ttl, value)

    async def delete(self, key):
        with self._lock:
            self._values.pop(key, None)

    async def claim(self, key, ttl):
        if ttl <= 0:
            raise ValueError("ttl must be positive")
        with self._lock:
            entry = self._values.get(key)
            if entry is not None:
                expires, value = entry
                if value is not None:
                    return max(1, int(expires - time.monotonic()) + 1) if expires else 1
            self._values[key] = (time.monotonic() + ttl, "1")
            return 0


async def jwt_identity(scope, *, auth, store):
    """Resolve a verified, non-revoked JWT subject for idempotency."""
    scheme, _, token = _header(scope, b"authorization").partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    token = token.strip()
    try:
        payload = auth.decode_token(token)
        await auth._require_active_session(payload)
        if await is_token_revoked(token, store):
            return None
    except ValueError:
        return None
    return payload["sub"]


class TokenRevocationMiddleware:
    """Check verified Bearer JWTs against a shared revocation store."""
    def __init__(self, app, *, auth, store):
        self.app, self.auth, self.store = app, auth, store

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        scheme, _, token = _header(scope, b"authorization").partition(" ")
        if scheme.lower() == "bearer":
            token = token.strip()
            try:
                self.auth.decode_token(token)
            except ValueError:
                return await _json(send, 401, "Invalid or expired bearer token")
            try:
                if await self.store.get(_revocation_key(token)) is not None:
                    return await _json(send, 401, "Token revoked")
            except SecurityStoreUnavailable:
                return await _json(send, 503, "Token storage unavailable")
        if scheme.lower() == "bearer":
            async def recheck_revocation():
                self.auth.decode_token(token)
                if await self.store.get(_revocation_key(token)) is not None:
                    raise ValueError("Token revoked")
            scope.setdefault("lenapi.stream_checks", []).append(recheck_revocation)
        await self.app(scope, receive, send)


class AccessLogMiddleware:
    def __init__(self, app, *, logger=None):
        self.app, self.logger = app, logger or log

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        start, status = time.perf_counter(), 500
        async def track(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
            await send(message)
        try:
            await self.app(scope, receive, track)
        finally:
            # Exclude query strings and headers, which frequently contain secrets.
            self.logger.info("access %s", json.dumps({
                "method": scope["method"], "path": scope["path"], "status": status,
                "duration_ms": round((time.perf_counter() - start) * 1000, 2),
            }))


class AuditMiddleware:
    """Send request outcomes to a developer-provided audit sink."""
    def __init__(self, app, *, sink):
        self.app, self.sink = app, sink

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        status, start = 500, time.perf_counter()
        async def track(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
            await send(message)
        try:
            await self.app(scope, receive, track)
        finally:
            event = {"method": scope["method"], "path": scope["path"], "status": status,
                     "request_id": scope.get("state", {}).get("request_id"),
                     "duration_ms": round((time.perf_counter() - start) * 1000, 2)}
            try:
                await call_sync_or_async(self.sink, event)
            except Exception:
                log.exception("Audit sink failed")


_SENSITIVE = frozenset({"password", "passwd", "secret", "token", "authorization",
                        "cookie", "email", "phone", "phone_number", "api_key",
                        "access_token", "refresh_token", "credit_card", "ssn"})


def redact_pii(value, *, sensitive_keys=_SENSITIVE):
    """Redact named fields recursively in structured log data."""
    if isinstance(value, dict):
        return {k: "[REDACTED]" if str(k).lower().replace("-", "_") in sensitive_keys
                else redact_pii(v, sensitive_keys=sensitive_keys) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_pii(v, sensitive_keys=sensitive_keys) for v in value]
    return value


class PIIRedactionMiddleware:
    """Log sanitized metadata and, optionally, bounded JSON request bodies."""
    def __init__(self, app, *, logger=None, sensitive_keys=None,
                 log_json=False, max_log_bytes=16384):
        if max_log_bytes < 1:
            raise ValueError("max_log_bytes must be positive")
        self.app, self.logger = app, logger or log
        self.keys = _SENSITIVE | frozenset(str(k).lower().replace("-", "_") for k in (sensitive_keys or ()))
        self.log_json, self.max_log_bytes = log_json, max_log_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        data, oversized = bytearray(), False
        is_json = _header(scope, b"content-type").split(";", 1)[0].strip().lower() == "application/json"
        async def capture():
            nonlocal oversized
            message = await receive()
            if self.log_json and is_json and message["type"] == "http.request" and not oversized:
                part = message.get("body", b"")
                if len(data) + len(part) > self.max_log_bytes:
                    oversized = True
                    data.clear()
                else:
                    data.extend(part)
            return message
        try:
            await self.app(scope, capture, send)
        finally:
            event = {"method": scope["method"]}
            if data and not oversized:
                try:
                    event["body"] = redact_pii(json.loads(data), sensitive_keys=self.keys)
                except (ValueError, UnicodeDecodeError):
                    pass
            self.logger.info("request metadata %s", json.dumps(event))


class MetricsMiddleware:
    """Process-local HTTP counters and duration totals with bounded labels."""
    def __init__(self, app):
        self.app = app
        self._lock = threading.Lock()
        self._counts = Counter()
        self._duration = Counter()

    def snapshot(self):
        with self._lock:
            return [{"method": method, "status": status, "count": count,
                     "duration_seconds": self._duration[(method, status)]}
                    for (method, status), count in self._counts.items()]

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        start, status = time.perf_counter(), 500
        async def track(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
            await send(message)
        try:
            await self.app(scope, receive, track)
        finally:
            method = scope["method"]
            if method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
                method = "OTHER"
            with self._lock:
                self._counts[(method, status)] += 1
                self._duration[(method, status)] += time.perf_counter() - start
