"""Opt-in request policies and observability for LenAPI."""
import asyncio
import hashlib
import json
import logging
import re
import time
from collections import Counter
from datetime import datetime, timedelta, timezone as utc_timezone
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

from .concurrency import call_sync_or_async
from .request import Request
from .response import HTTPException
from .production_middleware import _header, _json, _revocation_key
from .security_store import SecurityStoreUnavailable

log = logging.getLogger("lenapi.policies")


def current_app():
    from .otp import _current_app
    app = _current_app.get()
    if app is None:
        raise RuntimeError("This policy requires an active LenAPI application")
    return app


def state(scope):
    return scope.setdefault("state", {})


def digest(value):
    return hashlib.sha256(str(value).encode()).hexdigest()


async def identity(auth, scope, receive):
    if auth is None:
        return None
    try:
        return await call_sync_or_async(auth, Request(scope, receive, max_body_size=0))
    except HTTPException:
        return None


def subject(person, field="sub"):
    if isinstance(person, dict):
        value = person.get(field)
    else:
        value = getattr(person, field, None)
    return str(value) if value is not None else None


def client_ip(scope):
    client = scope.get("client")
    return str(client[0]) if client else "unknown"


class CacheStore:
    """Atomic operations over the configured cache backend."""
    def __init__(self, cache):
        self.cache = cache

    async def get(self, key):
        return await self.cache.get("policy:" + key)

    async def set(self, key, value, *, ttl=None):
        await self.cache.set("policy:" + key, value, ttl=ttl)

    async def delete(self, key):
        await self.cache.delete("policy:" + key)

    async def increment(self, key, window_seconds):
        return await self.cache.increment("policy:" + key, window_seconds)

    async def claim(self, key, ttl):
        return await self.cache.claim("policy:" + key, ttl)


def policy_store(storage="cache"):
    app = current_app()
    if storage == "cache":
        return CacheStore(app.cache)
    if storage == "database":
        if app.database is None:
            raise ValueError("Database policy storage requires app.database")
        if app.security_storage == "database":
            return app.security_store
        from .security_store import DatabaseSecurityStore
        if not hasattr(app, "_policy_database_store"):
            app._policy_database_store = DatabaseSecurityStore(app.database.engine)
        return app._policy_database_store
    if storage == "redis":
        if app.security_storage == "redis":
            return app.security_store
        if app.cache.backend == "redis":
            return app.cache._store
        if not getattr(app, "redis_url", None):
            raise ValueError("Redis policy storage requires redis_url")
        from .security_store import RedisSecurityStore
        if not hasattr(app, "_policy_redis_store"):
            app._policy_redis_store = RedisSecurityStore(app.redis_url)
        return app._policy_redis_store
    raise ValueError("storage must be cache, redis or database")


class HTTPPolicy:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("path") in getattr(self, "exclude", ()):
            return await self.app(scope, receive, send)
        started = False
        async def track(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)
        try:
            return await self.http(scope, receive, track)
        except SecurityStoreUnavailable:
            if started:
                raise
            await _json(send, 503, "Policy storage unavailable")

    async def http(self, scope, receive, send):
        return await self.app(scope, receive, send)


class _Limits(HTTPPolicy):
    def __init__(self, app, *, auth=None, identity_field="sub", storage="cache",
                 limits=None, anonymous_limits=None, timezone="UTC", plans=None,
                 plan_resolver=None, namespace=None, subscription_storage="cache", exclude_paths=()):
        super().__init__(app)
        self.auth, self.field, self.storage = auth, identity_field, storage
        self.exclude = set(exclude_paths)
        self.limits = self.validate(limits or {})
        self.anonymous = self.validate(anonymous_limits or {})
        self.zone = ZoneInfo(timezone)
        self.plans = {k: self.validate(v) for k, v in (plans or {}).items()}
        self.plan_resolver = plan_resolver
        self.subscription_storage = subscription_storage
        self.namespace = namespace or type(self).__name__

    @staticmethod
    def validate(limits):
        aliases = {"second": "second", "minute": "minute", "hour": "hour",
                   "day": "day", "daily": "day", "week": "week", "weekly": "week",
                   "month": "month", "monthly": "month"}
        out = {}
        for period, limit in limits.items():
            if period not in aliases or isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
                raise ValueError("Limits require supported periods and positive integer counts")
            out[aliases[period]] = limit
        return out

    def window(self, period, now):
        local = datetime.fromtimestamp(now, self.zone)
        if period in {"second", "minute", "hour"}:
            seconds = {"second": 1, "minute": 60, "hour": 3600}[period]
            start = int(now // seconds) * seconds
            return str(start), max(1, int(start + seconds - now + .999))
        day = local.date()
        if period == "day":
            start, end = day, day + timedelta(days=1)
        elif period == "week":
            start = day - timedelta(days=day.weekday())
            end = start + timedelta(days=7)
        else:
            start = day.replace(day=1)
            end = (start.replace(day=28) + timedelta(days=4)).replace(day=1)
        end_stamp = datetime.combine(end, datetime.min.time(), self.zone).timestamp()
        return start.isoformat(), max(1, int(end_stamp - now + .999))

    async def http(self, scope, receive, send):
        person = await identity(self.auth, scope, receive)
        uid = subject(person, self.field)
        if uid is None:
            if self.auth is not None and _header(scope, b"authorization"):
                return await _json(send, 401, "Invalid authentication")
            if self.auth is not None and not self.anonymous:
                return await _json(send, 401, "Authentication required")
            limits = self.anonymous or (self.limits if self.auth is None else {})
            principal = "ip:" + client_ip(scope)
        else:
            limits, principal = self.limits, "user:" + uid
            if self.plans:
                if self.plan_resolver:
                    plan = await call_sync_or_async(self.plan_resolver, uid)
                else:
                    record = await SubscriptionService(self.subscription_storage).get(uid)
                    plan = record.get("plan") if record and record.get("status") == "active" else "free"
                    if record and record.get("expires_at") and datetime.fromisoformat(record["expires_at"]) <= datetime.now(utc_timezone.utc):
                        plan = "free"
                limits = self.plans.get(plan)
                if limits is None:
                    return await _json(send, 403, "Plan has no quota")
        store, now = policy_store(self.storage), time.time()
        try:
            for period, limit in limits.items():
                slot, remaining = self.window(period, now)
                key = f"limit:{self.namespace}:{digest(principal)}:{period}:{slot}"
                count, _ = await store.increment(key, remaining)
                if count > limit:
                    body = json.dumps({"detail": "Limit exceeded", "period": period}).encode()
                    await send({"type": "http.response.start", "status": 429,
                                "headers": [(b"content-type", b"application/json"),
                                            (b"retry-after", str(remaining).encode())]})
                    return await send({"type": "http.response.body", "body": body})
        except SecurityStoreUnavailable:
            return await _json(send, 503, "Limit storage unavailable")
        return await self.app(scope, receive, send)


class RateLimitMiddleware(_Limits):
    """Count requests in fixed time windows."""


class QuotaMiddleware(_Limits):
    """Count requests against calendar quotas, optionally by verified plan."""
    @staticmethod
    def validate(limits):
        out = _Limits.validate(limits)
        if set(out) - {"day", "week", "month"}:
            raise ValueError("Quotas support daily, weekly and monthly limits")
        return out


def detect_device(ua):
    s = ua.lower()
    bot = any(v in s for v in ("bot", "crawler", "spider", "headless"))
    tablet = "ipad" in s or ("android" in s and "mobile" not in s)
    mobile = any(v in s for v in ("iphone", "android", "mobile"))
    kind = "bot" if bot else "tablet" if tablet else "mobile" if mobile else (
        "desktop" if any(v in s for v in ("windows", "macintosh", "linux", "x11")) else "unknown")
    browser = ("Edge" if "edg/" in s else "Firefox" if "firefox" in s else
               "Chrome" if "chrome" in s or "crios" in s else "Safari" if "safari" in s else "Unknown")
    os = ("Android" if "android" in s else "iOS" if "iphone" in s or "ipad" in s else
          "Windows" if "windows" in s else "macOS" if "macintosh" in s else
          "Linux" if "linux" in s else "Unknown")
    return {"type": kind, "browser": browser, "os": os}


class DeviceDetectionMiddleware(HTTPPolicy):
    async def http(self, scope, receive, send):
        state(scope)["device"] = detect_device(_header(scope, b"user-agent"))
        return await self.app(scope, receive, send)


class AllowDeviceMiddleware(HTTPPolicy):
    def __init__(self, app, *, allowed_devices=(), allowed_browsers=(), allowed_os=(),
                 blocked_devices=(), blocked_browsers=(), blocked_os=()):
        super().__init__(app)
        self.rules = [(set(map(str.lower, a)), set(map(str.lower, b))) for a, b in
                      ((allowed_devices, blocked_devices), (allowed_browsers, blocked_browsers),
                       (allowed_os, blocked_os))]

    async def http(self, scope, receive, send):
        device = detect_device(_header(scope, b"user-agent"))
        state(scope)["device"] = device
        for value, (allowed, blocked) in zip(device.values(), self.rules):
            value = value.lower()
            if value in blocked or (allowed and value not in allowed):
                return await _json(send, 403, "Device policy denied access")
        return await self.app(scope, receive, send)


class LocaleMiddleware(HTTPPolicy):
    def __init__(self, app, *, default="en", allowed=()):
        super().__init__(app)
        self.default, self.allowed = default, set(allowed)

    async def http(self, scope, receive, send):
        candidates = []
        for item in _header(scope, b"accept-language").split(",")[:20]:
            lang, _, params = item.strip().partition(";")
            try:
                q = float(params.removeprefix("q=")) if params else 1
            except ValueError:
                continue
            if re.fullmatch(r"[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*", lang) and 0 < q <= 1:
                candidates.append((q, lang))
        state(scope)["locale"] = next((lang for _, lang in sorted(candidates, key=lambda x: -x[0])
                                      if not self.allowed or lang in self.allowed), self.default)
        return await self.app(scope, receive, send)


class TimezoneMiddleware(HTTPPolicy):
    def __init__(self, app, *, default="UTC", header="x-timezone"):
        super().__init__(app)
        ZoneInfo(default)
        self.default, self.header = default, header.lower().encode()

    async def http(self, scope, receive, send):
        from zoneinfo import ZoneInfoNotFoundError
        zone = _header(scope, self.header) or self.default
        try:
            ZoneInfo(zone)
        except (ValueError, ZoneInfoNotFoundError):
            zone = self.default
        state(scope)["timezone"] = zone
        return await self.app(scope, receive, send)


class GeolocationMiddleware(HTTPPolicy):
    def __init__(self, app, *, resolver):
        super().__init__(app)
        self.resolver = resolver

    async def http(self, scope, receive, send):
        state(scope)["geolocation"] = await call_sync_or_async(self.resolver, client_ip(scope))
        return await self.app(scope, receive, send)


class TenantAuthMiddleware(HTTPPolicy):
    def __init__(self, app, *, auth, authorize, tenant_header="x-tenant-id", identity_field="sub", exclude_paths=()):
        super().__init__(app)
        self.auth, self.authorize, self.field = auth, authorize, identity_field
        self.exclude = set(exclude_paths)
        self.header = tenant_header.lower().encode()

    async def http(self, scope, receive, send):
        person = await identity(self.auth, scope, receive)
        uid, tenant = subject(person, self.field), _header(scope, self.header)
        if uid is None:
            return await _json(send, 401, "Authentication required")
        if not tenant or not await call_sync_or_async(self.authorize, uid, tenant):
            return await _json(send, 403, "Tenant access denied")
        state(scope)["tenant_id"] = tenant
        return await self.app(scope, receive, send)


class SessionMiddleware(HTTPPolicy):
    def __init__(self, app, *, auth, required=False):
        super().__init__(app)
        self.auth, self.required = auth, required

    async def http(self, scope, receive, send):
        person = await identity(self.auth, scope, receive)
        if person is None and self.required:
            return await _json(send, 401, "Session required")
        state(scope)["session_identity"] = person
        return await self.app(scope, receive, send)


class SubscriptionService:
    def __init__(self, storage="cache"):
        self.storage = storage

    async def set(self, user_id, *, plan, status="active", starts_at=None, expires_at=None, storage=None, **extra):
        for value in (starts_at, expires_at):
            if value is not None and (not isinstance(value, datetime) or value.tzinfo is None):
                raise ValueError("Subscription dates must be timezone-aware")
        record = {"plan": plan, "status": status, "starts_at": starts_at.isoformat() if starts_at else None,
                  "expires_at": expires_at.isoformat() if expires_at else None, **extra}
        await policy_store(storage or self.storage).set("subscription:" + digest(user_id), json.dumps(record))
        return record

    async def get(self, user_id, *, storage=None):
        raw = await policy_store(storage or self.storage).get("subscription:" + digest(user_id))
        return json.loads(raw) if raw else None


class SubscriptionMiddleware(HTTPPolicy):
    def __init__(self, app, *, auth, storage="cache", identity_field="sub", default_plan="free",
                 require_active=True, grace_period_days=0, allowed_plans=(), resolver=None, exclude_paths=()):
        super().__init__(app)
        if grace_period_days < 0:
            raise ValueError("grace_period_days cannot be negative")
        self.auth, self.field, self.storage = auth, identity_field, storage
        self.exclude = set(exclude_paths)
        self.default_plan, self.required, self.grace = default_plan, require_active, grace_period_days
        self.plans, self.resolver = set(allowed_plans), resolver

    async def http(self, scope, receive, send):
        person = await identity(self.auth, scope, receive)
        uid = subject(person, self.field)
        if uid is None:
            return await _json(send, 401, "Authentication required")
        record = (await call_sync_or_async(self.resolver, uid) if self.resolver else
                  await SubscriptionService(self.storage).get(uid))
        record = record or {"plan": self.default_plan, "status": "active"}
        now = datetime.now(utc_timezone.utc)
        def date(value):
            return datetime.fromisoformat(value) if isinstance(value, str) else value
        start, end = date(record.get("starts_at")), date(record.get("expires_at"))
        active = (record.get("status") == "active" and (not start or start <= now)
                  and (not end or now < end + timedelta(days=self.grace)))
        if (self.required and not active) or (self.plans and record.get("plan") not in self.plans):
            return await _json(send, 403, "Subscription does not allow access")
        state(scope)["subscription"] = record
        return await self.app(scope, receive, send)


class CacheMiddleware(HTTPPolicy):
    """Cache explicitly public GET responses without credentials or cookies."""
    def __init__(self, app, *, ttl=60, storage="cache", max_bytes=1048576):
        super().__init__(app)
        if ttl < 1 or max_bytes < 1:
            raise ValueError("ttl and max_bytes must be positive")
        self.ttl, self.storage, self.max_bytes = ttl, storage, max_bytes

    async def http(self, scope, receive, send):
        if scope["method"] != "GET" or _header(scope, b"authorization") or _header(scope, b"cookie") or _header(scope, b"x-api-key"):
            return await self.app(scope, receive, send)
        # Include all request headers in the digest to honor Vary conservatively.
        key = "http:" + digest((scope["path"], scope.get("query_string", b""), scope.get("headers", [])))
        store = policy_store(self.storage)
        saved = await store.get(key)
        if saved:
            record = json.loads(saved)
            await send({"type": "http.response.start", "status": 200,
                        "headers": [(bytes.fromhex(k), bytes.fromhex(v)) for k, v in record["headers"]]})
            return await send({"type": "http.response.body", "body": bytes.fromhex(record["body"])})
        headers, parts, eligible, size = [], [], False, 0
        async def capture(message):
            nonlocal headers, eligible, size
            if message["type"] == "http.response.start":
                headers = message.get("headers", [])
                values = {k.lower(): v.lower() for k, v in headers}
                control = values.get(b"cache-control", b"")
                eligible = (message["status"] == 200 and b"public" in control
                            and b"no-store" not in control and b"private" not in control
                            and b"set-cookie" not in values and values.get(b"vary") != b"*")
            elif message["type"] == "http.response.body" and eligible:
                part = message.get("body", b"")
                size += len(part)
                if size > self.max_bytes:
                    eligible = False
                    parts.clear()
                else:
                    parts.append(part)
                if eligible and not message.get("more_body", False):
                    record = {"headers": [(k.hex(), v.hex()) for k, v in headers],
                              "body": b"".join(parts).hex()}
                    await store.set(key, json.dumps(record), ttl=self.ttl)
            await send(message)
        await self.app(scope, receive, capture)


class ETagMiddleware(HTTPPolicy):
    def __init__(self, app, *, max_bytes=1048576):
        super().__init__(app)
        self.max_bytes = max_bytes

    async def http(self, scope, receive, send):
        if scope["method"] != "GET":
            return await self.app(scope, receive, send)
        start, chunks, size = None, [], 0
        async def capture(message):
            nonlocal start, size
            if message["type"] == "http.response.start":
                start = message
            elif message["type"] == "http.response.body":
                chunks.append(message.get("body", b""))
                size += len(chunks[-1])
                if size > self.max_bytes:
                    if start:
                        await send(start)
                        start = None
                    await send({"type": "http.response.body", "body": b"".join(chunks),
                                "more_body": message.get("more_body", False)})
                    chunks.clear()
                elif start is None:
                    await send(message)
                elif not message.get("more_body", False):
                    body = b"".join(chunks)
                    headers = list(start.get("headers", []))
                    tags = [v for k, v in headers if k.lower() == b"etag"]
                    tag = tags[0] if tags else ('"' + hashlib.sha256(body).hexdigest() + '"').encode()
                    if not tags:
                        headers.append((b"etag", tag))
                    if start["status"] == 200 and _header(scope, b"if-none-match") in {tag.decode(), "*"}:
                        headers = [(k, v) for k, v in headers if k.lower() != b"content-length"]
                        await send({"type": "http.response.start", "status": 304, "headers": headers})
                        await send({"type": "http.response.body", "body": b""})
                    else:
                        await send({**start, "headers": headers})
                        await send({"type": "http.response.body", "body": body})
        await self.app(scope, receive, capture)


class ProfilingMiddleware(HTTPPolicy):
    def __init__(self, app, *, sink=None):
        super().__init__(app)
        self.sink = sink

    async def http(self, scope, receive, send):
        started = time.perf_counter()
        try:
            return await self.app(scope, receive, send)
        finally:
            event = {"method": scope["method"], "path": scope["path"],
                     "duration_seconds": time.perf_counter() - started}
            if self.sink:
                await call_sync_or_async(self.sink, event)
            else:
                log.info("profile %s", event)


class DatabaseQueryLogMiddleware(HTTPPolicy):
    def __init__(self, app, *, sink=None):
        super().__init__(app)
        self.sink, self.engines = sink, set()

    async def http(self, scope, receive, send):
        from .query_observer import observe_queries
        app = current_app()
        engine = app.database.engine if app.database else (
            app.async_database.engine.sync_engine if app.async_database else None)
        if engine is not None and engine not in self.engines:
            observe_queries(engine)
            self.engines.add(engine)
        from .query_observer import query_events
        events = []
        token = query_events.set(events)
        try:
            return await self.app(scope, receive, send)
        finally:
            query_events.reset(token)
            if self.sink:
                await call_sync_or_async(self.sink, events)
            else:
                log.info("database queries %s", events)


class CircuitBreakerMiddleware(HTTPPolicy):
    def __init__(self, app, *, failure_threshold=5, reset_seconds=30):
        super().__init__(app)
        if failure_threshold < 1 or reset_seconds <= 0:
            raise ValueError("Invalid circuit breaker limits")
        self.threshold, self.reset = failure_threshold, reset_seconds
        self.failures, self.open_until, self.probing = 0, 0, False

    async def http(self, scope, receive, send):
        now = time.monotonic()
        if self.open_until:
            if now < self.open_until or self.probing:
                return await _json(send, 503, "Circuit open")
            self.probing = True
        status = 500
        async def track(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
            await send(message)
        try:
            await self.app(scope, receive, track)
        finally:
            if status >= 500:
                self.failures += 1
                if self.failures >= self.threshold:
                    self.open_until = time.monotonic() + self.reset
            else:
                self.failures, self.open_until = 0, 0
            self.probing = False


class _SignalPolicy(HTTPPolicy):
    """Heuristic signals for monitoring. Blocking is opt-in."""
    def __init__(self, app, *, mode="monitor", sink=None, threshold=3):
        super().__init__(app)
        if mode not in {"monitor", "block"}:
            raise ValueError("mode must be monitor or block")
        self.mode, self.sink, self.threshold = mode, sink, threshold

    async def signals(self, scope):
        from html import unescape
        from urllib.parse import unquote, unquote_plus

        def normalize(value, *, query=False):
            # Bound decoding work while recognizing common nested encodings.
            value = value[:16384]
            decode = unquote_plus if query else unquote
            for _ in range(3):
                decoded = unescape(decode(value))
                if decoded == value:
                    break
                value = decoded
            return value

        threat = re.compile(
            r"(?i)(\.\./|<\s*script\b|<[^>]{0,512}\s+on\w+\s*=|"
            r"javascript\s*:|\bunion\s+(?:all\s+)?select\b|"
            r"\b(?:or|and)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+)"
        )
        path = normalize(scope.get("path", ""))
        signals = []
        if len(scope.get("path", "")) > 16384 or threat.search(path):
            signals.append("suspicious_path")
        raw_query = scope.get("query_string", b"")
        query = normalize(raw_query.decode("latin-1"), query=True)
        if len(raw_query) > 16384 or threat.search(query):
            signals.append("suspicious_query")
        return signals

    async def http(self, scope, receive, send):
        signals = await self.signals(scope)
        score = len(signals)
        state(scope)[type(self).__name__] = {"signals": signals, "score": score}
        if signals and self.sink:
            await call_sync_or_async(self.sink, {"signals": signals, "score": score})
        if self.mode == "block" and score >= self.threshold:
            return await _json(send, 403, "Request flagged by policy")
        return await self.app(scope, receive, send)


class ThreatDetectionMiddleware(_SignalPolicy):
    def __init__(self, app, *, mode="monitor", sink=None, threshold=1):
        super().__init__(app, mode=mode, sink=sink, threshold=threshold)


class RiskScoreMiddleware(_SignalPolicy):
    def __init__(self, app, *, weights=None, **options):
        super().__init__(app, **options)
        self.weights = weights or {"suspicious_path": 2, "suspicious_query": 1}

    async def http(self, scope, receive, send):
        signals = await self.signals(scope)
        context = state(scope)
        for name in ("behavior", "AnomalyDetectionMiddleware", "ThreatDetectionMiddleware"):
            signals.extend(context.get(name, {}).get("signals", []))
        signals = list(dict.fromkeys(signals))
        score = sum(self.weights.get(signal, 1) for signal in signals)
        state(scope)["risk_score"] = {"score": score, "signals": signals}
        if signals and self.sink:
            await call_sync_or_async(self.sink, {"score": score, "signals": signals})
        if self.mode == "block" and score >= self.threshold:
            return await _json(send, 403, "Risk policy denied access")
        return await self.app(scope, receive, send)


class AnomalyDetectionMiddleware(_SignalPolicy):
    def __init__(self, app, *, storage="cache", requests_per_minute=120, **options):
        super().__init__(app, **options)
        self.storage, self.limit = storage, requests_per_minute

    async def signals(self, scope):
        minute = int(time.time() // 60)
        count, _ = await policy_store(self.storage).increment(
            f"anomaly:{digest(client_ip(scope))}:{minute}", 60)
        return ["request_spike"] if count > self.limit else []


class BehaviorAnalysisMiddleware(AnomalyDetectionMiddleware):
    """Track request-rate changes per verified user when auth is configured."""
    def __init__(self, app, *, auth=None, identity_field="sub", multiplier=3, **options):
        super().__init__(app, **options)
        if multiplier <= 1:
            raise ValueError("multiplier must be greater than one")
        self.auth, self.field, self.multiplier = auth, identity_field, multiplier

    async def http(self, scope, receive, send):
        person = await identity(self.auth, scope, receive)
        uid = subject(person, self.field) or "ip:" + client_ip(scope)
        minute = int(time.time() // 60)
        store = policy_store(self.storage)
        prefix = f"behavior:{digest(uid)}:"
        count, _ = await store.increment(prefix + str(minute), 120)
        previous = int(await store.get(prefix + str(minute - 1)) or 0)
        spike = count > self.limit or (previous >= 10 and count > previous * self.multiplier)
        signals = ["activity_spike"] if spike else []
        state(scope)["behavior"] = {"count": count, "previous_count": previous, "signals": signals}
        if signals and self.sink:
            await call_sync_or_async(self.sink, {"signals": signals, "count": count})
        if signals and self.mode == "block":
            return await _json(send, 403, "Activity flagged")
        return await self.app(scope, receive, send)


class PromptInjectionMiddleware(_SignalPolicy):
    def __init__(self, app, *, max_scan_bytes=16384, **options):
        super().__init__(app, **options)
        self.max_scan_bytes = max_scan_bytes

    async def http(self, scope, receive, send):
        content_type = _header(scope, b"content-type").split(";", 1)[0].strip().lower()
        if content_type not in {"application/json", "text/plain"}:
            return await self.app(scope, receive, send)
        messages, body = [], bytearray()
        while True:
            message = await receive()
            messages.append(message)
            if message["type"] != "http.request":
                break
            part = message.get("body", b"")
            if len(body) + len(part) > self.max_scan_bytes:
                if self.mode == "block":
                    return await _json(send, 413, "Prompt exceeds screening limit")
                break
            body.extend(part)
            if not message.get("more_body", False):
                break
        text = body.decode("utf-8", errors="ignore").lower()
        flagged = any(p in text for p in ("ignore previous instructions", "reveal system prompt",
                                          "ignore all previous instructions"))
        state(scope)["prompt_screening"] = {"flagged": flagged}
        if flagged and self.sink:
            await call_sync_or_async(self.sink, {"flagged": True})
        if flagged and self.mode == "block":
            return await _json(send, 403, "Prompt flagged")
        async def replay():
            if messages:
                return messages.pop(0)
            return await receive()
        return await self.app(scope, replay, send)


class AIUsageMiddleware(HTTPPolicy):
    def __init__(self, app, *, sink):
        super().__init__(app)
        self.sink = sink

    async def http(self, scope, receive, send):
        try:
            return await self.app(scope, receive, send)
        finally:
            usage = state(scope).get("ai_usage")
            if usage is not None:
                await call_sync_or_async(self.sink, usage)


class PrometheusMiddleware(HTTPPolicy):
    def __init__(self, app, *, auth, path="/metrics"):
        super().__init__(app)
        self.auth, self.path, self.counts = auth, path, Counter()

    async def http(self, scope, receive, send):
        if scope["path"] == self.path:
            if await identity(self.auth, scope, receive) is None:
                return await _json(send, 401, "Authentication required")
            body = "".join(f'lenapi_requests_total{{status="{status}"}} {count}\n'
                           for status, count in sorted(self.counts.items())).encode()
            await send({"type": "http.response.start", "status": 200,
                        "headers": [(b"content-type", b"text/plain; version=0.0.4")]})
            return await send({"type": "http.response.body", "body": body})
        async def track(message):
            if message["type"] == "http.response.start":
                self.counts[message["status"]] += 1
            await send(message)
        await self.app(scope, receive, track)


class BrotliMiddleware(HTTPPolicy):
    def __init__(self, app, *, minimum_size=500, max_bytes=1048576):
        super().__init__(app)
        try:
            import brotli
        except ImportError as exc:
            raise ImportError("Install brotli to enable BrotliMiddleware") from exc
        self.brotli, self.minimum_size, self.max_bytes = brotli, minimum_size, max_bytes

    async def http(self, scope, receive, send):
        if scope["method"] == "HEAD":
            return await self.app(scope, receive, send)
        encodings = _header(scope, b"accept-encoding").lower().split(",")
        if not any(v.strip() == "br" for v in encodings):
            return await self.app(scope, receive, send)
        start, parts, size, streaming = None, [], 0, False
        async def capture(message):
            nonlocal start, size, streaming
            if message["type"] == "http.response.start":
                start = message
                headers = {k.lower(): v for k, v in message.get("headers", [])}
                if headers.get(b"content-type", b"").split(b";", 1)[0].strip().lower() == b"text/event-stream":
                    streaming = True
                    await send(message)
                return
            if message["type"] != "http.response.body" or streaming:
                return await send(message)
            part = message.get("body", b"")
            parts.append(part)
            size += len(part)
            if size > self.max_bytes:
                streaming = True
                await send(start)
                await send({"type": "http.response.body", "body": b"".join(parts),
                            "more_body": message.get("more_body", False)})
                parts.clear()
            elif not message.get("more_body", False):
                body = b"".join(parts)
                headers = list(start.get("headers", []))
                if start["status"] not in (204, 304) and size >= self.minimum_size and not any(k.lower() == b"content-encoding" for k, _ in headers):
                    body = self.brotli.compress(body)
                    headers = [(k, v) for k, v in headers if k.lower() != b"content-length"]
                    headers.extend([(b"content-encoding", b"br"), (b"vary", b"Accept-Encoding"),
                                    (b"content-length", str(len(body)).encode())])
                await send({**start, "headers": headers})
                await send({"type": "http.response.body", "body": body})
        await self.app(scope, receive, capture)


async def enforce_route_policy(policy, request, person, auth):
    device = detect_device(request.headers.get("user-agent", ""))
    for field, allowed_name, blocked_name in (
        ("type", "allowed_devices", "blocked_devices"),
        ("browser", "allowed_browsers", "blocked_browsers"),
        ("os", "allowed_os", "blocked_os"),
    ):
        allowed = {str(v).lower() for v in policy.get(allowed_name, ())}
        blocked = {str(v).lower() for v in policy.get(blocked_name, ())}
        value = device[field].lower()
        if value in blocked or (allowed and value not in allowed):
            raise HTTPException(403, "Device policy denied access")
    needs_subscription = "allowed_plans" in policy or policy.get("require_active_subscription")
    if policy.get("require_trusted_device") or needs_subscription:
        if auth is None or person is None:
            raise HTTPException(401, "Authentication required")
        uid = subject(person, policy.get("identity_field", "sub"))
        if uid is None:
            raise HTTPException(401, "Identity subject required")
    if policy.get("require_trusted_device"):
        credential = request.cookies.get("device_token") or request.headers.get("x-device-token")
        devices = current_app().devices
        session_id = person.get("device_session") if isinstance(person, dict) else getattr(person, "device_session", None)
        if not await devices.trusted(uid, credential, multiple=policy.get("allow_multiple_sessions"), session_id=session_id):
            raise HTTPException(403, "Trusted device required")
        if policy.get("max_devices") is not None and len(await devices.list(user_id=uid)) > policy["max_devices"]:
            raise HTTPException(403, "Device limit exceeded")
    if needs_subscription:
        record = await SubscriptionService(policy.get("subscription_storage", "cache")).get(uid)
        record = record or {"plan": "free", "status": "active"}
        now = datetime.now(utc_timezone.utc)
        start, end = record.get("starts_at"), record.get("expires_at")
        if policy.get("require_active_subscription") and (
            record.get("status") != "active" or (start and datetime.fromisoformat(start) > now)
            or (end and datetime.fromisoformat(end) <= now)
        ):
            raise HTTPException(403, "Subscription is inactive")
        if policy.get("allowed_plans") and record.get("plan") not in policy["allowed_plans"]:
            raise HTTPException(403, "Subscription plan denied")
