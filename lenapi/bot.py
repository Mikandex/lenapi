"""Opt-in, bounded bot checks for selected authentication routes."""

import asyncio
import hashlib
import json
import math
import re
import time

from .security_store import SecurityStoreUnavailable
from .ttl_store import MemoryStoreFull
from .production_middleware import _header


# These are claims in a request header, never verified identities.
_AGENT_SIGNATURES = {
    "search_crawler": ("Googlebot-Image", "Googlebot-News", "Googlebot-Video", "Googlebot",
                       "Bingbot", "DuckDuckBot", "Baiduspider", "YandexBot"),
    "ai_crawler": ("GPTBot", "OAI-SearchBot", "ChatGPT-User", "ClaudeBot", "PerplexityBot"),
    "http_client": ("python-requests", "python-httpx", "curl", "Wget", "Go-http-client"),
}
_AGENT_PATTERNS = tuple(
    (name, category, re.compile(r"(?<![\w.-])" + re.escape(name) + r"(?![\w.-])", re.IGNORECASE))
    for category, names in _AGENT_SIGNATURES.items() for name in names
)


def classify_user_agent(user_agent: str | None) -> dict:
    """Classify a claimed agent from a bounded header. This does not verify identity."""
    if not isinstance(user_agent, str) or not user_agent.strip():
        return {"name": None, "category": "missing", "verified": False}
    for name, category, pattern in _AGENT_PATTERNS:
        if pattern.search(user_agent[:1024]):
            return {"name": name, "category": category, "verified": False}
    return {"name": None, "category": "unknown", "verified": False}


async def _respond(send, status, data, retry=None):
    body = json.dumps(data, separators=(",", ":")).encode()
    headers = [(b"content-type", b"application/json"), (b"cache-control", b"no-store"),
               (b"content-length", str(len(body)).encode())]
    if retry is not None:
        headers.append((b"retry-after", str(retry).encode()))
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


class BotDetectionMiddleware:
    """Check selected POST routes using server-side counters and a CAPTCHA.

    Thresholds are per client address and route. Use a shared CAPTCHA store
    (Redis or migrated database) across workers. Browser headers are untrusted.
    """

    WINDOWS = ((1, 10, 25), (10, 30, 40), (60, 60, 50),
               (300, 150, 60), (600, 300, 70))
    HARD_LIMITS = {1: 20, 10: 60, 60: 120, 300: 300, 600: 600}
    STRICT_LIMITS = {1: 5, 10: 15, 60: 30}

    def __init__(self, app, *, protected_paths, captcha=None, store=None, namespace=None, ip_directory=None,
                 auto_add=False, auto_add_threshold=90, auto_add_ttl=300, captcha_url="/captcha/",
                 challenge_threshold=40, strict_threshold=70, block_threshold=90,
                 restriction_seconds=300, windows=None, hard_limits=None, strict_limits=None,
                 max_body=65536, body_timeout=10, detect_user_agents=True):
        if not 0 < challenge_threshold < strict_threshold < block_threshold <= 100:
            raise ValueError("Require 0 < challenge < strict < block <= 100")
        if (type(restriction_seconds) is not int or restriction_seconds < 1
                or type(max_body) is not int or max_body < 1 or body_timeout <= 0):
            raise ValueError("restriction_seconds, max_body and body_timeout must be positive")
        self.windows = tuple(self.WINDOWS if windows is None else windows)
        if not self.windows or any(len(w) != 3 or any(type(n) is not int or n < 1 for n in w)
                                   or w[2] > 100 for w in self.windows):
            raise ValueError("windows must contain (seconds, request threshold, risk points)")
        if store is None:
            if captcha is not None:
                store = captcha.store
            else:
                from .captcha import _MemoryCaptchaStore
                store = _MemoryCaptchaStore()
        self.app, self.captcha, self.store = app, captcha, store
        self.namespace = namespace or getattr(captcha, "namespace", None) or "default"
        self.ip_directory = ip_directory
        if auto_add and ip_directory is None:
            raise ValueError("auto_add requires ip_directory")
        if type(auto_add_threshold) is not int or not 1 <= auto_add_threshold <= 100:
            raise ValueError("auto_add_threshold must be between 1 and 100")
        if type(auto_add_ttl) is not int or auto_add_ttl < 1:
            raise ValueError("auto_add_ttl must be a positive integer")
        self.auto_add, self.auto_add_threshold, self.auto_add_ttl = auto_add, auto_add_threshold, auto_add_ttl
        self.hard_limits = dict(self.HARD_LIMITS if hard_limits is None else hard_limits)
        self.strict_limits = dict(self.STRICT_LIMITS if strict_limits is None else strict_limits)
        for limits in (self.hard_limits, self.strict_limits):
            if any(type(k) is not int or type(v) is not int or min(k, v) < 1 for k, v in limits.items()):
                raise ValueError("limits must map positive seconds to positive counts")
        self.paths = frozenset(protected_paths)
        self.captcha_url = captcha_url
        self.challenge, self.strict, self.block = challenge_threshold, strict_threshold, block_threshold
        self.restriction_seconds, self.max_body = restriction_seconds, max_body
        self.body_timeout = body_timeout
        self.detect_user_agents = detect_user_agents

    async def _count(self, key, seconds, now):
        bucket = int(now // seconds)
        ttl = max(1, math.ceil((bucket + 1) * seconds - now))
        count, _ = await self.store.increment(f"bot:{key}:{seconds}:{bucket}", ttl)
        return count, ttl

    async def _read(self, key, seconds, now):
        bucket = int(now // seconds)
        return int(await self.store.get(f"bot:{key}:{seconds}:{bucket}") or 0)

    async def _risk(self, identity, now, frequency):
        failed30 = await self._read("captcha_failures:" + identity, 30, now)
        failed60 = await self._read("captcha_failures:" + identity, 60, now)
        violations = await self._read("violations:" + identity, 600, now)
        login_failures = await self._read("login_failures:" + identity, 60, now)
        captcha_risk = 80 if failed60 >= 5 else 60 if failed30 >= 3 else 35 if failed30 >= 2 else 15 if failed30 else 0
        violation_risk = 70 if violations >= 10 else 50 if violations >= 4 else 35 if violations >= 2 else 10 if violations else 0
        login_risk = 55 if login_failures >= 5 else 35 if login_failures >= 3 else 0
        return min(100, frequency + captcha_risk + violation_risk + login_risk)

    async def _body(self, receive):
        chunks, size = [], 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return None
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > self.max_body:
                raise OverflowError
            chunks.append(chunk)
            if not message.get("more_body", False):
                return b"".join(chunks)

    async def __call__(self, scope, receive, send):
        if (scope["type"] != "http" or scope.get("method") != "POST"
                or scope.get("path") not in self.paths):
            return await self.app(scope, receive, send)
        if self.detect_user_agents:
            scope.setdefault("state", {})["bot_user_agent"] = classify_user_agent(
                _header(scope, b"user-agent")
            )
        client = scope.get("client")
        address = str(client[0]) if client else "unknown"
        identity = hashlib.sha256(
            (self.namespace + "\0" + address + "\0" + scope["path"]).encode()
        ).hexdigest()
        now = time.time()
        try:
            entry = None
            if self.ip_directory is not None and client:
                try:
                    entry = await self.ip_directory.get(address)
                except ValueError:
                    pass
            if await self.store.get(f"bot:restricted:{identity}") is not None:
                return await _respond(send, 429, {"detail": "Temporarily restricted"}, self.restriction_seconds)
            frequency = 0
            counts = {}
            for seconds in set(w[0] for w in self.windows) | set(self.hard_limits) | set(self.strict_limits):
                counts[seconds], _ = await self._count("requests:" + identity, seconds, now)
            for seconds, limit, points in self.windows:
                if counts[seconds] >= limit:
                    frequency = max(frequency, points)
            risk = await self._risk(identity, now, frequency)
            if self.auto_add and client and entry is None and risk >= self.auto_add_threshold:
                try:
                    await self.ip_directory.flag(address, reason="Automatic bot risk assessment",
                                                 risk_score=risk, ttl_seconds=self.auto_add_ttl)
                except ValueError:
                    pass  # ASGI client address was not a valid IP.
            if entry:
                risk = max(risk, entry["risk_score"])
            limits = dict(self.hard_limits)
            strict = risk >= self.strict or (self.captcha is None and risk >= self.challenge)
            if strict:
                for seconds, limit in self.strict_limits.items():
                    limits[seconds] = min(limits.get(seconds, limit), limit)
            exceeded = [seconds for seconds, limit in limits.items() if counts[seconds] > limit]
            retry = None
            if exceeded:
                await self._count("violations:" + identity, 600, now)
                retry = max(math.ceil((int(now // s) + 1) * s - now) for s in exceeded)
            risk = await self._risk(identity, now, frequency)
            if entry:
                risk = max(risk, entry["risk_score"])
            if risk >= self.block:
                await self.store.set(f"bot:restricted:{identity}", "1", ttl=self.restriction_seconds)
                return await _respond(send, 429, {"detail": "Temporarily restricted"}, self.restriction_seconds)
            if retry is not None:
                return await _respond(send, 429, {"detail": "Rate limit exceeded"}, retry)

            if self.captcha is not None and risk >= self.challenge:
                try:
                    body = await asyncio.wait_for(self._body(receive), timeout=self.body_timeout)
                except OverflowError:
                    return await _respond(send, 413, {"detail": "Request body too large"})
                except TimeoutError:
                    return await _respond(send, 408, {"detail": "Request body timed out"})
                if body is None:
                    return
                try:
                    payload = json.loads(body) if body else {}
                except (ValueError, UnicodeDecodeError):
                    return await _respond(send, 400, {"detail": "Invalid JSON"})
                if not isinstance(payload, dict):
                    return await _respond(send, 400, {"detail": "JSON object required"})
                challenge_id, answer = payload.get("captcha_id"), payload.get("answer")
                if not challenge_id or not answer:
                    return await _respond(send, 403, {"detail": "CAPTCHA required", "captcha_required": True,
                                                       "captcha_url": self.captcha_url})
                if not await self.captcha.verify(captcha_id=challenge_id, answer=answer):
                    for seconds in (30, 60):
                        await self._count("captcha_failures:" + identity, seconds, now)
                    return await _respond(send, 400, {"detail": "Invalid or expired CAPTCHA", "captcha_required": True})
                original_receive = receive
                delivered = False
                async def replay():
                    nonlocal delivered
                    if not delivered:
                        delivered = True
                        return {"type": "http.request", "body": body, "more_body": False}
                    return await original_receive()
                receive = replay
            scope.setdefault("state", {})["bot_risk_score"] = risk
            scope["state"]["bot_strict"] = strict
        except (SecurityStoreUnavailable, MemoryStoreFull):
            return await _respond(send, 503, {"detail": "Bot protection storage unavailable"})

        async def observe(message):
            if message["type"] == "http.response.start" and message["status"] == 401:
                try:
                    await self._count("login_failures:" + identity, 60, time.time())
                except (SecurityStoreUnavailable, MemoryStoreFull):
                    # The application response has already been selected.
                    import logging
                    logging.getLogger(__name__).warning("Could not record login failure")
            await send(message)
        await self.app(scope, receive, observe)
