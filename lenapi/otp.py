"""Expiring, single-use numeric one-time codes."""
from contextvars import ContextVar

_current_app = ContextVar("lenapi_otp_application", default=None)

import hashlib
import hmac
import json
import math
import os
import secrets
import threading
import time

from .security import generate_otp as random_otp
from .production_middleware import MemoryMiddlewareStore


class _MemoryOTPStore(MemoryMiddlewareStore):
    async def increment(self, key, window_seconds):
        with self._lock:
            entry = self._values.get(key)
            if entry is None:
                self._values[key] = (time.monotonic() + window_seconds, "1")
                return 1, window_seconds
            expires, value = entry
            count = int(value) + 1
            self._values[key] = (expires, str(count))
            return count, max(1, math.ceil(expires - time.monotonic()))


class OTPService:
    """Generate codes for delivery and verify them once through a security store."""
    def __init__(self, store=None, *, secret=None, max_attempts=5):
        if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or max_attempts < 1:
            raise ValueError("max_attempts must be a positive integer")
        secret = secret or os.environ.get("LENAPI_OTP_SECRET")
        self.shared = store is not None
        if secret is None and self.shared:
            raise ValueError("Set LENAPI_OTP_SECRET to a shared secret of at least 32 bytes")
        if secret is None:
            secret = secrets.token_bytes(32)
        if isinstance(secret, str):
            secret = secret.encode()
        if not isinstance(secret, bytes) or len(secret) < 32:
            raise ValueError("OTP secret must contain at least 32 bytes")
        self.store = store if store is not None else _MemoryOTPStore()
        self.secret, self.max_attempts = secret, max_attempts

    def _digest(self, value):
        return hmac.new(self.secret, value.encode(), hashlib.sha256).hexdigest()

    def _key(self, identifier):
        if not isinstance(identifier, str) or not identifier.strip():
            raise ValueError("identifier must be a non-empty email or phone string")
        value = identifier.strip()
        if "@" in value:
            value = value.lower()
        return "otp:" + self._digest("identifier:" + value)

    async def generate_otp(self, *, token=6, minutes=10, identifier, attempt=None):
        """Store an expiring challenge and return its code for delivery."""
        if isinstance(minutes, bool) or not isinstance(minutes, (int, float)) or not math.isfinite(minutes) or minutes <= 0:
            raise ValueError("minutes must be a positive finite number")
        limit = self.max_attempts if attempt is None else attempt
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError("attempt must be a positive integer")
        ttl = math.ceil(minutes * 60)
        key = self._key(identifier)
        code = random_otp(token)
        nonce = secrets.token_hex(16)
        record = {"nonce": nonce, "digest": self._digest(nonce + ":" + code),
                  "expires": time.time() + ttl, "max_attempts": limit}
        await self.store.set(key, json.dumps(record), ttl=ttl)
        return code

    async def verify_otp(self, *, identifier, token):
        """Return True once for a valid code. Incorrect attempts are limited."""
        key = self._key(identifier)
        raw = await self.store.get(key)
        if raw is None or not isinstance(token, str) or not token.isascii() or not token.isdigit():
            return False
        record = json.loads(raw)
        remaining = math.ceil(record["expires"] - time.time())
        if remaining <= 0:
            return False
        nonce = record["nonce"]
        attempts, _ = await self.store.increment(key + ":attempt:" + nonce, remaining)
        if attempts > record.get("max_attempts", self.max_attempts):
            return False
        if not hmac.compare_digest(self._digest(nonce + ":" + token), record["digest"]):
            return False
        # Atomic claim prevents concurrent successful verification of the same code.
        return await self.store.claim(key + ":used:" + nonce, remaining) == 0

def current_otp():
    """Resolve the active application's OTP service for router handlers."""
    app = _current_app.get()
    if app is None:
        raise RuntimeError("Router OTP requires an active LenAPI request; use app.otp outside a request")
    return app.otp
