"""Trusted-device enrollment and opt-in request enforcement."""
import hashlib
import hmac
import json
import secrets
import time

from .concurrency import call_sync_or_async
from .policies import HTTPPolicy, policy_store, identity, subject, digest, detect_device, state
from .production_middleware import _header, _json
from .response import HTTPException

DEVICE_TTL = 365 * 86400


class DeviceService:
    def __init__(self, *, storage="cache", max_devices=3, otp_digits=6, otp_minutes=10,
                 otp_attempts=3, challenge_ttl=600, resend_cooldown=60,
                 login_history=True, suspicious_alerts=True, alert=None,
                 allow_multiple_sessions=True):
        if max_devices < 1 or not 4 <= otp_digits <= 8 or otp_attempts < 1 or challenge_ttl < 1 or resend_cooldown < 1 or otp_minutes <= 0:
            raise ValueError("Invalid trusted-device configuration")
        self.storage, self.max_devices = storage, max_devices
        self.digits, self.minutes, self.attempts = otp_digits, otp_minutes, otp_attempts
        self.ttl, self.cooldown = challenge_ttl, resend_cooldown
        self.history_enabled, self.alerts, self.alert = login_history, suspicious_alerts, alert
        self.multiple = allow_multiple_sessions

    def store(self):
        return policy_store(self.storage)

    def key(self, user):
        return "devices:" + digest(user)

    async def list(self, *, user_id):
        store = self.store()
        records = []
        for slot in range(self.max_devices):
            raw = await store.get(f"{self.key(user_id)}:slot:{slot}")
            if raw and raw not in ("1", 1):
                records.append(json.loads(raw))
        return [{k: v for k, v in r.items() if k != "credential_hash"} for r in records]

    async def _find(self, user_id, credential):
        if not credential:
            return None
        hashed = digest(credential)
        store = self.store()
        for slot in range(self.max_devices):
            key = f"{self.key(user_id)}:slot:{slot}"
            raw = await store.get(key)
            if raw and raw not in ("1", 1):
                record = json.loads(raw)
                if hmac.compare_digest(record["credential_hash"], hashed):
                    return key, record
        return None

    async def trusted(self, user_id, credential, *, multiple=None, session_id=None):
        if not await self._find(user_id, credential):
            return False
        if multiple is None:
            multiple = self.multiple
        if not multiple:
            return bool(session_id) and await self.store().get(self.key(user_id) + ":active") == digest(session_id)
        return True

    async def _event(self, user, event, details):
        record = {"event": event, "time": time.time(), **details}
        store = self.store()
        if self.history_enabled:
            key = self.key(user) + ":history"
            raw = await store.get(key)
            history = json.loads(raw) if raw else []
            await store.set(key, json.dumps([record, *history][:100]), ttl=DEVICE_TTL)
        if self.alerts and self.alert and event in {"new_device", "revoked", "failed_verification"}:
            await call_sync_or_async(self.alert, str(user), record)

    async def history(self, *, user_id):
        raw = await self.store().get(self.key(user_id) + ":history")
        return json.loads(raw) if raw else []

    def otp_service(self):
        from .policies import current_app
        app = current_app()
        if self.storage == "cache" and app.cache.backend == "memory":
            return app.otp
        if not hasattr(self, "_otp_service"):
            from .otp import OTPService
            self._otp_service = OTPService(self.store())
        return self._otp_service

    async def begin_login(self, *, user_id, request, send_otp):
        """Call only after primary credentials have been verified."""
        credential = request.cookies.get("device_token") or request.headers.get("x-device-token")
        found = await self._find(user_id, credential)
        if found:
            session_id = secrets.token_urlsafe(32)
            await self.store().set(self.key(user_id) + ":active", digest(session_id), ttl=DEVICE_TTL)
            await self._event(user_id, "login", {"device_id": found[1]["id"]})
            return {"verification_required": False, "device_token": credential, "device_session": session_id}
        store = self.store()
        if await store.claim(self.key(user_id) + ":send", self.cooldown):
            raise HTTPException(429, "Wait before requesting another code")
        challenge, pending = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        device = detect_device(request.headers.get("user-agent", ""))
        record = {"user_id": str(user_id), "pending_hash": digest(pending), "device": device,
                  "expires": time.time() + self.ttl}
        await store.set("device_challenge:" + digest(challenge), json.dumps(record), ttl=self.ttl)
        code = await self.otp_service().generate_otp(token=self.digits,
            minutes=min(self.minutes, self.ttl / 60), identifier="device:" + challenge,
            attempt=self.attempts)
        await call_sync_or_async(send_otp, user_id, code)
        await self._event(user_id, "new_device", device)
        return {"verification_required": True, "challenge_id": challenge,
                "pending_token": pending, "expires_in": self.ttl}

    async def verify(self, *, challenge_id, token, pending_token):
        """Return the verified user and device credential, or None."""
        store = self.store()
        key = "device_challenge:" + digest(challenge_id)
        raw = await store.get(key)
        if not raw:
            return None
        record = json.loads(raw)
        remaining = max(1, int(record["expires"] - time.time()) + 1)
        if time.time() >= record["expires"] or not hmac.compare_digest(record["pending_hash"], digest(pending_token)):
            return None
        if not await self.otp_service().verify_otp(identifier="device:" + challenge_id, token=token):
            await self._event(record["user_id"], "failed_verification", {})
            return None
        user = record["user_id"]
        credential = secrets.token_urlsafe(32)
        device = {"id": secrets.token_urlsafe(16), **record["device"], "trusted": True,
                  "credential_hash": digest(credential), "registered_at": time.time()}
        for slot in range(self.max_devices):
            slot_key = f"{self.key(user)}:slot:{slot}"
            if await store.claim(slot_key, DEVICE_TTL) == 0:
                await store.set(slot_key, json.dumps(device), ttl=DEVICE_TTL)
                session_id = secrets.token_urlsafe(32)
                await store.set(self.key(user) + ":active", digest(session_id), ttl=DEVICE_TTL)
                await store.delete(key)
                await self._event(user, "registered", {"device_id": device["id"]})
                return {"user_id": user, "device_token": credential, "device_id": device["id"],
                        "device_session": session_id}
        raise HTTPException(409, "Device limit reached; revoke a device first")

    async def revoke(self, *, user_id, device_id):
        store = self.store()
        for slot in range(self.max_devices):
            key = f"{self.key(user_id)}:slot:{slot}"
            raw = await store.get(key)
            if raw and raw not in ("1", 1) and json.loads(raw)["id"] == device_id:
                await store.delete(key)
                await self._event(user_id, "revoked", {"device_id": device_id})
                return True
        return False


class TrustedDeviceMiddleware(HTTPPolicy):
    """Require an enrolled device credential on authenticated requests."""
    @classmethod
    def configure_app(cls, app, options):
        settings = {k: v for k, v in options.items() if k not in {"auth", "identity_field", "exclude_paths"}}
        app._device_service = DeviceService(**settings)

    def __init__(self, app, *, auth, identity_field="sub", exclude_paths=(), **options):
        super().__init__(app)
        self.auth, self.field, self.exclude = auth, identity_field, set(exclude_paths)

    async def http(self, scope, receive, send):
        from .policies import current_app
        if scope["path"] in self.exclude:
            return await self.app(scope, receive, send)
        app = current_app()
        person = await identity(self.auth, scope, receive)
        uid = subject(person, self.field)
        if uid is None:
            return await _json(send, 401, "Authentication required")
        request = __import__("lenapi.request", fromlist=["Request"]).Request(scope, receive)
        credential = request.cookies.get("device_token") or request.headers.get("x-device-token")
        session_id = person.get("device_session") if isinstance(person, dict) else getattr(person, "device_session", None)
        if not await app.devices.trusted(uid, credential, session_id=session_id):
            return await _json(send, 403, "Trusted device required")
        return await self.app(scope, receive, send)
