"""Persistent, application-managed suspicious IP directory."""

import asyncio
import ipaddress
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import MetaData, delete, insert, select, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from .models import SuspiciousIP
from .project import project_object_name
from .security_store import SecurityStoreUnavailable

log = logging.getLogger(__name__)


def normalize_ip(value):
    address = ipaddress.ip_address(value)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return str(address)


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class IPDirectory:
    """Manage flagged addresses in the application's migrated SQL database."""

    def __init__(self, database, *, namespace=None):
        if database is None:
            raise ValueError("IPDirectory requires a configured SQL database")
        self.engine = database.engine
        self.table = SuspiciousIP.__table__
        name = project_object_name("lenapi_suspicious_ips", namespace=namespace or "")
        if self.table.name != name:
            self.table = self.table.to_metadata(MetaData(), name=name)

    async def _run(self, operation, *args):
        try:
            return await asyncio.to_thread(operation, *args)
        except SQLAlchemyError as exc:
            raise SecurityStoreUnavailable("IP directory unavailable; check database migrations") from exc

    async def add(self, ip_address, *, reason="", risk_score=100, ttl_seconds=None):
        address = normalize_ip(ip_address)
        if not isinstance(reason, str) or len(reason) > 500:
            raise ValueError("reason must be at most 500 characters")
        if type(risk_score) is not int or not 1 <= risk_score <= 100:
            raise ValueError("risk_score must be between 1 and 100")
        if ttl_seconds is not None and (type(ttl_seconds) is not int or ttl_seconds < 1):
            raise ValueError("ttl_seconds must be a positive integer or None")
        now = _now()
        values = dict(reason=reason, risk_score=risk_score, is_active=True,
                      expires_at=now + timedelta(seconds=ttl_seconds) if ttl_seconds else None)

        def save():
            table = self.table
            try:
                with self.engine.begin() as connection:
                    result = connection.execute(update(table).where(table.c.ip_address == address).values(**values))
                    if not result.rowcount:
                        connection.execute(insert(table).values(ip_address=address, created_at=now, **values))
            except IntegrityError:
                # A concurrent insertion may have created the same address.
                with self.engine.begin() as connection:
                    result = connection.execute(update(table).where(table.c.ip_address == address).values(**values))
                    if not result.rowcount:
                        raise
        await self._run(save)

    async def get(self, ip_address, *, active_only=True):
        address = normalize_ip(ip_address)
        def read():
            with self.engine.connect() as connection:
                row = connection.execute(select(self.table).where(self.table.c.ip_address == address)).mappings().first()
                if row is None:
                    return None
                if active_only and (not row["is_active"] or
                                    (row["expires_at"] is not None and row["expires_at"] <= _now())):
                    return None
                return dict(row)
        return await self._run(read)

    async def flag(self, ip_address, *, reason, risk_score=100, ttl_seconds=300):
        """Automatically flag an address without overwriting an active/manual entry."""
        address = normalize_ip(ip_address)
        if not isinstance(reason, str) or not 1 <= len(reason) <= 500:
            raise ValueError("reason must contain 1 to 500 characters")
        if type(risk_score) is not int or not 1 <= risk_score <= 100:
            raise ValueError("risk_score must be between 1 and 100")
        if type(ttl_seconds) is not int or ttl_seconds < 1:
            raise ValueError("ttl_seconds must be a positive integer")
        now = _now()
        values = dict(reason=reason, risk_score=risk_score, is_active=True,
                      expires_at=now + timedelta(seconds=ttl_seconds))

        def save():
            table = self.table
            try:
                with self.engine.begin() as connection:
                    result = connection.execute(update(table).where(
                        table.c.ip_address == address, table.c.is_active.is_(True),
                        table.c.expires_at.is_not(None), table.c.expires_at <= now,
                    ).values(**values))
                    if result.rowcount:
                        return True
                    connection.execute(insert(table).values(ip_address=address, created_at=now, **values))
                    return True
            except IntegrityError:
                # Keep existing active, permanent or manually disabled entries unchanged.
                return False
        return await self._run(save)

    async def remove(self, ip_address):
        address = normalize_ip(ip_address)
        def remove():
            with self.engine.begin() as connection:
                return connection.execute(delete(self.table).where(self.table.c.ip_address == address)).rowcount > 0
        return await self._run(remove)

    async def list(self, *, limit=50, offset=0):
        if type(limit) is not int or not 1 <= limit <= 500 or type(offset) is not int or offset < 0:
            raise ValueError("limit must be 1–500 and offset must be non-negative")
        def read():
            with self.engine.connect() as connection:
                rows = connection.execute(select(self.table).order_by(self.table.c.id).limit(limit).offset(offset))
                return [dict(row) for row in rows.mappings()]
        return await self._run(read)


class IPReputationMiddleware:
    """Apply the directory to HTTP requests. Flagged addresses are denied by default."""

    def __init__(self, app, *, directory, block=True, auto_add=False,
                 auto_add_threshold=90, auto_add_ttl=300):
        if type(auto_add_threshold) is not int or not 1 <= auto_add_threshold <= 100:
            raise ValueError("auto_add_threshold must be between 1 and 100")
        if type(auto_add_ttl) is not int or auto_add_ttl < 1:
            raise ValueError("auto_add_ttl must be a positive integer")
        self.app, self.directory, self.block = app, directory, block
        self.auto_add, self.threshold, self.ttl = auto_add, auto_add_threshold, auto_add_ttl

    async def __call__(self, scope, receive, send):
        from .response import JSONResponse
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        scope.setdefault("state", {})
        client = scope.get("client")
        try:
            entry = await self.directory.get(client[0]) if client else None
        except ValueError:
            entry = None
        except SecurityStoreUnavailable:
            return await JSONResponse({"detail": "IP security storage unavailable"}, status_code=503)(scope, receive, send)
        if entry:
            scope.setdefault("state", {})["ip_security_risk"] = entry["risk_score"]
            if self.block:
                return await JSONResponse({"detail": "Request denied by security policy"}, status_code=403)(scope, receive, send)
        async def observe(message):
            if self.auto_add and client and not entry and message["type"] == "http.response.start":
                state = scope.get("state", {})
                score = state.get("bot_risk_score", 0)
                policy_score = state.get("risk_score", {})
                if isinstance(policy_score, dict) and type(policy_score.get("score")) is int:
                    score = max(score, policy_score["score"]) if type(score) is int else policy_score["score"]
                if type(score) is int and self.threshold <= score <= 100:
                    try:
                        await self.directory.flag(client[0], reason="Automatic middleware risk assessment",
                                                  risk_score=score, ttl_seconds=self.ttl)
                    except (SecurityStoreUnavailable, ValueError):
                        log.warning("Could not record automatic IP flag")
            await send(message)
        return await self.app(scope, receive, observe)
