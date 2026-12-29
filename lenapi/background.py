"""Small in-process background task support for route handlers."""

import asyncio
import inspect
import json
import math
import threading
import time
import uuid
from collections.abc import Callable

from sqlalchemy import and_, or_, select, update
from sqlalchemy.exc import IntegrityError
import hashlib
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from .models import BACKGROUND_JOBS_TABLE
from .models import (
    reset_current_async_session,
    reset_current_database_backend,
    reset_current_session,
    set_current_async_session,
    set_current_database_backend,
    set_current_session,
)

from .logging import get_logger

logger = get_logger("background")

_MEMORY_QUEUE_LOCK = threading.RLock()
_MEMORY_QUEUE_JOBS: dict[str, dict[str, dict]] = {}


def cleanup_memory_jobs():
    """Remove completed jobs after their retention period."""
    now = time.time()
    with _MEMORY_QUEUE_LOCK:
        for jobs in _MEMORY_QUEUE_JOBS.values():
            expired = [
                key for key, job in jobs.items()
                if job["status"] in {"done", "failed", "cancelled"}
                and job.get("completed_at") is not None
                and job["completed_at"] + job.get("retention_seconds", 3600) <= now
            ]
            for key in expired:
                jobs.pop(key, None)


class BackgroundTasks:
    """Collect functions to run after the response body has been sent."""

    def __init__(self, *, session_factory=None, async_session_factory=None,
                 database_backend: str | None = None) -> None:
        self._tasks: list[tuple[Callable, tuple, dict]] = []
        self._session_factory = session_factory
        self._async_session_factory = async_session_factory
        self._database_backend = database_backend

    def add_task(self, function: Callable, *args, **kwargs) -> None:
        if not callable(function):
            raise TypeError("background task must be callable")
        self._tasks.append((function, args, kwargs))

    async def run(self) -> None:
        tasks, self._tasks = self._tasks, []
        for function, args, kwargs in tasks:
            try:
                if inspect.iscoroutinefunction(function):
                    # Async handlers run on this event-loop thread, so create
                    # their independent sessions and bind them to this context.
                    session = self._session_factory() if self._session_factory else None
                    async_session = (
                        self._async_session_factory() if self._async_session_factory else None
                    )
                    session_token = set_current_session(session) if session is not None else None
                    async_session_token = (
                        set_current_async_session(async_session)
                        if async_session is not None else None
                    )
                    backend_token = (
                        set_current_database_backend(self._database_backend)
                        if self._database_backend is not None else None
                    )
                    try:
                        await function(*args, **kwargs)
                    finally:
                        if backend_token is not None:
                            reset_current_database_backend(backend_token)
                        if async_session_token is not None:
                            reset_current_async_session(async_session_token)
                        if session_token is not None:
                            reset_current_session(session_token)
                        if session is not None:
                            session.close()
                        if async_session is not None:
                            await async_session.close()
                else:
                    def invoke_sync_task():
                        # SQLAlchemy sessions are thread-affine for several
                        # drivers (including SQLite), so construct, use, and
                        # close the task session in the same worker thread.
                        session = self._session_factory() if self._session_factory else None
                        session_token = set_current_session(session) if session is not None else None
                        backend_token = (
                            set_current_database_backend(self._database_backend)
                            if self._database_backend is not None else None
                        )
                        try:
                            return function(*args, **kwargs)
                        finally:
                            if backend_token is not None:
                                reset_current_database_backend(backend_token)
                            if session_token is not None:
                                reset_current_session(session_token)
                            if session is not None:
                                session.close()

                    result = await asyncio.to_thread(invoke_sync_task)
                    if inspect.isawaitable(result):
                        await result
            except Exception:
                logger.exception("Background task %r failed", function)


class BackgroundQueue:
    """A database-, Redis-, or in-memory-cache-backed queue with an async worker.

    Import/register the same task functions in the API and worker process. Jobs
    use JSON-compatible positional and keyword arguments, and delivery is at
    least once, so handlers should be idempotent.
    """

    def __init__(self, database=None, *, backend: str = "database", redis_url: str | None = None,
                 queue_name: str = "default", max_attempts: int = 3, retry_delay: float = 5,
                 lease_seconds: float = 60) -> None:
        backend = backend.lower()
        if backend in {"cache", "system", "system_cache"}:
            backend = "memory"
        if backend not in {"database", "redis", "memory"}:
            raise ValueError("BackgroundQueue backend must be 'database', 'redis', or 'memory'/'cache'")
        if backend == "database" and (database is None or not hasattr(database, "engine")):
            raise ValueError("Database BackgroundQueue requires a configured lenApi Database")
        if backend == "redis" and not redis_url:
            raise ValueError("Redis BackgroundQueue requires redis_url")
        if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or max_attempts < 1:
            raise ValueError("max_attempts must be a positive integer")
        if retry_delay < 0 or lease_seconds <= 0:
            raise ValueError("retry_delay must be non-negative and lease_seconds must be positive")
        self.backend = backend
        self.database = database
        self.engine = database.engine if database is not None else None
        self.max_attempts = max_attempts
        self.retry_delay = float(retry_delay)
        self.lease_seconds = float(lease_seconds)
        self._tasks: dict[str, Callable] = {}
        self._schedules = {}
        self.queue_name = queue_name
        self._memory_jobs = _MEMORY_QUEUE_JOBS.setdefault(queue_name, {})
        self._stream = f"lenapi:jobs:{queue_name}"
        self._group = f"lenapi-workers:{queue_name}"
        self._consumer = uuid.uuid4().hex
        self._redis = None
        self._email_service = None
        self._next_email_cleanup = 0
        if backend == "redis":
            try:
                from redis.asyncio import Redis
            except ImportError as exc:
                raise ImportError("Redis BackgroundQueue requires `pip install 'lenapi[redis]'`") from exc
            self._redis = Redis.from_url(redis_url, decode_responses=True)

    def task(self, name: str | None = None):
        """Register a worker handler with ``@queue.task('send_email')``."""
        def register(function):
            task_name = name or f"{function.__module__}.{function.__name__}"
            if not task_name or len(task_name) > 200:
                raise ValueError("task names must contain 1 to 200 characters")
            if task_name in self._tasks and self._tasks[task_name] is not function:
                raise ValueError(f"A background task named {task_name!r} is already registered")
            self._tasks[task_name] = function
            return function
        return register

    def every(self, *, seconds=0, minutes=0, hours=0, days=0,
              name=None, run_immediately=False, args=(), kwargs=None):
        """Register an interval job with `@queue.every(minutes=5)`."""
        units = (seconds, minutes, hours, days)
        if any(isinstance(v, bool) or not isinstance(v, (int, float))
               or not math.isfinite(v) or v < 0 for v in units):
            raise ValueError("Schedule intervals must be finite non-negative numbers")
        interval = seconds + minutes * 60 + hours * 3600 + days * 86400
        if interval < 1:
            raise ValueError("Schedule interval must be at least one second")
        def register(function):
            task_name = name or f"{function.__module__}.{function.__name__}"
            self.task(task_name)(function)
            if task_name in self._schedules:
                raise ValueError(f"Schedule {task_name!r} already registered")
            now = time.time()
            self._schedules[task_name] = {
                "interval": interval, "next_due": now if run_immediately else
                (math.floor(now / interval) + 1) * interval,
                "args": tuple(args), "kwargs": dict(kwargs or {}),
            }
            return function
        return register

    def daily_at(self, at: str, *, timezone="UTC", name=None, args=(), kwargs=None):
        """Register a daily local-time job, for example @queue.daily_at("09:00")."""
        try:
            clock = datetime.strptime(at, "%H:%M").time()
            zone = ZoneInfo(timezone)
        except (ValueError, TypeError, KeyError) as exc:
            raise ValueError("Use HH:MM and a valid IANA timezone") from exc

        def next_time(now):
            local = datetime.fromtimestamp(now, zone)
            candidate = datetime.combine(local.date(), clock, tzinfo=zone)
            if candidate.timestamp() <= now:
                candidate = datetime.combine(local.date() + timedelta(days=1), clock, tzinfo=zone)
            return candidate.timestamp()

        def register(function):
            task_name = name or f"{function.__module__}.{function.__name__}"
            self.task(task_name)(function)
            if task_name in self._schedules:
                raise ValueError(f"Schedule {task_name!r} already registered")
            self._schedules[task_name] = {
                "daily": True, "next_time": next_time, "next_due": next_time(time.time()),
                "args": tuple(args), "kwargs": dict(kwargs or {}),
            }
            return function
        return register

    def cron(self, expression: str, *, timezone="UTC", name=None, args=(), kwargs=None):
        """Register a five-field cron schedule with the background worker."""
        from .cron import CronExpression
        cron = CronExpression(expression, timezone)
        next_due = cron.next_after(time.time())

        def register(function):
            task_name = name or f"{function.__module__}.{function.__name__}"
            self.task(task_name)(function)
            if task_name in self._schedules:
                raise ValueError(f"Schedule {task_name!r} already registered")
            self._schedules[task_name] = {
                "daily": True, "next_time": cron.next_after, "next_due": next_due,
                "args": tuple(args), "kwargs": dict(kwargs or {}),
            }
            return function
        return register

    async def schedule_due(self, *, now=None) -> int:
        """Enqueue due intervals once per time slot across workers.

        Missed intervals are skipped. Intervals are aligned to Unix time.
        """
        now = time.time() if now is None else now
        count = 0
        for name, schedule in self._schedules.items():
            if now < schedule["next_due"]:
                continue
            if schedule.get("daily"):
                slot = schedule["next_due"]
                raw = f"{self.queue_name}:{name}:daily:{slot}".encode()
                next_due = schedule["next_time"](now)
            else:
                interval = schedule["interval"]
                slot = math.floor(now / interval)
                raw = f"{self.queue_name}:{name}:{interval}:{slot}".encode()
                next_due = (slot + 1) * interval
            # Stable job IDs allow database uniqueness to coordinate workers.
            job_id = hashlib.sha256(raw).hexdigest()[:32]
            try:
                result = await self._enqueue(name, schedule["args"], schedule["kwargs"],
                                             0, job_id=job_id)
            except IntegrityError:
                if self.backend == "redis" or await self.status(job_id) is None:
                    raise
            else:
                if result is not None:
                    count += 1
            schedule["next_due"] = next_due
        return count

    async def enqueue(self, task_name: str, *args, delay_seconds: float = 0, **kwargs) -> str:
        """Queue a named task and return its job ID.

        ``delay_seconds`` sets the earliest time the job can be claimed. It is
        queue metadata and is not passed to the registered task function.
        """
        return await self._enqueue(task_name, args, kwargs, delay_seconds)

    async def _enqueue(self, task_name, args, kwargs, delay_seconds, *, job_id=None):
        if not isinstance(task_name, str) or not task_name or len(task_name) > 200:
            raise ValueError("task_name must contain 1 to 200 characters")
        if (
            isinstance(delay_seconds, bool)
            or not isinstance(delay_seconds, (int, float))
            or not math.isfinite(delay_seconds)
            or delay_seconds < 0
        ):
            raise ValueError("delay_seconds must be a finite, non-negative number")
        payload = {"args": args, "kwargs": kwargs}
        encoded = json.dumps(payload, separators=(",", ":"))
        scheduled = job_id is not None
        job_id = job_id or uuid.uuid4().hex
        now = time.time()
        available_at = now + delay_seconds

        if self.backend == "memory":
            with _MEMORY_QUEUE_LOCK:
                if scheduled and job_id in self._memory_jobs:
                    raise IntegrityError("duplicate scheduled job", None, None)
                self._memory_jobs[job_id] = {
                    "job_id": job_id,
                    "task_name": task_name,
                    "payload": json.loads(encoded),
                    "status": "queued",
                    "attempts": 0,
                    "available_at": available_at,
                    "locked_until": None,
                    "last_error": None,
                    "created_at": now,
                    "completed_at": None,
                }
            return job_id

        if self.backend == "redis":
            if scheduled:
                # Atomically deduplicate and publish the scheduled job.
                script = """
                if not redis.call('SET', KEYS[3], '1', 'NX', 'EX', ARGV[5]) then
                    return 0
                end
                local id = redis.call('XADD', KEYS[1], '*', 'job_id', ARGV[1],
                    'task_name', ARGV[2], 'payload', ARGV[3], 'attempts', '0',
                    'available_at', ARGV[4])
                redis.call('HSET', KEYS[2], 'status', 'queued', 'attempts', '0',
                    'task_name', ARGV[2], 'stream_id', id, 'last_error', '')
                return 1
                """
                added = await self._redis.eval(
                    script, 3, self._stream, self._redis_state_key(job_id),
                    f"{self._stream}:scheduled:{job_id}", job_id, task_name,
                    encoded, str(available_at), "604800",
                )
                if not added:
                    return None
                return job_id
            script = """
            local id = redis.call('XADD', KEYS[1], '*', 'job_id', ARGV[1],
                'task_name', ARGV[2], 'payload', ARGV[3], 'attempts', '0',
                'available_at', ARGV[4])
            redis.call('HSET', KEYS[2], 'status', 'queued', 'attempts', '0',
                'task_name', ARGV[2], 'stream_id', id, 'last_error', '',
                'available_at', ARGV[4], 'created_at', ARGV[5], 'email_scheduled', ARGV[6])
            return id
            """
            email_scheduled = self._email_scheduled(payload)
            await self._redis.eval(script, 2, self._stream, self._redis_state_key(job_id),
                                   job_id, task_name, encoded, str(available_at), str(now),
                                   "1" if email_scheduled else "0")
            return job_id

        def insert_job():
            with self.engine.begin() as connection:
                connection.execute(BACKGROUND_JOBS_TABLE.insert().values(
                    job_id=job_id,
                    task_name=task_name,
                    payload=json.loads(encoded),
                    status="queued",
                    attempts=0,
                    available_at=available_at,
                    created_at=now,
                ))

        await asyncio.to_thread(insert_job)
        return job_id

    @staticmethod
    def _email_scheduled(payload):
        try:
            return bool(payload["args"][0].get("_scheduled", False))
        except (KeyError, IndexError, TypeError, AttributeError):
            return False

    async def email_job_status(self, job_id):
        state = await self._raw_status(job_id)
        if not state or state.get("task_name") != "lenapi.email.send":
            return None
        status = state["status"]
        scheduled = str(state.get("email_scheduled", "")) == "1" or self._email_scheduled(
            self._status_payload(state) or {})
        if status == "queued" and scheduled:
            status = "scheduled"
        status = {"running": "processing", "done": "sent"}.get(status, status)
        return {"job_id": job_id, "status": status, "attempts": int(state.get("attempts", 0)),
                "scheduled_at": float(state["available_at"]) if scheduled and state.get("available_at") else None}

    @staticmethod
    def _status_payload(state):
        payload = state.get("payload")
        return json.loads(payload) if isinstance(payload, str) else payload

    async def retained_email_payload(self, job_id):
        state = await self._raw_status(job_id)
        if not state or state.get("task_name") != "lenapi.email.send" or state["status"] not in ("done", "failed"):
            return None
        if self._email_service is None:
            return None
        completed = float(state.get("completed_at") or 0)
        retention = self._email_service.retention(state["status"] == "done")
        if not retention or not completed or time.time() >= completed + retention:
            return None
        payload = self._status_payload(state)
        return payload if payload and payload.get("args") else None

    async def cancel_email_job(self, job_id, *, scheduled=None):
        if not isinstance(job_id, str) or not job_id or len(job_id) > 36:
            return None
        if self.backend == "redis":
            script = """
            if redis.call('HGET', KEYS[1], 'task_name') ~= 'lenapi.email.send' then return 0 end
            local status = redis.call('HGET', KEYS[1], 'status')
            if status == 'cancelled' then return 1 end
            if status ~= 'queued' then return 2 end
            if ARGV[1] ~= 'any' and (redis.call('HGET', KEYS[1], 'email_scheduled') or '0') ~= ARGV[1] then return 2 end
            local id = redis.call('HGET', KEYS[1], 'stream_id')
            redis.call('HSET', KEYS[1], 'status', 'cancelled', 'completed_at', ARGV[2])
            redis.call('HDEL', KEYS[1], 'payload', 'last_error')
            if id then redis.call('XDEL', KEYS[2], id) end
            redis.call('EXPIRE', KEYS[1], 3600)
            return 1
            """
            value = "any" if scheduled is None else ("1" if scheduled else "0")
            result = await self._redis.eval(script, 2, self._redis_state_key(job_id), self._stream,
                                            value, str(time.time()))
            return {0: None, 1: "cancelled", 2: "conflict"}[result]
        if self.backend == "memory":
            with _MEMORY_QUEUE_LOCK:
                job = self._memory_jobs.get(job_id)
                if not job or job["task_name"] != "lenapi.email.send":
                    return None
                if job["status"] == "cancelled":
                    return "cancelled"
                if job["status"] != "queued" or (scheduled is not None and
                        self._email_scheduled(job["payload"]) != scheduled):
                    return "conflict"
                job.update(status="cancelled", payload={"args": [], "kwargs": {}},
                           completed_at=time.time(), last_error=None)
                return "cancelled"

        def cancel():
            table = BACKGROUND_JOBS_TABLE
            with self.engine.begin() as connection:
                row = connection.execute(select(table).where(table.c.job_id == job_id,
                    table.c.task_name == "lenapi.email.send")).mappings().first()
                if row is None:
                    return None
                if row["status"] == "cancelled":
                    return "cancelled"
                if row["status"] != "queued" or (scheduled is not None and
                        self._email_scheduled(row["payload"]) != scheduled):
                    return "conflict"
                changed = connection.execute(update(table).where(table.c.job_id == job_id,
                    table.c.status == "queued").values(status="cancelled",
                    payload={"args": [], "kwargs": {}}, completed_at=time.time(), last_error=None))
                return "cancelled" if changed.rowcount else "conflict"
        return await asyncio.to_thread(cancel)

    async def _cleanup_email(self):
        if self._email_service is None or time.time() < self._next_email_cleanup:
            return
        now = time.time()
        self._next_email_cleanup = now + 30
        from sqlalchemy import delete
        for status, success in (("done", True), ("failed", False), ("cancelled", True)):
            retention = self._email_service.retention(success) if status == "done" else (
                self._email_service.retention(False) if status == "failed" else 3600)
            # Keep only non-sensitive status metadata for a short period.
            cutoff = now - max(3600, retention)
            if self.backend == "memory":
                with _MEMORY_QUEUE_LOCK:
                    expired = [key for key, job in self._memory_jobs.items()
                        if job["task_name"] == "lenapi.email.send" and job["status"] == status
                        and (job.get("completed_at") or now) <= cutoff]
                    for key in expired:
                        self._memory_jobs.pop(key, None)
                    if status in ("done", "failed"):
                        for job in self._memory_jobs.values():
                            if (job["task_name"] == "lenapi.email.send" and job["status"] == status
                                    and (job.get("completed_at") or now) + retention <= now):
                                job["payload"] = {"args": [], "kwargs": {}}
            elif self.backend == "database":
                def clean(status=status, retention=retention, cutoff=cutoff):
                    table = BACKGROUND_JOBS_TABLE
                    with self.engine.begin() as connection:
                        base = and_(table.c.task_name == "lenapi.email.send", table.c.status == status)
                        connection.execute(update(table).where(base, table.c.completed_at <= now - retention)
                            .values(payload={"args": [], "kwargs": {}}))
                        connection.execute(delete(table).where(base, table.c.completed_at <= cutoff))
                await asyncio.to_thread(clean)
        # Redis applies expiry to retained payload state on completion.


    def _claim(self):
        now = time.time()
        table = BACKGROUND_JOBS_TABLE
        ready = and_(table.c.status == "queued", table.c.available_at <= now)
        expired = and_(table.c.status == "running", table.c.locked_until <= now)
        with self.engine.begin() as connection:
            row = connection.execute(select(table).where(or_(ready, expired))
                .order_by(table.c.available_at, table.c.created_at).limit(1)
                .with_for_update(skip_locked=True)).mappings().first()
            if row is None:
                return None
            attempts = row["attempts"] + 1
            changed = connection.execute(update(table).where(table.c.job_id == row["job_id"],
                table.c.attempts == row["attempts"], or_(ready, expired)).values(
                    status="running", attempts=attempts, locked_until=now + self.lease_seconds))
            return {**row, "attempts": attempts} if changed.rowcount else None

    def _claim_memory(self):
        now = time.time()
        with _MEMORY_QUEUE_LOCK:
            eligible = [job for job in self._memory_jobs.values()
                if (job["status"] == "queued" and job["available_at"] <= now)
                or (job["status"] == "running" and (job["locked_until"] or 0) <= now)]
            if not eligible:
                return None
            job = min(eligible, key=lambda item: (item["available_at"], item["created_at"]))
            job.update(status="running", attempts=job["attempts"] + 1,
                       locked_until=now + self.lease_seconds, last_error=None)
            return dict(job)

    def _terminal_payload(self, task_name, payload, success):
        if task_name == "lenapi.email.send" and self._email_service is not None:
            return self._email_service.completion_payload(payload, success)
        return payload

    def _finish_memory(self, job, *, error=None, retries=None, delay=None):
        now = time.time()
        with _MEMORY_QUEUE_LOCK:
            current = self._memory_jobs.get(job["job_id"])
            if not current or current["status"] != "running" or current["attempts"] != job["attempts"]:
                return
            current["locked_until"] = None
            if error is not None and job["attempts"] <= retries:
                current.update(status="queued", available_at=now + delay * job["attempts"], last_error=error[:4000])
            else:
                retention = 3600
                if job["task_name"] == "lenapi.email.send" and self._email_service:
                    retention = max(retention, self._email_service.retention(error is None))
                current.update(status="done" if error is None else "failed", completed_at=now,
                    retention_seconds=retention,
                    last_error=None if error is None else error[:4000],
                    payload=self._terminal_payload(job["task_name"], job["payload"], error is None))

    def _redis_state_key(self, job_id: str) -> str:
        return f"lenapi:job-status:{self.queue_name}:{job_id}"

    async def _ensure_redis_group(self):
        try:
            await self._redis.xgroup_create(self._stream, self._group, id="0", mkstream=True)
        except Exception as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    async def _claim_redis(self):
        await self._ensure_redis_group()
        claimed = await self._redis.xautoclaim(self._stream, self._group, self._consumer,
            min_idle_time=max(1, int(self.lease_seconds * 1000)), start_id="0-0", count=1)
        messages = claimed[1] if len(claimed) > 1 else []
        if not messages:
            response = await self._redis.xreadgroup(self._group, self._consumer,
                                                    {self._stream: ">"}, count=1)
            messages = response[0][1] if response else []
        if not messages:
            return None
        stream_id, fields = messages[0]
        key = self._redis_state_key(fields["job_id"])
        # Claim, cancellation and retry publication all compare the current
        # stream ID. A stale worker cannot change a newer claim's state.
        script = """
        local status = redis.call('HGET', KEYS[2], 'status')
        local id = redis.call('HGET', KEYS[2], 'stream_id')
        if not status or id ~= ARGV[1] or (status ~= 'queued' and status ~= 'running') then
            redis.call('XACK', KEYS[1], ARGV[2], ARGV[1])
            redis.call('XDEL', KEYS[1], ARGV[1])
            return -1
        end
        if tonumber(ARGV[3]) < tonumber(ARGV[4]) then
            local nextid = redis.call('XADD', KEYS[1], '*', 'job_id', ARGV[5],
                'task_name', ARGV[6], 'payload', ARGV[7], 'attempts', ARGV[8],
                'available_at', ARGV[4])
            redis.call('XACK', KEYS[1], ARGV[2], ARGV[1])
            redis.call('XDEL', KEYS[1], ARGV[1])
            redis.call('HSET', KEYS[2], 'stream_id', nextid, 'status', 'queued')
            return 0
        end
        local attempt = redis.call('HINCRBY', KEYS[2], 'attempts', 1)
        redis.call('HSET', KEYS[2], 'status', 'running', 'owner', ARGV[9], 'last_error', '')
        return attempt
        """
        now = time.time()
        attempt = await self._redis.eval(script, 2, self._stream, key, stream_id, self._group,
            str(now), fields.get("available_at", "0"), fields["job_id"], fields["task_name"],
            fields["payload"], fields.get("attempts", "0"), self._consumer)
        if attempt <= 0:
            return None
        return {"stream_id": stream_id, "job_id": fields["job_id"], "task_name": fields["task_name"],
                "payload": json.loads(fields["payload"]), "attempts": int(attempt)}

    async def _finish_redis(self, job, *, error=None, retries=0, delay=0):
        now = time.time()
        retry = error is not None and job["attempts"] <= retries
        status = "queued" if retry else ("done" if error is None else "failed")
        payload = self._terminal_payload(job["task_name"], job["payload"], error is None) if not retry else job["payload"]
        retention = (self._email_service.retention(error is None)
                     if self._email_service and job["task_name"] == "lenapi.email.send" and not retry else 0)
        script = """
        if redis.call('HGET', KEYS[2], 'status') ~= 'running'
            or redis.call('HGET', KEYS[2], 'owner') ~= ARGV[1]
            or redis.call('HGET', KEYS[2], 'attempts') ~= ARGV[2]
            or redis.call('HGET', KEYS[2], 'stream_id') ~= ARGV[3] then return 0 end
        if ARGV[4] == 'queued' then
            local id = redis.call('XADD', KEYS[1], '*', 'job_id', ARGV[5],
                'task_name', ARGV[6], 'payload', ARGV[7], 'attempts', ARGV[2],
                'available_at', ARGV[8])
            redis.call('HSET', KEYS[2], 'stream_id', id, 'status', 'queued',
                'available_at', ARGV[8], 'last_error', ARGV[9])
        else
            redis.call('HSET', KEYS[2], 'status', ARGV[4], 'completed_at', ARGV[10],
                'last_error', ARGV[9])
            if ARGV[11] ~= '' then redis.call('HSET', KEYS[2], 'payload', ARGV[11]) end
            redis.call('EXPIRE', KEYS[2], tonumber(ARGV[12]))
        end
        redis.call('HDEL', KEYS[2], 'owner')
        redis.call('XACK', KEYS[1], ARGV[13], ARGV[3])
        redis.call('XDEL', KEYS[1], ARGV[3])
        return 1
        """
        retained = json.dumps(payload) if not retry and retention and payload.get("args") else ""
        await self._redis.eval(script, 2, self._stream, self._redis_state_key(job["job_id"]),
            self._consumer, str(job["attempts"]), job["stream_id"], status, job["job_id"],
            job["task_name"], json.dumps(payload, separators=(",", ":")), str(now + delay * job["attempts"]),
            (error or "")[:4000], str(now), retained, str(max(1, retention) if retained else 3600), self._group)

    def _finish(self, job, *, error=None, retries=0, delay=0):
        now = time.time()
        if error is not None and job["attempts"] <= retries:
            values = {"status": "queued", "locked_until": None,
                "available_at": now + delay * job["attempts"], "last_error": error[:4000]}
        else:
            values = {"status": "done" if error is None else "failed", "locked_until": None,
                "completed_at": now, "last_error": None if error is None else error[:4000],
                "payload": self._terminal_payload(job["task_name"], job["payload"], error is None)}
        table = BACKGROUND_JOBS_TABLE
        with self.engine.begin() as connection:
            connection.execute(update(table).where(table.c.job_id == job["job_id"],
                table.c.status == "running", table.c.attempts == job["attempts"]).values(**values))

    async def run_once(self) -> bool:
        """Claim and execute one available job; return False when the queue is empty."""
        await self._cleanup_email()
        if self.backend == "redis":
            job = await self._claim_redis()
        elif self.backend == "memory":
            job = self._claim_memory()
        else:
            job = await asyncio.to_thread(self._claim)
        if job is None:
            return False
        error = None
        retries, delay = self.max_attempts - 1, self.retry_delay
        try:
            function = self._tasks[job["task_name"]]
            payload = job["payload"]
            if inspect.iscoroutinefunction(function):
                await function(*payload["args"], **payload["kwargs"])
            else:
                result = await asyncio.to_thread(function, *payload["args"], **payload["kwargs"])
                if inspect.isawaitable(result):
                    await result
        except Exception as exc:
            if job["task_name"] == "lenapi.email.send" and self._email_service:
                retries, delay = self._email_service.retry_policy(exc)
                error = f"Email delivery failed ({type(exc).__name__})"
                logger.warning("Email job %s failed (%s)", job["job_id"], type(exc).__name__)
            else:
                logger.exception("Background job %s (%s) failed", job["job_id"], job["task_name"])
                error = repr(exc)
        if self.backend == "redis":
            await self._finish_redis(job, error=error, retries=retries, delay=delay)
        elif self.backend == "memory":
            self._finish_memory(job, error=error, retries=retries, delay=delay)
        else:
            await asyncio.to_thread(self._finish, job, error=error, retries=retries, delay=delay)
        return True

    async def run_worker(self, *, poll_interval: float = 1, stop_event: asyncio.Event | None = None) -> None:
        """Keep processing jobs until ``stop_event`` is set."""
        if poll_interval <= 0:
            raise ValueError("poll_interval must be positive")
        while stop_event is None or not stop_event.is_set():
            await self.schedule_due()
            found_job = await self.run_once()
            if not found_job:
                try:
                    await asyncio.wait_for(
                        stop_event.wait() if stop_event is not None else asyncio.sleep(poll_interval),
                        timeout=poll_interval,
                    )
                except asyncio.TimeoutError:
                    pass

    async def status(self, job_id: str) -> dict | None:
        """Return job state without exposing email payloads."""
        state = await self._raw_status(job_id)
        if state and state.get("task_name") == "lenapi.email.send":
            state = dict(state)
            state.pop("payload", None)
        return state

    async def _raw_status(self, job_id: str) -> dict | None:
        if self.backend == "redis":
            state = await self._redis.hgetall(self._redis_state_key(job_id))
            if not state:
                return None
            if "attempts" in state:
                state["attempts"] = int(state["attempts"])
            return state

        if self.backend == "memory":
            with _MEMORY_QUEUE_LOCK:
                job = self._memory_jobs.get(job_id)
                return None if job is None else dict(job)

        def read_job():
            with self.engine.connect() as connection:
                row = connection.execute(
                    select(BACKGROUND_JOBS_TABLE).where(BACKGROUND_JOBS_TABLE.c.job_id == job_id)
                ).mappings().first()
                return None if row is None else dict(row)
        return await asyncio.to_thread(read_job)

    async def close(self) -> None:
        """Close the optional Redis client connection pool."""
        if self._redis is not None:
            await self._redis.aclose()
