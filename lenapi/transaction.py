"""Explicit transaction contexts for LenAPI ORM operations."""

from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar
import inspect

from .database import AsyncDatabase, Database
from .models import (
    _current_atomic_session,
    reset_current_atomic_session,
    reset_current_session,
    reset_current_async_session,
    set_current_atomic_session,
    set_current_session,
    set_current_async_session,
)


_commit_callback_frames: ContextVar[tuple[tuple[str, list], ...]] = ContextVar(
    "lenapi_commit_callback_frames", default=()
)


def _run_sync_callbacks(callbacks):
    for callback, args, kwargs in callbacks:
        result = callback(*args, **kwargs)
        if inspect.isawaitable(result):
            if inspect.iscoroutine(result):
                result.close()
            raise TypeError(
                "Async on_commit callbacks require async with transaction.atomic(...)"
            )


async def _run_async_callbacks(callbacks):
    for callback, args, kwargs in callbacks:
        result = callback(*args, **kwargs)
        if inspect.isawaitable(result):
            await result


def on_commit(callback, *args, **kwargs):
    """Run a callback after the active atomic transaction commits.

    The callback runs immediately when no LenAPI atomic block is active. With
    nested blocks, it waits for the outer transaction and is discarded if the
    block in which it was registered rolls back.
    """
    if not callable(callback):
        raise TypeError("on_commit requires a callable callback")
    frames = _commit_callback_frames.get()
    if frames:
        frames[-1][1].append((callback, args, kwargs))
        return None
    return callback(*args, **kwargs)


@contextmanager
def _sync_atomic(database: Database):
    """Run synchronous LenAPI model writes in one commit/rollback unit."""
    active = _current_atomic_session.get()
    if active is not None:
        if active.bind is not database.engine:
            raise RuntimeError("Nested atomic blocks must use the same database")
        parent_frames = _commit_callback_frames.get()
        callbacks = []
        callback_token = _commit_callback_frames.set(
            parent_frames + (("sync", callbacks),)
        )
        try:
            with active.begin_nested():
                yield
        except BaseException:
            _commit_callback_frames.reset(callback_token)
            raise
        else:
            _commit_callback_frames.reset(callback_token)
            if parent_frames:
                parent_frames[-1][1].extend(callbacks)
            else:
                _run_sync_callbacks(callbacks)
        return

    # Keep committed model values readable after this short-lived session closes.
    session = database.session_factory(expire_on_commit=False)
    session_token = set_current_session(session)
    atomic_token = set_current_atomic_session(session)
    callbacks = []
    callback_token = _commit_callback_frames.set((("sync", callbacks),))
    try:
        with session.begin():
            yield
    except BaseException:
        _commit_callback_frames.reset(callback_token)
        raise
    else:
        _commit_callback_frames.reset(callback_token)
        _run_sync_callbacks(callbacks)
    finally:
        reset_current_atomic_session(atomic_token)
        reset_current_session(session_token)
        session.close()


@asynccontextmanager
async def _async_atomic(database: AsyncDatabase):
    """Run asynchronous LenAPI model writes in one commit/rollback unit."""
    active = _current_atomic_session.get()
    if active is not None:
        if getattr(active, "bind", None) is not database.engine:
            raise RuntimeError("Nested atomic blocks must use the same database")
        parent_frames = _commit_callback_frames.get()
        callbacks = []
        callback_token = _commit_callback_frames.set(
            parent_frames + (("async", callbacks),)
        )
        try:
            async with active.begin_nested():
                yield
        except BaseException:
            _commit_callback_frames.reset(callback_token)
            raise
        else:
            _commit_callback_frames.reset(callback_token)
            if parent_frames:
                parent_frames[-1][1].extend(callbacks)
            else:
                await _run_async_callbacks(callbacks)
        return

    session = database.session()
    session_token = set_current_async_session(session)
    atomic_token = set_current_atomic_session(session)
    callbacks = []
    callback_token = _commit_callback_frames.set((("async", callbacks),))
    try:
        async with session.begin():
            yield
    except BaseException:
        _commit_callback_frames.reset(callback_token)
        raise
    else:
        _commit_callback_frames.reset(callback_token)
        await _run_async_callbacks(callbacks)
    finally:
        reset_current_atomic_session(atomic_token)
        reset_current_async_session(session_token)
        await session.close()


class _Transaction:
    """Namespace matching the familiar ``transaction.atomic(database)`` API."""

    @staticmethod
    def atomic(database):
        if isinstance(database, Database):
            return _sync_atomic(database)
        if isinstance(database, AsyncDatabase):
            return _async_atomic(database)
        raise TypeError("transaction.atomic() requires a LenAPI Database or AsyncDatabase")

    on_commit = staticmethod(on_commit)


transaction = _Transaction()
