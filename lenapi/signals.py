"""Explicit model lifecycle signals for LenAPI SQL models."""

from __future__ import annotations

import inspect
from threading import RLock
from typing import Any, Callable


class Signal:
    """A small sender-filtered signal supporting sync and async receivers."""

    def __init__(self, name: str) -> None:
        self.name = name
        self._receivers: list[tuple[type | None, str | None, Callable[..., Any]]] = []
        self._lock = RLock()

    def connect(
        self,
        receiver: Callable[..., Any] | None = None,
        *,
        sender: type | None = None,
        dispatch_uid: str | None = None,
    ):
        """Register a receiver, optionally as a decorator and for one model."""
        if receiver is None:
            return lambda function: self.connect(
                function, sender=sender, dispatch_uid=dispatch_uid
            )
        if not callable(receiver):
            raise TypeError("Signal receiver must be callable")
        if sender is not None and not isinstance(sender, type):
            raise TypeError("Signal sender must be a model class or None")

        with self._lock:
            duplicate = any(
                (dispatch_uid is not None and uid == dispatch_uid and source is sender)
                or (uid is None and current is receiver and source is sender)
                for source, uid, current in self._receivers
            )
            if not duplicate:
                self._receivers.append((sender, dispatch_uid, receiver))
        return receiver

    def disconnect(
        self,
        receiver: Callable[..., Any] | None = None,
        *,
        sender: type | None = None,
        dispatch_uid: str | None = None,
    ) -> bool:
        """Unregister a receiver and return whether it was connected."""
        if receiver is None and dispatch_uid is None:
            raise ValueError("Pass receiver or dispatch_uid to disconnect a signal")
        with self._lock:
            remaining = [
                item for item in self._receivers
                if not (
                    item[0] is sender
                    and (
                        (dispatch_uid is not None and item[1] == dispatch_uid)
                        or (dispatch_uid is None and item[2] is receiver)
                    )
                )
            ]
            disconnected = len(remaining) != len(self._receivers)
            self._receivers = remaining
            return disconnected

    def _matching_receivers(self, sender: type):
        with self._lock:
            return tuple(
                receiver
                for source, _uid, receiver in self._receivers
                if source is None or source is sender
            )

    def send(self, *, sender: type, **kwargs: Any) -> list[tuple[Callable[..., Any], Any]]:
        """Run sync receivers; use ``asend`` from async model operations."""
        results = []
        for receiver in self._matching_receivers(sender):
            result = receiver(sender=sender, signal=self, **kwargs)
            if inspect.isawaitable(result):
                if inspect.iscoroutine(result):
                    result.close()
                raise TypeError(
                    f"Async receiver connected to sync signal '{self.name}'; "
                    "use an async model operation or a sync receiver"
                )
            results.append((receiver, result))
        return results

    async def asend(
        self, *, sender: type, **kwargs: Any
    ) -> list[tuple[Callable[..., Any], Any]]:
        """Run sync receivers and await async receivers in registration order."""
        results = []
        for receiver in self._matching_receivers(sender):
            result = receiver(sender=sender, signal=self, **kwargs)
            if inspect.isawaitable(result):
                result = await result
            results.append((receiver, result))
        return results


pre_save = Signal("pre_save")
post_save = Signal("post_save")
pre_delete = Signal("pre_delete")
post_delete = Signal("post_delete")

__all__ = ["Signal", "pre_save", "post_save", "pre_delete", "post_delete"]
