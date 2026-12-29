"""Bounded process-local storage with expiry based on a monotonic clock."""

import heapq
import itertools
import threading
import time
import weakref
from functools import wraps

from .storage_config import MEMORY_MAX_ENTRIES

_stores = weakref.WeakSet()
_stores_lock = threading.Lock()


def _synchronized(method):
    @wraps(method)
    def wrapped(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)
    return wrapped


def cleanup_memory_stores():
    """Purge expired entries from all live memory stores."""
    with _stores_lock:
        stores = list(_stores)
    return sum(store.purge() for store in stores)


class MemoryStoreFull(RuntimeError):
    """The store cannot accept another live entry without losing state."""


class BoundedTTLDict:
    """Store (expiry, value) pairs. Callers must synchronize compound operations."""

    def __init__(self, max_entries: int = MEMORY_MAX_ENTRIES):
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
            raise ValueError("max_entries must be a positive integer")
        self.max_entries = max_entries
        self._entries = {}
        self._expiry = []
        self._sequence = itertools.count()
        self._lock = threading.RLock()
        with _stores_lock:
            _stores.add(self)

    @_synchronized
    def purge(self):
        before = len(self._entries)
        self._purge()
        self._compact()
        return before - len(self._entries)

    def _purge(self):
        now = time.monotonic()
        while self._expiry and self._expiry[0][0] <= now:
            expires, _, key = heapq.heappop(self._expiry)
            entry = self._entries.get(key)
            if entry is not None and entry[0] == expires:
                del self._entries[key]

    def _compact(self):
        # Replacing or deleting entries can leave obsolete heap records.
        if len(self._expiry) > 2 * len(self._entries) + 64:
            self._expiry = [
                (expires, next(self._sequence), key)
                for key, (expires, _) in self._entries.items() if expires is not None
            ]
            heapq.heapify(self._expiry)

    @_synchronized
    def get(self, key, default=None):
        self._purge()
        return self._entries.get(key, default)

    @_synchronized
    def __getitem__(self, key):
        self._purge()
        return self._entries[key]

    @_synchronized
    def __setitem__(self, key, entry):
        self._purge()
        if key not in self._entries and len(self._entries) >= self.max_entries:
            # Live security records must never be evicted to make room.
            raise MemoryStoreFull("In-memory store capacity reached")
        expires, _ = entry
        self._entries[key] = entry
        if expires is not None:
            heapq.heappush(self._expiry, (expires, next(self._sequence), key))
        self._compact()

    @_synchronized
    def pop(self, key, default=None):
        self._purge()
        result = self._entries.pop(key, default)
        self._compact()
        return result

    @_synchronized
    def clear(self):
        self._entries.clear()
        self._expiry.clear()

    @_synchronized
    def __len__(self):
        self._purge()
        return len(self._entries)
