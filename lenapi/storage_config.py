"""Internal storage defaults with optional environment overrides."""

import os


def _positive_int(name, default):
    value = os.environ.get(name)
    if value is None:
        return default
    try:
        parsed = int(value)
    except ValueError:
        raise ValueError(f"{name} must be a positive integer") from None
    if parsed < 1:
        raise ValueError(f"{name} must be a positive integer")
    return parsed


def _boolean(name, default):
    value = os.environ.get(name)
    if value is None:
        return default
    if value.lower().strip() in {"true", "1", "yes", "on"}:
        return True
    if value.lower().strip() in {"false", "0", "no", "off"}:
        return False
    raise ValueError(f"{name} must be a boolean")


MEMORY_CLEANUP_INTERVAL = _positive_int("MEMORY_CLEANUP_INTERVAL", 60)
MEMORY_MAX_ENTRIES = _positive_int("MEMORY_MAX_ENTRIES", 100_000)
DATABASE_CLEANUP_ENABLED = _boolean("DATABASE_CLEANUP_ENABLED", True)
DATABASE_CLEANUP_INTERVAL = _positive_int("DATABASE_CLEANUP_INTERVAL", 300)
DATABASE_CLEANUP_BATCH_SIZE = _positive_int("DATABASE_CLEANUP_BATCH_SIZE", 1000)
DATABASE_CLEANUP_MAX_BATCHES = _positive_int("DATABASE_CLEANUP_MAX_BATCHES", 10)
RATE_LIMIT_MAX_ENTRIES = _positive_int("RATE_LIMIT_MAX_ENTRIES", 8192)
ADMIN_LOGIN_MAX_ENTRIES = _positive_int("ADMIN_LOGIN_MAX_ENTRIES", 4096)
