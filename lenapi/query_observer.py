"""SQLAlchemy query timing without collecting SQL text or parameters."""
import time
from contextvars import ContextVar

from sqlalchemy import event

query_events = ContextVar("lenapi_query_events", default=None)


def observe_queries(engine):
    def before(conn, cursor, statement, parameters, context, executemany):
        context._lenapi_query_start = time.perf_counter()

    def after(conn, cursor, statement, parameters, context, executemany):
        events = query_events.get()
        if events is not None and len(events) < 1000:
            events.append({"duration_ms": round((time.perf_counter() - context._lenapi_query_start) * 1000, 3),
                           "operation": statement.split(None, 1)[0].upper() if statement.strip() else "UNKNOWN"})

    event.listen(engine, "before_cursor_execute", before)
    event.listen(engine, "after_cursor_execute", after)
