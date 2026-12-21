import asyncio
import uuid
from datetime import datetime
from zoneinfo import ZoneInfo

import pytest

from lenapi import BackgroundQueue, Database, Model


def test_interval_schedule_and_deduplication(tmp_path):
    db = Database(f"sqlite:///{tmp_path / 'schedule.db'}")
    Model.metadata.create_all(db.engine)
    queues = [BackgroundQueue(db, queue_name=uuid.uuid4().hex) for _ in range(2)]
    queues[1].queue_name = queues[0].queue_name
    calls = []
    def task():
        calls.append(1)
    for q in queues:
        q.every(seconds=60, name="cleanup")(task)
    due = queues[0]._schedules["cleanup"]["next_due"]
    async def run():
        assert await queues[0].schedule_due(now=due - 1) == 0
        assert await queues[0].schedule_due(now=due) == 1
        assert await queues[1].schedule_due(now=due) == 0
        assert await queues[0].run_once()
        assert calls == [1]
        assert await queues[0].schedule_due(now=due + 60) == 1
    try:
        asyncio.run(run())
    finally:
        db.close()


def test_daily_schedule_and_validation():
    q = BackgroundQueue(backend="memory", queue_name=uuid.uuid4().hex)
    @q.daily_at("09:00", timezone="Africa/Lagos", name="daily")
    async def daily():
        pass
    due = q._schedules["daily"]["next_due"]
    local = datetime.fromtimestamp(due, ZoneInfo("Africa/Lagos"))
    assert (local.hour, local.minute) == (9, 0)
    async def run():
        assert await q.schedule_due(now=due) == 1
        assert await q.schedule_due(now=due) == 0
        assert q._schedules["daily"]["next_due"] > due
    asyncio.run(run())
    with pytest.raises(ValueError):
        q.every(seconds=0)
    with pytest.raises(ValueError):
        q.daily_at("25:00")
