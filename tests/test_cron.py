import asyncio
from datetime import datetime
from zoneinfo import ZoneInfo

import pytest

from lenapi import BackgroundQueue
from lenapi.cron import CronExpression


def stamp(value, zone="UTC"):
    return datetime.fromisoformat(value).replace(tzinfo=ZoneInfo(zone)).timestamp()


def test_cron_examples():
    start = stamp("2026-12-21T08:02:30")
    assert CronExpression("*/5 * * * *").next_after(start) == stamp("2026-12-21T08:05:00")
    assert CronExpression("0 9 * * 1-5", "Africa/Lagos").next_after(
        stamp("2026-12-21T08:00:00", "Africa/Lagos")
    ) == stamp("2026-12-21T09:00:00", "Africa/Lagos")
    assert CronExpression("0 0 * * 7").next_after(start) == stamp("2026-12-27T00:00:00")
    assert CronExpression("0 0 1 * *").next_after(start) == stamp("2027-01-01T00:00:00")
    assert CronExpression("0 0 29 2 *").next_after(start) == stamp("2028-02-29T00:00:00")


def test_day_or_and_dst():
    cron = CronExpression("0 0 1 * 1")
    assert cron.next_after(stamp("2026-12-21T00:00:00")) == stamp("2026-12-28T00:00:00")
    cron = CronExpression("30 2 * * *", "America/New_York")
    assert cron.next_after(stamp("2026-03-08T00:00:00", "America/New_York")) == stamp(
        "2026-03-09T02:30:00", "America/New_York"
    )


@pytest.mark.parametrize("expr", ["* * *", "60 * * * *", "*/0 * * * *", "0 25 * * *",
                                   "0 0 * 13 *", "0 0 * * 8", "x * * * *", "0 0 31 2 *"])
def test_invalid_cron(expr):
    with pytest.raises(ValueError):
        CronExpression(expr).next_after(stamp("2026-12-21T00:00:00"))


def test_worker_cron():
    queue = BackgroundQueue(backend="memory", queue_name="cron-test")
    calls = []
    @queue.cron("*/5 * * * *", name="cleanup")
    async def cleanup():
        calls.append(1)
    due = queue._schedules["cleanup"]["next_due"]
    async def run():
        assert await queue.schedule_due(now=due - 1) == 0
        assert await queue.schedule_due(now=due) == 1
        assert await queue.schedule_due(now=due) == 0
        assert await queue.run_once()
        assert calls == [1]
    asyncio.run(run())
