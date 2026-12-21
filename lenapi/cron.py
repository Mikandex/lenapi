"""Five-field cron expressions for background scheduling."""
from datetime import datetime, time, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


def _field(text, low, high, *, sunday=False):
    values = set()
    for part in text.split(","):
        base, sep, step_text = part.partition("/")
        if sep:
            if not step_text.isascii() or not step_text.isdigit() or int(step_text) < 1:
                raise ValueError("Invalid cron step")
            step = int(step_text)
        else:
            step = 1
        if base == "*":
            start, end = low, high
        elif "-" in base:
            a, _, b = base.partition("-")
            if not (a.isascii() and a.isdigit() and b.isascii() and b.isdigit()):
                raise ValueError("Invalid cron range")
            start, end = int(a), int(b)
        else:
            if not base.isascii() or not base.isdigit():
                raise ValueError("Invalid cron field")
            start = int(base)
            end = high if sep else start
        if not low <= start <= end <= high:
            raise ValueError("Cron field out of range")
        values.update(range(start, end + 1, step))
    return {0 if sunday and v == 7 else v for v in values}


class CronExpression:
    """Minute, hour, day of month, month, day of week (0 or 7 is Sunday)."""
    def __init__(self, expression, timezone="UTC"):
        if not isinstance(expression, str) or len(expression.split()) != 5:
            raise ValueError("Cron requires five fields")
        parts = expression.split()
        self.minutes = sorted(_field(parts[0], 0, 59))
        self.hours = sorted(_field(parts[1], 0, 23))
        self.days = _field(parts[2], 1, 31)
        self.months = _field(parts[3], 1, 12)
        self.weekdays = _field(parts[4], 0, 7, sunday=True)
        self.day_star, self.week_star = parts[2].startswith("*"), parts[4].startswith("*")
        try:
            self.zone = ZoneInfo(timezone)
        except (ZoneInfoNotFoundError, TypeError, ValueError) as exc:
            raise ValueError("Invalid cron timezone") from exc

    def next_after(self, timestamp):
        day = datetime.fromtimestamp(timestamp, self.zone).date()
        for _ in range(366 * 12):
            dom = day.day in self.days
            dow = (day.weekday() + 1) % 7 in self.weekdays
            day_matches = (dom and dow) if self.day_star or self.week_star else (dom or dow)
            if day.month in self.months and day_matches:
                for hour in self.hours:
                    for minute in self.minutes:
                        candidate = datetime.combine(day, time(hour, minute), tzinfo=self.zone)
                        stamp = candidate.timestamp()
                        # Skip nonexistent local times and use the first occurrence on a fold.
                        if datetime.fromtimestamp(stamp, self.zone).replace(tzinfo=None) != candidate.replace(tzinfo=None):
                            continue
                        if stamp > timestamp:
                            return stamp
            day += timedelta(days=1)
        raise ValueError("Cron expression has no occurrence within 12 years")
