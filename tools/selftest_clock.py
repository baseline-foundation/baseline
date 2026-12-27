"""Keep a self-test gate's run inside one UTC day.

Gates that compare dates the validator writes ("opened today", "90 days old") with a date they work
out themselves would fail, wrongly, if a run crossed midnight UTC between the two. A gate calls
steady_day() before it fixes its own idea of today: if midnight is less than `minutes` away, it waits
until just after it and says so."""
from __future__ import annotations

import datetime as dt
import time


def steady_day(minutes: int = 30) -> None:
    now = dt.datetime.now(dt.timezone.utc)
    midnight = dt.datetime.combine(now.date() + dt.timedelta(days=1), dt.time(0, 0, 5), dt.timezone.utc)
    wait = (midnight - now).total_seconds()
    if wait < minutes * 60:
        print(f"  waiting {int(wait)} s for midnight UTC, so this gate's run stays inside one day", flush=True)
        time.sleep(wait)
