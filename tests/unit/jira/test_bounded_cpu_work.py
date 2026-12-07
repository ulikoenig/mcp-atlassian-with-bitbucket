"""CPU work on upstream-sized data must stay linear or bounded."""

import random
import time
from datetime import date, datetime, timedelta, timezone

import pytest

from mcp_atlassian_with_bitbucket_and_privacy.jira import JiraFetcher
from mcp_atlassian_with_bitbucket_and_privacy.jira.config import SLAConfig
from mcp_atlassian_with_bitbucket_and_privacy.jira.metrics import (
    MAX_CHANGELOG_HISTORIES,
)
from mcp_atlassian_with_bitbucket_and_privacy.models.jira.metrics import (
    IssueDatesResponse,
    StatusChangeEntry,
    StatusTimeSummary,
)


def _reference_working_minutes(
    fetcher: JiraFetcher, start: datetime, end: datetime, config: SLAConfig
) -> int:
    """Day-by-day implementation the arithmetic version must match."""
    from datetime import time as dtime

    if end <= start:
        return 0
    tz = fetcher._get_sla_timezone(config)
    start_local = start.astimezone(tz)
    end_local = end.astimezone(tz)
    s = [int(p) for p in config.working_hours_start.split(":")]
    e = [int(p) for p in config.working_hours_end.split(":")]
    work_start, work_end = dtime(s[0], s[1]), dtime(e[0], e[1])
    working_days = set(config.working_days or [1, 2, 3, 4, 5])
    total = 0
    current: date = start_local.date()
    while current <= end_local.date():
        if current.isoweekday() in working_days:
            day_start = datetime.combine(current, work_start, tzinfo=tz)
            day_end = datetime.combine(current, work_end, tzinfo=tz)
            period_start = max(day_start, start_local)
            period_end = min(day_end, end_local)
            if period_end > period_start:
                total += int((period_end - period_start).total_seconds() / 60)
        current += timedelta(days=1)
    return total


class TestWorkingMinutes:
    def test_matches_day_by_day_reference(self, jira_fetcher: JiraFetcher) -> None:
        rng = random.Random(7)
        base = datetime(2023, 1, 1, tzinfo=timezone.utc)
        for _ in range(400):
            days = sorted(rng.sample(range(1, 8), rng.randint(1, 7)))
            config = SLAConfig(
                default_metrics=["cycle_time"],
                working_hours_start=rng.choice(["00:00", "08:30", "09:00", "17:00"]),
                working_hours_end=rng.choice(["12:00", "17:00", "23:59", "07:00"]),
                working_days=days,
                timezone=rng.choice(["UTC", "Europe/Berlin", "America/New_York"]),
            )
            start = base + timedelta(minutes=rng.randint(0, 60 * 24 * 400))
            end = start + timedelta(minutes=rng.randint(0, 60 * 24 * 120))
            assert jira_fetcher._calculate_working_minutes(
                start, end, config
            ) == _reference_working_minutes(jira_fetcher, start, end, config)

    def test_huge_range_is_fast(self, jira_fetcher: JiraFetcher) -> None:
        config = SLAConfig(default_metrics=["cycle_time"])
        start = datetime(2, 1, 1, tzinfo=timezone.utc)
        end = datetime(9998, 1, 1, tzinfo=timezone.utc)
        began = time.perf_counter()
        minutes = jira_fetcher._calculate_working_minutes(start, end, config)
        assert time.perf_counter() - began < 1.0
        assert minutes > 0


class TestTimeInStatus:
    def test_many_distinct_statuses_are_linear(self, jira_fetcher: JiraFetcher) -> None:
        count = 20_000
        t0 = datetime(2023, 1, 2, 9, 0, tzinfo=timezone.utc)
        changes = [
            StatusChangeEntry(
                status=f"S{i}",
                entered_at=t0 + timedelta(hours=i),
                exited_at=t0 + timedelta(hours=i, minutes=30),
            )
            for i in range(count)
        ]
        summary = [
            StatusTimeSummary(
                status=f"S{i}",
                total_duration_minutes=30,
                total_duration_formatted="30m",
            )
            for i in range(count)
        ]
        dates = IssueDatesResponse(
            issue_key="T-1", status_changes=changes, status_summary=summary
        )
        config = SLAConfig(default_metrics=["time_in_status"])
        began = time.perf_counter()
        result = jira_fetcher._calculate_time_in_status(
            dates, working_hours_only=True, sla_config=config
        )
        assert time.perf_counter() - began < 5.0
        assert len(result.statuses) <= count


class TestDevelopmentInfoDedup:
    def test_many_repositories_are_linear_and_deduplicated(self, jira_fetcher) -> None:
        count = 30_000
        repos = [{"name": f"r{i}", "url": f"u{i}"} for i in range(count)]
        response = {"detail": [{"repositories": repos + repos[:100]}]}
        began = time.perf_counter()
        result = jira_fetcher._parse_development_info(response, "T-1")
        assert time.perf_counter() - began < 10.0
        assert len(result["repositories"]) == count


class TestChangelogCap:
    def test_oversized_changelog_is_rejected(self, jira_fetcher: JiraFetcher) -> None:
        histories = [{} for _ in range(MAX_CHANGELOG_HISTORIES + 1)]
        jira_fetcher.jira.get_issue.return_value = {
            "fields": {"status": {"name": "Open"}},
            "changelog": {"histories": histories},
        }
        with pytest.raises(ValueError, match="maximum"):
            jira_fetcher.get_issue_dates("T-1")
