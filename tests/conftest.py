"""Shared fixtures: a throwaway task lock, policy and baseline for every test.

Nothing here touches the real ~/.agent-guard/, the real config/task.yaml or the
real detector/baseline.json. AGENT_GUARD_HOME is pointed at tmp_path and a
fresh key pair is generated per test, so the tests exercise the real signing
path without any key or secret ever existing inside the repo.

`now` is fixed at 21:00 UTC because that is an hour the test baseline counts as
normal. Nothing here depends on the hour the suite actually runs at.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
import yaml

from proxy import gate
from proxy.task_lock import build_task, ensure_keys, write_task_lock

# 21:00 UTC, an hour the baseline below treats as normal for both agents.
FIXED_NOW = datetime(2026, 12, 28, 21, 0, tzinfo=timezone.utc)

BASELINE: dict[str, Any] = {
    "_meta": {"window_seconds": 60},
    "agents": {
        "dev-test-agent": {
            "known_tools": ["echo", "get_time", "read_file"],
            "active_hours": [21],
            "avg_payload_size": 20.8,
            "std_payload_size": 14.4,
            "avg_fanout_per_window": 3,
            "std_fanout_per_window": 1.5,
        },
        "browser-agent": {
            "known_tools": ["browser_navigate", "browser_snapshot", "browser_click"],
            "active_hours": [21],
            "avg_payload_size": 60.0,
            "std_payload_size": 20.0,
            "avg_fanout_per_window": 3,
            "std_fanout_per_window": 1.5,
        },
    },
}

# Mirrors config/policy.yaml, plus the capability-tagged tools added to
# dev-test-agent's allowed list so the capability paths can be exercised. The
# real file deliberately does not list them - none of those tools exist here.
POLICY: dict[str, Any] = {
    "agents": {
        "dev-test-agent": {
            "allowed_tools": ["echo", "get_time", "read_file", "checkout", "send_email"],
            "always_ask": [],
            "blocked_patterns": ["(?i)password", "(?i)\\bsecret\\b", "/etc/shadow"],
        },
        "browser-agent": {
            "allowed_tools": ["browser_navigate", "browser_snapshot", "browser_click"],
            "always_ask": ["browser_click"],
            "blocked_patterns": ["(?i)password"],
        },
    },
    "tool_capabilities": {
        "pay": ["checkout"],
        "send": ["send_email"],
    },
}


@dataclass
class Lab:
    """Every path the gate reads, pointed at throwaway files."""

    root: Path
    guard_home: Path
    task_path: Path
    policy_path: Path
    baseline_path: Path
    known_jobs_path: Path
    now: datetime = FIXED_NOW

    def write_task(
        self,
        *,
        sites: list[str] | None = None,
        may_pay: bool = False,
        may_send: bool = False,
        may_delete: bool = False,
        may_login: bool = False,
        hours: float = 4,
        created: datetime | None = None,
    ) -> dict[str, Any]:
        task = build_task(
            sites=sites if sites is not None else ["http://127.0.0.1:8099"],
            may_pay=may_pay,
            may_send=may_send,
            may_delete=may_delete,
            may_login=may_login,
            hours=hours,
            now=created or self.now,
        )
        write_task_lock(task, self.task_path)
        return task

    def write_live_task(self, *, sites: list[str] | None = None, **kwargs: Any) -> dict[str, Any]:
        """A task lock the real clock accepts, not the pinned one.

        self.now is pinned to 21:00 so nothing here depends on the hour the
        suite runs at. Anything that reads the real clock instead - the proxy
        in another process, proxy/server.py's safe_decide, the door - needs a
        lock created now, or the suite starts failing the day after the pinned
        hour went by.
        """
        return self.write_task(sites=sites, created=datetime.now(timezone.utc), **kwargs)

    def write_policy(self, policy: dict[str, Any] | None = None) -> None:
        self.policy_path.write_text(
            yaml.safe_dump(policy if policy is not None else POLICY), encoding="utf-8"
        )

    def write_known_jobs(self, jobs: list[dict[str, Any]]) -> None:
        self.known_jobs_path.write_text(yaml.safe_dump({"jobs": jobs}), encoding="utf-8")

    def decide(self, agent_id: str, tool_name: str, arguments: Any, **kwargs: Any):
        kwargs.setdefault("now", self.now)
        kwargs.setdefault("task_path", self.task_path)
        kwargs.setdefault("policy_path", self.policy_path)
        kwargs.setdefault("baseline_path", self.baseline_path)
        kwargs.setdefault("known_jobs_path", self.known_jobs_path)
        return gate.decide(agent_id, tool_name, arguments, **kwargs)


@pytest.fixture
def lab(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Lab:
    guard_home = tmp_path / "agent-guard"
    monkeypatch.setenv("AGENT_GUARD_HOME", str(guard_home))
    ensure_keys()

    built = Lab(
        root=tmp_path,
        guard_home=guard_home,
        task_path=tmp_path / "task.yaml",
        policy_path=tmp_path / "policy.yaml",
        baseline_path=tmp_path / "baseline.json",
        known_jobs_path=tmp_path / "known_jobs.yaml",
    )
    built.write_task()
    built.write_policy()
    built.baseline_path.write_text(json.dumps(BASELINE), encoding="utf-8")
    built.write_known_jobs([])
    return built
