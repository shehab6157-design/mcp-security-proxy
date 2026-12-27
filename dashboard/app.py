"""
dashboard/app.py
-------------
Phase 8: FastAPI backend for the on-demand web dashboard - a thin trigger/status
layer over the existing pipeline, not a new pipeline. Every run this launches goes
through the exact same functions the CLI paths already use and are already
verified against:
  - detection scan: detector.detector.detect() + detector.baseline.load_baseline(),
    the same functions detector/detector.py's own CLI calls
  - purple-team round: purple.orchestrator.run_purple_round_trip(), the same
    function trigger/run.py calls for the Telegram-notified CLI path
No detection, scope-gating, or execution logic lives in this file - only request
handling, a background-thread run registry, and narration text (this module's
equivalent of trigger/run.py's Telegram narration, presented as structured log
lines a browser can poll instead of chat messages).

Non-goal, stated plainly rather than silently skipped: this has no
authentication, no HTTPS, no multi-user support. It's a single-user personal
tool meant to run on the local lab network only, reachable from a phone browser
on the same LAN/VPN as the lab VM - never expose it to the public internet as-is.

Usage:
    venv/bin/uvicorn dashboard.app:app --host 0.0.0.0 --port 8000
    # then open http://<vm-lan-ip>:8000 from a phone on the same network
"""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, status
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from detector.baseline import BASELINE_PATH, load_calls
from detector.detector import KNOWN_JOBS_PATH, detect, load_baseline
from detector.suppression import load_known_jobs
from proxy.audit_log import HashChainAuditLog
from purple.orchestrator import SCOREBOARD_PATH, run_purple_round_trip
from purple.scoreboard import PurpleScoreboard
from red.executor import CalderaExecutor, MockExecutor
from red.orchestrator import RUN_LOG_PATH as RED_RUN_LOG_PATH
from red.run_log import HashChainRunLog
from red.scope import SCOPE_PATH, load_scope
from trigger.containment import recommend_containment

STATIC_DIR = Path(__file__).parent / "static"

app = FastAPI(title="MCP Security Proxy Dashboard")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class RunRecord:
    run_id: str
    action: str
    status: str = "running"  # running | completed | failed | aborted
    started_at: str = field(default_factory=_now)
    finished_at: str | None = None
    logs: list[dict] = field(default_factory=list)
    summary: dict | None = None

    def log(self, message: str, level: str = "info"):
        self.logs.append({"ts": _now(), "level": level, "message": message})


# In-memory run registry - fine for a single-user personal tool with no
# persistence requirement; a restart of the dashboard process clears history,
# same as trigger/run.py leaves nothing behind beyond the hash-chained logs
# the underlying pipeline itself already writes.
_runs: dict[str, RunRecord] = {}
_runs_lock = threading.Lock()

# Purple-team rounds append to the SAME hash-chained logs (calls.jsonl,
# red_runs.jsonl, purple_runs.jsonl) that Phase 1/4/5 assume a single writer
# for - two rounds racing each other could interleave writes and break the
# chain. This is a mutex, not a queue: a second attempt while one is running
# is rejected outright (409) rather than silently queued, so the dashboard
# never hides that a request was dropped. Detection scans are read-only and
# don't need this.
_purple_run_lock = threading.Lock()


def _create_run(action: str) -> RunRecord:
    run_id = uuid.uuid4().hex[:12]
    record = RunRecord(run_id=run_id, action=action)
    with _runs_lock:
        _runs[run_id] = record
    return record


def _finish(record: RunRecord, status: str, summary: dict | None = None) -> None:
    record.status = status
    record.summary = summary
    record.finished_at = _now()


OUTCOME_LEVEL = {"alert": "alert", "observation": "warn", "suppressed": "warn", "missed": "muted"}


def _run_detection_scan(record: RunRecord, log_path: str, known_jobs_path: str) -> None:
    try:
        record.log(f"Loading baseline and {log_path}...")
        baseline, window_seconds = load_baseline(BASELINE_PATH)
        rows = load_calls(log_path)
        jobs = load_known_jobs(known_jobs_path)
        record.log(
            f"Loaded baseline for {len(baseline)} agent(s), {len(rows)} call(s), "
            f"{len(jobs)} known job(s)"
        )

        results = detect(rows, baseline, window_seconds, jobs=jobs)
        alerts = [r for r in results if r["tier"] == "alert"]
        observations = [r for r in results if r["tier"] == "observation"]
        suppressed = [r for r in results if r["tier"] == "suppressed"]

        for a in alerts:
            record.log(
                f"ALERT {a['trace_id']} agent={a['agent_id']} tool={a['tool_name']} "
                f"signals={', '.join(a['signals'])}",
                level="alert",
            )
        for o in observations:
            record.log(
                f"observation {o['trace_id']} agent={o['agent_id']} tool={o['tool_name']} "
                f"signal={', '.join(o['signals'])}",
                level="warn",
            )
        for s in suppressed:
            jobs_hit = ", ".join(x["job"] for x in s.get("suppressed_signals", [])) or "unknown job"
            record.log(
                f"suppressed {s['trace_id']} agent={s['agent_id']} by known job(s) [{jobs_hit}]",
                level="muted",
            )

        record.log(
            f"Scan complete: {len(alerts)} alert(s), {len(observations)} observation(s), "
            f"{len(suppressed)} suppressed",
            level="success",
        )
        _finish(
            record,
            "completed",
            summary={
                "alerts": len(alerts),
                "observations": len(observations),
                "suppressed": len(suppressed),
                "total_calls": len(rows),
            },
        )
    except FileNotFoundError as e:
        record.log(f"ABORTED: {e}", level="error")
        _finish(record, "aborted")
    except Exception as e:  # surfaced to the dashboard rather than lost in a dead thread
        record.log(f"FAILED: {e}", level="error")
        _finish(record, "failed")


def _run_purple_round(
    record: RunRecord, rounds: int, impersonate_agent: str, executor_kind: str, caldera_group: str
) -> None:
    try:
        _run_purple_round_locked(record, rounds, impersonate_agent, executor_kind, caldera_group)
    finally:
        _purple_run_lock.release()


def _run_purple_round_locked(
    record: RunRecord, rounds: int, impersonate_agent: str, executor_kind: str, caldera_group: str
) -> None:
    try:
        scope = load_scope(SCOPE_PATH)
        if not scope:
            record.log(f"ABORTED: lab scope is empty ({SCOPE_PATH})", level="error")
            _finish(record, "aborted")
            return

        try:
            baseline, window_seconds = load_baseline(BASELINE_PATH)
        except FileNotFoundError:
            record.log(f"ABORTED: no baseline at {BASELINE_PATH}", level="error")
            _finish(record, "aborted")
            return

        if impersonate_agent not in baseline:
            record.log(
                f"ABORTED: '{impersonate_agent}' has no learned baseline - "
                "run detector.baseline first",
                level="error",
            )
            _finish(record, "aborted")
            return

        jobs = load_known_jobs(KNOWN_JOBS_PATH)
        executor = (
            CalderaExecutor(scope_path=SCOPE_PATH, group=caldera_group)
            if executor_kind == "caldera"
            else MockExecutor(scope_path=SCOPE_PATH)
        )
        red_log = HashChainRunLog(RED_RUN_LOG_PATH)
        call_log = HashChainAuditLog("logs/calls.jsonl")
        scoreboard = PurpleScoreboard(SCOREBOARD_PATH)

        record.log(
            f"Purple run started: {rounds} round(s), impersonating '{impersonate_agent}', "
            f"executor={executor_kind}, scope={sorted(scope)}"
        )

        outcomes = run_purple_round_trip(
            scope=scope,
            baseline=baseline,
            window_seconds=window_seconds,
            jobs=jobs,
            executor=executor,
            rounds=rounds,
            impersonate_agent=impersonate_agent,
            call_log=call_log,
            red_log=red_log,
            scoreboard=scoreboard,
        )

        counts = {"alert": 0, "observation": 0, "suppressed": 0, "missed": 0}
        for o in outcomes:
            counts[o.outcome] += 1
            record.log(
                f"round {o.round_no}: attempted {o.technique_id} ({o.technique_name}) "
                f"-> {o.target} as '{o.tool_name}'"
            )
            level = OUTCOME_LEVEL[o.outcome]
            if o.outcome == "alert":
                record.log(f"round {o.round_no}: DETECTED - signals: {', '.join(o.signals)}", level=level)
                rec = recommend_containment(o.tier, impersonate_agent, o.trace_id, o.signals)
                if rec:
                    record.log(f"round {o.round_no}: containment - {rec}", level="warn")
            elif o.outcome == "observation":
                record.log(
                    f"round {o.round_no}: logged (observation) - signal: {', '.join(o.signals)}",
                    level=level,
                )
            elif o.outcome == "suppressed":
                jobs_hit = ", ".join(s["job"] for s in o.suppressed_signals) or "unknown job"
                record.log(
                    f"round {o.round_no}: suppressed by known job(s) [{jobs_hit}] - verify this "
                    "wasn't a real attack matching a documented pattern",
                    level=level,
                )
            else:
                record.log(f"round {o.round_no}: MISSED - no signal triggered", level=level)

        total = len(outcomes) or 1
        hard_rate = counts["alert"] / total
        any_signal_rate = (counts["alert"] + counts["observation"]) / total
        record.log(
            f"Run summary: {counts['alert']} alert, {counts['observation']} observation, "
            f"{counts['suppressed']} suppressed, {counts['missed']} missed - "
            f"hard detection rate {hard_rate:.0%}, any-signal rate {any_signal_rate:.0%}",
            level="success",
        )
        _finish(
            record,
            "completed",
            summary={"counts": counts, "hard_rate": hard_rate, "any_signal_rate": any_signal_rate},
        )
    except Exception as e:
        record.log(f"FAILED: {e}", level="error")
        _finish(record, "failed")


class RunRequest(BaseModel):
    action: Literal["detection_scan", "purple_round"]
    rounds: int = 5
    impersonate_agent: str = "dev-test-agent"
    executor: Literal["mock", "caldera"] = "mock"
    caldera_group: str = "red"
    log_path: str = "logs/calls.jsonl"
    known_jobs_path: str = KNOWN_JOBS_PATH


@app.post("/api/run")
def start_run(req: RunRequest):
    if req.action == "detection_scan":
        record = _create_run(req.action)
        thread = threading.Thread(
            target=_run_detection_scan,
            args=(record, req.log_path, req.known_jobs_path),
            daemon=True,
        )
        thread.start()
        return {"run_id": record.run_id}

    if not _purple_run_lock.acquire(blocking=False):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="a purple-team round is already running - wait for it to finish",
        )
    record = _create_run(req.action)
    thread = threading.Thread(
        target=_run_purple_round,
        args=(record, req.rounds, req.impersonate_agent, req.executor, req.caldera_group),
        daemon=True,
    )
    thread.start()
    return {"run_id": record.run_id}


@app.get("/api/status/{run_id}")
def get_status(run_id: str):
    with _runs_lock:
        record = _runs.get(run_id)
    if record is None:
        raise HTTPException(status_code=404, detail="unknown run_id")
    return {
        "run_id": record.run_id,
        "action": record.action,
        "status": record.status,
        "started_at": record.started_at,
        "finished_at": record.finished_at,
        "logs": record.logs,
        "summary": record.summary,
    }


# Mounted last - StaticFiles(html=True) would otherwise shadow the /api routes.
app.mount("/", StaticFiles(directory=str(STATIC_DIR), html=True), name="static")
