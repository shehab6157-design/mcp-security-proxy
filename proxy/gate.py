"""The gate: decide allow, ask or block for one tool call, before it is sent on.

No AI model is involved. Every answer comes from three places a human controls:
the signed task lock (config/task.yaml), the policy file (config/policy.yaml),
and the behavioural baseline the detector already builds (detector/baseline.json).

BLOCK FIRST, ASK SECOND
-----------------------
The checks are in two groups and they run in that order: every block check,
then every ask check. This matters more than it looks. An earlier version ran
them as one list, so a tool on the always_ask list returned "ask" before the
anomaly-signal check could run - meaning a browser_click with two anomaly
signals became a question instead of a refusal. Block always wins over ask.

WHAT THIS MODULE NEVER TRUSTS
-----------------------------
It never reads target_resource. proxy/extract.py builds that field for humans
reading the log, and it is not safe to decide on: _RESOURCE_KEYS lists "path"
before "url", and _truncate() cuts at 200 characters, so a call like
{"path": "a"*300, "url": "http://somewhere-else/"} logs the path and the
address never appears at all. For browser_click, "target" is in that same list,
so target_resource is the element reference "e5" and says nothing. Every check
here reads the real arguments dict instead.

It also never trusts a URL parser to agree with a browser - see
proxy/addresses.py for the measured cases and the shape-before-parse rule.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

import yaml

from detector.baseline import BASELINE_PATH
from detector.detector import VOLUME_ZSCORE_THRESHOLD, load_baseline, zscore
from detector.suppression import KNOWN_JOBS_PATH, apply_suppression, load_known_jobs
from proxy.addresses import (
    ADDRESS_ARG_NAMES,
    APPROVAL_PORT,
    check_address_shape,
    mentions_approval_port,
    normalize_origin,
    same_origin,
)
from proxy.extract import payload_size as measure_payload
from proxy.task_lock import (
    CAPABILITIES,
    TASK_LOCK_PATH,
    TaskLock,
    TaskLockError,
    guard_home,
    load_task_lock,
)

POLICY_PATH = "config/policy.yaml"

ALLOW = "allow"
ASK = "ask"
BLOCK = "block"


@dataclass(frozen=True)
class Decision:
    action: str  # "allow" | "ask" | "block"
    reason: str  # one short line, written straight into the audit log


@dataclass(frozen=True)
class AgentPolicy:
    allowed_tools: frozenset[str]
    always_ask: frozenset[str]
    blocked_patterns: tuple[re.Pattern[str], ...]


@dataclass(frozen=True)
class Policy:
    agents: dict[str, AgentPolicy]
    capabilities_by_tool: dict[str, tuple[str, ...]]


@dataclass(frozen=True)
class Signals:
    """The per-call anomaly signals, after known-job suppression."""

    raised: tuple[str, ...]  # what is left and counts towards the decision
    suppressed: tuple[str, ...]  # what a documented known job explained away
    note: str  # why the check was skipped, or "" if it ran


class PolicyError(Exception):
    """config/policy.yaml is missing or unusable. Every caller blocks."""


# --------------------------------------------------------------------------
# reading the policy file
# --------------------------------------------------------------------------


def _string_list(value: Any, where: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise PolicyError(f"{where} must be a list of names")
    return tuple(value)


def load_policy(path: str | Path = POLICY_PATH) -> Policy:
    target = Path(path)
    if not target.exists():
        raise PolicyError(f"no policy file at {target}")

    try:
        document = yaml.safe_load(target.read_text(encoding="utf-8"))
    except OSError as exc:
        raise PolicyError(f"cannot read {target}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise PolicyError(f"{target} is not readable YAML: {exc}") from exc

    if not isinstance(document, dict):
        raise PolicyError(f"{target} does not hold a policy")

    raw_agents = document.get("agents")
    if not isinstance(raw_agents, dict) or not raw_agents:
        raise PolicyError(f"{target} has no agents block")

    agents: dict[str, AgentPolicy] = {}
    for name, entry in raw_agents.items():
        if not isinstance(entry, dict):
            raise PolicyError(f"the entry for agent {name!r} is not a block of settings")

        patterns = []
        for pattern in _string_list(entry.get("blocked_patterns"), f"{name}.blocked_patterns"):
            try:
                patterns.append(re.compile(pattern))
            except re.error as exc:
                # A pattern that cannot compile means the file cannot do its
                # job, so nothing is allowed through until a human fixes it.
                raise PolicyError(
                    f"{name}.blocked_patterns has an unusable pattern {pattern!r}: {exc}"
                ) from exc

        agents[name] = AgentPolicy(
            allowed_tools=frozenset(_string_list(entry.get("allowed_tools"), f"{name}.allowed_tools")),
            always_ask=frozenset(_string_list(entry.get("always_ask"), f"{name}.always_ask")),
            blocked_patterns=tuple(patterns),
        )

    capabilities_by_tool: dict[str, list[str]] = {}
    raw_capabilities = document.get("tool_capabilities") or {}
    if not isinstance(raw_capabilities, dict):
        raise PolicyError("tool_capabilities must be a block of capability names")
    for capability, tools in raw_capabilities.items():
        if capability not in CAPABILITIES:
            raise PolicyError(
                f"tool_capabilities names {capability!r}, which is not one of {', '.join(CAPABILITIES)}"
            )
        for tool in _string_list(tools, f"tool_capabilities.{capability}"):
            capabilities_by_tool.setdefault(tool, []).append(capability)

    return Policy(
        agents=agents,
        capabilities_by_tool={t: tuple(c) for t, c in capabilities_by_tool.items()},
    )


# --------------------------------------------------------------------------
# walking the arguments
# --------------------------------------------------------------------------


def _strings_in(value: Any) -> Iterator[str]:
    """Every string anywhere in the arguments, keys included."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, inner in value.items():
            if isinstance(key, str):
                yield key
            yield from _strings_in(inner)
    elif isinstance(value, (list, tuple)):
        for inner in value:
            yield from _strings_in(inner)


def _address_arguments(value: Any) -> Iterator[tuple[str, Any]]:
    """Every argument named url / uri / endpoint, at any depth."""
    if isinstance(value, dict):
        for key, inner in value.items():
            if isinstance(key, str) and key.lower() in ADDRESS_ARG_NAMES:
                yield key, inner
            else:
                yield from _address_arguments(inner)
    elif isinstance(value, (list, tuple)):
        for inner in value:
            yield from _address_arguments(inner)


# --------------------------------------------------------------------------
# the block checks
# --------------------------------------------------------------------------


# Names that must never appear in an argument, however they are spelled. These
# are matched as plain substrings, because resolving a string as a path only
# works when the WHOLE string is a path: "cat ~/.agent-guard/task_key" resolves
# to "<cwd>/cat ~/.agent-guard/task_key", which is nowhere near the key
# directory, so the resolve test alone missed every protected name embedded in
# a command line or a sentence.
KEY_DIRECTORY_REASON = "it names the task lock key directory"
DECIDES_REASON = "it names a file that decides what is allowed"

PROTECTED_NAMES = (
    (".agent-guard", KEY_DIRECTORY_REASON),
    ("config/task.yaml", DECIDES_REASON),
    ("config/policy.yaml", DECIDES_REASON),
)


def _protected_substrings(
    task_path: str | Path, policy_path: str | Path
) -> tuple[tuple[str, str], ...]:
    """The fixed names, plus whatever paths this proxy was actually configured with.

    Each carries its own reason, so the log says which thing was touched rather
    than one vague line for all three.
    """
    found = list(PROTECTED_NAMES)
    for path, reason in (
        (guard_home(), KEY_DIRECTORY_REASON),
        (Path(task_path), DECIDES_REASON),
        (Path(policy_path), DECIDES_REASON),
    ):
        text = str(path)
        if text and all(text != existing for existing, _ in found):
            found.append((text, reason))
    return tuple(found)


def _hard_rule_reason(arguments: Any, task_path: str | Path, policy_path: str | Path) -> str | None:
    """Rules no config file can switch off.

    Three tests against every string in the arguments:
      1. does it name the approval page's port, on any host at all
      2. does it contain a protected name anywhere inside it
      3. does it resolve to the key directory or to one of the two files that
         decide what is allowed

    Test 2 catches the name inside a longer string; test 3 catches a path that
    reaches a protected file by another route, since ".." , "~" and symlinks are
    all collapsed before anything is compared. Neither covers the other.
    """
    home = guard_home()
    protected_dirs = [_resolve_quietly(home)]
    protected_files = [_resolve_quietly(Path(p)) for p in (task_path, policy_path)]
    protected_names = _protected_substrings(task_path, policy_path)

    for text in _strings_in(arguments):
        if mentions_approval_port(text):
            return f"it names the approval page port {APPROVAL_PORT}"

        for name, reason in protected_names:
            if name in text:
                return reason

        candidate = _resolve_quietly_text(text)
        if candidate is None:
            # Not usable as a path at all (a null byte, an over-long name), so
            # it cannot name a protected file either. The port test above ran.
            continue
        for protected in protected_dirs:
            if protected is not None and (candidate == protected or candidate.is_relative_to(protected)):
                return "it points into the task lock key directory"
        for protected in protected_files:
            if protected is not None and candidate == protected:
                return f"it points at {protected.name}, which decides what is allowed"

    return None


def _resolve_quietly(path: Path) -> Path | None:
    try:
        return path.expanduser().resolve()
    except (OSError, ValueError, RuntimeError):
        return None


def _resolve_quietly_text(text: str) -> Path | None:
    try:
        return Path(text).expanduser().resolve()
    except (OSError, ValueError, RuntimeError):
        return None


def _pattern_reason(arguments: Any, patterns: tuple[re.Pattern[str], ...]) -> str | None:
    if not patterns:
        return None
    # ensure_ascii=False so a pattern written in Arabic or Hebrew matches the
    # characters themselves, not the \uXXXX escapes the default would produce.
    text = json.dumps(arguments, sort_keys=True, ensure_ascii=False, default=str)
    for pattern in patterns:
        if pattern.search(text):
            return f"an argument matches the blocked pattern {pattern.pattern!r}"
    return None


def _address_reason(arguments: Any, lock: TaskLock) -> str | None:
    for name, value in _address_arguments(arguments):
        shape_problem = check_address_shape(value)
        if shape_problem:
            return f"{name}: {shape_problem}"
        if not same_origin(value, lock.sites):
            return (
                f"{name}: {normalize_origin(value)} is not one of the task's sites "
                f"({', '.join(lock.sites) or 'none'})"
            )
    return None


def block_checks(
    agent_id: str,
    tool_name: str,
    arguments: Any,
    signals: Signals,
    *,
    now: datetime,
    task_path: str | Path = TASK_LOCK_PATH,
    policy_path: str | Path = POLICY_PATH,
) -> Decision | None:
    """Return a block Decision, or None if nothing here refuses the call.

    Run again after a human approves, because a task lock can expire while the
    call sits waiting on the approval page.
    """
    reason = _hard_rule_reason(arguments, task_path, policy_path)
    if reason is not None:
        return Decision(BLOCK, f"hard rule: {reason}")

    try:
        lock = load_task_lock(task_path, now=now)
    except TaskLockError as exc:
        return Decision(BLOCK, f"task lock: {exc}")

    try:
        policy = load_policy(policy_path)
    except PolicyError as exc:
        return Decision(BLOCK, f"policy: {exc}")

    agent_policy = policy.agents.get(agent_id)
    if agent_policy is None:
        return Decision(BLOCK, f"policy: {Path(policy_path)} does not list the agent {agent_id!r}")

    if tool_name not in agent_policy.allowed_tools:
        return Decision(BLOCK, f"{tool_name} is not an allowed tool for {agent_id}")

    reason = _pattern_reason(arguments, agent_policy.blocked_patterns)
    if reason is not None:
        return Decision(BLOCK, reason)

    reason = _address_reason(arguments, lock)
    if reason is not None:
        return Decision(BLOCK, reason)

    for capability in policy.capabilities_by_tool.get(tool_name, ()):
        if not lock.allows(capability):
            return Decision(BLOCK, f"the task lock does not allow {capability}")

    if len(signals.raised) >= 2:
        return Decision(BLOCK, f"{len(signals.raised)} signals: {', '.join(signals.raised)}")

    return None


# --------------------------------------------------------------------------
# the ask checks
# --------------------------------------------------------------------------


def ask_checks(
    agent_id: str, tool_name: str, lock: TaskLock, policy: Policy, signals: Signals
) -> Decision | None:
    """Return an ask Decision, or None. Only reached when nothing blocks."""
    for capability in policy.capabilities_by_tool.get(tool_name, ()):
        # Getting here means the lock allows it - block_checks already refused
        # the ones it does not. A yes in the task lock is permission to ask,
        # never permission to act silently.
        if lock.allows(capability):
            return Decision(ASK, f"{tool_name} can {capability}, so a person must confirm it")

    if tool_name in policy.agents[agent_id].always_ask:
        return Decision(ASK, f"policy says {tool_name} always needs a person")

    if len(signals.raised) == 1:
        return Decision(ASK, f"1 signal: {signals.raised[0]}")

    return None


# --------------------------------------------------------------------------
# the anomaly signals, reusing the detector's own thresholds
# --------------------------------------------------------------------------


def signals_for_one_call(
    agent_id: str,
    tool_name: str,
    payload_size: int,
    *,
    now: datetime,
    baseline_path: str | Path = BASELINE_PATH,
    known_jobs_path: str | Path = KNOWN_JOBS_PATH,
) -> Signals:
    """NEW_TOOL, OFF_PATTERN and PAYLOAD_OUTLIER for this one call.

    SEQUENCE_SPIKE is deliberately not here: it is a property of a window of
    calls, and the gate only ever sees one call. UNKNOWN_AGENT is not here
    either - an agent the policy file does not list has already been blocked.

    Thresholds and the z-score come from detector/detector.py, and suppression
    from detector/suppression.py, so a documented recurring job in
    config/known_jobs.yaml calms the gate exactly the way it calms the detector.
    Nothing in detector/ is changed or duplicated.
    """
    try:
        agents, _window_seconds = load_baseline(baseline_path)
    except (OSError, ValueError, KeyError, TypeError):
        return Signals((), (), "no baseline file, signal check skipped")

    profile = agents.get(agent_id)
    if profile is None:
        return Signals((), (), f"no baseline for {agent_id}, signal check skipped")

    when = now.astimezone(timezone.utc)
    raised: list[str] = []

    if tool_name not in profile["known_tools"]:
        raised.append("NEW_TOOL")
    if when.hour not in profile["active_hours"]:
        raised.append("OFF_PATTERN")
    if (
        zscore(payload_size, profile["avg_payload_size"], profile["std_payload_size"])
        >= VOLUME_ZSCORE_THRESHOLD
    ):
        raised.append("PAYLOAD_OUTLIER")

    row = {
        "agent_id": agent_id,
        "tool_name": tool_name,
        "timestamp": when,
        "payload_size": payload_size,
    }
    try:
        remaining, suppressed = apply_suppression(row, raised, load_known_jobs(known_jobs_path))
    except (KeyError, TypeError) as exc:
        # A malformed known_jobs.yaml only ever relaxes decisions, so ignoring
        # it is the strict direction. Say so rather than failing the call.
        return Signals(tuple(raised), (), f"known jobs unreadable ({exc}), nothing suppressed")

    return Signals(tuple(remaining), tuple(s["signal"] for s in suppressed), "")


# --------------------------------------------------------------------------
# the one function the proxy calls
# --------------------------------------------------------------------------


def _with_note(decision: Decision, note: str) -> Decision:
    if not note:
        return decision
    return Decision(decision.action, f"{decision.reason} [{note}]")


def decide(
    agent_id: str,
    tool_name: str,
    arguments: Any,
    *,
    now: datetime | None = None,
    payload_size: int | None = None,
    task_path: str | Path = TASK_LOCK_PATH,
    policy_path: str | Path = POLICY_PATH,
    baseline_path: str | Path = BASELINE_PATH,
    known_jobs_path: str | Path = KNOWN_JOBS_PATH,
) -> Decision:
    """allow, ask or block for one tool call, with a short reason.

    `now` and every path are parameters so tests and the demo client never
    depend on the real baseline or on the hour of day the run happens at.
    """
    now = now or datetime.now(timezone.utc)
    arguments = arguments if arguments is not None else {}
    if payload_size is None:
        payload_size = measure_payload(arguments if isinstance(arguments, dict) else {})

    signals = signals_for_one_call(
        agent_id,
        tool_name,
        payload_size,
        now=now,
        baseline_path=baseline_path,
        known_jobs_path=known_jobs_path,
    )

    blocked = block_checks(
        agent_id, tool_name, arguments, signals, now=now, task_path=task_path, policy_path=policy_path
    )
    if blocked is not None:
        return _with_note(blocked, signals.note)

    # block_checks got through both files cleanly, so these load.
    try:
        lock = load_task_lock(task_path, now=now)
        policy = load_policy(policy_path)
    except (TaskLockError, PolicyError) as exc:  # pragma: no cover - a race only
        return Decision(BLOCK, f"changed while deciding: {exc}")

    asked = ask_checks(agent_id, tool_name, lock, policy, signals)
    if asked is not None:
        return _with_note(asked, signals.note)

    reason = "allowed by the task lock and the policy"
    if signals.suppressed:
        reason += f"; suppressed by a known job: {', '.join(signals.suppressed)}"
    return _with_note(Decision(ALLOW, reason), signals.note)
