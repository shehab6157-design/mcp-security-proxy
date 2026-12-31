# MCP Security Proxy — Project Spec

## Goal
A personal, on-demand cybersecurity agent for lab/portfolio use. NOT 24/7 autonomous —
triggered manually or on a schedule. Combines a red-team simulation engine, a blue-team
behavioral anomaly detector, and a purple-team scoring orchestrator. Alerts sent to Telegram.
Runs only against self-owned lab targets (VMs on this network), never external systems.

## Differentiator
Most anomaly detection assumes the actor is human. This project baselines behavior per
identity (device or AI agent) regardless of whether that identity is human or an AI agent —
so it generalizes to detecting anomalous AI agent tool-call behavior, not just network traffic.

## Prior work this builds on
A related project (lateral-movement-detector) already built and validated:
- Per-device baseline of peer relationships, active hours, transfer volume, fan-out
- Four signal types: NEW_PEER, OFF_HOURS, VOLUME_OUTLIER, FANOUT_SPIKE
- Detected a simulated SSH-flood attack 5/5 with 0 false positives on real captured traffic

## Phase 1 — MCP Proxy
Build an MCP proxy that sits between an AI agent and its tools, logging every call.
Phase 8 added the decision in front of that forward: a call is now allowed, held for a
person, or blocked outright, so "logging every call" no longer means "forwarding every
call". The log fields below gained decision, reason and decided_by.
- Fields per log entry: trace_id, timestamp (UTC), agent_id, tool_name, target_resource,
  payload_size, a short reasoning_summary
- Each entry includes a hash of the previous entry (hash-chained, tamper-evident, append-only)
- This log is the equivalent of lateral-movement-detector's real_traffic.csv — the data
  source the detector will baseline against

## Phase 2 — Port the detector
Repoint baseline.py/detector.py logic (from lateral-movement-detector) at the MCP proxy's
call log instead of network traffic. Signal mapping:
- NEW_PEER → NEW_TOOL (agent calls a tool it's never used)
- VOLUME_OUTLIER → PAYLOAD_OUTLIER (unusually large payload in one call)
- OFF_HOURS → OFF_PATTERN (call at an unusual time/rate for this agent)
- FANOUT_SPIKE → SEQUENCE_SPIKE (burst of distinct tool calls in a short window)

Add tiered confidence: single-signal = log only; multiple correlated signals = alert.

## Phase 3 — Business-context mitigation (false positive reduction)
A config file (known_jobs.yaml or similar) listing known-legitimate recurring patterns
(device/agent pair, time window, expected volume range). Before alerting on a volume/payload
anomaly, check against this file — matches get suppressed or downgraded, not alerted.
Unmatched anomalies still get flagged for human review — this is NOT meant to solve business-
logic judgment in general, only handle known recurring legitimate patterns.

## Phase 4 — Red engine (lab-only, hard-scoped)
Use an existing framework (e.g. MITRE Caldera) as the attack executor, orchestrated by this
project to vary technique/timing. Hard-gated to a scope file listing only this lab's VM IPs —
must be architecturally incapable of acting outside that list.

## Phase 5 — Purple orchestrator
Runs red + blue in the same loop, scores blue's detection rate against red's variations,
logs results using the Phase 1 audit schema (trace ID, reasoning, replayable).

## Phase 6 — On-demand + Telegram alerts
No daemon — triggered by CLI command or cron schedule, not always-on. Telegram bot posts:
run started, technique attempted, detected/missed, containment action taken, run summary.

## Phase 7 — Baseline drift detection (closes the "slow evasion" gap)
Addresses the honestly-documented limitation that per-call detection can't catch an
attacker who stays inside known tools/hours/payload ranges while slowly drifting an
agent's baseline over time (e.g. via gradual memory/config/prompt manipulation).

- detector/drift.py: periodically snapshots each agent's baseline (reuse
  detector/baseline.py's stats), and compares the current snapshot to a prior one
  (e.g. this week vs last week) using a distributional distance measure appropriate
  for the stats involved (e.g. comparing means/stdevs, or a simple KL-divergence-style
  comparison for the known_tools set changing composition over time).
- New signal: BASELINE_DRIFT — fires when an agent's baseline itself has shifted
  beyond a configurable threshold between two snapshots, independent of whether any
  single call was flagged. This is a meta-signal about the baseline, not about one call.
- Snapshots are stored in a new hash-chained log (logs/baseline_snapshots.jsonl,
  same tamper-evident pattern as everything else) so drift can be verified/replayed,
  not just computed once and discarded.
- Explicit non-goal: this does NOT detect file-level tampering of any actual
  agent config/memory files (that would require visibility into agent internals this
  proxy doesn't have) — it only detects drift as reflected in observable tool-call
  behavior over time. State this limitation openly, same as the others.
- Verification approach: synthetic test where an agent's calls slowly shift over many
  days (e.g. active hours creeping later, payload sizes creeping up) while staying
  within each individual call's normal-looking range — confirm BASELINE_DRIFT fires
  even though the Phase 2 per-call detector alone would stay silent throughout.

## Phase 8 — Decide before forwarding
Put a decision in front of every forward, with no AI model involved:
- A task lock a human signs once (`python -m tools.lock_task` -> `config/task.yaml`, Ed25519,
  key in `~/.agent-guard/`, never in the repo): which sites, whether the agent may pay,
  send, delete or log in, and for how many hours. Missing, edited or expired blocks
  every call.
- `proxy/gate.py` answers allow, ask or block with a short reason. Every block check runs
  before any ask check, so block always wins over ask. It reads the real call arguments,
  never the best-effort `target_resource` field.
- `config/policy.yaml`: per-agent allowed tools, tools that always need a person, and
  refused argument patterns. Missing or broken blocks every call.
- The existing NEW_TOOL / OFF_PATTERN / PAYLOAD_OUTLIER signals are reused per call,
  through `detector/suppression.py` as usual: two block, one asks.
- Ask means a local Approve / Deny page at a secret address, with a one-time code per
  call; no answer in 60 seconds blocks, and Approve re-checks everything first.
- `decision`, `reason` and `decided_by` go into the hash-chained log, so a blocked call
  is still recorded with what stopped it. `verify_chain` passes over logs written before
  and after the change.

## Phase 9 — The door in front of the browser
The gate decides about tool calls, so it sees only the address the agent types. `door/`
sees the request itself, whoever caused it, with no AI model involved:
- `door/browser.py` starts Chrome: newest chromium Playwright installed, headless, an
  empty temporary profile, the debugging port read out of `DevToolsActivePort`, downloads
  denied, `PR_SET_PDEATHSIG` so it dies with the guard. Nothing else may start it.
- Lock one (`door/door.py`) pauses every request over CDP and answers each exactly once.
  Lock two (`door/outlet.py`) is a small `h11` proxy in the same process and is the
  browser's only route out; it releases a request only against a single-use ticket lock
  one minted for that method and address. Killing the guard closes that socket, so a
  request Chrome resumes has nowhere to go.
- `door/rule.py` is the rule for one request: http or https, scheme, host and port all
  matching a site in the signed task lock, and `GET`, `HEAD` or `OPTIONS`. Everything else
  is held, including everything that sends data and anything naming port 8700. The lock is
  read again for every request.
- Held requests go to `logs/door.jsonl`, hash-chained the same way, with query names kept
  and values dropped and never a request body.
- Measured against the 32 cases in `tests/door_pages.py`, pressed through the real
  `@playwright/mcp`, asserting what the test servers really received.

## Explicit non-goals / known limits (be honest about these, don't overclaim)
- Does NOT solve general business-logic vulnerability judgment — novel cross-system logic
  flaws remain a human-review problem, this project only handles known documented patterns
- Access control is no longer deferred, but it is narrow. Phase 8 enforces a signed task
  lock and a per-agent policy at the proxy, so a call can be blocked before it reaches a
  tool. What it does NOT do: the gate itself sees only the address an agent types, not the
  links it clicks or the redirects a page serves - Phase 9's door covers that for the
  browser, and only for the browser; and its keys are protected by file permissions, so
  code running as the same user can read them. It is a gate in one chokepoint, not least
  privilege across a system
- The door holds everything that sends data, so it also holds harmless saves, and it lets
  through a payment sent as a plain GET. Telling those apart needs the tasting, which does
  not exist yet
- Not a replacement for commercial autonomous pentesting tools (XBOW, Pentera, etc.) —
  a smaller specialized portfolio project, not a competitor

## Environment
- Ubuntu 24.04 LTS VM (VMware Workstation), hostname mcp-proxy
- Python 3.12 venv at ~/mcp-security-proxy/venv
- Project structure: proxy/, door/, detector/, config/, logs/
