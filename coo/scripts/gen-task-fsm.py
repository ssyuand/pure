#!/usr/bin/env python3
"""Deterministic, zero-dependency Task Lifecycle FSM + Scheduler v1 codegen & verifier.

Single source of truth:
  coo/specs/task-fsm.v1.json

Generated targets (byte-for-byte deterministic, LF, no timestamps, atomic writes):
  - coo/rust/pure-fsm/src/task_spec_gen.rs
  - coo/scripts/task_fsm_spec_gen.py

Usage:
  python3 coo/scripts/gen-task-fsm.py [--write] [--repo PATH]
  python3 coo/scripts/gen-task-fsm.py --check [--repo PATH]
  python3 coo/scripts/gen-task-fsm.py --verify-conformance [--pure-fsm-bin PATH] [--repo PATH]
  python3 coo/scripts/gen-task-fsm.py --selftest
"""

from __future__ import annotations

import argparse
import collections
import copy
import datetime as dt
import difflib
import hashlib
import json
import os
import pathlib
import pprint
import re
import subprocess
import sys
import tempfile

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SPEC_REL = "coo/specs/task-fsm.v1.json"
RUST_OUT_REL = "coo/rust/pure-fsm/src/task_spec_gen.rs"
PY_OUT_REL = "coo/scripts/task_fsm_spec_gen.py"

IDENT_RE = re.compile(r"^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$")
TASK_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
DEFAULT_REPO = "_default"

TOP_LEVEL_KEYS = frozenset(
    {
        "schema_version",
        "version",
        "states",
        "initial_state",
        "allowed_initial_states",
        "terminal_states",
        "evidence_required_states",
        "wip_active_states",
        "derived_states",
        "priorities",
        "default_priority",
        "limits",
        "transition_matrix",
        "events",
        "conformance_vectors",
    }
)

LIMIT_KEYS = (
    ("max_attempts", "MAX_ATTEMPTS"),
    ("backoff_base_s", "BACKOFF_BASE_S"),
    ("backoff_max_s", "BACKOFF_MAX_S"),
    ("lease_ttl_default_s", "LEASE_TTL_DEFAULT_S"),
    ("lease_ttl_min_s", "LEASE_TTL_MIN_S"),
    ("lease_ttl_max_s", "LEASE_TTL_MAX_S"),
    ("max_deps", "MAX_DEPS"),
    ("max_rejected", "MAX_REJECTED"),
)
REQUIRED_LIMIT_KEYS = frozenset(k for k, _ in LIMIT_KEYS)

EVENT_KEYS = frozenset({"allowed_from", "allowed_to", "requires_evidence", "clears_evidence"})
CV_KEYS = frozenset(
    {
        "invalid_inputs",
        "backoff_cases",
        "transition_steps",
        "schedule_cases",
        "legacy_replay_cases",
    }
)
BACKOFF_CASE_KEYS = frozenset({"attempts", "expected_s"})
STEP_KEYS = frozenset(
    {
        "case_id",
        "initial_status",
        "initial_attempts",
        "initial_evidence",
        "initial_owner",
        "initial_lease_until",
        "other_wip_repo",
        "repo",
        "event",
        "target_state",
        "now_epoch_s",
        "owner",
        "lease_ttl_s",
        "evidence",
        "reason",
        "expected_ok",
        "expected_error_kind",
        "expected_status",
        "expected_attempts",
        "expected_evidence",
        "expected_owner",
        "expected_lease_until",
        "expected_retry_after",
        "expected_rejected_len",
    }
)
SCHEDULE_CASE_KEYS = frozenset({"case_id", "now_epoch_s", "tasks", "expected_next_ready"})
SCHEDULE_TASK_KEYS = frozenset({"id", "status", "repo", "priority", "depends_on", "retry_after", "created_ts"})
LEGACY_CASE_KEYS = frozenset({"case_id", "lines", "expected_ok"})


class SpecError(ValueError):
    """Raised when task-fsm.v1.json violates schema or graph invariants."""


def _is_strict_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _no_duplicate_keys_hook(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise SpecError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def load_raw_spec(spec_path: pathlib.Path) -> dict[str, object]:
    if not spec_path.is_file():
        raise SpecError(f"missing spec file: {spec_path}")
    try:
        raw_text = spec_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SpecError(f"cannot read spec file {spec_path}: {exc}") from exc
    try:
        parsed = json.loads(raw_text, object_pairs_hook=_no_duplicate_keys_hook)
    except json.JSONDecodeError as exc:
        raise SpecError(f"invalid JSON in {spec_path}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise SpecError("spec root must be a JSON object")
    return parsed


def to_rust_variant(name: str) -> str:
    return "".join(part.capitalize() for part in name.split("_") if part)


def validate_spec(raw: dict[str, object]) -> dict[str, object]:
    if not isinstance(raw, dict):
        raise SpecError("spec root must be a JSON object")
    keys = set(raw.keys())
    unknown = sorted(keys - TOP_LEVEL_KEYS)
    missing = sorted(TOP_LEVEL_KEYS - keys)
    if unknown:
        raise SpecError(f"unknown top-level key(s): {unknown}")
    if missing:
        raise SpecError(f"missing required top-level key(s): {missing}")

    if not _is_strict_int(raw["schema_version"]) or raw["schema_version"] != 1:
        raise SpecError(f"unsupported schema_version: {raw['schema_version']!r}")
    if not _is_strict_int(raw["version"]) or raw["version"] < 1:
        raise SpecError(f"invalid version: {raw['version']!r}")

    raw_states = raw["states"]
    if not isinstance(raw_states, list) or not raw_states:
        raise SpecError("states must be a non-empty list")
    states: list[str] = []
    seen_states: set[str] = set()
    seen_variants: dict[str, str] = {}
    for idx, st in enumerate(raw_states):
        if not isinstance(st, str) or not IDENT_RE.fullmatch(st):
            raise SpecError(f"states[{idx}] invalid state name: {st!r}")
        if st in seen_states:
            raise SpecError(f"duplicate state: {st!r}")
        v = to_rust_variant(st)
        if v in seen_variants:
            raise SpecError(f"variant collision: {seen_variants[v]!r} vs {st!r}")
        seen_states.add(st)
        seen_variants[v] = st
        states.append(st)

    initial_state = raw["initial_state"]
    if not isinstance(initial_state, str) or initial_state not in seen_states:
        raise SpecError(f"initial_state {initial_state!r} not in states")

    def _state_list(field: str, *, non_empty: bool = True) -> list[str]:
        val = raw[field]
        if not isinstance(val, list) or (non_empty and not val):
            raise SpecError(f"{field} must be a non-empty list of states")
        out: list[str] = []
        seen: set[str] = set()
        for item in val:
            if not isinstance(item, str) or item not in seen_states:
                raise SpecError(f"{field} contains unknown state: {item!r}")
            if item in seen:
                raise SpecError(f"{field} contains duplicate state: {item!r}")
            seen.add(item)
            out.append(item)
        return out

    allowed_initial = _state_list("allowed_initial_states")
    if initial_state not in allowed_initial:
        raise SpecError("initial_state must be in allowed_initial_states")
    terminal_states = _state_list("terminal_states")
    evidence_required = _state_list("evidence_required_states")
    wip_active = _state_list("wip_active_states")

    raw_derived = raw["derived_states"]
    if not isinstance(raw_derived, list) or not raw_derived:
        raise SpecError("derived_states must be a non-empty list")
    derived_states: list[str] = []
    seen_derived: set[str] = set()
    for d in raw_derived:
        if not isinstance(d, str) or not IDENT_RE.fullmatch(d):
            raise SpecError(f"invalid derived state: {d!r}")
        if d in seen_derived:
            raise SpecError(f"duplicate derived state: {d!r}")
        seen_derived.add(d)
        derived_states.append(d)

    raw_prios = raw["priorities"]
    if not isinstance(raw_prios, dict) or not raw_prios:
        raise SpecError("priorities must be a non-empty object")
    priorities: dict[str, int] = {}
    seen_ranks: set[int] = set()
    for pk in sorted(raw_prios.keys()):
        if not isinstance(pk, str) or not IDENT_RE.fullmatch(pk):
            raise SpecError(f"invalid priority name: {pk!r}")
        rank = raw_prios[pk]
        if not _is_strict_int(rank) or rank < 0 or rank in seen_ranks:
            raise SpecError(f"invalid or duplicate priority rank for {pk!r}: {rank!r}")
        seen_ranks.add(int(rank))
        priorities[pk] = int(rank)
    default_priority = raw["default_priority"]
    if not isinstance(default_priority, str) or default_priority not in priorities:
        raise SpecError(f"default_priority {default_priority!r} not in priorities")

    raw_limits = raw["limits"]
    if not isinstance(raw_limits, dict) or set(raw_limits.keys()) != REQUIRED_LIMIT_KEYS:
        raise SpecError("limits keys mismatch")
    limits: dict[str, int] = {}
    for k in sorted(REQUIRED_LIMIT_KEYS):
        v = raw_limits[k]
        if not _is_strict_int(v) or v <= 0:
            raise SpecError(f"limits.{k} must be positive int, got {v!r}")
        limits[k] = int(v)
    if not (limits["lease_ttl_min_s"] <= limits["lease_ttl_default_s"] <= limits["lease_ttl_max_s"]):
        raise SpecError("lease_ttl bounds invalid")
    if limits["backoff_base_s"] > limits["backoff_max_s"]:
        raise SpecError("backoff_base_s must be <= backoff_max_s")

    raw_matrix = raw["transition_matrix"]
    if not isinstance(raw_matrix, dict) or set(raw_matrix.keys()) != seen_states:
        raise SpecError("transition_matrix keys must match states exactly")
    matrix: dict[str, list[str]] = {}
    for src in states:
        dsts = raw_matrix[src]
        if not isinstance(dsts, list):
            raise SpecError(f"transition_matrix.{src} must be list")
        seen_dst: set[str] = set()
        for dst in dsts:
            if not isinstance(dst, str) or dst not in seen_states:
                raise SpecError(f"transition_matrix.{src} unknown target: {dst!r}")
            if dst in seen_dst:
                raise SpecError(f"transition_matrix.{src} duplicate target: {dst!r}")
            seen_dst.add(dst)
        matrix[src] = sorted(seen_dst)

    # Graph invariant 1: reachability from allowed_initial_states.
    reachable: set[str] = set(allowed_initial)
    q = collections.deque(allowed_initial)
    while q:
        cur = q.popleft()
        for nxt in matrix[cur]:
            if nxt not in reachable:
                reachable.add(nxt)
                q.append(nxt)
    unreachable = sorted(seen_states - reachable)
    if unreachable:
        raise SpecError(f"unreachable state(s): {unreachable}")

    # Graph invariant 2: every non-terminal state must have a path to some terminal state (non-deadlock).
    term_set = set(terminal_states)
    rev_adj: dict[str, set[str]] = {st: set() for st in states}
    for src, dsts in matrix.items():
        for dst in dsts:
            rev_adj[dst].add(src)
    can_terminate: set[str] = set(term_set)
    rq = collections.deque(sorted(term_set))
    while rq:
        cur = rq.popleft()
        for prev in sorted(rev_adj[cur]):
            if prev not in can_terminate:
                can_terminate.add(prev)
                rq.append(prev)
    deadlocks = sorted((seen_states - term_set) - can_terminate)
    if deadlocks:
        raise SpecError(f"non-terminal deadlock state(s) with no path to terminal: {deadlocks}")

    # Graph invariant 3: every non-terminal state has at least one non-self outgoing edge.
    for st in states:
        if st not in term_set and not [d for d in matrix[st] if d != st]:
            raise SpecError(f"non-terminal state {st!r} has no outgoing transition to another state")

    raw_events = raw["events"]
    if not isinstance(raw_events, dict) or not raw_events:
        raise SpecError("events must be a non-empty object")
    events: dict[str, dict[str, object]] = {}
    for ev_name in sorted(raw_events.keys()):
        if not isinstance(ev_name, str) or not IDENT_RE.fullmatch(ev_name):
            raise SpecError(f"invalid event name: {ev_name!r}")
        ev_def = raw_events[ev_name]
        if not isinstance(ev_def, dict) or set(ev_def.keys()) != EVENT_KEYS:
            raise SpecError(f"events.{ev_name} keys mismatch")
        af = ev_def["allowed_from"]
        at = ev_def["allowed_to"]
        if not isinstance(af, list) or not isinstance(at, list) or not at:
            raise SpecError(f"events.{ev_name} allowed_from/allowed_to invalid")
        for s in af:
            if not isinstance(s, str) or s not in seen_states:
                raise SpecError(f"events.{ev_name}.allowed_from unknown state: {s!r}")
        for s in at:
            if not isinstance(s, str) or s not in seen_states:
                raise SpecError(f"events.{ev_name}.allowed_to unknown state: {s!r}")
        if not isinstance(ev_def["requires_evidence"], bool) or not isinstance(ev_def["clears_evidence"], bool):
            raise SpecError(f"events.{ev_name} bool flags invalid")
        if ev_name != "create":
            if not af:
                raise SpecError(f"non-create event {ev_name!r} must have non-empty allowed_from")
            for src in af:
                # Every allowed_to that is not excluded must appear in matrix[src] unless the event chooses conditionally.
                if not any(dst in matrix[src] for dst in at):
                    raise SpecError(f"events.{ev_name} from {src!r} has no edge allowed by transition_matrix")
        events[ev_name] = {
            "allowed_from": sorted(set(af)),
            "allowed_to": sorted(set(at)),
            "clears_evidence": ev_def["clears_evidence"],
            "requires_evidence": ev_def["requires_evidence"],
        }

    raw_cv = raw["conformance_vectors"]
    if not isinstance(raw_cv, dict) or set(raw_cv.keys()) != CV_KEYS:
        raise SpecError("conformance_vectors keys mismatch")

    inv_inputs = raw_cv["invalid_inputs"]
    if not isinstance(inv_inputs, list) or not inv_inputs:
        raise SpecError("invalid_inputs must be non-empty list")
    clean_inv: list[str] = []
    seen_inv: set[str] = set()
    for s in inv_inputs:
        if not isinstance(s, str) or s in seen_inv:
            raise SpecError(f"invalid or duplicate invalid_inputs entry: {s!r}")
        if s.strip() in seen_states:
            raise SpecError(f"invalid_inputs entry {s!r} is actually a valid state")
        seen_inv.add(s)
        clean_inv.append(s)

    backoff_cases = raw_cv["backoff_cases"]
    if not isinstance(backoff_cases, list) or not backoff_cases:
        raise SpecError("backoff_cases must be non-empty list")
    clean_backoff: list[dict[str, int]] = []
    for c in backoff_cases:
        if not isinstance(c, dict) or set(c.keys()) != BACKOFF_CASE_KEYS:
            raise SpecError("backoff_case keys mismatch")
        if not _is_strict_int(c["attempts"]) or c["attempts"] < 0:
            raise SpecError("backoff_case attempts invalid")
        if not _is_strict_int(c["expected_s"]) or c["expected_s"] < 0:
            raise SpecError("backoff_case expected_s invalid")
        clean_backoff.append({"attempts": int(c["attempts"]), "expected_s": int(c["expected_s"])})

    raw_steps = raw_cv["transition_steps"]
    if not isinstance(raw_steps, list) or not raw_steps:
        raise SpecError("transition_steps must be non-empty list")
    clean_steps: list[dict[str, object]] = []
    for idx, st in enumerate(raw_steps):
        if not isinstance(st, dict) or set(st.keys()) != STEP_KEYS:
            raise SpecError(f"transition_steps[{idx}] keys mismatch")
        if st["initial_status"] not in seen_states or st["expected_status"] not in seen_states:
            raise SpecError(f"transition_steps[{idx}] unknown state")
        if st["event"] not in events:
            raise SpecError(f"transition_steps[{idx}] unknown event: {st['event']!r}")
        if st["target_state"] is not None and st["target_state"] not in seen_states:
            raise SpecError(f"transition_steps[{idx}] unknown target_state")
        if not isinstance(st["expected_ok"], bool):
            raise SpecError(f"transition_steps[{idx}] expected_ok must be bool")
        clean_steps.append(dict(st))

    raw_sched = raw_cv["schedule_cases"]
    if not isinstance(raw_sched, list) or not raw_sched:
        raise SpecError("schedule_cases must be non-empty list")
    clean_sched: list[dict[str, object]] = []
    for idx, sc in enumerate(raw_sched):
        if not isinstance(sc, dict) or set(sc.keys()) != SCHEDULE_CASE_KEYS:
            raise SpecError(f"schedule_cases[{idx}] keys mismatch")
        tasks_in = sc["tasks"]
        if not isinstance(tasks_in, list):
            raise SpecError(f"schedule_cases[{idx}].tasks must be list")
        clean_tasks: list[dict[str, object]] = []
        for t in tasks_in:
            if not isinstance(t, dict) or set(t.keys()) != SCHEDULE_TASK_KEYS:
                raise SpecError(f"schedule_cases[{idx}] task keys mismatch")
            if t["status"] not in seen_states:
                raise SpecError(f"schedule_cases[{idx}] unknown status {t['status']!r}")
            if t["priority"] not in priorities:
                raise SpecError(f"schedule_cases[{idx}] unknown priority {t['priority']!r}")
            clean_tasks.append(dict(t))
        clean_sched.append(
            {
                "case_id": sc["case_id"],
                "expected_next_ready": sc["expected_next_ready"],
                "now_epoch_s": int(sc["now_epoch_s"]),
                "tasks": clean_tasks,
            }
        )

    raw_legacy = raw_cv["legacy_replay_cases"]
    if not isinstance(raw_legacy, list) or not raw_legacy:
        raise SpecError("legacy_replay_cases must be non-empty list")
    clean_legacy: list[dict[str, object]] = []
    for idx, lc in enumerate(raw_legacy):
        if not isinstance(lc, dict) or set(lc.keys()) != LEGACY_CASE_KEYS:
            raise SpecError(f"legacy_replay_cases[{idx}] keys mismatch")
        if not isinstance(lc["lines"], list) or not all(isinstance(ln, str) for ln in lc["lines"]):
            raise SpecError(f"legacy_replay_cases[{idx}].lines invalid")
        if not isinstance(lc["expected_ok"], bool):
            raise SpecError(f"legacy_replay_cases[{idx}].expected_ok must be bool")
        clean_legacy.append(
            {
                "case_id": lc["case_id"],
                "expected_ok": lc["expected_ok"],
                "lines": list(lc["lines"]),
            }
        )

    return {
        "schema_version": 1,
        "version": int(raw["version"]),
        "states": states,
        "initial_state": initial_state,
        "allowed_initial_states": allowed_initial,
        "terminal_states": terminal_states,
        "evidence_required_states": evidence_required,
        "wip_active_states": wip_active,
        "derived_states": derived_states,
        "priorities": priorities,
        "default_priority": default_priority,
        "limits": limits,
        "transition_matrix": matrix,
        "events": events,
        "conformance_vectors": {
            "backoff_cases": clean_backoff,
            "invalid_inputs": clean_inv,
            "legacy_replay_cases": clean_legacy,
            "schedule_cases": clean_sched,
            "transition_steps": clean_steps,
        },
    }


def compute_spec_sha256(spec: dict[str, object]) -> str:
    canonical = json.dumps(spec, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _rs_str(s: str) -> str:
    out = ['"']
    for ch in s:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u{{{code:04x}}}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _rs_opt_str(v: object) -> str:
    return "None" if v is None else f"Some({_rs_str(str(v))})"


def _rs_opt_u64(v: object) -> str:
    return "None" if v is None else f"Some({int(v)})"  # type: ignore[arg-type]


def _normalize_lf(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n") + "\n"


def render_rust(spec: dict[str, object], spec_sha256: str) -> str:
    states: list[str] = spec["states"]  # type: ignore[assignment]
    allowed_initial: list[str] = spec["allowed_initial_states"]  # type: ignore[assignment]
    terminal: list[str] = spec["terminal_states"]  # type: ignore[assignment]
    evidence_req: list[str] = spec["evidence_required_states"]  # type: ignore[assignment]
    wip_active: list[str] = spec["wip_active_states"]  # type: ignore[assignment]
    derived: list[str] = spec["derived_states"]  # type: ignore[assignment]
    priorities: dict[str, int] = spec["priorities"]  # type: ignore[assignment]
    default_prio: str = spec["default_priority"]  # type: ignore[assignment]
    limits: dict[str, int] = spec["limits"]  # type: ignore[assignment]
    matrix: dict[str, list[str]] = spec["transition_matrix"]  # type: ignore[assignment]
    events: dict[str, dict[str, object]] = spec["events"]  # type: ignore[assignment]
    cv: dict[str, object] = spec["conformance_vectors"]  # type: ignore[assignment]

    def sv(s: str) -> str:
        return f"TaskState::{to_rust_variant(s)}"

    def ev(e: str) -> str:
        return f"TaskEvent::{to_rust_variant(e)}"

    def pv(p: str) -> str:
        return f"Priority::{to_rust_variant(p)}"

    def dv(d: str) -> str:
        return f"DerivedState::{to_rust_variant(d)}"

    sorted_prios = sorted(priorities.items(), key=lambda kv: kv[1])
    event_names = sorted(events.keys())

    lines: list[str] = [
        f"// GENERATED BY coo/scripts/gen-task-fsm.py FROM {SPEC_REL} — DO NOT EDIT.",
        "// Run `python3 coo/scripts/gen-task-fsm.py --write` after editing the spec.",
        "",
        f"pub const TASK_FSM_SPEC_SHA256: &str = {_rs_str(spec_sha256)};",
        f"pub const TASK_FSM_VERSION: u32 = {spec['version']};",
        f"pub const MAX_ATTEMPTS: u32 = {limits['max_attempts']};",
        f"pub const BACKOFF_BASE_S: u64 = {limits['backoff_base_s']};",
        f"pub const BACKOFF_MAX_S: u64 = {limits['backoff_max_s']};",
        f"pub const LEASE_TTL_DEFAULT_S: u64 = {limits['lease_ttl_default_s']};",
        f"pub const LEASE_TTL_MIN_S: u64 = {limits['lease_ttl_min_s']};",
        f"pub const LEASE_TTL_MAX_S: u64 = {limits['lease_ttl_max_s']};",
        f"pub const MAX_DEPS: usize = {limits['max_deps']};",
        f"pub const MAX_REJECTED: usize = {limits['max_rejected']};",
        "",
        "#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]",
        "pub enum TaskState {",
    ]
    for st in states:
        lines.append(f"    {to_rust_variant(st)},")
    lines.append("}")

    lines.extend(["", "#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]", "pub enum TaskEvent {"])
    for en in event_names:
        lines.append(f"    {to_rust_variant(en)},")
    lines.append("}")

    lines.extend(["", "#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]", "pub enum Priority {"])
    for pk, _rank in sorted_prios:
        lines.append(f"    {to_rust_variant(pk)},")
    lines.append("}")

    lines.extend(["", "#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]", "pub enum DerivedState {"])
    for ds in derived:
        lines.append(f"    {to_rust_variant(ds)},")
    lines.append("}")

    lines.extend(
        [
            "",
            f"pub const DEFAULT_PRIORITY: Priority = {pv(default_prio)};",
            f"pub const ALL_TASK_STATES: [TaskState; {len(states)}] = [{', '.join(sv(s) for s in states)}];",
            f"pub const ALLOWED_INITIAL_STATES: [TaskState; {len(allowed_initial)}] = [{', '.join(sv(s) for s in allowed_initial)}];",
            f"pub const TERMINAL_STATES: [TaskState; {len(terminal)}] = [{', '.join(sv(s) for s in terminal)}];",
            f"pub const EVIDENCE_REQUIRED_STATES: [TaskState; {len(evidence_req)}] = [{', '.join(sv(s) for s in evidence_req)}];",
            f"pub const WIP_ACTIVE_STATES: [TaskState; {len(wip_active)}] = [{', '.join(sv(s) for s in wip_active)}];",
            f"pub const ALL_DERIVED_STATES: [DerivedState; {len(derived)}] = [{', '.join(dv(d) for d in derived)}];",
            f"pub const ALL_TASK_EVENTS: [TaskEvent; {len(event_names)}] = [{', '.join(ev(e) for e in event_names)}];",
            f"pub const ALL_PRIORITIES: [Priority; {len(sorted_prios)}] = [{', '.join(pv(pk) for pk, _ in sorted_prios)}];",
            "",
        ]
    )

    for st in states:
        targets = matrix[st]
        lines.append(f"const {st.upper()}_TARGETS: [TaskState; {len(targets)}] = [{', '.join(sv(d) for d in targets)}];")

    lines.extend(["", "impl TaskState {", "    #[inline]", "    pub const fn as_str(self) -> &'static str {", "        match self {"])
    for st in states:
        lines.append(f"            {sv(st)} => {_rs_str(st)},")
    lines.extend(["        }", "    }", "", "    #[inline]", "    pub const fn is_allowed_initial(self) -> bool {"])
    lines.append(f"        matches!(self, {' | '.join(sv(s) for s in allowed_initial)})")
    lines.extend(["    }", "", "    #[inline]", "    pub const fn is_terminal(self) -> bool {"])
    lines.append(f"        matches!(self, {' | '.join(sv(s) for s in terminal)})")
    lines.extend(["    }", "", "    #[inline]", "    pub const fn requires_evidence(self) -> bool {"])
    lines.append(f"        matches!(self, {' | '.join(sv(s) for s in evidence_req)})")
    lines.extend(["    }", "", "    #[inline]", "    pub const fn is_wip_active(self) -> bool {"])
    lines.append(f"        matches!(self, {' | '.join(sv(s) for s in wip_active)})")
    lines.extend(["    }", "", "    #[inline]", "    pub const fn allowed_targets(self) -> &'static [TaskState] {", "        match self {"])
    for st in states:
        lines.append(f"            {sv(st)} => &{st.upper()}_TARGETS,")
    lines.extend(["        }", "    }", "", "    #[inline]", "    pub const fn is_allowed_transition(self, target: TaskState) -> bool {", "        match self {"])
    for st in states:
        pat = " | ".join(sv(d) for d in matrix[st])
        lines.append(f"            {sv(st)} => matches!(target, {pat}),")
    lines.extend(["        }", "    }", "}"])

    lines.extend(["", "impl TaskEvent {", "    #[inline]", "    pub const fn as_str(self) -> &'static str {", "        match self {"])
    for en in event_names:
        lines.append(f"            {ev(en)} => {_rs_str(en)},")
    lines.extend(["        }", "    }", "}"])

    lines.extend(["", "impl Priority {", "    #[inline]", "    pub const fn as_str(self) -> &'static str {", "        match self {"])
    for pk, _r in sorted_prios:
        lines.append(f"            {pv(pk)} => {_rs_str(pk)},")
    lines.extend(["        }", "    }", "", "    #[inline]", "    pub const fn rank(self) -> u8 {", "        match self {"])
    for pk, rank in sorted_prios:
        lines.append(f"            {pv(pk)} => {rank},")
    lines.extend(["        }", "    }", "}"])

    lines.extend(["", "impl DerivedState {", "    #[inline]", "    pub const fn as_str(self) -> &'static str {", "        match self {"])
    for ds in derived:
        lines.append(f"            {dv(ds)} => {_rs_str(ds)},")
    lines.extend(["        }", "    }", "}"])

    # Conformance vector structs and constants
    lines.extend(
        [
            "",
            "#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
            "pub struct TaskBackoffCase {",
            "    pub attempts: u32,",
            "    pub expected_s: u64,",
            "}",
            "",
            "#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
            "pub struct TaskTransitionVector {",
            "    pub case_id: &'static str,",
            "    pub initial_status: TaskState,",
            "    pub initial_attempts: u32,",
            "    pub initial_evidence: &'static str,",
            "    pub initial_owner: Option<&'static str>,",
            "    pub initial_lease_until: Option<u64>,",
            "    pub other_wip_repo: Option<&'static str>,",
            "    pub repo: &'static str,",
            "    pub event: TaskEvent,",
            "    pub target_state: Option<TaskState>,",
            "    pub now_epoch_s: u64,",
            "    pub owner: Option<&'static str>,",
            "    pub lease_ttl_s: Option<u64>,",
            "    pub evidence: Option<&'static str>,",
            "    pub reason: Option<&'static str>,",
            "    pub expected_ok: bool,",
            "    pub expected_error_kind: Option<&'static str>,",
            "    pub expected_status: TaskState,",
            "    pub expected_attempts: u32,",
            "    pub expected_evidence: &'static str,",
            "    pub expected_owner: Option<&'static str>,",
            "    pub expected_lease_until: Option<u64>,",
            "    pub expected_retry_after: Option<u64>,",
            "    pub expected_rejected_len: usize,",
            "}",
            "",
            "#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
            "pub struct TaskScheduleInput {",
            "    pub id: &'static str,",
            "    pub status: TaskState,",
            "    pub repo: &'static str,",
            "    pub priority: Priority,",
            "    pub depends_on: &'static [&'static str],",
            "    pub retry_after: Option<u64>,",
            "    pub created_ts: &'static str,",
            "}",
            "",
            "#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
            "pub struct TaskScheduleVector {",
            "    pub case_id: &'static str,",
            "    pub now_epoch_s: u64,",
            "    pub tasks: &'static [TaskScheduleInput],",
            "    pub expected_next_ready: Option<&'static str>,",
            "}",
            "",
            "#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
            "pub struct TaskLegacyReplayVector {",
            "    pub case_id: &'static str,",
            "    pub lines: &'static [&'static str],",
            "    pub expected_ok: bool,",
            "}",
        ]
    )

    inv_inputs: list[str] = cv["invalid_inputs"]  # type: ignore[assignment]
    lines.append("")
    lines.append(f"pub const CONFORMANCE_INVALID_INPUTS: [&str; {len(inv_inputs)}] = [")
    for s in inv_inputs:
        lines.append(f"    {_rs_str(s)},")
    lines.append("];")

    backoff_cases: list[dict[str, int]] = cv["backoff_cases"]  # type: ignore[assignment]
    lines.append("")
    lines.append("pub const CONFORMANCE_BACKOFF_CASES: &[TaskBackoffCase] = &[")
    for bc in backoff_cases:
        lines.append(f"    TaskBackoffCase {{ attempts: {bc['attempts']}, expected_s: {bc['expected_s']} }},")
    lines.append("];")

    steps: list[dict[str, object]] = cv["transition_steps"]  # type: ignore[assignment]
    lines.append("")
    lines.append("pub const CONFORMANCE_TRANSITION_STEPS: &[TaskTransitionVector] = &[")
    for st in steps:
        ts_opt = "None" if st["target_state"] is None else f"Some({sv(str(st['target_state']))})"
        lines.extend(
            [
                "    TaskTransitionVector {",
                f"        case_id: {_rs_str(str(st['case_id']))},",
                f"        initial_status: {sv(str(st['initial_status']))},",
                f"        initial_attempts: {int(st['initial_attempts'])},",
                f"        initial_evidence: {_rs_str(str(st['initial_evidence']))},",
                f"        initial_owner: {_rs_opt_str(st['initial_owner'])},",
                f"        initial_lease_until: {_rs_opt_u64(st['initial_lease_until'])},",
                f"        other_wip_repo: {_rs_opt_str(st['other_wip_repo'])},",
                f"        repo: {_rs_str(str(st['repo']))},",
                f"        event: {ev(str(st['event']))},",
                f"        target_state: {ts_opt},",
                f"        now_epoch_s: {int(st['now_epoch_s'])},",
                f"        owner: {_rs_opt_str(st['owner'])},",
                f"        lease_ttl_s: {_rs_opt_u64(st['lease_ttl_s'])},",
                f"        evidence: {_rs_opt_str(st['evidence'])},",
                f"        reason: {_rs_opt_str(st['reason'])},",
                f"        expected_ok: {'true' if st['expected_ok'] else 'false'},",
                f"        expected_error_kind: {_rs_opt_str(st['expected_error_kind'])},",
                f"        expected_status: {sv(str(st['expected_status']))},",
                f"        expected_attempts: {int(st['expected_attempts'])},",
                f"        expected_evidence: {_rs_str(str(st['expected_evidence']))},",
                f"        expected_owner: {_rs_opt_str(st['expected_owner'])},",
                f"        expected_lease_until: {_rs_opt_u64(st['expected_lease_until'])},",
                f"        expected_retry_after: {_rs_opt_u64(st['expected_retry_after'])},",
                f"        expected_rejected_len: {int(st['expected_rejected_len'])},",
                "    },",
            ]
        )
    lines.append("];")

    sched_cases: list[dict[str, object]] = cv["schedule_cases"]  # type: ignore[assignment]
    lines.append("")
    lines.append("pub const CONFORMANCE_SCHEDULE_CASES: &[TaskScheduleVector] = &[")
    for sc in sched_cases:
        lines.extend(
            [
                "    TaskScheduleVector {",
                f"        case_id: {_rs_str(str(sc['case_id']))},",
                f"        now_epoch_s: {int(sc['now_epoch_s'])},",
                "        tasks: &[",
            ]
        )
        for t in sc["tasks"]:  # type: ignore[attr-defined]
            deps = ", ".join(_rs_str(str(d)) for d in t["depends_on"])
            lines.extend(
                [
                    "            TaskScheduleInput {",
                    f"                id: {_rs_str(str(t['id']))},",
                    f"                status: {sv(str(t['status']))},",
                    f"                repo: {_rs_str(str(t['repo']))},",
                    f"                priority: {pv(str(t['priority']))},",
                    f"                depends_on: &[{deps}],",
                    f"                retry_after: {_rs_opt_u64(t['retry_after'])},",
                    f"                created_ts: {_rs_str(str(t['created_ts']))},",
                    "            },",
                ]
            )
        lines.extend(
            [
                "        ],",
                f"        expected_next_ready: {_rs_opt_str(sc['expected_next_ready'])},",
                "    },",
            ]
        )
    lines.append("];")

    legacy_cases: list[dict[str, object]] = cv["legacy_replay_cases"]  # type: ignore[assignment]
    lines.append("")
    lines.append("pub const CONFORMANCE_LEGACY_REPLAY_CASES: &[TaskLegacyReplayVector] = &[")
    for lc in legacy_cases:
        lines.extend(
            [
                "    TaskLegacyReplayVector {",
                f"        case_id: {_rs_str(str(lc['case_id']))},",
                "        lines: &[",
            ]
        )
        for ln in lc["lines"]:  # type: ignore[attr-defined]
            lines.append(f"            {_rs_str(str(ln))},")
        lines.extend(
            [
                "        ],",
                f"        expected_ok: {'true' if lc['expected_ok'] else 'false'},",
                "    },",
            ]
        )
    lines.append("];")

    return _normalize_lf("\n".join(lines))


def _py_repr(obj: object) -> str:
    return repr(obj)


def render_python(spec: dict[str, object], spec_sha256: str) -> str:
    limits: dict[str, int] = spec["limits"]  # type: ignore[assignment]
    cv: dict[str, object] = spec["conformance_vectors"]  # type: ignore[assignment]
    matrix: dict[str, list[str]] = spec["transition_matrix"]  # type: ignore[assignment]
    events: dict[str, dict[str, object]] = spec["events"]  # type: ignore[assignment]

    lines: list[str] = [
        f"# GENERATED BY coo/scripts/gen-task-fsm.py FROM {SPEC_REL} — DO NOT EDIT.",
        "# Run `python3 coo/scripts/gen-task-fsm.py --write` after editing the spec.",
        "",
        "from __future__ import annotations",
        "",
        f"TASK_FSM_SPEC_SHA256: str = {spec_sha256!r}",
        f"TASK_FSM_VERSION: int = {spec['version']}",
        f"TASK_INITIAL_STATE: str = {spec['initial_state']!r}",
        f"TASK_DEFAULT_PRIORITY: str = {spec['default_priority']!r}",
        f"MAX_ATTEMPTS: int = {limits['max_attempts']}",
        f"BACKOFF_BASE_S: int = {limits['backoff_base_s']}",
        f"BACKOFF_MAX_S: int = {limits['backoff_max_s']}",
        f"LEASE_TTL_DEFAULT_S: int = {limits['lease_ttl_default_s']}",
        f"LEASE_TTL_MIN_S: int = {limits['lease_ttl_min_s']}",
        f"LEASE_TTL_MAX_S: int = {limits['lease_ttl_max_s']}",
        f"MAX_DEPS: int = {limits['max_deps']}",
        f"MAX_REJECTED: int = {limits['max_rejected']}",
        f"TASK_STATES: tuple[str, ...] = {tuple(spec['states'])!r}",  # type: ignore[arg-type]
        f"ALLOWED_INITIAL_STATES: tuple[str, ...] = {tuple(spec['allowed_initial_states'])!r}",  # type: ignore[arg-type]
        f"TERMINAL_STATES: tuple[str, ...] = {tuple(spec['terminal_states'])!r}",  # type: ignore[arg-type]
        f"EVIDENCE_REQUIRED_STATES: tuple[str, ...] = {tuple(spec['evidence_required_states'])!r}",  # type: ignore[arg-type]
        f"WIP_ACTIVE_STATES: tuple[str, ...] = {tuple(spec['wip_active_states'])!r}",  # type: ignore[arg-type]
        f"DERIVED_STATES: tuple[str, ...] = {tuple(spec['derived_states'])!r}",  # type: ignore[arg-type]
        f"PRIORITIES: dict[str, int] = {dict(sorted(spec['priorities'].items(), key=lambda kv: kv[1]))!r}",  # type: ignore[union-attr]
        "TASK_TRANSITION_MATRIX: dict[str, frozenset[str]] = {",
    ]
    for st in spec["states"]:  # type: ignore[attr-defined]
        targets = matrix[st]
        inner = ", ".join(repr(t) for t in targets)
        lines.append(f"    {st!r}: frozenset(({inner},))," if targets else f"    {st!r}: frozenset(),")
    lines.append("}")
    lines.append(f"TASK_EVENTS: dict[str, dict[str, object]] = {pprint.pformat(events, sort_dicts=True, width=100)}")
    lines.append("")
    lines.append(f"CONFORMANCE_INVALID_INPUTS: tuple[str, ...] = {tuple(cv['invalid_inputs'])!r}")  # type: ignore[arg-type]
    lines.append(f"CONFORMANCE_BACKOFF_CASES: list[dict[str, int]] = {_py_repr(cv['backoff_cases'])}")
    lines.append(f"CONFORMANCE_TRANSITION_STEPS: list[dict[str, object]] = {_py_repr(cv['transition_steps'])}")
    lines.append(f"CONFORMANCE_SCHEDULE_CASES: list[dict[str, object]] = {_py_repr(cv['schedule_cases'])}")
    lines.append(f"CONFORMANCE_LEGACY_REPLAY_CASES: list[dict[str, object]] = {_py_repr(cv['legacy_replay_cases'])}")
    return _normalize_lf("\n".join(lines))


def generate_outputs(repo: pathlib.Path) -> tuple[dict[str, object], str, dict[str, str]]:
    raw = load_raw_spec(repo / SPEC_REL)
    spec = validate_spec(raw)
    sha = compute_spec_sha256(spec)
    return spec, sha, {
        RUST_OUT_REL: render_rust(spec, sha),
        PY_OUT_REL: render_python(spec, sha),
    }


def atomic_write_text(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = content.encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = pathlib.Path(tmp_name)
    fd_adopted = False
    try:
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "wb") as fh:
            fd_adopted = True
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if not fd_adopted:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def check_outputs(repo: pathlib.Path, outputs: dict[str, str], sha: str, *, quiet: bool = False, print_ok: bool = True) -> int:
    stale: list[str] = []
    for rel, expected in outputs.items():
        target = repo / rel
        if not target.is_file():
            if not quiet:
                print(f"MISSING: {rel} (run: python3 coo/scripts/gen-task-fsm.py --write)", file=sys.stderr)
            stale.append(rel)
            continue
        actual_bytes = target.read_bytes()
        expected_bytes = expected.encode("utf-8")
        if actual_bytes != expected_bytes:
            if not quiet:
                print(f"DRIFT: {rel} is out of date (run: python3 coo/scripts/gen-task-fsm.py --write)", file=sys.stderr)
                diff = list(
                    difflib.unified_diff(
                        actual_bytes.decode("utf-8", errors="replace").splitlines(keepends=True),
                        expected.splitlines(keepends=True),
                        fromfile=f"disk/{rel}",
                        tofile=f"generated/{rel}",
                    )
                )
                for ln in diff[:40]:
                    sys.stderr.write(ln)
            stale.append(rel)
    if stale:
        return 1
    if not quiet and print_ok:
        sizes = " ".join(f"{pathlib.PurePosixPath(k).name}={len(v.encode('utf-8'))}B" for k, v in outputs.items())
        print(f"TASK_FSM_CODEGEN_OK spec_sha256={sha[:12]} files={len(outputs)} {sizes}")
    return 0


def write_outputs(repo: pathlib.Path, outputs: dict[str, str], sha: str, *, quiet: bool = False) -> int:
    for rel, content in outputs.items():
        atomic_write_text(repo / rel, content)
    if not quiet:
        sizes = " ".join(f"{pathlib.PurePosixPath(k).name}={len(v.encode('utf-8'))}B" for k, v in outputs.items())
        print(f"TASK_FSM_CODEGEN_WROTE spec_sha256={sha[:12]} files={len(outputs)} {sizes}")
    return 0


# ---- Python Reference Evaluator for Cross-Language Conformance ----

def _norm_repo(repo: str) -> str:
    clean = (repo or "").strip()
    return clean.lower() if clean else DEFAULT_REPO


def _compute_backoff(spec: dict[str, object], attempts: int) -> int:
    limits = spec["limits"]  # type: ignore[assignment]
    if attempts == 0:
        return 0
    base = int(limits["backoff_base_s"])
    cap = int(limits["backoff_max_s"])
    shift = attempts - 1
    if shift >= 63:
        return cap
    return min(cap, base * (1 << shift))


STRICT_RFC3339_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?([Zz]|[+-]\d{2}:\d{2})$"
)


def _parse_iso_epoch(raw: str) -> int | None:
    if not raw or not raw.isascii():
        return None
    m = STRICT_RFC3339_RE.fullmatch(raw)
    if m is None:
        return None
    year, month, day, hour, minute, second = (int(m.group(i)) for i in range(1, 7))
    tz_part = m.group(7)
    if tz_part in ("Z", "z"):
        offset = dt.timezone.utc
    else:
        sign = 1 if tz_part[0] == "+" else -1
        oh = int(tz_part[1:3])
        om = int(tz_part[4:6])
        if oh > 23 or om > 59:
            return None
        offset = dt.timezone(dt.timedelta(seconds=sign * (oh * 3600 + om * 60)))
    try:
        parsed = dt.datetime(year, month, day, hour, minute, second, tzinfo=offset)
    except ValueError:
        return None
    return int(parsed.astimezone(dt.timezone.utc).timestamp())


def _apply_step_py(spec: dict[str, object], step: dict[str, object]) -> dict[str, object]:
    limits = spec["limits"]  # type: ignore[assignment]
    wip_states = set(spec["wip_active_states"])  # type: ignore[arg-type]
    events = spec["events"]  # type: ignore[assignment]
    matrix = spec["transition_matrix"]  # type: ignore[assignment]

    status = str(step["initial_status"])
    attempts = int(step["initial_attempts"])
    evidence = str(step["initial_evidence"])
    owner: str | None = step["initial_owner"]  # type: ignore[assignment]
    lease_until: int | None = int(step["initial_lease_until"]) if step["initial_lease_until"] is not None else None
    retry_after: int | None = None
    rejected_len = 0

    event = str(step["event"])
    now = int(step["now_epoch_s"])
    ev_def = events[event]
    norm_repo = _norm_repo(str(step["repo"]))
    other_wip_repo = _norm_repo(str(step["other_wip_repo"])) if step["other_wip_repo"] is not None else None

    def fail(kind: str) -> dict[str, object]:
        return {
            "attempts": attempts,
            "case_id": step["case_id"],
            "error_kind": kind,
            "event": event,
            "evidence": evidence,
            "lease_until": lease_until,
            "ok": False,
            "owner": owner,
            "rejected_len": rejected_len,
            "retry_after": retry_after,
            "status": status,
        }

    if status not in ev_def["allowed_from"]:
        return fail("invalid_event_for_state")

    target_state: str | None = step["target_state"]  # type: ignore[assignment]

    if event == "promote":
        target = "open"
    elif event == "claim":
        req_owner = (str(step["owner"]) if step["owner"] is not None else "").strip()
        if not req_owner:
            return fail("invalid_owner")
        ttl = int(step["lease_ttl_s"]) if step["lease_ttl_s"] is not None else int(limits["lease_ttl_default_s"])
        if ttl < int(limits["lease_ttl_min_s"]) or ttl > int(limits["lease_ttl_max_s"]):
            return fail("invalid_lease_ttl")
        target = "open"
    elif event == "submit_review":
        target = "review"
    elif event in ("approve", "complete"):
        target = "done"
    elif event == "drop":
        target = "dropped"
    elif event == "block_owner":
        target = "blocked_owner"
    elif event == "unblock":
        target = target_state or "backlog"
    elif event == "reopen":
        target = target_state or "backlog"
    elif event == "reject":
        next_attempts = attempts + 1
        target = "blocked_owner" if next_attempts >= int(limits["max_attempts"]) else "backlog"
    elif event == "expire_lease":
        if lease_until is None:
            return fail("no_active_lease")
        if now < lease_until:
            return fail("lease_not_expired")
        next_attempts = attempts + 1
        target = "blocked_owner" if next_attempts >= int(limits["max_attempts"]) else "backlog"
    else:
        return fail("invalid_event")

    if target not in ev_def["allowed_to"]:
        return fail("invalid_event_for_state")
    if target not in matrix[status]:
        return fail("invalid_transition")

    if target in wip_states and other_wip_repo is not None and other_wip_repo == norm_repo:
        return fail("wip_conflict")

    req_ev = (str(step["evidence"]) if step["evidence"] is not None else "").strip()
    if ev_def["requires_evidence"] and not req_ev:
        return fail("missing_evidence")

    # Commit transition effects
    if event == "claim":
        req_owner = str(step["owner"]).strip()
        ttl = int(step["lease_ttl_s"]) if step["lease_ttl_s"] is not None else int(limits["lease_ttl_default_s"])
        owner = req_owner
        lease_until = now + ttl
        retry_after = None
    elif event == "submit_review":
        owner = None
        lease_until = None
    elif event in ("approve", "complete", "drop"):
        evidence = req_ev
        owner = None
        lease_until = None
        retry_after = None
    elif event == "reopen":
        evidence = ""
        owner = None
        lease_until = None
        retry_after = None
        attempts = 0
    elif event == "reject":
        attempts = attempts + 1
        owner = None
        lease_until = None
        if step["reason"] is not None and str(step["reason"]).strip():
            rejected_len = min(int(limits["max_rejected"]), rejected_len + 1)
        retry_after = None if target == "blocked_owner" else now + _compute_backoff(spec, attempts)
    elif event == "expire_lease":
        attempts = attempts + 1
        owner = None
        lease_until = None
        retry_after = None if target == "blocked_owner" else now + _compute_backoff(spec, attempts)
    elif event == "unblock":
        attempts = 0
        retry_after = None
    elif event == "block_owner":
        owner = None
        lease_until = None
        retry_after = None

    status = target
    return {
        "attempts": attempts,
        "case_id": step["case_id"],
        "error_kind": None,
        "event": event,
        "evidence": evidence,
        "lease_until": lease_until,
        "ok": True,
        "owner": owner,
        "rejected_len": rejected_len,
        "retry_after": retry_after,
        "status": status,
    }


def _detect_cycles_py(tasks: dict[str, dict[str, object]]) -> set[str]:
    # 0=unvisited, 1=visiting, 2=safe, 3=cycle_or_reaches_cycle
    state: dict[str, int] = {}
    for start in sorted(tasks.keys()):
        if state.get(start, 0) != 0:
            continue
        stack: list[tuple[str, int]] = [(start, 0)]
        state[start] = 1
        while stack:
            node, idx = stack[-1]
            deps = list(tasks[node]["depends_on"]) if node in tasks else []  # type: ignore[arg-type]
            if idx < len(deps):
                stack[-1] = (node, idx + 1)
                nxt = deps[idx]
                if nxt not in tasks:
                    continue
                nst = state.get(nxt, 0)
                if nst == 0:
                    state[nxt] = 1
                    stack.append((nxt, 0))
                elif nst in (1, 3):
                    for sn, _ in reversed(stack):
                        if state.get(sn, 0) == 3:
                            break
                        state[sn] = 3
            else:
                if state.get(node, 0) == 1:
                    state[node] = 2
                stack.pop()
    return {k for k, v in state.items() if v == 3}


def _schedule_case_py(spec: dict[str, object], sc: dict[str, object]) -> dict[str, object]:
    wip_states = set(spec["wip_active_states"])  # type: ignore[arg-type]
    prios: dict[str, int] = spec["priorities"]  # type: ignore[assignment]
    now = int(sc["now_epoch_s"])
    tasks = {str(t["id"]): dict(t) for t in sc["tasks"]}  # type: ignore[attr-defined]
    cycles = _detect_cycles_py(tasks)
    wip_locked = sorted({_norm_repo(str(t["repo"])) for t in tasks.values() if t["status"] in wip_states})
    wip_set = set(wip_locked)

    derived: dict[str, str] = {}
    candidates: list[tuple[int, int, str]] = []
    for tid in sorted(tasks.keys()):
        t = tasks[tid]
        if t["status"] != "backlog":
            continue
        if tid in cycles:
            derived[tid] = "blocked_cycle"
            continue
        deps = list(t["depends_on"])  # type: ignore[arg-type]
        if any(d not in tasks or tasks[d]["status"] != "done" for d in deps):
            derived[tid] = "blocked_dep"
            continue
        ra = t["retry_after"]
        if ra is not None and now < int(ra):
            derived[tid] = "retry_wait"
            continue
        derived[tid] = "ready"
        if _norm_repo(str(t["repo"])) not in wip_set:
            cts = str(t["created_ts"])
            epoch = _parse_iso_epoch(cts)
            candidates.append((int(prios[str(t["priority"])]), epoch if epoch is not None else (1 << 62), tid))
    candidates.sort()
    next_ready = candidates[0][2] if candidates else None
    return {
        "case_id": sc["case_id"],
        "derived": derived,
        "next_ready": next_ready,
        "wip_locked_repos": wip_locked,
    }


def _legacy_replay_py(spec: dict[str, object], lc: dict[str, object]) -> dict[str, object]:
    ev_req = set(spec["evidence_required_states"])  # type: ignore[arg-type]
    add_states = set(spec["allowed_initial_states"])  # type: ignore[arg-type]
    states = set(spec["states"])  # type: ignore[arg-type]
    ok = True
    tasks: dict[str, dict[str, object]] = {}
    for ln in lc["lines"]:  # type: ignore[attr-defined]
        ev = json.loads(str(ln))
        op = str(ev.get("op") or "")
        tid = str(ev.get("id") or "").strip()
        if not tid or not TASK_ID_RE.fullmatch(tid):
            ok = False
            continue
        if op == "add":
            st = str(ev.get("status") or spec["initial_state"])
            if st not in states or tid in tasks:
                ok = False
                continue
            evidence = str(ev.get("evidence") or "")
            if st in ev_req and not evidence.strip():
                ok = False
            tasks[tid] = {
                "attempts": int(ev.get("attempts") or 0),
                "depends_on": list(ev.get("depends_on") or []),
                "evidence": evidence,
                "lease_until": ev.get("lease_until"),
                "owner": ev.get("owner"),
                "priority": str(ev.get("priority") or spec["default_priority"]),
                "rejected": list(ev.get("rejected") or []),
                "repo": str(ev.get("repo") or ""),
                "retry_after": ev.get("retry_after"),
                "status": st,
            }
        elif op == "set":
            if tid not in tasks:
                ok = False
                continue
            rec = tasks[tid]
            new_st = str(ev.get("status") or rec["status"])
            if new_st not in states:
                ok = False
                continue
            rec["status"] = new_st
            if ev.get("evidence"):
                rec["evidence"] = str(ev["evidence"])
            elif new_st in add_states:
                rec["evidence"] = ""
            if new_st in ev_req and not str(rec["evidence"]).strip():
                ok = False
        else:
            ok = False
    return {
        "case_id": lc["case_id"],
        "ok": ok,
        "tasks": tasks,
    }


def build_python_conformance_report(spec: dict[str, object], sha: str) -> dict[str, object]:
    states: list[str] = spec["states"]  # type: ignore[assignment]
    matrix: dict[str, list[str]] = spec["transition_matrix"]  # type: ignore[assignment]
    cv: dict[str, object] = spec["conformance_vectors"]  # type: ignore[assignment]

    transition_matrix: dict[str, str] = {}
    for src in sorted(states):
        allowed = set(matrix[src])
        for dst in sorted(states):
            transition_matrix[f"{src}->{dst}"] = "ALLOW" if dst in allowed else "DENY"

    invalid_map = {s: "ERR" for s in cv["invalid_inputs"]}  # type: ignore[attr-defined]
    backoff_out = [
        {"attempts": int(c["attempts"]), "backoff_s": _compute_backoff(spec, int(c["attempts"]))}
        for c in cv["backoff_cases"]  # type: ignore[attr-defined]
    ]
    steps_out = [_apply_step_py(spec, st) for st in cv["transition_steps"]]  # type: ignore[attr-defined]
    sched_out = [_schedule_case_py(spec, sc) for sc in cv["schedule_cases"]]  # type: ignore[attr-defined]
    legacy_out = [_legacy_replay_py(spec, lc) for lc in cv["legacy_replay_cases"]]  # type: ignore[attr-defined]

    return {
        "allowed_initial_states": list(spec["allowed_initial_states"]),  # type: ignore[arg-type]
        "backoff_cases": backoff_out,
        "derived_states": list(spec["derived_states"]),  # type: ignore[arg-type]
        "events": sorted(spec["events"].keys()),  # type: ignore[union-attr]
        "invalid_inputs": invalid_map,
        "legacy_replay_cases": legacy_out,
        "limits": dict(sorted(spec["limits"].items())),  # type: ignore[union-attr]
        "priorities": dict(sorted(spec["priorities"].items(), key=lambda kv: kv[1])),  # type: ignore[union-attr]
        "schedule_cases": sched_out,
        "spec_sha256": sha,
        "states": states,
        "transition_matrix": transition_matrix,
        "transition_steps": steps_out,
        "version": int(spec["version"]),
        "wip_active_states": list(spec["wip_active_states"]),  # type: ignore[arg-type]
    }


def _canonical_json(obj: object) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"


def _is_pure_fsm_bin_fresh(repo: pathlib.Path, bin_path: pathlib.Path) -> bool:
    try:
        bin_mtime_ns = bin_path.stat().st_mtime_ns
    except OSError:
        return False
    crate_dir = repo / "coo/rust/pure-fsm"
    inputs: list[pathlib.Path] = []
    ct = crate_dir / "Cargo.toml"
    if ct.is_file():
        inputs.append(ct)
    sd = crate_dir / "src"
    if sd.is_dir():
        inputs.extend(sorted(sd.glob("*.rs")))
    for p in inputs:
        try:
            if p.stat().st_mtime_ns > bin_mtime_ns:
                return False
        except OSError:
            return False
    return True


def _resolve_rust_cmd(repo: pathlib.Path, explicit_bin: pathlib.Path | None) -> list[str]:
    if explicit_bin is not None:
        if not (explicit_bin.is_file() and os.access(explicit_bin, os.X_OK)):
            raise RuntimeError(f"explicit --pure-fsm-bin missing or not executable: {explicit_bin}")
        return [str(explicit_bin), "task-conformance"]
    env_bin = os.environ.get("PURE_FSM_BIN", "").strip()
    if env_bin:
        ep = pathlib.Path(env_bin).expanduser()
        if not (ep.is_file() and os.access(ep, os.X_OK)):
            raise RuntimeError(f"PURE_FSM_BIN missing or not executable: {ep}")
        return [str(ep), "task-conformance"]
    for cand in (
        repo / "coo/rust/target/release/pure-fsm",
        repo / "coo/rust/target/debug/pure-fsm",
    ):
        if cand.is_file() and os.access(cand, os.X_OK) and _is_pure_fsm_bin_fresh(repo, cand):
            return [str(cand), "task-conformance"]
    return [
        "cargo",
        "run",
        "--offline",
        "--quiet",
        "--manifest-path",
        str(repo / "coo/rust/Cargo.toml"),
        "-p",
        "pure-fsm",
        "--bin",
        "pure-fsm",
        "--",
        "task-conformance",
    ]


def verify_conformance(repo: pathlib.Path, explicit_bin: pathlib.Path | None) -> int:
    try:
        spec, sha, outputs = generate_outputs(repo)
    except SpecError as exc:
        print(f"SPEC_ERROR: {exc}", file=sys.stderr)
        return 1
    if check_outputs(repo, outputs, sha, print_ok=False) != 0:
        return 1
    py_report = build_python_conformance_report(spec, sha)
    py_raw = _canonical_json(py_report)
    try:
        cmd = _resolve_rust_cmd(repo, explicit_bin)
    except RuntimeError as exc:
        print(f"CONFORMANCE_ERROR: {exc}", file=sys.stderr)
        return 1
    r = subprocess.run(cmd, text=True, capture_output=True, timeout=60)
    if r.returncode != 0:
        print(f"CONFORMANCE_ERROR: pure-fsm task-conformance failed: {(r.stderr or r.stdout).strip()[:300]}", file=sys.stderr)
        return 1
    rust_raw = r.stdout
    if rust_raw != py_raw:
        try:
            rust_obj = json.loads(rust_raw)
            r_txt = json.dumps(rust_obj, indent=2, sort_keys=True, ensure_ascii=False)
        except json.JSONDecodeError:
            r_txt = rust_raw
        p_txt = json.dumps(py_report, indent=2, sort_keys=True, ensure_ascii=False)
        diff = "".join(
            difflib.unified_diff(
                r_txt.splitlines(keepends=True),
                p_txt.splitlines(keepends=True),
                fromfile="rust/pure-fsm",
                tofile="python/gen-task-fsm",
            )
        )
        print(f"TASK_FSM_CONFORMANCE_MISMATCH:\n{diff[:2000]}", file=sys.stderr)
        return 1
    print(
        f"TASK_FSM_CONFORMANCE_OK spec_sha256={sha[:12]} "
        f"states={len(py_report['states'])} "  # type: ignore[arg-type]
        f"matrix={len(py_report['transition_matrix'])} "  # type: ignore[arg-type]
        f"steps={len(py_report['transition_steps'])} "  # type: ignore[arg-type]
        f"sched={len(py_report['schedule_cases'])} "  # type: ignore[arg-type]
        f"legacy={len(py_report['legacy_replay_cases'])}"  # type: ignore[arg-type]
    )
    return 0


def run_selftest() -> int:
    live_raw = load_raw_spec(REPO_ROOT / SPEC_REL)
    live_spec = validate_spec(live_raw)

    with tempfile.TemporaryDirectory(prefix="gen-task-fsm-st-") as td:
        root = pathlib.Path(td)
        sp = root / SPEC_REL
        sp.parent.mkdir(parents=True, exist_ok=True)
        sp.write_text(json.dumps(live_spec, indent=2) + "\n", encoding="utf-8")

        _s1, sha1, outs1 = generate_outputs(root)
        assert check_outputs(root, outs1, sha1, quiet=True) == 1
        assert write_outputs(root, outs1, sha1, quiet=True) == 0
        assert check_outputs(root, outs1, sha1, quiet=True) == 0

        # Permutation invariance
        perm = copy.deepcopy(live_spec)
        perm["transition_matrix"] = {
            k: list(reversed(v)) for k, v in reversed(list(live_spec["transition_matrix"].items()))  # type: ignore[union-attr]
        }
        sp.write_text(json.dumps(perm, indent=4) + "\r\n", encoding="utf-8")
        _sp, shap, outsp = generate_outputs(root)
        assert shap == sha1 and outsp == outs1

        # Tamper detection
        rs_path = root / RUST_OUT_REL
        rs_orig = rs_path.read_bytes()
        rs_path.write_bytes(rs_orig + b" ")
        assert check_outputs(root, outs1, sha1, quiet=True) == 1
        rs_path.write_bytes(rs_orig)
        assert check_outputs(root, outs1, sha1, quiet=True) == 0

        # Duplicate JSON key detection
        dup = root / "dup.json"
        dup.write_text('{"a": 1, "a": 2}\n', encoding="utf-8")
        try:
            load_raw_spec(dup)
            raise AssertionError("duplicate JSON key accepted")
        except SpecError as exc:
            assert "duplicate JSON key" in str(exc)

    # Negative schema & graph invariant checks
    def expect_err(fn, substr: str) -> None:
        m = copy.deepcopy(live_spec)
        fn(m)
        try:
            validate_spec(m)
        except SpecError as exc:
            assert substr in str(exc), f"expected {substr!r} in {exc}"
        else:
            raise AssertionError(f"invalid spec accepted (expected {substr!r})")

    expect_err(lambda m: m.__setitem__("extra", 1), "unknown top-level")
    expect_err(lambda m: m["states"].append("open"), "duplicate state")
    expect_err(
        lambda m: [d.remove("review") for d in m["transition_matrix"].values() if "review" in d],
        "unreachable",
    )
    expect_err(lambda m: m["transition_matrix"].__setitem__("review", []), "deadlock")
    expect_err(lambda m: m["limits"].__setitem__("lease_ttl_min_s", 99999), "lease_ttl bounds")
    expect_err(lambda m: m["limits"].__setitem__("backoff_base_s", 99999), "backoff_base_s")

    print("TASK_FSM_CODEGEN_SELFTEST_OK repeat=1 permute=1 tamper=1 dup_key=1 neg_specs=6")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Deterministic Task Lifecycle FSM + Scheduler v1 codegen.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="Generate and atomically write Rust & Python modules.")
    mode.add_argument("--check", action="store_true", help="Verify generated files match spec byte-for-byte.")
    mode.add_argument("--verify-conformance", action="store_true", help="Verify Rust and Python match byte-for-byte.")
    mode.add_argument("--selftest", action="store_true", help="Run codegen & schema validation selftest.")
    parser.add_argument("--repo", type=pathlib.Path, default=REPO_ROOT, help="Repository root.")
    parser.add_argument("--pure-fsm-bin", type=pathlib.Path, default=None, help="Explicit pure-fsm binary path.")
    args = parser.parse_args()

    if args.selftest:
        return run_selftest()
    repo = args.repo.resolve()
    if args.verify_conformance:
        return verify_conformance(repo, args.pure_fsm_bin)
    try:
        _spec, sha, outputs = generate_outputs(repo)
    except SpecError as exc:
        print(f"SPEC_ERROR: {exc}", file=sys.stderr)
        return 1
    if args.check:
        return check_outputs(repo, outputs, sha)
    return write_outputs(repo, outputs, sha)


if __name__ == "__main__":
    sys.exit(main())
