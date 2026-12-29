#!/usr/bin/env python3
"""Deterministic, zero-dependency Chat FSM v2 code generator & conformance verifier.

Single source of truth:
  coo/specs/chat-fsm.v2.json

Generated targets (byte-for-byte deterministic, LF, no timestamps, atomic writes):
  - coo/rust/pure-fsm/src/spec_gen.rs
  - coo/debian/chat_fsm_spec_gen.py

Usage:
  python3 coo/scripts/gen-fsm.py [--write] [--repo PATH]
  python3 coo/scripts/gen-fsm.py --check   [--repo PATH]
  python3 coo/scripts/gen-fsm.py --verify-conformance [--pure-fsm-bin PATH] [--repo PATH]
  python3 coo/scripts/gen-fsm.py --selftest
"""

from __future__ import annotations

import argparse
import collections
import copy
import difflib
import hashlib
import importlib.util
import json
import math
import os
import pathlib
import re
import subprocess
import sys
import tempfile

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SPEC_REL = "coo/specs/chat-fsm.v2.json"
RUST_OUT_REL = "coo/rust/pure-fsm/src/spec_gen.rs"
PY_OUT_REL = "coo/debian/chat_fsm_spec_gen.py"

STATE_NAME_RE = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$")
ALIAS_NAME_RE = re.compile(r"^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$")

TOP_LEVEL_KEYS = frozenset(
    {
        "schema_version",
        "version",
        "initial_state",
        "states",
        "task_priority",
        "limits",
        "transitions",
        "event_aliases",
        "conformance_vectors",
    }
)

LIMIT_KEYS = (
    ("history_max", "CHAT_STATE_HISTORY_MAX"),
    ("active_tasks_max", "CHAT_STATE_ACTIVE_TASKS_MAX"),
    ("seen_event_ids_max", "CHAT_STATE_SEEN_EVENT_IDS_MAX"),
    ("task_id_max_len", "CHAT_STATE_TASK_ID_MAX_LEN"),
    ("event_id_max_len", "CHAT_STATE_EVENT_ID_MAX_LEN"),
    ("reason_max_len", "CHAT_STATE_REASON_MAX_LEN"),
    ("message_id_max_len", "CHAT_STATE_MESSAGE_ID_MAX_LEN"),
)
REQUIRED_LIMIT_KEYS = frozenset(k for k, _ in LIMIT_KEYS)

CONFORMANCE_VECTOR_KEYS = frozenset(
    {
        "invalid_inputs",
        "transition_steps",
        "replay_sequence",
        "task_priority_cases",
    }
)
TRANSITION_STEP_KEYS = frozenset(
    {
        "target",
        "reason",
        "ts",
        "message_id",
        "event_id",
        "expected_ok",
        "expected_changed",
        "expected_state",
    }
)
REPLAY_EVENT_KEYS = frozenset(
    {
        "from",
        "to",
        "reason",
        "ts",
        "message_id",
        "event_id",
        "task_op",
        "task_id",
        "task_state",
    }
)
PRIORITY_CASE_KEYS = frozenset({"tasks", "expected"})


class SpecError(ValueError):
    """Raised when the canonical FSM spec violates schema or graph invariants."""


def _is_strict_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_finite_nonneg_num(val: object) -> bool:
    return (
        isinstance(val, (int, float))
        and not isinstance(val, bool)
        and math.isfinite(float(val))
        and float(val) >= 0.0
    )


def _normalize_nonneg_float(val: object) -> float:
    num = float(val)  # type: ignore[arg-type]
    return 0.0 if num == 0.0 else num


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


def state_to_rust_variant(state: str) -> str:
    return "".join(part.capitalize() for part in state.split("_") if part)


def validate_spec(raw: dict[str, object]) -> dict[str, object]:
    """Validate schema, types, references, and graph invariants (reachability + deadlock-freedom).

    Returns a canonicalized deep copy so codegen is invariant to JSON key/target order.
    """
    if not isinstance(raw, dict):
        raise SpecError("spec root must be a JSON object")

    keys = set(raw.keys())
    unknown = sorted(keys - TOP_LEVEL_KEYS)
    missing = sorted(TOP_LEVEL_KEYS - keys)
    if unknown:
        raise SpecError(f"unknown top-level key(s): {unknown}")
    if missing:
        raise SpecError(f"missing required top-level key(s): {missing}")

    schema_version = raw["schema_version"]
    if not _is_strict_int(schema_version) or schema_version != 1:
        raise SpecError(f"unsupported schema_version: {schema_version!r} (expected 1)")

    version = raw["version"]
    if not _is_strict_int(version) or version < 1:
        raise SpecError(f"invalid version: {version!r} (expected positive int)")

    raw_states = raw["states"]
    if not isinstance(raw_states, list) or not raw_states:
        raise SpecError("states must be a non-empty list of strings")
    states: list[str] = []
    seen_states: set[str] = set()
    seen_variants: dict[str, str] = {}
    for idx, st in enumerate(raw_states):
        if not isinstance(st, str) or not STATE_NAME_RE.fullmatch(st):
            raise SpecError(f"states[{idx}] invalid state name: {st!r} (expected [A-Z][A-Z0-9_]*)")
        if st in seen_states:
            raise SpecError(f"duplicate state: {st!r}")
        variant = state_to_rust_variant(st)
        if variant in seen_variants:
            raise SpecError(f"Rust variant collision between {seen_variants[variant]!r} and {st!r} -> {variant!r}")
        seen_states.add(st)
        seen_variants[variant] = st
        states.append(st)

    initial_state = raw["initial_state"]
    if not isinstance(initial_state, str) or initial_state not in seen_states:
        raise SpecError(f"initial_state {initial_state!r} not in states")
    if states[0] != initial_state:
        raise SpecError(f"states[0] ({states[0]!r}) must equal initial_state ({initial_state!r})")

    raw_prio = raw["task_priority"]
    if not isinstance(raw_prio, list) or not raw_prio:
        raise SpecError("task_priority must be a non-empty list of states")
    task_priority: list[str] = []
    seen_prio: set[str] = set()
    for idx, st in enumerate(raw_prio):
        if not isinstance(st, str) or st not in seen_states:
            raise SpecError(f"task_priority[{idx}] unknown state: {st!r}")
        if st == initial_state:
            raise SpecError(f"task_priority must not include initial_state {initial_state!r}")
        if st in seen_prio:
            raise SpecError(f"duplicate state in task_priority: {st!r}")
        seen_prio.add(st)
        task_priority.append(st)

    raw_limits = raw["limits"]
    if not isinstance(raw_limits, dict):
        raise SpecError("limits must be a JSON object")
    lim_keys = set(raw_limits.keys())
    if lim_keys != REQUIRED_LIMIT_KEYS:
        unk_l = sorted(lim_keys - REQUIRED_LIMIT_KEYS)
        mis_l = sorted(REQUIRED_LIMIT_KEYS - lim_keys)
        raise SpecError(f"limits keys mismatch: unknown={unk_l} missing={mis_l}")
    limits: dict[str, int] = {}
    for k in sorted(REQUIRED_LIMIT_KEYS):
        v = raw_limits[k]
        if not _is_strict_int(v) or v <= 0:
            raise SpecError(f"limits.{k} must be a positive int, got {v!r}")
        limits[k] = int(v)

    raw_trans = raw["transitions"]
    if not isinstance(raw_trans, dict):
        raise SpecError("transitions must be a JSON object")
    trans_keys = set(raw_trans.keys())
    if trans_keys != seen_states:
        unk_t = sorted(trans_keys - seen_states)
        mis_t = sorted(seen_states - trans_keys)
        raise SpecError(f"transitions keys must match states exactly: unknown={unk_t} missing={mis_t}")
    transitions: dict[str, list[str]] = {}
    for src in states:
        raw_targets = raw_trans[src]
        if not isinstance(raw_targets, list):
            raise SpecError(f"transitions.{src} must be a list of state names")
        seen_dst: set[str] = set()
        for idx, dst in enumerate(raw_targets):
            if not isinstance(dst, str) or dst not in seen_states:
                raise SpecError(f"transitions.{src}[{idx}] unknown target state: {dst!r}")
            if dst in seen_dst:
                raise SpecError(f"duplicate target {dst!r} in transitions.{src}")
            seen_dst.add(dst)
        transitions[src] = sorted(seen_dst)

    # Graph invariant 1: every state is reachable from initial_state (forward BFS).
    reachable: set[str] = {initial_state}
    queue: collections.deque[str] = collections.deque([initial_state])
    while queue:
        cur = queue.popleft()
        for nxt in transitions[cur]:
            if nxt not in reachable:
                reachable.add(nxt)
                queue.append(nxt)
    unreachable = sorted(seen_states - reachable)
    if unreachable:
        raise SpecError(f"unreachable state(s) from {initial_state}: {unreachable}")

    # Graph invariant 2: deadlock-freedom — every state has a path back to initial_state (reverse BFS).
    rev_adj: dict[str, set[str]] = {st: set() for st in states}
    for src, dsts in transitions.items():
        for dst in dsts:
            rev_adj[dst].add(src)
    can_return: set[str] = {initial_state}
    rqueue: collections.deque[str] = collections.deque([initial_state])
    while rqueue:
        cur = rqueue.popleft()
        for prev in sorted(rev_adj[cur]):
            if prev not in can_return:
                can_return.add(prev)
                rqueue.append(prev)
    deadlocks = sorted(seen_states - can_return)
    if deadlocks:
        raise SpecError(f"deadlock state(s) with no path to {initial_state}: {deadlocks}")

    raw_aliases = raw["event_aliases"]
    if not isinstance(raw_aliases, dict) or not raw_aliases:
        raise SpecError("event_aliases must be a non-empty JSON object")
    event_aliases: dict[str, str] = {}
    for alias in sorted(raw_aliases.keys()):
        target = raw_aliases[alias]
        if not isinstance(alias, str) or not ALIAS_NAME_RE.fullmatch(alias):
            raise SpecError(f"invalid event alias name: {alias!r} (expected [a-z][a-z0-9_]*)")
        if not isinstance(target, str) or target not in seen_states:
            raise SpecError(f"event_aliases.{alias} maps to unknown state: {target!r}")
        event_aliases[alias] = target

    raw_cv = raw["conformance_vectors"]
    if not isinstance(raw_cv, dict):
        raise SpecError("conformance_vectors must be a JSON object")
    cv_keys = set(raw_cv.keys())
    if cv_keys != CONFORMANCE_VECTOR_KEYS:
        raise SpecError(
            f"conformance_vectors keys mismatch: unknown={sorted(cv_keys - CONFORMANCE_VECTOR_KEYS)} "
            f"missing={sorted(CONFORMANCE_VECTOR_KEYS - cv_keys)}"
        )

    raw_inv = raw_cv["invalid_inputs"]
    if not isinstance(raw_inv, list) or not raw_inv:
        raise SpecError("conformance_vectors.invalid_inputs must be a non-empty list of strings")
    invalid_inputs: list[str] = []
    seen_inv: set[str] = set()
    for idx, s in enumerate(raw_inv):
        if not isinstance(s, str):
            raise SpecError(f"invalid_inputs[{idx}] must be string")
        if s in seen_inv:
            raise SpecError(f"duplicate invalid_inputs entry: {s!r}")
        trimmed = s.strip()
        if trimmed.upper() in seen_states or trimmed.lower() in event_aliases:
            raise SpecError(f"invalid_inputs[{idx}] {s!r} is actually a valid state or alias")
        seen_inv.add(s)
        invalid_inputs.append(s)

    raw_steps = raw_cv["transition_steps"]
    if not isinstance(raw_steps, list) or not raw_steps:
        raise SpecError("conformance_vectors.transition_steps must be a non-empty list")
    transition_steps: list[dict[str, object]] = []
    for idx, step in enumerate(raw_steps):
        if not isinstance(step, dict) or set(step.keys()) != TRANSITION_STEP_KEYS:
            raise SpecError(f"transition_steps[{idx}] keys mismatch")
        if not isinstance(step["target"], str) or not step["target"].strip():
            raise SpecError(f"transition_steps[{idx}].target must be non-empty string")
        if not isinstance(step["reason"], str):
            raise SpecError(f"transition_steps[{idx}].reason must be string")
        if not _is_finite_nonneg_num(step["ts"]):
            raise SpecError(f"transition_steps[{idx}].ts must be finite non-negative number")
        if step["message_id"] is not None and not isinstance(step["message_id"], str):
            raise SpecError(f"transition_steps[{idx}].message_id must be string or null")
        if not isinstance(step["event_id"], str):
            raise SpecError(f"transition_steps[{idx}].event_id must be string")
        if not isinstance(step["expected_ok"], bool):
            raise SpecError(f"transition_steps[{idx}].expected_ok must be bool")
        if not isinstance(step["expected_changed"], bool):
            raise SpecError(f"transition_steps[{idx}].expected_changed must be bool")
        if not isinstance(step["expected_state"], str) or step["expected_state"] not in seen_states:
            raise SpecError(f"transition_steps[{idx}].expected_state unknown: {step['expected_state']!r}")
        transition_steps.append(
            {
                "event_id": step["event_id"],
                "expected_changed": step["expected_changed"],
                "expected_ok": step["expected_ok"],
                "expected_state": step["expected_state"],
                "message_id": step["message_id"],
                "reason": step["reason"],
                "target": step["target"],
                "ts": _normalize_nonneg_float(step["ts"]),
            }
        )

    raw_replay = raw_cv["replay_sequence"]
    if not isinstance(raw_replay, list) or not raw_replay:
        raise SpecError("conformance_vectors.replay_sequence must be a non-empty list")
    replay_sequence: list[dict[str, object]] = []
    for idx, ev in enumerate(raw_replay):
        if not isinstance(ev, dict) or set(ev.keys()) != REPLAY_EVENT_KEYS:
            raise SpecError(f"replay_sequence[{idx}] keys mismatch")
        if not isinstance(ev["from"], str) or ev["from"] not in seen_states:
            raise SpecError(f"replay_sequence[{idx}].from unknown state: {ev['from']!r}")
        if not isinstance(ev["to"], str) or ev["to"] not in seen_states:
            raise SpecError(f"replay_sequence[{idx}].to unknown state: {ev['to']!r}")
        if not isinstance(ev["reason"], str) or not isinstance(ev["message_id"], str) or not isinstance(ev["event_id"], str):
            raise SpecError(f"replay_sequence[{idx}] reason/message_id/event_id must be strings")
        if not _is_finite_nonneg_num(ev["ts"]):
            raise SpecError(f"replay_sequence[{idx}].ts must be finite non-negative number")
        task_op = ev["task_op"]
        if not isinstance(task_op, str) or task_op not in ("", "start", "finish"):
            raise SpecError(f"replay_sequence[{idx}].task_op invalid: {task_op!r}")
        task_id = ev["task_id"]
        if not isinstance(task_id, str):
            raise SpecError(f"replay_sequence[{idx}].task_id must be string")
        task_state = ev["task_state"]
        if not isinstance(task_state, str) or (task_state != "" and task_state not in seen_states):
            raise SpecError(f"replay_sequence[{idx}].task_state invalid: {task_state!r}")
        replay_sequence.append(
            {
                "event_id": ev["event_id"],
                "from": ev["from"],
                "message_id": ev["message_id"],
                "reason": ev["reason"],
                "task_id": task_id,
                "task_op": task_op,
                "task_state": task_state,
                "to": ev["to"],
                "ts": _normalize_nonneg_float(ev["ts"]),
            }
        )

    raw_pcases = raw_cv["task_priority_cases"]
    if not isinstance(raw_pcases, list) or not raw_pcases:
        raise SpecError("conformance_vectors.task_priority_cases must be a non-empty list")
    task_priority_cases: list[dict[str, object]] = []
    for idx, case in enumerate(raw_pcases):
        if not isinstance(case, dict) or set(case.keys()) != PRIORITY_CASE_KEYS:
            raise SpecError(f"task_priority_cases[{idx}] keys mismatch")
        exp = case["expected"]
        if exp is not None and (not isinstance(exp, str) or exp not in seen_states):
            raise SpecError(f"task_priority_cases[{idx}].expected unknown state: {exp!r}")
        tasks = case["tasks"]
        if not isinstance(tasks, list):
            raise SpecError(f"task_priority_cases[{idx}].tasks must be a list")
        clean_tasks: list[list[str]] = []
        seen_tids: set[str] = set()
        for tidx, pair in enumerate(tasks):
            if not isinstance(pair, list) or len(pair) != 2:
                raise SpecError(f"task_priority_cases[{idx}].tasks[{tidx}] must be [task_id, state]")
            tid, tst = pair
            if not isinstance(tid, str) or not tid.strip():
                raise SpecError(f"task_priority_cases[{idx}].tasks[{tidx}][0] must be non-empty string")
            if tid in seen_tids:
                raise SpecError(f"task_priority_cases[{idx}] duplicate task_id {tid!r}")
            if not isinstance(tst, str) or tst not in seen_states:
                raise SpecError(f"task_priority_cases[{idx}].tasks[{tidx}][1] unknown state: {tst!r}")
            seen_tids.add(tid)
            clean_tasks.append([tid, tst])
        task_priority_cases.append({"expected": exp, "tasks": clean_tasks})

    return {
        "schema_version": int(schema_version),
        "version": int(version),
        "initial_state": initial_state,
        "states": states,
        "task_priority": task_priority,
        "limits": limits,
        "transitions": transitions,
        "event_aliases": event_aliases,
        "conformance_vectors": {
            "invalid_inputs": invalid_inputs,
            "transition_steps": transition_steps,
            "replay_sequence": replay_sequence,
            "task_priority_cases": task_priority_cases,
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


def _rs_f64(val: float) -> str:
    s = repr(float(val))
    if "." not in s and "e" not in s and "E" not in s:
        s += ".0"
    return s


def _normalize_lf(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n") + "\n"


def render_rust(spec: dict[str, object], spec_sha256: str) -> str:
    states: list[str] = spec["states"]  # type: ignore[assignment]
    initial: str = spec["initial_state"]  # type: ignore[assignment]
    task_priority: list[str] = spec["task_priority"]  # type: ignore[assignment]
    limits: dict[str, int] = spec["limits"]  # type: ignore[assignment]
    transitions: dict[str, list[str]] = spec["transitions"]  # type: ignore[assignment]
    aliases: dict[str, str] = spec["event_aliases"]  # type: ignore[assignment]
    cv: dict[str, object] = spec["conformance_vectors"]  # type: ignore[assignment]
    invalid_inputs: list[str] = cv["invalid_inputs"]  # type: ignore[assignment]
    transition_steps: list[dict[str, object]] = cv["transition_steps"]  # type: ignore[assignment]
    replay_sequence: list[dict[str, object]] = cv["replay_sequence"]  # type: ignore[assignment]
    priority_cases: list[dict[str, object]] = cv["task_priority_cases"]  # type: ignore[assignment]

    def vname(st: str) -> str:
        return f"ChatState::{state_to_rust_variant(st)}"

    lines: list[str] = [
        f"// GENERATED BY coo/scripts/gen-fsm.py FROM {SPEC_REL} — DO NOT EDIT.",
        "// Run `python3 coo/scripts/gen-fsm.py --write` after editing the spec.",
        "",
        f"pub const CHAT_FSM_SPEC_SHA256: &str = {_rs_str(spec_sha256)};",
        f"pub const CHAT_STATE_VERSION: u32 = {spec['version']};",
    ]
    for lim_key, const_name in LIMIT_KEYS:
        lines.append(f"pub const {const_name}: usize = {limits[lim_key]};")

    lines.extend(
        [
            "",
            "/// Discrete states of the Chief chat FSM v2.",
            "#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]",
            "pub enum ChatState {",
        ]
    )
    for st in states:
        lines.append(f"    {state_to_rust_variant(st)},")
    lines.append("}")

    lines.append("")
    lines.append(f"pub const INITIAL_STATE: ChatState = {vname(initial)};")
    lines.append("")
    lines.append(f"pub const ALL_STATES: [ChatState; {len(states)}] = [")
    for st in states:
        lines.append(f"    {vname(st)},")
    lines.append("];")

    lines.append("")
    lines.append(f"pub const TASK_PRIORITY: [ChatState; {len(task_priority)}] = [")
    for st in task_priority:
        lines.append(f"    {vname(st)},")
    lines.append("];")

    lines.append("")
    lines.append("// Sorted lexicographically by `as_str()` to match Python's `sorted(...)` verbatim.")
    for st in states:
        targets = transitions[st]
        lines.append(f"const {st}_TARGETS: [ChatState; {len(targets)}] = [")
        for dst in targets:
            lines.append(f"    {vname(dst)},")
        lines.append("];")

    lines.append("")
    lines.append(f"/// Event aliases generated from `{SPEC_REL}` (sorted lexicographically).")
    lines.append(f"pub const EVENT_ALIASES: [(&str, ChatState); {len(aliases)}] = [")
    for alias in sorted(aliases.keys()):
        lines.append(f"    ({_rs_str(alias)}, {vname(aliases[alias])}),")
    lines.append("];")

    lines.extend(
        [
            "",
            "impl ChatState {",
            "    #[inline]",
            "    pub const fn as_str(self) -> &'static str {",
            "        match self {",
        ]
    )
    for st in states:
        lines.append(f"            {vname(st)} => {_rs_str(st)},")
    lines.extend(
        [
            "        }",
            "    }",
            "",
            "    #[inline]",
            f"    pub const fn all_states() -> [ChatState; {len(states)}] {{",
            "        ALL_STATES",
            "    }",
            "",
            "    #[inline]",
            "    pub const fn allowed_targets(self) -> &'static [ChatState] {",
            "        match self {",
        ]
    )
    for st in states:
        lines.append(f"            {vname(st)} => &{st}_TARGETS,")
    lines.extend(
        [
            "        }",
            "    }",
            "",
            "    #[inline]",
            "    pub const fn is_allowed_transition(self, target: ChatState) -> bool {",
            "        match self {",
        ]
    )
    for st in states:
        targets = transitions[st]
        if targets:
            pat = " | ".join(vname(dst) for dst in targets)
            lines.append(f"            {vname(st)} => matches!(target, {pat}),")
        else:
            lines.append(f"            {vname(st)} => false,")
    lines.extend(
        [
            "        }",
            "    }",
            "}",
            "",
            "#[derive(Debug, Clone, Copy, PartialEq)]",
            "pub struct ConformanceStep {",
            "    pub target: &'static str,",
            "    pub reason: &'static str,",
            "    pub ts: f64,",
            "    pub message_id: Option<&'static str>,",
            "    pub event_id: &'static str,",
            "    pub expected_ok: bool,",
            "    pub expected_changed: bool,",
            "    pub expected_state: ChatState,",
            "}",
            "",
            "#[derive(Debug, Clone, Copy, PartialEq)]",
            "pub struct ConformanceReplayEvent {",
            "    pub from: ChatState,",
            "    pub to: ChatState,",
            "    pub reason: &'static str,",
            "    pub ts: f64,",
            "    pub message_id: &'static str,",
            "    pub event_id: &'static str,",
            "    pub task_op: &'static str,",
            "    pub task_id: &'static str,",
            "    pub task_state: Option<ChatState>,",
            "}",
            "",
            "#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
            "pub struct ConformancePriorityCase {",
            "    pub tasks: &'static [(&'static str, ChatState)],",
            "    pub expected: Option<ChatState>,",
            "}",
            "",
            f"pub const CONFORMANCE_INVALID_INPUTS: [&str; {len(invalid_inputs)}] = [",
        ]
    )
    for inp in invalid_inputs:
        lines.append(f"    {_rs_str(inp)},")
    lines.append("];")

    lines.append("")
    lines.append("pub const CONFORMANCE_TRANSITION_STEPS: &[ConformanceStep] = &[")
    for step in transition_steps:
        mid = "None" if step["message_id"] is None else f"Some({_rs_str(str(step['message_id']))})"
        lines.extend(
            [
                "    ConformanceStep {",
                f"        target: {_rs_str(str(step['target']))},",
                f"        reason: {_rs_str(str(step['reason']))},",
                f"        ts: {_rs_f64(float(step['ts']))},",
                f"        message_id: {mid},",
                f"        event_id: {_rs_str(str(step['event_id']))},",
                f"        expected_ok: {'true' if step['expected_ok'] else 'false'},",
                f"        expected_changed: {'true' if step['expected_changed'] else 'false'},",
                f"        expected_state: {vname(str(step['expected_state']))},",
                "    },",
            ]
        )
    lines.append("];")

    lines.append("")
    lines.append("pub const CONFORMANCE_REPLAY_SEQUENCE: &[ConformanceReplayEvent] = &[")
    for ev in replay_sequence:
        tst = "None" if not ev["task_state"] else f"Some({vname(str(ev['task_state']))})"
        lines.extend(
            [
                "    ConformanceReplayEvent {",
                f"        from: {vname(str(ev['from']))},",
                f"        to: {vname(str(ev['to']))},",
                f"        reason: {_rs_str(str(ev['reason']))},",
                f"        ts: {_rs_f64(float(ev['ts']))},",
                f"        message_id: {_rs_str(str(ev['message_id']))},",
                f"        event_id: {_rs_str(str(ev['event_id']))},",
                f"        task_op: {_rs_str(str(ev['task_op']))},",
                f"        task_id: {_rs_str(str(ev['task_id']))},",
                f"        task_state: {tst},",
                "    },",
            ]
        )
    lines.append("];")

    lines.append("")
    lines.append("pub const CONFORMANCE_TASK_PRIORITY_CASES: &[ConformancePriorityCase] = &[")
    for case in priority_cases:
        tasks_list: list[list[str]] = case["tasks"]  # type: ignore[assignment]
        exp_val = "None" if case["expected"] is None else f"Some({vname(str(case['expected']))})"
        if not tasks_list:
            tasks_expr = "&[]"
        else:
            pairs = ", ".join(f"({_rs_str(tid)}, {vname(tst)})" for tid, tst in tasks_list)
            tasks_expr = f"&[{pairs}]"
        lines.extend(
            [
                "    ConformancePriorityCase {",
                f"        tasks: {tasks_expr},",
                f"        expected: {exp_val},",
                "    },",
            ]
        )
    lines.append("];")

    return _normalize_lf("\n".join(lines))


def _py_str(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)


def render_python(spec: dict[str, object], spec_sha256: str) -> str:
    states: list[str] = spec["states"]  # type: ignore[assignment]
    initial: str = spec["initial_state"]  # type: ignore[assignment]
    task_priority: list[str] = spec["task_priority"]  # type: ignore[assignment]
    limits: dict[str, int] = spec["limits"]  # type: ignore[assignment]
    transitions: dict[str, list[str]] = spec["transitions"]  # type: ignore[assignment]
    aliases: dict[str, str] = spec["event_aliases"]  # type: ignore[assignment]
    cv: dict[str, object] = spec["conformance_vectors"]  # type: ignore[assignment]
    invalid_inputs: list[str] = cv["invalid_inputs"]  # type: ignore[assignment]
    transition_steps: list[dict[str, object]] = cv["transition_steps"]  # type: ignore[assignment]
    replay_sequence: list[dict[str, object]] = cv["replay_sequence"]  # type: ignore[assignment]
    priority_cases: list[dict[str, object]] = cv["task_priority_cases"]  # type: ignore[assignment]

    lines: list[str] = [
        f"# GENERATED BY coo/scripts/gen-fsm.py FROM {SPEC_REL} — DO NOT EDIT.",
        "# Run `python3 coo/scripts/gen-fsm.py --write` after editing the spec.",
        "",
        "from __future__ import annotations",
        "",
        f"CHAT_FSM_SPEC_SHA256: str = {_py_str(spec_sha256)}",
        f"CHAT_STATE_VERSION: int = {spec['version']}",
    ]
    for lim_key, const_name in LIMIT_KEYS:
        lines.append(f"{const_name}: int = {limits[lim_key]}")

    lines.extend(
        [
            f"CHAT_STATE_INITIAL: str = {_py_str(initial)}",
            "CHAT_STATES: tuple[str, ...] = (",
        ]
    )
    for st in states:
        lines.append(f"    {_py_str(st)},")
    lines.append(")")

    lines.append("CHAT_STATE_TASK_PRIORITY: tuple[str, ...] = (")
    for st in task_priority:
        lines.append(f"    {_py_str(st)},")
    lines.append(")")

    lines.append("CHAT_STATE_TRANSITIONS: dict[str, frozenset[str]] = {")
    for st in states:
        targets = transitions[st]
        inner = ", ".join(_py_str(dst) for dst in targets)
        if targets:
            lines.append(f"    {_py_str(st)}: frozenset(({inner},)),")
        else:
            lines.append(f"    {_py_str(st)}: frozenset(),")
    lines.append("}")

    lines.append("CHAT_STATE_EVENTS: dict[str, str] = {")
    for alias in sorted(aliases.keys()):
        lines.append(f"    {_py_str(alias)}: {_py_str(aliases[alias])},")
    lines.append("}")

    lines.append("")
    lines.append("CONFORMANCE_INVALID_INPUTS: tuple[str, ...] = (")
    for inp in invalid_inputs:
        lines.append(f"    {_py_str(inp)},")
    lines.append(")")

    lines.append("CONFORMANCE_TRANSITION_STEPS: tuple[dict[str, object], ...] = (")
    for step in transition_steps:
        mid = "None" if step["message_id"] is None else _py_str(str(step["message_id"]))
        lines.extend(
            [
                "    {",
                f'        "event_id": {_py_str(str(step["event_id"]))},',
                f'        "expected_changed": {step["expected_changed"]!r},',
                f'        "expected_ok": {step["expected_ok"]!r},',
                f'        "expected_state": {_py_str(str(step["expected_state"]))},',
                f'        "message_id": {mid},',
                f'        "reason": {_py_str(str(step["reason"]))},',
                f'        "target": {_py_str(str(step["target"]))},',
                f'        "ts": {float(step["ts"])!r},',
                "    },",
            ]
        )
    lines.append(")")

    lines.append("CONFORMANCE_REPLAY_SEQUENCE: tuple[dict[str, object], ...] = (")
    for ev in replay_sequence:
        lines.extend(
            [
                "    {",
                f'        "event_id": {_py_str(str(ev["event_id"]))},',
                f'        "from": {_py_str(str(ev["from"]))},',
                f'        "message_id": {_py_str(str(ev["message_id"]))},',
                f'        "reason": {_py_str(str(ev["reason"]))},',
                f'        "task_id": {_py_str(str(ev["task_id"]))},',
                f'        "task_op": {_py_str(str(ev["task_op"]))},',
                f'        "task_state": {_py_str(str(ev["task_state"]))},',
                f'        "to": {_py_str(str(ev["to"]))},',
                f'        "ts": {float(ev["ts"])!r},',
                "    },",
            ]
        )
    lines.append(")")

    lines.append("CONFORMANCE_TASK_PRIORITY_CASES: tuple[dict[str, object], ...] = (")
    for case in priority_cases:
        exp = "None" if case["expected"] is None else _py_str(str(case["expected"]))
        tasks_list: list[list[str]] = case["tasks"]  # type: ignore[assignment]
        tasks_tuple = ", ".join(f"({_py_str(tid)}, {_py_str(tst)})" for tid, tst in tasks_list)
        if len(tasks_list) == 1:
            tasks_tuple += ","
        lines.extend(
            [
                "    {",
                f'        "expected": {exp},',
                f'        "tasks": ({tasks_tuple}),',
                "    },",
            ]
        )
    lines.append(")")

    return _normalize_lf("\n".join(lines))


def generate_outputs(repo: pathlib.Path) -> tuple[dict[str, object], str, dict[str, str]]:
    spec_path = repo / SPEC_REL
    raw = load_raw_spec(spec_path)
    spec = validate_spec(raw)
    spec_sha256 = compute_spec_sha256(spec)
    outputs = {
        RUST_OUT_REL: render_rust(spec, spec_sha256),
        PY_OUT_REL: render_python(spec, spec_sha256),
    }
    return spec, spec_sha256, outputs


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


def check_outputs(
    repo: pathlib.Path,
    outputs: dict[str, str],
    spec_sha256: str,
    *,
    quiet: bool = False,
    print_ok: bool = True,
) -> int:
    stale: list[str] = []
    for rel_path, expected in outputs.items():
        target = repo / rel_path
        if not target.is_file():
            if not quiet:
                print(f"MISSING: {rel_path} (run: python3 coo/scripts/gen-fsm.py --write)", file=sys.stderr)
            stale.append(rel_path)
            continue
        actual_bytes = target.read_bytes()
        expected_bytes = expected.encode("utf-8")
        if actual_bytes != expected_bytes:
            if not quiet:
                print(f"DRIFT: {rel_path} is out of date (run: python3 coo/scripts/gen-fsm.py --write)", file=sys.stderr)
                actual_text = actual_bytes.decode("utf-8", errors="replace")
                diff = list(
                    difflib.unified_diff(
                        actual_text.splitlines(keepends=True),
                        expected.splitlines(keepends=True),
                        fromfile=f"disk/{rel_path}",
                        tofile=f"generated/{rel_path}",
                    )
                )
                for ln in diff[:40]:
                    sys.stderr.write(ln)
                if len(diff) > 40:
                    print(f"... ({len(diff) - 40} more diff lines truncated)", file=sys.stderr)
            stale.append(rel_path)
    if stale:
        return 1
    if not quiet and print_ok:
        sizes = " ".join(f"{pathlib.PurePosixPath(k).name}={len(v.encode('utf-8'))}B" for k, v in outputs.items())
        print(f"FSM_CODEGEN_OK spec_sha256={spec_sha256[:12]} files={len(outputs)} {sizes}")
    return 0


def write_outputs(repo: pathlib.Path, outputs: dict[str, str], spec_sha256: str, *, quiet: bool = False) -> int:
    for rel_path, content in outputs.items():
        atomic_write_text(repo / rel_path, content)
    if not quiet:
        sizes = " ".join(f"{pathlib.PurePosixPath(k).name}={len(v.encode('utf-8'))}B" for k, v in outputs.items())
        print(f"FSM_CODEGEN_WROTE spec_sha256={spec_sha256[:12]} files={len(outputs)} {sizes}")
    return 0


def _load_chief_discord_module(repo: pathlib.Path):
    script_path = repo / "coo/debian/chief-discord.py"
    if not script_path.is_file():
        raise RuntimeError(f"missing {script_path}")
    debian_dir = str(script_path.parent)
    if debian_dir not in sys.path:
        sys.path.insert(0, debian_dir)
    # Force fresh reload of generated spec module if already imported.
    sys.modules.pop("chat_fsm_spec_gen", None)
    spec = importlib.util.spec_from_file_location("chief_discord_conformance", script_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {script_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def build_python_conformance_report(repo: pathlib.Path) -> dict[str, object]:
    """Execute Python chief-discord.py FSM runtime against generated conformance vectors."""
    mod = _load_chief_discord_module(repo)
    import chat_fsm_spec_gen as gen

    states = list(mod.CHAT_STATES)
    transition_matrix: dict[str, str] = {}
    for src in sorted(states):
        base = {
            "version": mod.CHAT_STATE_VERSION,
            "state": src,
            "prev_state": "",
            "reason": "matrix",
            "ts": 100.0,
            "seq": 1,
            "message_id": "",
            "history": [],
            "active_tasks": {},
            "seen_event_ids": [],
        }
        for dst in sorted(states):
            try:
                nxt, _evt, changed = mod.compute_chat_transition(base, dst, reason="m", ts=101.0)
                verdict = "ALLOW" if (changed and nxt["state"] == dst) else "DENY"
            except ValueError:
                verdict = "DENY"
            transition_matrix[f"{src}->{dst}"] = verdict

    alias_inputs = sorted(
        set(mod.CHAT_STATE_EVENTS.keys())
        | set(states)
        | {s.lower() for s in states}
        | set(gen.CONFORMANCE_INVALID_INPUTS)
    )
    alias_resolution: dict[str, str] = {}
    for raw in alias_inputs:
        try:
            alias_resolution[raw] = mod._resolve_chat_target_state(raw)
        except ValueError:
            alias_resolution[raw] = "ERR"

    mc = mod.verify_chat_state_model()
    model_check = {
        "edges": int(mc["edges_checked"]),
        "interleavings": int(mc["interleavings_checked"]),
        "ok": bool(mc["ok"]),
        "states": int(mc["states_checked"]),
    }

    snap = mod._default_state_snapshot()
    transition_steps_out: list[dict[str, object]] = []
    for step in gen.CONFORMANCE_TRANSITION_STEPS:
        try:
            nxt, evt, changed = mod.compute_chat_transition(
                snap,
                step["target"],
                reason=str(step["reason"]),
                ts=float(step["ts"]),
                message_id=step["message_id"],
                event_id=str(step["event_id"]),
            )
            ok = True
            snap = nxt
        except ValueError:
            ok = False
            evt = None
            changed = False
        if ok != bool(step["expected_ok"]):
            raise RuntimeError(
                f"Python step expected_ok mismatch for target={step['target']!r}: got {ok}, expected {step['expected_ok']}"
            )
        if changed != bool(step["expected_changed"]):
            raise RuntimeError(
                f"Python step expected_changed mismatch for target={step['target']!r}: got {changed}, expected {step['expected_changed']}"
            )
        if snap["state"] != str(step["expected_state"]):
            raise RuntimeError(
                f"Python step expected_state mismatch for target={step['target']!r}: got {snap['state']}, expected {step['expected_state']}"
            )
        transition_steps_out.append(
            {
                "changed": bool(changed),
                "event": evt,
                "ok": ok,
                "seq": int(snap["seq"]),
                "state": str(snap["state"]),
            }
        )

    replay_events_in = [dict(ev) for ev in gen.CONFORMANCE_REPLAY_SEQUENCE]
    replay_snapshot = mod.replay_state_events(replay_events_in)

    priority_cases_out: list[dict[str, object]] = []
    for case in gen.CONFORMANCE_TASK_PRIORITY_CASES:
        active_tasks = {
            tid: {"state": tst, "reason": "p", "ts": 1.0, "message_id": ""}
            for tid, tst in case["tasks"]
        }
        derived = mod._derive_global_state_from_tasks(active_tasks)
        if derived != case["expected"]:
            raise RuntimeError(
                f"Python task_priority mismatch for {case['tasks']!r}: got {derived!r}, expected {case['expected']!r}"
            )
        priority_cases_out.append(
            {
                "derived": derived,
                "tasks": [[tid, tst] for tid, tst in case["tasks"]],
            }
        )

    return {
        "alias_resolution": alias_resolution,
        "limits": {
            "active_tasks_max": int(mod.CHAT_STATE_ACTIVE_TASKS_MAX),
            "event_id_max_len": int(mod.CHAT_STATE_EVENT_ID_MAX_LEN),
            "history_max": int(mod.CHAT_STATE_HISTORY_MAX),
            "message_id_max_len": int(mod.CHAT_STATE_MESSAGE_ID_MAX_LEN),
            "reason_max_len": int(mod.CHAT_STATE_REASON_MAX_LEN),
            "seen_event_ids_max": int(mod.CHAT_STATE_SEEN_EVENT_IDS_MAX),
            "task_id_max_len": int(mod.CHAT_STATE_TASK_ID_MAX_LEN),
        },
        "mermaid": mod.build_chat_state_mermaid(),
        "model_check": model_check,
        "replay_snapshot": replay_snapshot,
        "spec_sha256": str(mod.CHAT_FSM_SPEC_SHA256),
        "states": states,
        "task_priority": list(mod.CHAT_STATE_TASK_PRIORITY),
        "task_priority_cases": priority_cases_out,
        "transition_matrix": transition_matrix,
        "transition_steps": transition_steps_out,
        "version": int(mod.CHAT_STATE_VERSION),
    }


def _canonical_json(obj: object) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"


def _is_pure_fsm_bin_fresh(repo: pathlib.Path, bin_path: pathlib.Path) -> bool:
    """Return False if any pure-fsm Rust source or Cargo.toml is newer than bin_path."""
    try:
        bin_mtime_ns = bin_path.stat().st_mtime_ns
    except OSError:
        return False
    crate_dir = repo / "coo/rust/pure-fsm"
    inputs: list[pathlib.Path] = []
    cargo_toml = crate_dir / "Cargo.toml"
    if cargo_toml.is_file():
        inputs.append(cargo_toml)
    src_dir = crate_dir / "src"
    if src_dir.is_dir():
        inputs.extend(sorted(src_dir.glob("*.rs")))
    for src_path in inputs:
        try:
            if src_path.stat().st_mtime_ns > bin_mtime_ns:
                return False
        except OSError:
            return False
    return True


def _resolve_rust_conformance_cmd(repo: pathlib.Path, explicit_bin: pathlib.Path | None) -> list[str]:
    explicit_candidates: list[pathlib.Path] = []
    if explicit_bin is not None:
        explicit_candidates.append(explicit_bin)
    env_bin = os.environ.get("PURE_FSM_BIN", "").strip()
    if env_bin:
        explicit_candidates.append(pathlib.Path(env_bin).expanduser())
    for cand in explicit_candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return [str(cand), "conformance"]

    for auto_cand in (
        repo / "coo/rust/target/release/pure-fsm",
        repo / "coo/rust/target/debug/pure-fsm",
    ):
        if auto_cand.is_file() and os.access(auto_cand, os.X_OK) and _is_pure_fsm_bin_fresh(repo, auto_cand):
            return [str(auto_cand), "conformance"]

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
        "conformance",
    ]


def _run_rust_conformance(repo: pathlib.Path, explicit_bin: pathlib.Path | None) -> str:
    cmd = _resolve_rust_conformance_cmd(repo, explicit_bin)
    r = subprocess.run(cmd, text=True, capture_output=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError(f"Rust pure-fsm conformance failed (rc={r.returncode}): {(r.stderr or r.stdout).strip()[:300]}")
    return r.stdout


def compare_conformance_reports(rust_raw: str, py_report: dict[str, object], expected_sha: str) -> tuple[bool, str]:
    """Compare Rust and Python conformance JSON byte-for-byte + assert spec SHA-256."""
    py_raw = _canonical_json(py_report)
    if py_report.get("spec_sha256") != expected_sha:
        return False, f"Python spec_sha256 mismatch: {py_report.get('spec_sha256')} != {expected_sha}"
    try:
        rust_obj = json.loads(rust_raw)
    except json.JSONDecodeError as exc:
        return False, f"Rust conformance output is not valid JSON: {exc}"
    if rust_obj.get("spec_sha256") != expected_sha:
        return False, f"Rust spec_sha256 mismatch: {rust_obj.get('spec_sha256')} != {expected_sha}"
    if rust_raw != py_raw:
        diff = "".join(
            difflib.unified_diff(
                json.dumps(rust_obj, indent=2, sort_keys=True, ensure_ascii=False).splitlines(keepends=True),
                json.dumps(py_report, indent=2, sort_keys=True, ensure_ascii=False).splitlines(keepends=True),
                fromfile="rust/pure-fsm",
                tofile="python/chief-discord",
            )
        )
        return False, f"Rust/Python conformance mismatch:\n{diff[:2000]}"
    return True, (
        f"FSM_CONFORMANCE_OK spec_sha256={expected_sha[:12]} "
        f"states={len(py_report['states'])} "  # type: ignore[arg-type]
        f"matrix={len(py_report['transition_matrix'])} "  # type: ignore[arg-type]
        f"aliases={len(py_report['alias_resolution'])} "  # type: ignore[arg-type]
        f"steps={len(py_report['transition_steps'])} "  # type: ignore[arg-type]
        f"replay_seq={py_report['replay_snapshot']['seq']}"  # type: ignore[index]
    )


def verify_conformance(repo: pathlib.Path, explicit_bin: pathlib.Path | None) -> int:
    try:
        _spec, spec_sha256, outputs = generate_outputs(repo)
    except SpecError as exc:
        print(f"SPEC_ERROR: {exc}", file=sys.stderr)
        return 1
    if check_outputs(repo, outputs, spec_sha256, print_ok=False) != 0:
        return 1
    try:
        py_report = build_python_conformance_report(repo)
        rust_raw = _run_rust_conformance(repo, explicit_bin)
    except Exception as exc:
        print(f"CONFORMANCE_ERROR: {exc}", file=sys.stderr)
        return 1
    ok, msg = compare_conformance_reports(rust_raw, py_report, spec_sha256)
    if not ok:
        print(msg, file=sys.stderr)
        return 1
    print(msg)
    return 0


def run_selftest() -> int:
    live_raw = load_raw_spec(REPO_ROOT / SPEC_REL)
    live_spec = validate_spec(live_raw)

    with tempfile.TemporaryDirectory(prefix="gen-fsm-selftest-") as td:
        root = pathlib.Path(td)
        spec_file = root / SPEC_REL
        spec_file.parent.mkdir(parents=True, exist_ok=True)
        spec_file.write_text(json.dumps(live_spec, indent=2) + "\n", encoding="utf-8")

        # 1. Missing targets must fail --check.
        s1, sha1, outs1 = generate_outputs(root)
        assert check_outputs(root, outs1, sha1, quiet=True) == 1, "missing generated files must fail --check"

        # 2. Write -> --check passes; repeated generation is byte-identical.
        assert write_outputs(root, outs1, sha1, quiet=True) == 0
        assert check_outputs(root, outs1, sha1, quiet=True) == 0
        _s2, sha2, outs2 = generate_outputs(root)
        assert sha1 == sha2 and outs1 == outs2, "repeated codegen must be byte-identical"

        # 3. Input order permutation invariance: reversed keys/targets must yield byte-identical output.
        permuted = copy.deepcopy(live_spec)
        permuted["transitions"] = {
            k: list(reversed(v)) for k, v in reversed(list(live_spec["transitions"].items()))  # type: ignore[union-attr]
        }
        permuted["event_aliases"] = dict(reversed(list(live_spec["event_aliases"].items())))  # type: ignore[union-attr]
        permuted["limits"] = dict(reversed(list(live_spec["limits"].items())))  # type: ignore[union-attr]
        spec_file.write_text(json.dumps(permuted, indent=4) + "\r\n", encoding="utf-8")
        _sp, shap, outsp = generate_outputs(root)
        assert shap == sha1 and outsp == outs1, "key/target order or CRLF must not change generated bytes"

        # 4. Source mutation drift: changing a limit must fail --check, then re-write restores green.
        mut_spec = copy.deepcopy(live_spec)
        mut_spec["limits"]["history_max"] = 64  # type: ignore[index]
        spec_file.write_text(json.dumps(mut_spec, indent=2) + "\n", encoding="utf-8")
        _sm, sham, outsm = generate_outputs(root)
        assert sham != sha1, "semantic spec mutation must change spec_sha256"
        assert check_outputs(root, outsm, sham, quiet=True) == 1, "source spec mutation must fail --check"
        assert write_outputs(root, outsm, sham, quiet=True) == 0
        assert check_outputs(root, outsm, sham, quiet=True) == 0

        # 5. Target tamper detection: 1-byte edit in Rust or Python target must fail --check.
        rs_path = root / RUST_OUT_REL
        py_path = root / PY_OUT_REL
        rs_orig = rs_path.read_bytes()
        rs_path.write_bytes(rs_orig + b" ")
        assert check_outputs(root, outsm, sham, quiet=True) == 1, "tampered Rust target must fail --check"
        rs_path.write_bytes(rs_orig)
        assert check_outputs(root, outsm, sham, quiet=True) == 0

        py_orig = py_path.read_bytes()
        py_path.write_bytes(py_orig.replace(b"\n", b"\r\n", 1))
        assert check_outputs(root, outsm, sham, quiet=True) == 1, "CRLF tamper in Python target must fail --check"
        py_path.write_bytes(py_orig)
        assert check_outputs(root, outsm, sham, quiet=True) == 0

        # 6. Duplicate JSON key detection.
        dup_path = root / "dup.json"
        dup_path.write_text('{"a": 1, "a": 2}\n', encoding="utf-8")
        try:
            load_raw_spec(dup_path)
            raise AssertionError("duplicate JSON key should raise SpecError")
        except SpecError as exc:
            assert "duplicate JSON key" in str(exc)

        # 6b. Negative zero (-0.0) normalization in conformance timestamps.
        nz_spec = copy.deepcopy(live_spec)
        nz_spec["conformance_vectors"]["transition_steps"][0]["ts"] = -0.0  # type: ignore[index]
        nz_spec["conformance_vectors"]["replay_sequence"][0]["ts"] = -0.0  # type: ignore[index]
        pz_spec = copy.deepcopy(live_spec)
        pz_spec["conformance_vectors"]["transition_steps"][0]["ts"] = 0.0  # type: ignore[index]
        pz_spec["conformance_vectors"]["replay_sequence"][0]["ts"] = 0.0  # type: ignore[index]
        val_nz = validate_spec(nz_spec)
        val_pz = validate_spec(pz_spec)
        step_ts = float(val_nz["conformance_vectors"]["transition_steps"][0]["ts"])  # type: ignore[index]
        rep_ts = float(val_nz["conformance_vectors"]["replay_sequence"][0]["ts"])  # type: ignore[index]
        assert math.copysign(1.0, step_ts) > 0 and math.copysign(1.0, rep_ts) > 0, "-0.0 must normalize to +0.0"
        assert compute_spec_sha256(val_nz) == compute_spec_sha256(val_pz), "-0.0 and 0.0 must hash identically"

        # 6c. Stale auto-discovered pure-fsm binary falls back to cargo run --offline.
        stale_repo = root / "stale-bin-repo"
        fake_crate = stale_repo / "coo/rust/pure-fsm"
        fake_src = fake_crate / "src"
        fake_src.mkdir(parents=True, exist_ok=True)
        fake_cargo = fake_crate / "Cargo.toml"
        fake_rs = fake_src / "lib.rs"
        fake_cargo.write_text('[package]\nname = "pure-fsm"\n', encoding="utf-8")
        fake_rs.write_text("pub fn ok() {}\n", encoding="utf-8")
        fake_bin = stale_repo / "coo/rust/target/release/pure-fsm"
        fake_bin.parent.mkdir(parents=True, exist_ok=True)
        fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_bin.chmod(0o755)
        os.utime(fake_cargo, ns=(1_000_000_000, 1_000_000_000))
        os.utime(fake_rs, ns=(1_000_000_000, 1_000_000_000))
        os.utime(fake_bin, ns=(2_000_000_000, 2_000_000_000))
        old_env_bin = os.environ.pop("PURE_FSM_BIN", None)
        try:
            cmd_fresh = _resolve_rust_conformance_cmd(stale_repo, None)
            assert cmd_fresh == [str(fake_bin), "conformance"], f"fresh bin not selected: {cmd_fresh}"
            # Touch src/*.rs newer than binary -> must skip stale binary and fall back to cargo.
            os.utime(fake_rs, ns=(3_000_000_000, 3_000_000_000))
            cmd_stale_rs = _resolve_rust_conformance_cmd(stale_repo, None)
            assert cmd_stale_rs[0] == "cargo" and "--offline" in cmd_stale_rs, f"stale bin after rs edit not skipped: {cmd_stale_rs}"
            # Restore rs older, touch Cargo.toml newer -> must also skip stale binary.
            os.utime(fake_rs, ns=(1_000_000_000, 1_000_000_000))
            os.utime(fake_cargo, ns=(3_000_000_000, 3_000_000_000))
            cmd_stale_toml = _resolve_rust_conformance_cmd(stale_repo, None)
            assert cmd_stale_toml[0] == "cargo" and "--offline" in cmd_stale_toml, f"stale bin after Cargo.toml edit not skipped: {cmd_stale_toml}"
        finally:
            if old_env_bin is not None:
                os.environ["PURE_FSM_BIN"] = old_env_bin

    # 7. Strict negative spec validation suite (15 distinct invalid mutations).
    neg_specs: list[tuple[str, dict[str, object], str]] = []

    def add_neg(label: str, fn, expect_substr: str) -> None:
        m = copy.deepcopy(live_spec)
        fn(m)
        neg_specs.append((label, m, expect_substr))

    add_neg("unknown_top_key", lambda m: m.__setitem__("extra", 1), "unknown top-level")
    add_neg("missing_top_key", lambda m: m.pop("limits"), "missing required")
    add_neg("bad_schema_ver", lambda m: m.__setitem__("schema_version", 99), "schema_version")
    add_neg("bool_limit", lambda m: m["limits"].__setitem__("history_max", True), "positive int")
    add_neg("zero_limit", lambda m: m["limits"].__setitem__("reason_max_len", 0), "positive int")
    add_neg("lowercase_state", lambda m: m["states"].append("bad_state"), "invalid state name")
    add_neg("duplicate_state", lambda m: m["states"].append("IDLE"), "duplicate state")
    add_neg("variant_collision", lambda m: m["states"].extend(["A_1", "A1"]), "variant collision")
    add_neg("initial_not_first", lambda m: m.__setitem__("initial_state", "DONE"), "states[0]")
    add_neg("prio_has_initial", lambda m: m["task_priority"].append("IDLE"), "initial_state")
    add_neg("unknown_trans_dst", lambda m: m["transitions"]["IDLE"].append("GHOST"), "unknown target")
    add_neg("dup_trans_dst", lambda m: m["transitions"]["IDLE"].append("WARN"), "duplicate target")
    add_neg(
        "unreachable_state",
        lambda m: [dsts.remove("NEED_INPUT") for dsts in m["transitions"].values() if "NEED_INPUT" in dsts],
        "unreachable",
    )
    add_neg("deadlock_sink", lambda m: m["transitions"].__setitem__("DONE", []), "deadlock")
    add_neg("bad_alias_target", lambda m: m["event_aliases"].__setitem__("oops", "NOPE"), "unknown state")
    add_neg("valid_in_invalid_inputs", lambda m: m["conformance_vectors"]["invalid_inputs"].append("idle"), "actually a valid")

    for label, bad_spec, expected_substr in neg_specs:
        try:
            validate_spec(bad_spec)
        except SpecError as exc:
            assert expected_substr in str(exc), f"neg {label}: expected {expected_substr!r} in {exc}"
        else:
            raise AssertionError(f"neg {label}: invalid spec was accepted")

    # 8. Conformance comparator mutation test: 1-field drift must fail closed.
    fake_report: dict[str, object] = {
        "alias_resolution": {"idle": "IDLE"},
        "limits": {"history_max": 32},
        "mermaid": "stateDiagram-v2\n",
        "model_check": {"edges": 24, "interleavings": 39, "ok": True, "states": 6},
        "replay_snapshot": {"seq": 6, "state": "IDLE"},
        "spec_sha256": sha1,
        "states": ["IDLE"],
        "task_priority": ["WARN"],
        "task_priority_cases": [],
        "transition_matrix": {"IDLE->DONE": "DENY"},
        "transition_steps": [],
        "version": 2,
    }
    ok_same, _ = compare_conformance_reports(_canonical_json(fake_report), fake_report, sha1)
    assert ok_same, "identical reports must pass conformance comparator"
    drifted = copy.deepcopy(fake_report)
    drifted["transition_matrix"]["IDLE->DONE"] = "ALLOW"  # type: ignore[index]
    ok_diff, msg_diff = compare_conformance_reports(_canonical_json(drifted), fake_report, sha1)
    assert not ok_diff and "mismatch" in msg_diff, "1-field conformance drift must fail comparator"
    ok_sha, msg_sha = compare_conformance_reports(_canonical_json(fake_report), fake_report, "0" * 64)
    assert not ok_sha and "spec_sha256 mismatch" in msg_sha, "spec_sha256 mismatch must fail comparator"

    print(
        f"FSM_CODEGEN_SELFTEST_OK repeat=2 permute=1 drift=1 tamper=2 dup_key=1 "
        f"neg_zero=1 stale_bin=2 neg_specs={len(neg_specs)} conf_mut=2"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Deterministic Chat FSM v2 code generator & conformance verifier.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="Generate and atomically write Rust & Python FSM spec modules (default).")
    mode.add_argument("--check", action="store_true", help="Verify generated files match spec byte-for-byte (fail-closed).")
    mode.add_argument("--verify-conformance", action="store_true", help="Verify Rust pure-fsm and Python chief-discord.py match byte-for-byte on all conformance vectors.")
    mode.add_argument("--selftest", action="store_true", help="Run positive, negative, permutation, tamper, and schema validation selftests.")
    parser.add_argument("--repo", type=pathlib.Path, default=REPO_ROOT, help="Repository root (default: auto).")
    parser.add_argument("--pure-fsm-bin", type=pathlib.Path, default=None, help="Optional explicit path to compiled pure-fsm binary.")
    args = parser.parse_args()

    if args.selftest:
        return run_selftest()

    repo = args.repo.resolve()
    if args.verify_conformance:
        return verify_conformance(repo, args.pure_fsm_bin)

    try:
        _spec, spec_sha256, outputs = generate_outputs(repo)
    except SpecError as exc:
        print(f"SPEC_ERROR: {exc}", file=sys.stderr)
        return 1

    if args.check:
        return check_outputs(repo, outputs, spec_sha256)
    return write_outputs(repo, outputs, spec_sha256)


if __name__ == "__main__":
    sys.exit(main())
