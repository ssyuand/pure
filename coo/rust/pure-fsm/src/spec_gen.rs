// Compiled Chat FSM v2 constants for `coo/specs/chat-fsm.v2.json`.
// Verified natively against the spec by `pure-fsm verify-specs --repo .`.

pub const CHAT_FSM_SPEC_SHA256: &str = "a912ea7809b7e2c13d0a4d3217181bfb9b202d95e71e44a6e6bb75227d377db3";
pub const CHAT_STATE_VERSION: u32 = 2;
pub const CHAT_STATE_HISTORY_MAX: usize = 32;
pub const CHAT_STATE_ACTIVE_TASKS_MAX: usize = 32;
pub const CHAT_STATE_SEEN_EVENT_IDS_MAX: usize = 128;
pub const CHAT_STATE_TASK_ID_MAX_LEN: usize = 64;
pub const CHAT_STATE_EVENT_ID_MAX_LEN: usize = 96;
pub const CHAT_STATE_REASON_MAX_LEN: usize = 160;
pub const CHAT_STATE_MESSAGE_ID_MAX_LEN: usize = 64;

/// Discrete states of the Chief chat FSM v2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChatState {
    Idle,
    Received,
    Working,
    NeedInput,
    Warn,
    Done,
}

pub const INITIAL_STATE: ChatState = ChatState::Idle;

pub const ALL_STATES: [ChatState; 6] = [
    ChatState::Idle,
    ChatState::Received,
    ChatState::Working,
    ChatState::NeedInput,
    ChatState::Warn,
    ChatState::Done,
];

pub const TASK_PRIORITY: [ChatState; 4] = [
    ChatState::Warn,
    ChatState::NeedInput,
    ChatState::Working,
    ChatState::Received,
];

// Sorted lexicographically by `as_str()` to match Python's `sorted(...)` verbatim.
const IDLE_TARGETS: [ChatState; 3] = [
    ChatState::Received,
    ChatState::Warn,
    ChatState::Working,
];
const RECEIVED_TARGETS: [ChatState; 4] = [
    ChatState::Idle,
    ChatState::NeedInput,
    ChatState::Warn,
    ChatState::Working,
];
const WORKING_TARGETS: [ChatState; 5] = [
    ChatState::Done,
    ChatState::Idle,
    ChatState::NeedInput,
    ChatState::Warn,
    ChatState::Working,
];
const NEED_INPUT_TARGETS: [ChatState; 5] = [
    ChatState::Done,
    ChatState::Idle,
    ChatState::NeedInput,
    ChatState::Warn,
    ChatState::Working,
];
const WARN_TARGETS: [ChatState; 5] = [
    ChatState::Done,
    ChatState::Idle,
    ChatState::NeedInput,
    ChatState::Warn,
    ChatState::Working,
];
const DONE_TARGETS: [ChatState; 2] = [
    ChatState::Idle,
    ChatState::Received,
];

/// Event aliases generated from `coo/specs/chat-fsm.v2.json` (sorted lexicographically).
pub const EVENT_ALIASES: [(&str, ChatState); 16] = [
    ("blocked", ChatState::NeedInput),
    ("done", ChatState::Done),
    ("error", ChatState::Warn),
    ("finish", ChatState::Done),
    ("idle", ChatState::Idle),
    ("input", ChatState::NeedInput),
    ("need_input", ChatState::NeedInput),
    ("receive", ChatState::Received),
    ("received", ChatState::Received),
    ("reset", ChatState::Idle),
    ("resume", ChatState::Working),
    ("settle", ChatState::Idle),
    ("start", ChatState::Working),
    ("warn", ChatState::Warn),
    ("work", ChatState::Working),
    ("working", ChatState::Working),
];

impl ChatState {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            ChatState::Idle => "IDLE",
            ChatState::Received => "RECEIVED",
            ChatState::Working => "WORKING",
            ChatState::NeedInput => "NEED_INPUT",
            ChatState::Warn => "WARN",
            ChatState::Done => "DONE",
        }
    }

    #[inline]
    pub const fn all_states() -> [ChatState; 6] {
        ALL_STATES
    }

    #[inline]
    pub const fn allowed_targets(self) -> &'static [ChatState] {
        match self {
            ChatState::Idle => &IDLE_TARGETS,
            ChatState::Received => &RECEIVED_TARGETS,
            ChatState::Working => &WORKING_TARGETS,
            ChatState::NeedInput => &NEED_INPUT_TARGETS,
            ChatState::Warn => &WARN_TARGETS,
            ChatState::Done => &DONE_TARGETS,
        }
    }

    #[inline]
    pub const fn is_allowed_transition(self, target: ChatState) -> bool {
        match self {
            ChatState::Idle => matches!(target, ChatState::Received | ChatState::Warn | ChatState::Working),
            ChatState::Received => matches!(target, ChatState::Idle | ChatState::NeedInput | ChatState::Warn | ChatState::Working),
            ChatState::Working => matches!(target, ChatState::Done | ChatState::Idle | ChatState::NeedInput | ChatState::Warn | ChatState::Working),
            ChatState::NeedInput => matches!(target, ChatState::Done | ChatState::Idle | ChatState::NeedInput | ChatState::Warn | ChatState::Working),
            ChatState::Warn => matches!(target, ChatState::Done | ChatState::Idle | ChatState::NeedInput | ChatState::Warn | ChatState::Working),
            ChatState::Done => matches!(target, ChatState::Idle | ChatState::Received),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ConformanceStep {
    pub target: &'static str,
    pub reason: &'static str,
    pub ts: f64,
    pub message_id: Option<&'static str>,
    pub event_id: &'static str,
    pub expected_ok: bool,
    pub expected_changed: bool,
    pub expected_state: ChatState,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ConformanceReplayEvent {
    pub from: ChatState,
    pub to: ChatState,
    pub reason: &'static str,
    pub ts: f64,
    pub message_id: &'static str,
    pub event_id: &'static str,
    pub task_op: &'static str,
    pub task_id: &'static str,
    pub task_state: Option<ChatState>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConformancePriorityCase {
    pub tasks: &'static [(&'static str, ChatState)],
    pub expected: Option<ChatState>,
}

pub const CONFORMANCE_INVALID_INPUTS: [&str; 4] = [
    "",
    "   ",
    "UNKNOWN_EVENT",
    "idle_extra",
];

pub const CONFORMANCE_TRANSITION_STEPS: &[ConformanceStep] = &[
    ConformanceStep {
        target: "receive",
        reason: "incoming",
        ts: 100.0,
        message_id: Some("m-1"),
        event_id: "cv-1",
        expected_ok: true,
        expected_changed: true,
        expected_state: ChatState::Received,
    },
    ConformanceStep {
        target: "start",
        reason: "dispatch",
        ts: 101.25,
        message_id: Some("m-1"),
        event_id: "cv-2",
        expected_ok: true,
        expected_changed: true,
        expected_state: ChatState::Working,
    },
    ConformanceStep {
        target: "receive",
        reason: "duplicate event_id must be no-op",
        ts: 102.0,
        message_id: Some("m-dup"),
        event_id: "cv-2",
        expected_ok: true,
        expected_changed: false,
        expected_state: ChatState::Working,
    },
    ConformanceStep {
        target: "RECEIVED",
        reason: "illegal working->received",
        ts: 103.0,
        message_id: None,
        event_id: "cv-bad-1",
        expected_ok: false,
        expected_changed: false,
        expected_state: ChatState::Working,
    },
    ConformanceStep {
        target: "blocked",
        reason: "need confirmation",
        ts: 104.5,
        message_id: None,
        event_id: "cv-3",
        expected_ok: true,
        expected_changed: true,
        expected_state: ChatState::NeedInput,
    },
    ConformanceStep {
        target: "resume",
        reason: "owner replied",
        ts: 105.0,
        message_id: Some("m-4"),
        event_id: "cv-4",
        expected_ok: true,
        expected_changed: true,
        expected_state: ChatState::Working,
    },
    ConformanceStep {
        target: "finish",
        reason: "shipped",
        ts: 106.0,
        message_id: None,
        event_id: "cv-5",
        expected_ok: true,
        expected_changed: true,
        expected_state: ChatState::Done,
    },
    ConformanceStep {
        target: "WORKING",
        reason: "illegal done->working",
        ts: 107.0,
        message_id: None,
        event_id: "cv-bad-2",
        expected_ok: false,
        expected_changed: false,
        expected_state: ChatState::Done,
    },
    ConformanceStep {
        target: "settle",
        reason: "settled",
        ts: 108.0,
        message_id: None,
        event_id: "cv-6",
        expected_ok: true,
        expected_changed: true,
        expected_state: ChatState::Idle,
    },
    ConformanceStep {
        target: "DONE",
        reason: "illegal idle->done",
        ts: 109.0,
        message_id: None,
        event_id: "cv-bad-3",
        expected_ok: false,
        expected_changed: false,
        expected_state: ChatState::Idle,
    },
];

pub const CONFORMANCE_REPLAY_SEQUENCE: &[ConformanceReplayEvent] = &[
    ConformanceReplayEvent {
        from: ChatState::Idle,
        to: ChatState::Working,
        reason: "start build",
        ts: 200.0,
        message_id: "rm-1",
        event_id: "rv-1",
        task_op: "start",
        task_id: "t1",
        task_state: Some(ChatState::Working),
    },
    ConformanceReplayEvent {
        from: ChatState::Working,
        to: ChatState::NeedInput,
        reason: "wait input",
        ts: 201.0,
        message_id: "rm-2",
        event_id: "rv-2",
        task_op: "start",
        task_id: "t2",
        task_state: Some(ChatState::NeedInput),
    },
    ConformanceReplayEvent {
        from: ChatState::NeedInput,
        to: ChatState::Warn,
        reason: "t1 escalated",
        ts: 202.0,
        message_id: "rm-3",
        event_id: "rv-3",
        task_op: "start",
        task_id: "t1",
        task_state: Some(ChatState::Warn),
    },
    ConformanceReplayEvent {
        from: ChatState::Working,
        to: ChatState::NeedInput,
        reason: "duplicate replay event skipped",
        ts: 201.0,
        message_id: "rm-2",
        event_id: "rv-2",
        task_op: "start",
        task_id: "t2",
        task_state: Some(ChatState::NeedInput),
    },
    ConformanceReplayEvent {
        from: ChatState::Warn,
        to: ChatState::NeedInput,
        reason: "t1 fixed",
        ts: 203.5,
        message_id: "rm-4",
        event_id: "rv-4",
        task_op: "finish",
        task_id: "t1",
        task_state: Some(ChatState::Done),
    },
    ConformanceReplayEvent {
        from: ChatState::NeedInput,
        to: ChatState::Done,
        reason: "t2 done",
        ts: 204.0,
        message_id: "rm-5",
        event_id: "rv-5",
        task_op: "finish",
        task_id: "t2",
        task_state: Some(ChatState::Done),
    },
    ConformanceReplayEvent {
        from: ChatState::Done,
        to: ChatState::Idle,
        reason: "settled",
        ts: 204.0,
        message_id: "",
        event_id: "rv-5:settle",
        task_op: "",
        task_id: "",
        task_state: None,
    },
];

pub const CONFORMANCE_TASK_PRIORITY_CASES: &[ConformancePriorityCase] = &[
    ConformancePriorityCase {
        tasks: &[],
        expected: None,
    },
    ConformancePriorityCase {
        tasks: &[("t1", ChatState::Received)],
        expected: Some(ChatState::Received),
    },
    ConformancePriorityCase {
        tasks: &[("t1", ChatState::Received), ("t2", ChatState::Working)],
        expected: Some(ChatState::Working),
    },
    ConformancePriorityCase {
        tasks: &[("t1", ChatState::Working), ("t2", ChatState::NeedInput)],
        expected: Some(ChatState::NeedInput),
    },
    ConformancePriorityCase {
        tasks: &[("t1", ChatState::NeedInput), ("t2", ChatState::Warn), ("t3", ChatState::Working)],
        expected: Some(ChatState::Warn),
    },
];
