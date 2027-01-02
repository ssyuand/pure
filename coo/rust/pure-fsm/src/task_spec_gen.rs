// Compiled Task FSM v1 constants for `coo/specs/task-fsm.v1.json`.
// Verified natively against the spec by `pure-fsm verify-specs --repo .`.

pub const TASK_FSM_SPEC_SHA256: &str = "3401f7a2317d49da49aeb449e395b8dd3a1205b8621ea9054d4f1d1fe191a0aa";
pub const TASK_FSM_VERSION: u32 = 1;
pub const MAX_ATTEMPTS: u32 = 3;
pub const BACKOFF_BASE_S: u64 = 60;
pub const BACKOFF_MAX_S: u64 = 3600;
pub const LEASE_TTL_DEFAULT_S: u64 = 1800;
pub const LEASE_TTL_MIN_S: u64 = 60;
pub const LEASE_TTL_MAX_S: u64 = 86400;
pub const MAX_DEPS: usize = 16;
pub const MAX_REJECTED: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TaskState {
    Backlog,
    Open,
    Review,
    BlockedOwner,
    Done,
    Dropped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TaskEvent {
    Approve,
    BlockOwner,
    Claim,
    Complete,
    Create,
    Drop,
    ExpireLease,
    Promote,
    Reject,
    Reopen,
    SubmitReview,
    Unblock,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Priority {
    P0,
    P1,
    P2,
    P3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DerivedState {
    BlockedCycle,
    BlockedDep,
    RetryWait,
    Ready,
}

pub const DEFAULT_PRIORITY: Priority = Priority::P2;
pub const ALL_TASK_STATES: [TaskState; 6] = [TaskState::Backlog, TaskState::Open, TaskState::Review, TaskState::BlockedOwner, TaskState::Done, TaskState::Dropped];
pub const ALLOWED_INITIAL_STATES: [TaskState; 3] = [TaskState::Backlog, TaskState::Open, TaskState::BlockedOwner];
pub const TERMINAL_STATES: [TaskState; 2] = [TaskState::Done, TaskState::Dropped];
pub const EVIDENCE_REQUIRED_STATES: [TaskState; 2] = [TaskState::Done, TaskState::Dropped];
pub const WIP_ACTIVE_STATES: [TaskState; 2] = [TaskState::Open, TaskState::Review];
pub const ALL_DERIVED_STATES: [DerivedState; 4] = [DerivedState::BlockedCycle, DerivedState::BlockedDep, DerivedState::RetryWait, DerivedState::Ready];
pub const ALL_TASK_EVENTS: [TaskEvent; 12] = [TaskEvent::Approve, TaskEvent::BlockOwner, TaskEvent::Claim, TaskEvent::Complete, TaskEvent::Create, TaskEvent::Drop, TaskEvent::ExpireLease, TaskEvent::Promote, TaskEvent::Reject, TaskEvent::Reopen, TaskEvent::SubmitReview, TaskEvent::Unblock];
pub const ALL_PRIORITIES: [Priority; 4] = [Priority::P0, Priority::P1, Priority::P2, Priority::P3];

const BACKLOG_TARGETS: [TaskState; 4] = [TaskState::BlockedOwner, TaskState::Done, TaskState::Dropped, TaskState::Open];
const OPEN_TARGETS: [TaskState; 6] = [TaskState::Backlog, TaskState::BlockedOwner, TaskState::Done, TaskState::Dropped, TaskState::Open, TaskState::Review];
const REVIEW_TARGETS: [TaskState; 4] = [TaskState::Backlog, TaskState::BlockedOwner, TaskState::Done, TaskState::Dropped];
const BLOCKED_OWNER_TARGETS: [TaskState; 4] = [TaskState::Backlog, TaskState::Done, TaskState::Dropped, TaskState::Open];
const DONE_TARGETS: [TaskState; 3] = [TaskState::Backlog, TaskState::BlockedOwner, TaskState::Open];
const DROPPED_TARGETS: [TaskState; 3] = [TaskState::Backlog, TaskState::BlockedOwner, TaskState::Open];

impl TaskState {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            TaskState::Backlog => "backlog",
            TaskState::Open => "open",
            TaskState::Review => "review",
            TaskState::BlockedOwner => "blocked_owner",
            TaskState::Done => "done",
            TaskState::Dropped => "dropped",
        }
    }

    #[inline]
    pub const fn is_allowed_initial(self) -> bool {
        matches!(self, TaskState::Backlog | TaskState::Open | TaskState::BlockedOwner)
    }

    #[inline]
    pub const fn is_terminal(self) -> bool {
        matches!(self, TaskState::Done | TaskState::Dropped)
    }

    #[inline]
    pub const fn requires_evidence(self) -> bool {
        matches!(self, TaskState::Done | TaskState::Dropped)
    }

    #[inline]
    pub const fn is_wip_active(self) -> bool {
        matches!(self, TaskState::Open | TaskState::Review)
    }

    #[inline]
    pub const fn allowed_targets(self) -> &'static [TaskState] {
        match self {
            TaskState::Backlog => &BACKLOG_TARGETS,
            TaskState::Open => &OPEN_TARGETS,
            TaskState::Review => &REVIEW_TARGETS,
            TaskState::BlockedOwner => &BLOCKED_OWNER_TARGETS,
            TaskState::Done => &DONE_TARGETS,
            TaskState::Dropped => &DROPPED_TARGETS,
        }
    }

    #[inline]
    pub const fn is_allowed_transition(self, target: TaskState) -> bool {
        match self {
            TaskState::Backlog => matches!(target, TaskState::BlockedOwner | TaskState::Done | TaskState::Dropped | TaskState::Open),
            TaskState::Open => matches!(target, TaskState::Backlog | TaskState::BlockedOwner | TaskState::Done | TaskState::Dropped | TaskState::Open | TaskState::Review),
            TaskState::Review => matches!(target, TaskState::Backlog | TaskState::BlockedOwner | TaskState::Done | TaskState::Dropped),
            TaskState::BlockedOwner => matches!(target, TaskState::Backlog | TaskState::Done | TaskState::Dropped | TaskState::Open),
            TaskState::Done => matches!(target, TaskState::Backlog | TaskState::BlockedOwner | TaskState::Open),
            TaskState::Dropped => matches!(target, TaskState::Backlog | TaskState::BlockedOwner | TaskState::Open),
        }
    }
}

impl TaskEvent {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            TaskEvent::Approve => "approve",
            TaskEvent::BlockOwner => "block_owner",
            TaskEvent::Claim => "claim",
            TaskEvent::Complete => "complete",
            TaskEvent::Create => "create",
            TaskEvent::Drop => "drop",
            TaskEvent::ExpireLease => "expire_lease",
            TaskEvent::Promote => "promote",
            TaskEvent::Reject => "reject",
            TaskEvent::Reopen => "reopen",
            TaskEvent::SubmitReview => "submit_review",
            TaskEvent::Unblock => "unblock",
        }
    }
}

impl Priority {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Priority::P0 => "p0",
            Priority::P1 => "p1",
            Priority::P2 => "p2",
            Priority::P3 => "p3",
        }
    }

    #[inline]
    pub const fn rank(self) -> u8 {
        match self {
            Priority::P0 => 0,
            Priority::P1 => 1,
            Priority::P2 => 2,
            Priority::P3 => 3,
        }
    }
}

impl DerivedState {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            DerivedState::BlockedCycle => "blocked_cycle",
            DerivedState::BlockedDep => "blocked_dep",
            DerivedState::RetryWait => "retry_wait",
            DerivedState::Ready => "ready",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskBackoffCase {
    pub attempts: u32,
    pub expected_s: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskTransitionVector {
    pub case_id: &'static str,
    pub initial_status: TaskState,
    pub initial_attempts: u32,
    pub initial_evidence: &'static str,
    pub initial_owner: Option<&'static str>,
    pub initial_lease_until: Option<u64>,
    pub other_wip_repo: Option<&'static str>,
    pub repo: &'static str,
    pub event: TaskEvent,
    pub target_state: Option<TaskState>,
    pub now_epoch_s: u64,
    pub owner: Option<&'static str>,
    pub lease_ttl_s: Option<u64>,
    pub evidence: Option<&'static str>,
    pub reason: Option<&'static str>,
    pub expected_ok: bool,
    pub expected_error_kind: Option<&'static str>,
    pub expected_status: TaskState,
    pub expected_attempts: u32,
    pub expected_evidence: &'static str,
    pub expected_owner: Option<&'static str>,
    pub expected_lease_until: Option<u64>,
    pub expected_retry_after: Option<u64>,
    pub expected_rejected_len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskScheduleInput {
    pub id: &'static str,
    pub status: TaskState,
    pub repo: &'static str,
    pub priority: Priority,
    pub depends_on: &'static [&'static str],
    pub retry_after: Option<u64>,
    pub created_ts: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskScheduleVector {
    pub case_id: &'static str,
    pub now_epoch_s: u64,
    pub tasks: &'static [TaskScheduleInput],
    pub expected_next_ready: Option<&'static str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskLegacyReplayVector {
    pub case_id: &'static str,
    pub lines: &'static [&'static str],
    pub expected_ok: bool,
}

pub const CONFORMANCE_INVALID_INPUTS: [&str; 6] = [
    "",
    "   ",
    "unknown_state",
    "OPEN",
    "in_progress",
    "cancelled",
];

pub const CONFORMANCE_BACKOFF_CASES: &[TaskBackoffCase] = &[
    TaskBackoffCase { attempts: 0, expected_s: 0 },
    TaskBackoffCase { attempts: 1, expected_s: 60 },
    TaskBackoffCase { attempts: 2, expected_s: 120 },
    TaskBackoffCase { attempts: 3, expected_s: 240 },
    TaskBackoffCase { attempts: 4, expected_s: 480 },
    TaskBackoffCase { attempts: 10, expected_s: 3600 },
    TaskBackoffCase { attempts: 100, expected_s: 3600 },
];

pub const CONFORMANCE_TRANSITION_STEPS: &[TaskTransitionVector] = &[
    TaskTransitionVector {
        case_id: "promote_ok",
        initial_status: TaskState::Backlog,
        initial_attempts: 0,
        initial_evidence: "",
        initial_owner: None,
        initial_lease_until: None,
        other_wip_repo: None,
        repo: "pure",
        event: TaskEvent::Promote,
        target_state: None,
        now_epoch_s: 1000,
        owner: None,
        lease_ttl_s: None,
        evidence: None,
        reason: None,
        expected_ok: true,
        expected_error_kind: None,
        expected_status: TaskState::Open,
        expected_attempts: 0,
        expected_evidence: "",
        expected_owner: None,
        expected_lease_until: None,
        expected_retry_after: None,
        expected_rejected_len: 0,
    },
    TaskTransitionVector {
        case_id: "backlog_to_review_denied",
        initial_status: TaskState::Backlog,
        initial_attempts: 0,
        initial_evidence: "",
        initial_owner: None,
        initial_lease_until: None,
        other_wip_repo: None,
        repo: "pure",
        event: TaskEvent::SubmitReview,
        target_state: None,
        now_epoch_s: 1000,
        owner: None,
        lease_ttl_s: None,
        evidence: None,
        reason: None,
        expected_ok: false,
        expected_error_kind: Some("invalid_event_for_state"),
        expected_status: TaskState::Backlog,
        expected_attempts: 0,
        expected_evidence: "",
        expected_owner: None,
        expected_lease_until: None,
        expected_retry_after: None,
        expected_rejected_len: 0,
    },
    TaskTransitionVector {
        case_id: "complete_no_evidence_denied",
        initial_status: TaskState::Open,
        initial_attempts: 0,
        initial_evidence: "",
        initial_owner: None,
        initial_lease_until: None,
        other_wip_repo: None,
        repo: "pure",
        event: TaskEvent::Complete,
        target_state: None,
        now_epoch_s: 1000,
        owner: None,
        lease_ttl_s: None,
        evidence: None,
        reason: None,
        expected_ok: false,
        expected_error_kind: Some("missing_evidence"),
        expected_status: TaskState::Open,
        expected_attempts: 0,
        expected_evidence: "",
        expected_owner: None,
        expected_lease_until: None,
        expected_retry_after: None,
        expected_rejected_len: 0,
    },
    TaskTransitionVector {
        case_id: "complete_with_evidence_ok",
        initial_status: TaskState::Open,
        initial_attempts: 0,
        initial_evidence: "",
        initial_owner: Some("w1"),
        initial_lease_until: Some(2000),
        other_wip_repo: None,
        repo: "pure",
        event: TaskEvent::Complete,
        target_state: None,
        now_epoch_s: 1000,
        owner: None,
        lease_ttl_s: None,
        evidence: Some("sha:abc1234"),
        reason: None,
        expected_ok: true,
        expected_error_kind: None,
        expected_status: TaskState::Done,
        expected_attempts: 0,
        expected_evidence: "sha:abc1234",
        expected_owner: None,
        expected_lease_until: None,
        expected_retry_after: None,
        expected_rejected_len: 0,
    },
    TaskTransitionVector {
        case_id: "reopen_clears_evidence",
        initial_status: TaskState::Done,
        initial_attempts: 2,
        initial_evidence: "sha:abc1234",
        initial_owner: None,
        initial_lease_until: None,
        other_wip_repo: None,
        repo: "pure",
        event: TaskEvent::Reopen,
        target_state: Some(TaskState::Backlog),
        now_epoch_s: 1500,
        owner: None,
        lease_ttl_s: None,
        evidence: None,
        reason: Some("regression"),
        expected_ok: true,
        expected_error_kind: None,
        expected_status: TaskState::Backlog,
        expected_attempts: 0,
        expected_evidence: "",
        expected_owner: None,
        expected_lease_until: None,
        expected_retry_after: None,
        expected_rejected_len: 0,
    },
    TaskTransitionVector {
        case_id: "claim_default_ttl_ok",
        initial_status: TaskState::Backlog,
        initial_attempts: 0,
        initial_evidence: "",
        initial_owner: None,
        initial_lease_until: None,
        other_wip_repo: None,
        repo: "pure",
        event: TaskEvent::Claim,
        target_state: None,
        now_epoch_s: 1000,
        owner: Some("worker-a"),
        lease_ttl_s: None,
        evidence: None,
        reason: None,
        expected_ok: true,
        expected_error_kind: None,
        expected_status: TaskState::Open,
        expected_attempts: 0,
        expected_evidence: "",
        expected_owner: Some("worker-a"),
        expected_lease_until: Some(2800),
        expected_retry_after: None,
        expected_rejected_len: 0,
    },
    TaskTransitionVector {
        case_id: "claim_bad_ttl_denied",
        initial_status: TaskState::Backlog,
        initial_attempts: 0,
        initial_evidence: "",
        initial_owner: None,
        initial_lease_until: None,
        other_wip_repo: None,
        repo: "pure",
        event: TaskEvent::Claim,
        target_state: None,
        now_epoch_s: 1000,
        owner: Some("worker-a"),
        lease_ttl_s: Some(30),
        evidence: None,
        reason: None,
        expected_ok: false,
        expected_error_kind: Some("invalid_lease_ttl"),
        expected_status: TaskState::Backlog,
        expected_attempts: 0,
        expected_evidence: "",
        expected_owner: None,
        expected_lease_until: None,
        expected_retry_after: None,
        expected_rejected_len: 0,
    },
    TaskTransitionVector {
        case_id: "expire_early_denied",
        initial_status: TaskState::Open,
        initial_attempts: 0,
        initial_evidence: "",
        initial_owner: Some("worker-a"),
        initial_lease_until: Some(2800),
        other_wip_repo: None,
        repo: "pure",
        event: TaskEvent::ExpireLease,
        target_state: None,
        now_epoch_s: 2000,
        owner: None,
        lease_ttl_s: None,
        evidence: None,
        reason: None,
        expected_ok: false,
        expected_error_kind: Some("lease_not_expired"),
        expected_status: TaskState::Open,
        expected_attempts: 0,
        expected_evidence: "",
        expected_owner: Some("worker-a"),
        expected_lease_until: Some(2800),
        expected_retry_after: None,
        expected_rejected_len: 0,
    },
    TaskTransitionVector {
        case_id: "expire_ok_backoff",
        initial_status: TaskState::Open,
        initial_attempts: 0,
        initial_evidence: "",
        initial_owner: Some("worker-a"),
        initial_lease_until: Some(2800),
        other_wip_repo: None,
        repo: "pure",
        event: TaskEvent::ExpireLease,
        target_state: None,
        now_epoch_s: 2800,
        owner: None,
        lease_ttl_s: None,
        evidence: None,
        reason: None,
        expected_ok: true,
        expected_error_kind: None,
        expected_status: TaskState::Backlog,
        expected_attempts: 1,
        expected_evidence: "",
        expected_owner: None,
        expected_lease_until: None,
        expected_retry_after: Some(2860),
        expected_rejected_len: 0,
    },
    TaskTransitionVector {
        case_id: "promote_blocked_by_review_wip",
        initial_status: TaskState::Backlog,
        initial_attempts: 0,
        initial_evidence: "",
        initial_owner: None,
        initial_lease_until: None,
        other_wip_repo: Some("pure"),
        repo: "Pure",
        event: TaskEvent::Promote,
        target_state: None,
        now_epoch_s: 1000,
        owner: None,
        lease_ttl_s: None,
        evidence: None,
        reason: None,
        expected_ok: false,
        expected_error_kind: Some("wip_conflict"),
        expected_status: TaskState::Backlog,
        expected_attempts: 0,
        expected_evidence: "",
        expected_owner: None,
        expected_lease_until: None,
        expected_retry_after: None,
        expected_rejected_len: 0,
    },
    TaskTransitionVector {
        case_id: "reject_attempt_1_backoff",
        initial_status: TaskState::Review,
        initial_attempts: 0,
        initial_evidence: "",
        initial_owner: None,
        initial_lease_until: None,
        other_wip_repo: None,
        repo: "pure",
        event: TaskEvent::Reject,
        target_state: None,
        now_epoch_s: 1000,
        owner: None,
        lease_ttl_s: None,
        evidence: None,
        reason: Some("missing test"),
        expected_ok: true,
        expected_error_kind: None,
        expected_status: TaskState::Backlog,
        expected_attempts: 1,
        expected_evidence: "",
        expected_owner: None,
        expected_lease_until: None,
        expected_retry_after: Some(1060),
        expected_rejected_len: 1,
    },
    TaskTransitionVector {
        case_id: "reject_attempt_3_blocks_owner",
        initial_status: TaskState::Review,
        initial_attempts: 2,
        initial_evidence: "",
        initial_owner: None,
        initial_lease_until: None,
        other_wip_repo: None,
        repo: "pure",
        event: TaskEvent::Reject,
        target_state: None,
        now_epoch_s: 2000,
        owner: None,
        lease_ttl_s: None,
        evidence: None,
        reason: Some("third failure"),
        expected_ok: true,
        expected_error_kind: None,
        expected_status: TaskState::BlockedOwner,
        expected_attempts: 3,
        expected_evidence: "",
        expected_owner: None,
        expected_lease_until: None,
        expected_retry_after: None,
        expected_rejected_len: 1,
    },
    TaskTransitionVector {
        case_id: "approve_ok",
        initial_status: TaskState::Review,
        initial_attempts: 0,
        initial_evidence: "",
        initial_owner: None,
        initial_lease_until: None,
        other_wip_repo: None,
        repo: "pure",
        event: TaskEvent::Approve,
        target_state: None,
        now_epoch_s: 3000,
        owner: None,
        lease_ttl_s: None,
        evidence: Some("pr:42"),
        reason: None,
        expected_ok: true,
        expected_error_kind: None,
        expected_status: TaskState::Done,
        expected_attempts: 0,
        expected_evidence: "pr:42",
        expected_owner: None,
        expected_lease_until: None,
        expected_retry_after: None,
        expected_rejected_len: 0,
    },
    TaskTransitionVector {
        case_id: "drop_no_evidence_denied",
        initial_status: TaskState::Backlog,
        initial_attempts: 0,
        initial_evidence: "",
        initial_owner: None,
        initial_lease_until: None,
        other_wip_repo: None,
        repo: "pure",
        event: TaskEvent::Drop,
        target_state: None,
        now_epoch_s: 1000,
        owner: None,
        lease_ttl_s: None,
        evidence: Some("   "),
        reason: None,
        expected_ok: false,
        expected_error_kind: Some("missing_evidence"),
        expected_status: TaskState::Backlog,
        expected_attempts: 0,
        expected_evidence: "",
        expected_owner: None,
        expected_lease_until: None,
        expected_retry_after: None,
        expected_rejected_len: 0,
    },
    TaskTransitionVector {
        case_id: "drop_with_evidence_ok",
        initial_status: TaskState::Backlog,
        initial_attempts: 0,
        initial_evidence: "",
        initial_owner: None,
        initial_lease_until: None,
        other_wip_repo: None,
        repo: "pure",
        event: TaskEvent::Drop,
        target_state: None,
        now_epoch_s: 1000,
        owner: None,
        lease_ttl_s: None,
        evidence: Some("superseded:t9"),
        reason: None,
        expected_ok: true,
        expected_error_kind: None,
        expected_status: TaskState::Dropped,
        expected_attempts: 0,
        expected_evidence: "superseded:t9",
        expected_owner: None,
        expected_lease_until: None,
        expected_retry_after: None,
        expected_rejected_len: 0,
    },
    TaskTransitionVector {
        case_id: "review_to_open_denied",
        initial_status: TaskState::Review,
        initial_attempts: 0,
        initial_evidence: "",
        initial_owner: None,
        initial_lease_until: None,
        other_wip_repo: None,
        repo: "pure",
        event: TaskEvent::Promote,
        target_state: None,
        now_epoch_s: 1000,
        owner: None,
        lease_ttl_s: None,
        evidence: None,
        reason: None,
        expected_ok: false,
        expected_error_kind: Some("invalid_event_for_state"),
        expected_status: TaskState::Review,
        expected_attempts: 0,
        expected_evidence: "",
        expected_owner: None,
        expected_lease_until: None,
        expected_retry_after: None,
        expected_rejected_len: 0,
    },
    TaskTransitionVector {
        case_id: "done_to_review_denied",
        initial_status: TaskState::Done,
        initial_attempts: 0,
        initial_evidence: "sha:1",
        initial_owner: None,
        initial_lease_until: None,
        other_wip_repo: None,
        repo: "pure",
        event: TaskEvent::SubmitReview,
        target_state: None,
        now_epoch_s: 1000,
        owner: None,
        lease_ttl_s: None,
        evidence: None,
        reason: None,
        expected_ok: false,
        expected_error_kind: Some("invalid_event_for_state"),
        expected_status: TaskState::Done,
        expected_attempts: 0,
        expected_evidence: "sha:1",
        expected_owner: None,
        expected_lease_until: None,
        expected_retry_after: None,
        expected_rejected_len: 0,
    },
    TaskTransitionVector {
        case_id: "unblock_resets_attempts",
        initial_status: TaskState::BlockedOwner,
        initial_attempts: 3,
        initial_evidence: "",
        initial_owner: None,
        initial_lease_until: None,
        other_wip_repo: None,
        repo: "pure",
        event: TaskEvent::Unblock,
        target_state: Some(TaskState::Backlog),
        now_epoch_s: 4000,
        owner: None,
        lease_ttl_s: None,
        evidence: None,
        reason: Some("owner fixed"),
        expected_ok: true,
        expected_error_kind: None,
        expected_status: TaskState::Backlog,
        expected_attempts: 0,
        expected_evidence: "",
        expected_owner: None,
        expected_lease_until: None,
        expected_retry_after: None,
        expected_rejected_len: 0,
    },
];

pub const CONFORMANCE_SCHEDULE_CASES: &[TaskScheduleVector] = &[
    TaskScheduleVector {
        case_id: "deps_satisfied",
        now_epoch_s: 1000,
        tasks: &[
            TaskScheduleInput {
                id: "d1",
                status: TaskState::Done,
                repo: "r1",
                priority: Priority::P2,
                depends_on: &[],
                retry_after: None,
                created_ts: "2026-12-30T00:00:00Z",
            },
            TaskScheduleInput {
                id: "t1",
                status: TaskState::Backlog,
                repo: "r1",
                priority: Priority::P2,
                depends_on: &["d1"],
                retry_after: None,
                created_ts: "2026-12-30T00:01:00Z",
            },
        ],
        expected_next_ready: Some("t1"),
    },
    TaskScheduleVector {
        case_id: "deps_unmet_and_missing",
        now_epoch_s: 1000,
        tasks: &[
            TaskScheduleInput {
                id: "d1",
                status: TaskState::Open,
                repo: "r1",
                priority: Priority::P2,
                depends_on: &[],
                retry_after: None,
                created_ts: "2026-12-30T00:00:00Z",
            },
            TaskScheduleInput {
                id: "t1",
                status: TaskState::Backlog,
                repo: "r2",
                priority: Priority::P0,
                depends_on: &["d1"],
                retry_after: None,
                created_ts: "2026-12-30T00:01:00Z",
            },
            TaskScheduleInput {
                id: "t2",
                status: TaskState::Backlog,
                repo: "r2",
                priority: Priority::P0,
                depends_on: &["ghost"],
                retry_after: None,
                created_ts: "2026-12-30T00:02:00Z",
            },
        ],
        expected_next_ready: None,
    },
    TaskScheduleVector {
        case_id: "cycles_self_multi_transitive",
        now_epoch_s: 1000,
        tasks: &[
            TaskScheduleInput {
                id: "self",
                status: TaskState::Backlog,
                repo: "r1",
                priority: Priority::P0,
                depends_on: &["self"],
                retry_after: None,
                created_ts: "2026-12-30T00:00:00Z",
            },
            TaskScheduleInput {
                id: "a",
                status: TaskState::Backlog,
                repo: "r1",
                priority: Priority::P0,
                depends_on: &["b"],
                retry_after: None,
                created_ts: "2026-12-30T00:01:00Z",
            },
            TaskScheduleInput {
                id: "b",
                status: TaskState::Backlog,
                repo: "r1",
                priority: Priority::P0,
                depends_on: &["c"],
                retry_after: None,
                created_ts: "2026-12-30T00:02:00Z",
            },
            TaskScheduleInput {
                id: "c",
                status: TaskState::Backlog,
                repo: "r1",
                priority: Priority::P0,
                depends_on: &["a"],
                retry_after: None,
                created_ts: "2026-12-30T00:03:00Z",
            },
            TaskScheduleInput {
                id: "tail",
                status: TaskState::Backlog,
                repo: "r1",
                priority: Priority::P0,
                depends_on: &["a"],
                retry_after: None,
                created_ts: "2026-12-30T00:04:00Z",
            },
            TaskScheduleInput {
                id: "ok",
                status: TaskState::Backlog,
                repo: "r1",
                priority: Priority::P3,
                depends_on: &[],
                retry_after: None,
                created_ts: "2026-12-30T00:05:00Z",
            },
        ],
        expected_next_ready: Some("ok"),
    },
    TaskScheduleVector {
        case_id: "retry_wait_skips_until_ready",
        now_epoch_s: 1000,
        tasks: &[
            TaskScheduleInput {
                id: "w1",
                status: TaskState::Backlog,
                repo: "r1",
                priority: Priority::P0,
                depends_on: &[],
                retry_after: Some(1060),
                created_ts: "2026-12-30T00:00:00Z",
            },
            TaskScheduleInput {
                id: "r2",
                status: TaskState::Backlog,
                repo: "r1",
                priority: Priority::P2,
                depends_on: &[],
                retry_after: None,
                created_ts: "2026-12-30T00:01:00Z",
            },
        ],
        expected_next_ready: Some("r2"),
    },
    TaskScheduleVector {
        case_id: "priority_and_tiebreak",
        now_epoch_s: 1000,
        tasks: &[
            TaskScheduleInput {
                id: "p2-old",
                status: TaskState::Backlog,
                repo: "r1",
                priority: Priority::P2,
                depends_on: &[],
                retry_after: None,
                created_ts: "2026-12-30T00:00:00Z",
            },
            TaskScheduleInput {
                id: "p1-late",
                status: TaskState::Backlog,
                repo: "r1",
                priority: Priority::P1,
                depends_on: &[],
                retry_after: None,
                created_ts: "2026-12-30T02:00:00Z",
            },
            TaskScheduleInput {
                id: "p1-b",
                status: TaskState::Backlog,
                repo: "r1",
                priority: Priority::P1,
                depends_on: &[],
                retry_after: None,
                created_ts: "2026-12-30T01:00:00Z",
            },
            TaskScheduleInput {
                id: "p1-a",
                status: TaskState::Backlog,
                repo: "r1",
                priority: Priority::P1,
                depends_on: &[],
                retry_after: None,
                created_ts: "2026-12-30T01:00:00Z",
            },
        ],
        expected_next_ready: Some("p1-a"),
    },
    TaskScheduleVector {
        case_id: "review_holds_wip_lock",
        now_epoch_s: 1000,
        tasks: &[
            TaskScheduleInput {
                id: "rev1",
                status: TaskState::Review,
                repo: "Pure",
                priority: Priority::P2,
                depends_on: &[],
                retry_after: None,
                created_ts: "2026-12-30T00:00:00Z",
            },
            TaskScheduleInput {
                id: "b1",
                status: TaskState::Backlog,
                repo: "pure",
                priority: Priority::P0,
                depends_on: &[],
                retry_after: None,
                created_ts: "2026-12-30T00:01:00Z",
            },
            TaskScheduleInput {
                id: "b2",
                status: TaskState::Backlog,
                repo: "other",
                priority: Priority::P3,
                depends_on: &[],
                retry_after: None,
                created_ts: "2026-12-30T00:02:00Z",
            },
        ],
        expected_next_ready: Some("b2"),
    },
];

pub const CONFORMANCE_LEGACY_REPLAY_CASES: &[TaskLegacyReplayVector] = &[
    TaskLegacyReplayVector {
        case_id: "legacy_add_set_done",
        lines: &[
            "{\"op\":\"add\",\"id\":\"t1\",\"title\":\"legacy open\",\"status\":\"open\",\"repo\":\"pure\",\"ts\":\"2026-12-30T01:00:00Z\"}",
            "{\"op\":\"set\",\"id\":\"t1\",\"status\":\"done\",\"evidence\":\"sha:1111\",\"ts\":\"2026-12-30T02:00:00Z\"}",
        ],
        expected_ok: true,
    },
    TaskLegacyReplayVector {
        case_id: "legacy_reopen_clears_evidence",
        lines: &[
            "{\"op\":\"add\",\"id\":\"t2\",\"title\":\"reopen me\",\"status\":\"open\",\"repo\":\"pure\",\"ts\":\"2026-12-30T01:00:00Z\"}",
            "{\"op\":\"set\",\"id\":\"t2\",\"status\":\"done\",\"evidence\":\"sha:2222\",\"ts\":\"2026-12-30T02:00:00Z\"}",
            "{\"op\":\"set\",\"id\":\"t2\",\"status\":\"backlog\",\"ts\":\"2026-12-30T03:00:00Z\"}",
        ],
        expected_ok: true,
    },
    TaskLegacyReplayVector {
        case_id: "legacy_done_without_evidence_fails",
        lines: &[
            "{\"op\":\"add\",\"id\":\"t3\",\"title\":\"no ev\",\"status\":\"open\",\"repo\":\"pure\",\"ts\":\"2026-12-30T01:00:00Z\"}",
            "{\"op\":\"set\",\"id\":\"t3\",\"status\":\"done\",\"ts\":\"2026-12-30T02:00:00Z\"}",
        ],
        expected_ok: false,
    },
];
