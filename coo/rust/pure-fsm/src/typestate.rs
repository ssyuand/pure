//! Zero-cost typestate FSM wrapper and RAII task guard for `pure-fsm`.
//!
//! - [`Machine<S>`] encodes the legal edges of [`ChatState`] in Rust's type
//!   system using zero-sized marker types and [`PhantomData`], so invalid
//!   transitions fail to compile with zero runtime size overhead.
//! - [`TaskGuard`] pairs [`start_task`] with an automatic [`Drop`] release
//!   that calls [`finish_task`] with [`ChatState::Warn`] (`"task_dropped"`) if
//!   the guard exits early or unwinds before [`TaskGuard::complete`].

use std::cell::RefCell;
use std::marker::PhantomData;

use crate::{ChatSnapshot, ChatState, FsmError, compute_transition, finish_task, sanitize_task_id, start_task};

/// Zero-sized marker for [`ChatState::Idle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Idle;

/// Zero-sized marker for [`ChatState::Received`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Received;

/// Zero-sized marker for [`ChatState::Working`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Working;

/// Zero-sized marker for [`ChatState::NeedInput`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NeedInput;

/// Zero-sized marker for [`ChatState::Warn`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Warn;

/// Zero-sized marker for [`ChatState::Done`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Done;

/// Zero-cost typestate wrapper over [`ChatSnapshot`].
///
/// `std::mem::size_of::<Machine<S>>() == std::mem::size_of::<ChatSnapshot>()`
/// for every state marker `S`.
///
/// Illegal jumps are rejected at compile time:
///
/// ```compile_fail,E0599
/// use pure_fsm::typestate::{Idle, Machine};
///
/// let m: Machine<Idle> = Machine::new();
/// // `Idle` does not implement `finish`.
/// let _ = m.finish("illegal", 1.0, None, "evt-1");
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct Machine<S> {
    snapshot: ChatSnapshot,
    _state: PhantomData<S>,
}

impl<S> Machine<S> {
    /// Borrows the underlying [`ChatSnapshot`].
    #[inline]
    pub fn snapshot(&self) -> &ChatSnapshot {
        &self.snapshot
    }

    /// Consumes the machine wrapper and returns the underlying [`ChatSnapshot`].
    #[inline]
    pub fn into_snapshot(self) -> ChatSnapshot {
        self.snapshot
    }

    fn transition<T>(
        self,
        target: ChatState,
        reason: &str,
        ts: f64,
        message_id: Option<&str>,
        event_id: &str,
    ) -> Result<Machine<T>, FsmError> {
        let (next, _event, changed) =
            compute_transition(&self.snapshot, target, reason, ts, message_id, event_id)?;
        // Reject idempotent no-op replays so the compile-time typestate `T`
        // can never diverge from `snapshot.state`.
        if !changed || next.state != target {
            return Err(FsmError::InvalidTransition {
                from: next.state,
                to: target,
            });
        }
        Ok(Machine {
            snapshot: next,
            _state: PhantomData,
        })
    }
}

impl Default for Machine<Idle> {
    fn default() -> Self {
        Self::new()
    }
}

impl Machine<Idle> {
    /// Creates a new FSM starting in [`Idle`].
    #[inline]
    #[must_use]
    pub fn new() -> Self {
        Self {
            snapshot: ChatSnapshot::default(),
            _state: PhantomData,
        }
    }

    /// Transitions `Idle -> Received`.
    #[must_use]
    pub fn receive(
        self,
        reason: &str,
        ts: f64,
        message_id: Option<&str>,
        event_id: &str,
    ) -> Result<Machine<Received>, FsmError> {
        self.transition(ChatState::Received, reason, ts, message_id, event_id)
    }

    /// Transitions `Idle -> Working`.
    #[must_use]
    pub fn start_work(
        self,
        reason: &str,
        ts: f64,
        message_id: Option<&str>,
        event_id: &str,
    ) -> Result<Machine<Working>, FsmError> {
        self.transition(ChatState::Working, reason, ts, message_id, event_id)
    }
}

impl Machine<Received> {
    /// Transitions `Received -> Working`.
    #[must_use]
    pub fn start_work(
        self,
        reason: &str,
        ts: f64,
        message_id: Option<&str>,
        event_id: &str,
    ) -> Result<Machine<Working>, FsmError> {
        self.transition(ChatState::Working, reason, ts, message_id, event_id)
    }

    /// Transitions `Received -> Warn`.
    #[must_use]
    pub fn warn(
        self,
        reason: &str,
        ts: f64,
        message_id: Option<&str>,
        event_id: &str,
    ) -> Result<Machine<Warn>, FsmError> {
        self.transition(ChatState::Warn, reason, ts, message_id, event_id)
    }

    /// Transitions `Received -> Idle`.
    #[must_use]
    pub fn cancel(
        self,
        reason: &str,
        ts: f64,
        message_id: Option<&str>,
        event_id: &str,
    ) -> Result<Machine<Idle>, FsmError> {
        self.transition(ChatState::Idle, reason, ts, message_id, event_id)
    }
}

impl Machine<Working> {
    /// Transitions `Working -> NeedInput`.
    #[must_use]
    pub fn need_input(
        self,
        reason: &str,
        ts: f64,
        message_id: Option<&str>,
        event_id: &str,
    ) -> Result<Machine<NeedInput>, FsmError> {
        self.transition(ChatState::NeedInput, reason, ts, message_id, event_id)
    }

    /// Transitions `Working -> Warn`.
    #[must_use]
    pub fn warn(
        self,
        reason: &str,
        ts: f64,
        message_id: Option<&str>,
        event_id: &str,
    ) -> Result<Machine<Warn>, FsmError> {
        self.transition(ChatState::Warn, reason, ts, message_id, event_id)
    }

    /// Transitions `Working -> Done`.
    #[must_use]
    pub fn finish(
        self,
        reason: &str,
        ts: f64,
        message_id: Option<&str>,
        event_id: &str,
    ) -> Result<Machine<Done>, FsmError> {
        self.transition(ChatState::Done, reason, ts, message_id, event_id)
    }
}

impl Machine<NeedInput> {
    /// Transitions `NeedInput -> Working`.
    #[must_use]
    pub fn resume(
        self,
        reason: &str,
        ts: f64,
        message_id: Option<&str>,
        event_id: &str,
    ) -> Result<Machine<Working>, FsmError> {
        self.transition(ChatState::Working, reason, ts, message_id, event_id)
    }

    /// Transitions `NeedInput -> Warn`.
    #[must_use]
    pub fn warn(
        self,
        reason: &str,
        ts: f64,
        message_id: Option<&str>,
        event_id: &str,
    ) -> Result<Machine<Warn>, FsmError> {
        self.transition(ChatState::Warn, reason, ts, message_id, event_id)
    }

    /// Transitions `NeedInput -> Done`.
    #[must_use]
    pub fn finish(
        self,
        reason: &str,
        ts: f64,
        message_id: Option<&str>,
        event_id: &str,
    ) -> Result<Machine<Done>, FsmError> {
        self.transition(ChatState::Done, reason, ts, message_id, event_id)
    }
}

impl Machine<Warn> {
    /// Transitions `Warn -> Working`.
    #[must_use]
    pub fn resume(
        self,
        reason: &str,
        ts: f64,
        message_id: Option<&str>,
        event_id: &str,
    ) -> Result<Machine<Working>, FsmError> {
        self.transition(ChatState::Working, reason, ts, message_id, event_id)
    }

    /// Transitions `Warn -> Done`.
    #[must_use]
    pub fn finish(
        self,
        reason: &str,
        ts: f64,
        message_id: Option<&str>,
        event_id: &str,
    ) -> Result<Machine<Done>, FsmError> {
        self.transition(ChatState::Done, reason, ts, message_id, event_id)
    }

    /// Transitions `Warn -> Idle`.
    #[must_use]
    pub fn reset(
        self,
        reason: &str,
        ts: f64,
        message_id: Option<&str>,
        event_id: &str,
    ) -> Result<Machine<Idle>, FsmError> {
        self.transition(ChatState::Idle, reason, ts, message_id, event_id)
    }
}

impl Machine<Done> {
    /// Transitions `Done -> Idle`.
    #[must_use]
    pub fn settle(
        self,
        reason: &str,
        ts: f64,
        message_id: Option<&str>,
        event_id: &str,
    ) -> Result<Machine<Idle>, FsmError> {
        self.transition(ChatState::Idle, reason, ts, message_id, event_id)
    }
}

/// RAII guard for an active task tracked inside a [`RefCell<ChatSnapshot>`].
///
/// Calling [`TaskGuard::complete`] finishes the task cleanly with
/// [`ChatState::Done`]. Dropping the guard before calling `complete`
/// (for example on an early `?` return or stack unwind) automatically calls
/// [`finish_task`] with [`ChatState::Warn`] and `reason = "task_dropped"`,
/// preventing leaked entries in `active_tasks`.
#[must_use = "dropping TaskGuard without calling complete() marks the task as Warn (task_dropped)"]
pub struct TaskGuard<'a> {
    snapshot: &'a RefCell<ChatSnapshot>,
    task_id: String,
    completed: bool,
}

impl<'a> TaskGuard<'a> {
    /// Acquires a task slot by invoking [`start_task`] with [`ChatState::Working`].
    pub fn acquire(
        snapshot: &'a RefCell<ChatSnapshot>,
        task_id: &str,
        reason: &str,
        ts: f64,
        message_id: Option<&str>,
    ) -> Result<Self, FsmError> {
        let mut snap = snapshot.borrow_mut();
        let (next, _events) =
            start_task(&snap, task_id, ChatState::Working, reason, ts, message_id, "")?;
        *snap = next;
        drop(snap);
        Ok(Self {
            snapshot,
            task_id: sanitize_task_id(task_id),
            completed: false,
        })
    }

    /// Returns the sanitized task identifier owned by this guard.
    #[inline]
    pub fn task_id(&self) -> &str {
        &self.task_id
    }

    /// Marks the task complete and finishes it with [`ChatState::Done`].
    pub fn complete(mut self, reason: &str, ts: f64) -> Result<ChatSnapshot, FsmError> {
        let mut snap = self.snapshot.borrow_mut();
        let (next, _events) =
            finish_task(&snap, &self.task_id, ChatState::Done, reason, ts, None, "")?;
        *snap = next.clone();
        self.completed = true;
        Ok(next)
    }
}

impl Drop for TaskGuard<'_> {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        // Never panic inside `Drop` if the caller already holds a borrow.
        if let Ok(mut snap) = self.snapshot.try_borrow_mut() {
            let ts = snap.ts;
            if let Ok((next, _events)) = finish_task(
                &snap,
                &self.task_id,
                ChatState::Warn,
                "task_dropped",
                ts,
                None,
                "",
            ) {
                *snap = next;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    #[test]
    fn typestate_is_zero_cost() {
        let expected = size_of::<ChatSnapshot>();
        assert_eq!(size_of::<Machine<Idle>>(), expected);
        assert_eq!(size_of::<Machine<Received>>(), expected);
        assert_eq!(size_of::<Machine<Working>>(), expected);
        assert_eq!(size_of::<Machine<NeedInput>>(), expected);
        assert_eq!(size_of::<Machine<Warn>>(), expected);
        assert_eq!(size_of::<Machine<Done>>(), expected);
    }

    #[test]
    fn typestate_full_lifecycle_matches_snapshot_state() {
        let m = Machine::new();
        assert_eq!(m.snapshot().state, ChatState::Idle);

        let m = m.receive("incoming", 1.0, Some("m1"), "e1").unwrap();
        assert_eq!(m.snapshot().state, ChatState::Received);

        let m = m.start_work("dispatch", 2.0, Some("m1"), "e2").unwrap();
        assert_eq!(m.snapshot().state, ChatState::Working);

        let m = m.need_input("confirm", 3.0, Some("m1"), "e3").unwrap();
        assert_eq!(m.snapshot().state, ChatState::NeedInput);

        let m = m.resume("answered", 4.0, Some("m1"), "e4").unwrap();
        assert_eq!(m.snapshot().state, ChatState::Working);

        let m = m.warn("retry", 5.0, Some("m1"), "e5").unwrap();
        assert_eq!(m.snapshot().state, ChatState::Warn);

        let m = m.resume("recovered", 6.0, Some("m1"), "e6").unwrap();
        assert_eq!(m.snapshot().state, ChatState::Working);

        let m = m.finish("shipped", 7.0, Some("m1"), "e7").unwrap();
        assert_eq!(m.snapshot().state, ChatState::Done);

        let m = m.settle("settled", 8.0, None, "e8").unwrap();
        assert_eq!(m.snapshot().state, ChatState::Idle);

        let snap = m.into_snapshot();
        assert_eq!(snap.seq, 8);
        assert_eq!(snap.history.len(), 8);
    }

    #[test]
    fn typestate_alternate_valid_edges() {
        let m = Machine::new()
            .start_work("direct", 1.0, None, "d1")
            .unwrap();
        assert_eq!(m.snapshot().state, ChatState::Working);

        let m = m.need_input("ask", 2.0, None, "d2").unwrap();
        let m = m.finish("closed", 3.0, None, "d3").unwrap();
        let m = m.settle("ok", 4.0, None, "d4").unwrap();
        assert_eq!(m.snapshot().state, ChatState::Idle);

        let m = m.receive("ping", 5.0, None, "d5").unwrap();
        let m = m.cancel("dropped", 6.0, None, "d6").unwrap();
        assert_eq!(m.snapshot().state, ChatState::Idle);

        let m = m.receive("ping2", 7.0, None, "d7").unwrap();
        let m = m.warn("bad", 8.0, None, "d8").unwrap();
        let m = m.reset("cleared", 9.0, None, "d9").unwrap();
        assert_eq!(m.snapshot().state, ChatState::Idle);

        let m = m.start_work("w", 10.0, None, "d10").unwrap();
        let m = m.warn("err", 11.0, None, "d11").unwrap();
        let m = m.finish("salvaged", 12.0, None, "d12").unwrap();
        assert_eq!(m.snapshot().state, ChatState::Done);
    }

    #[test]
    fn typestate_rejects_duplicate_event_id_noop() {
        let m = Machine::new()
            .receive("first", 1.0, None, "dup-1")
            .unwrap();
        let err = m
            .start_work("replay", 2.0, None, "dup-1")
            .expect_err("duplicate event_id must not fabricate a typestate change");
        assert_eq!(
            err,
            FsmError::InvalidTransition {
                from: ChatState::Received,
                to: ChatState::Working,
            }
        );
    }

    #[test]
    fn task_guard_complete_settles_cleanly_to_idle() {
        let snap = RefCell::new(ChatSnapshot::default());
        {
            let guard =
                TaskGuard::acquire(&snap, "task-ok", "running", 10.0, Some("m-10")).unwrap();
            assert_eq!(guard.task_id(), "task-ok");
            assert_eq!(snap.borrow().state, ChatState::Working);
            assert!(snap.borrow().active_tasks.contains_key("task-ok"));

            let settled = guard.complete("finished", 12.0).unwrap();
            assert_eq!(settled.state, ChatState::Idle);
            assert!(settled.active_tasks.is_empty());
        }
        assert_eq!(snap.borrow().state, ChatState::Idle);
        assert!(snap.borrow().active_tasks.is_empty());
    }

    #[test]
    fn task_guard_drop_releases_task_and_marks_warn() {
        fn fallible_step(snap: &RefCell<ChatSnapshot>) -> Result<(), &'static str> {
            let _guard =
                TaskGuard::acquire(snap, "task-drop", "in_flight", 20.0, Some("m-20")).unwrap();
            assert_eq!(snap.borrow().state, ChatState::Working);
            assert!(snap.borrow().active_tasks.contains_key("task-drop"));
            Err("early_exit")
        }

        let snap = RefCell::new(ChatSnapshot::default());
        assert_eq!(fallible_step(&snap), Err("early_exit"));

        let after = snap.borrow();
        assert!(after.active_tasks.is_empty());
        assert_eq!(after.state, ChatState::Warn);
        assert_eq!(after.reason, "task_dropped");
    }

    #[test]
    fn task_guard_empty_task_id_rejected() {
        let snap = RefCell::new(ChatSnapshot::default());
        let err = TaskGuard::acquire(&snap, "   ", "empty", 1.0, None)
            .err()
            .expect("blank task_id must be rejected");
        assert_eq!(err, FsmError::EmptyTaskId);
        assert_eq!(snap.borrow().state, ChatState::Idle);
        assert!(snap.borrow().active_tasks.is_empty());
    }

    #[test]
    fn task_guard_partial_drop_keeps_sibling_task_active() {
        let snap = RefCell::new(ChatSnapshot::default());
        let keep = TaskGuard::acquire(&snap, "task-keep", "long", 30.0, None).unwrap();
        {
            let _drop_me = TaskGuard::acquire(&snap, "task-tmp", "short", 31.0, None).unwrap();
            assert_eq!(snap.borrow().active_tasks.len(), 2);
        }
        assert_eq!(snap.borrow().active_tasks.len(), 1);
        assert!(snap.borrow().active_tasks.contains_key("task-keep"));
        assert!(!snap.borrow().active_tasks.contains_key("task-tmp"));
        assert_eq!(snap.borrow().state, ChatState::Working);

        let settled = keep.complete("done", 32.0).unwrap();
        assert_eq!(settled.state, ChatState::Idle);
        assert!(settled.active_tasks.is_empty());
    }
}
