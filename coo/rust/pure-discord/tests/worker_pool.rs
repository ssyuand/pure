use pure_discord::daemon::{
    MAX_SIDE_WORKERS, MAX_STT_WORKERS, WorkerPermit, try_acquire_side_worker,
    try_acquire_stt_worker,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

#[test]
fn worker_permit_enforces_exact_ceiling_and_rejects_overflow() {
    static CTR: AtomicUsize = AtomicUsize::new(0);

    assert!(WorkerPermit::try_acquire(&CTR, 0).is_none());
    assert_eq!(CTR.load(Ordering::Acquire), 0);

    let p1 = WorkerPermit::try_acquire(&CTR, 3).expect("slot 1");
    let p2 = WorkerPermit::try_acquire(&CTR, 3).expect("slot 2");
    let p3 = WorkerPermit::try_acquire(&CTR, 3).expect("slot 3");
    assert_eq!(CTR.load(Ordering::Acquire), 3);
    assert!(WorkerPermit::try_acquire(&CTR, 3).is_none(), "must reject max+1 non-blocking");

    drop(p2);
    assert_eq!(CTR.load(Ordering::Acquire), 2);
    let p4 = WorkerPermit::try_acquire(&CTR, 3).expect("reacquired slot");
    assert_eq!(CTR.load(Ordering::Acquire), 3);
    assert!(WorkerPermit::try_acquire(&CTR, 3).is_none());

    drop(p1);
    drop(p3);
    drop(p4);
    assert_eq!(CTR.load(Ordering::Acquire), 0);
}

#[test]
fn worker_permit_releases_across_threads_and_panic_unwind() {
    static PANIC_CTR: AtomicUsize = AtomicUsize::new(0);

    let jh = thread::spawn(|| {
        let _p = WorkerPermit::try_acquire(&PANIC_CTR, 1).expect("panic thread permit");
        assert_eq!(PANIC_CTR.load(Ordering::Acquire), 1);
        panic!("intentional unwind test");
    });
    assert!(jh.join().is_err());
    assert_eq!(PANIC_CTR.load(Ordering::Acquire), 0);
    let after = WorkerPermit::try_acquire(&PANIC_CTR, 1).expect("slot freed after unwind");
    drop(after);
    assert_eq!(PANIC_CTR.load(Ordering::Acquire), 0);

    static RACE_CTR: AtomicUsize = AtomicUsize::new(0);
    let max = 4usize;
    let threads = 12usize;
    let barrier = Arc::new(Barrier::new(threads));
    let peak = Arc::new(AtomicUsize::new(0));
    let acquired = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::with_capacity(threads);

    for _ in 0..threads {
        let b = Arc::clone(&barrier);
        let pk = Arc::clone(&peak);
        let acq = Arc::clone(&acquired);
        handles.push(thread::spawn(move || {
            b.wait();
            if let Some(_permit) = WorkerPermit::try_acquire(&RACE_CTR, max) {
                acq.fetch_add(1, Ordering::AcqRel);
                let cur = RACE_CTR.load(Ordering::Acquire);
                pk.fetch_max(cur, Ordering::AcqRel);
                thread::sleep(Duration::from_millis(20));
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(RACE_CTR.load(Ordering::Acquire), 0);
    assert!(acquired.load(Ordering::Acquire) >= 1 && acquired.load(Ordering::Acquire) <= max);
    assert!(peak.load(Ordering::Acquire) <= max);
}

#[test]
fn side_and_stt_pools_are_independent_and_bounded() {
    const { assert!(MAX_SIDE_WORKERS >= 4) };
    const { assert!(MAX_STT_WORKERS >= 1 && MAX_STT_WORKERS < MAX_SIDE_WORKERS) };

    let mut stt_permits = Vec::new();
    for _ in 0..MAX_STT_WORKERS {
        stt_permits.push(try_acquire_stt_worker().expect("stt slot"));
    }
    assert!(try_acquire_stt_worker().is_none(), "stt pool must cap at MAX_STT_WORKERS");

    // Slow STT saturation must never starve general side workers.
    let mut side_permits = Vec::new();
    for _ in 0..MAX_SIDE_WORKERS {
        side_permits.push(try_acquire_side_worker().expect("side slot"));
    }
    assert!(try_acquire_side_worker().is_none(), "side pool must cap at MAX_SIDE_WORKERS");

    drop(stt_permits);
    drop(side_permits);
    assert!(try_acquire_stt_worker().is_some());
    assert!(try_acquire_side_worker().is_some());
}
