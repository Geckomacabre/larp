//! `LARP_SUBMIT_THREAD=1`: the layer's preparation and send of a title
//! submission (`Host::submit` through `Host::execute_late`) runs on one
//! thread of its own instead of inside the title's `ExecuteCommandLists`.
//!
//! What stays on the title's thread: the detach of the lists' host sides
//! (`crate::list::detach`, the title may reset its lists once the call
//! returns), the cut at value waits and what queues hold. What the thread
//! is given is owned: the detached host lists, their order, the host queue
//! and the flights they go behind. Jobs run one at a time in the order they
//! were given (FIFO), so every queue's order and the order of the layer's
//! own sends stay as the calls made them.
//!
//! Where a caller needs what was given before to be sent (or in the line
//! of flights) it drains ([`drain`]): the present (before its pass over
//! what queues hold, which would otherwise not see the bottom-of-pipe
//! writes of queued flights, and before its own copy), a blocking fence
//! wait, and a synchronous submission. A fence signal given while jobs are
//! queued goes behind them as a job of its own ([`signal_behind`]). The
//! thread itself never takes the queues' release lock (a drain may hold
//! it): after each job it pokes the helper thread, which looks at what
//! queues hold.
//!
//! Off by default; on only with `crate::host::late` (submissions sent
//! ahead), the path it moves.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};

/// One thing the thread does.
pub(crate) enum Job {
    /// `Host::execute_late_now`'s arguments.
    Run {
        lists: Vec<crate::list::Detached>,
        order: Vec<usize>,
        queue: usize,
        after: [u64; 2],
        /// `LARP_SUBMIT_CHECK=1`: the sums of what its steps read, taken
        /// in the title's call (`crate::host::submit_check`).
        sums: Option<crate::host::SourceSums>,
        /// The fed heap's copies queued before the call
        /// (`crate::heapfeed::announced`): the submission sends those
        /// only.
        fed: u64,
        /// Its number ([`EPOCH`]): it sends what was queued before it.
        epoch: u64,
    },
    /// A title fence signal behind what was given before it: set behind
    /// the flights (`crate::host::late_signal_now`) or at once.
    Signal { fence: usize, value: u64 },
}

/// A job crossing to the thread.
struct Sent(Job);
// SAFETY: the host lists are detached: the title's lists hold none of them
// and nothing records into them; they are handed over whole, as the line
// of flights hands them to the relay and the lander (`crate::host` `Line`).
unsafe impl Send for Sent {}

/// A FIFO of jobs with tickets: each push takes the next ticket, each
/// finished job counts one done, so a drain waits for exactly what was
/// pushed before it began (later pushes from other threads do not hold it).
pub(crate) struct Fifo<T> {
    state: Mutex<State<T>>,
    work: Condvar,
    done: Condvar,
}

struct State<T> {
    jobs: VecDeque<T>,
    /// Tickets handed out (jobs pushed so far).
    pushed: u64,
    /// Jobs finished so far (popped and [`Fifo::finish`]ed).
    finished: u64,
    /// Most jobs waiting or running at once since the last look.
    deepest: u64,
}

impl<T> Fifo<T> {
    pub(crate) const fn new() -> Self {
        Fifo {
            state: Mutex::new(State { jobs: VecDeque::new(), pushed: 0, finished: 0, deepest: 0 }),
            work: Condvar::new(),
            done: Condvar::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State<T>> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Adds `job` at the back: its ticket.
    pub(crate) fn push(&self, job: T) -> u64 {
        let mut s = self.lock();
        s.jobs.push_back(job);
        s.pushed += 1;
        let depth = s.pushed - s.finished;
        s.deepest = s.deepest.max(depth);
        let ticket = s.pushed;
        drop(s);
        self.work.notify_one();
        ticket
    }

    /// Adds `make()` at the back only if a job is waiting or running:
    /// whether it did. Checked and pushed under one lock, so no job can
    /// finish between the look and the push.
    pub(crate) fn push_if_busy(&self, make: impl FnOnce() -> T) -> bool {
        let mut s = self.lock();
        if s.pushed == s.finished {
            return false;
        }
        s.jobs.push_back(make());
        s.pushed += 1;
        let depth = s.pushed - s.finished;
        s.deepest = s.deepest.max(depth);
        drop(s);
        self.work.notify_one();
        true
    }

    /// The front job, waiting for one. It counts as pending until
    /// [`Fifo::finish`].
    pub(crate) fn pop(&self) -> T {
        let mut s = self.lock();
        loop {
            if let Some(job) = s.jobs.pop_front() {
                return job;
            }
            s = self.work.wait(s).unwrap_or_else(|e| e.into_inner());
        }
    }

    /// The front job if there is one, without a wait (tests).
    #[cfg(test)]
    pub(crate) fn try_pop(&self) -> Option<T> {
        self.lock().jobs.pop_front()
    }

    /// The popped job is done (all its effects visible).
    pub(crate) fn finish(&self) {
        let mut s = self.lock();
        s.finished += 1;
        drop(s);
        self.done.notify_all();
    }

    /// Jobs pushed and not finished.
    pub(crate) fn pending(&self) -> u64 {
        let s = self.lock();
        s.pushed - s.finished
    }

    /// Whether every job pushed before now has finished, without a wait.
    pub(crate) fn idle(&self) -> bool {
        self.pending() == 0
    }

    /// Waits until every job pushed before this call has finished: whether
    /// it had to wait.
    pub(crate) fn wait_through(&self) -> bool {
        let mut s = self.lock();
        let ticket = s.pushed;
        if s.finished >= ticket {
            return false;
        }
        while s.finished < ticket {
            s = self.done.wait(s).unwrap_or_else(|e| e.into_inner());
        }
        true
    }

    /// The most jobs pending at once since the last call, and zeroed to
    /// the number pending now.
    pub(crate) fn take_deepest(&self) -> u64 {
        let mut s = self.lock();
        let now = s.pushed - s.finished;
        std::mem::replace(&mut s.deepest, now)
    }
}

static FIFO: Fifo<Sent> = Fifo::new();

/// Title submissions given to the thread so far: the stamp of what the
/// title's events queue for a submission ([`stamp`]).
static EPOCH: AtomicU64 = AtomicU64::new(0);

thread_local! {
    /// The submission this thread prepares sends what was queued with a
    /// stamp below this ([`sends_before`]); `u64::MAX`: everything.
    static BEFORE: std::cell::Cell<u64> = const { std::cell::Cell::new(u64::MAX) };
}

/// The stamp of something queued now for the next submission's sends (the
/// texture events' uploads and slots, buffer objects' bytes, tile unmaps):
/// the number of title submissions given to the thread so far. Taken under
/// the lock of the queue it goes into, so stamps rise along each queue.
pub(crate) fn stamp() -> u64 {
    EPOCH.load(Ordering::Acquire)
}

/// What the submission this thread prepares sends of such a queue: the
/// entries whose stamp is below this. On the submit thread, the number of
/// its job, so what the title queued after its call returned stays for the
/// next submission, as when the call prepared the submission itself.
/// Elsewhere (a synchronous submission, the present's copy, the switch
/// off) `u64::MAX`: everything.
pub(crate) fn sends_before() -> u64 {
    BEFORE.with(|b| b.get())
}

thread_local! {
    /// This thread is the submit thread.
    static HERE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether the switch is on (`LARP_SUBMIT_THREAD=1`, with submissions sent
/// ahead).
pub(crate) fn on() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| switch("LARP_SUBMIT_THREAD") && crate::host::late())
}

/// `LARP_MERGE_BARRIERS=1`: a title barrier's buffer entries become one
/// global barrier (`crate::barriers`).
pub(crate) fn merge_barriers() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| switch("LARP_MERGE_BARRIERS"))
}

fn switch(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| v.trim() == "1")
}

/// The line said once at start: which of these switches are on.
pub(crate) fn say_switches() {
    let asked = switch("LARP_SUBMIT_THREAD");
    tracing::info!(
        "submit switches: LARP_SUBMIT_THREAD={} LARP_MERGE_BARRIERS={} LARP_SUBMIT_CHECK={}",
        match (asked, on()) {
            (true, true) => "on (submissions prepared on a thread of their own)",
            (true, false) => "asked but off (needs submissions sent ahead: LARP_GPU_TIMING is set)",
            _ => "off",
        },
        if merge_barriers() { "on (a title barrier's buffer entries as one global barrier)" } else { "off" },
        if crate::host::submit_check() { "on" } else { "off" },
    );
}

/// Whether the calling thread is the submit thread.
pub(crate) fn here() -> bool {
    HERE.with(|h| h.get())
}

/// Jobs given and not done (0 with the switch off): what `crate::host`
/// counts as submissions that may still start, for what waits until every
/// submission running has finished.
pub(crate) fn pending() -> u64 {
    if !on() { 0 } else { FIFO.pending() }
}

/// Since the last frame-rate line: jobs run, microseconds running them,
/// drains that waited and their microseconds (present, fence, synchronous
/// submission), and signals put behind jobs.
static STATS: [AtomicU64; 10] = [const { AtomicU64::new(0) }; 10];
const RUNS: usize = 0;
const BUSY_US: usize = 1;
const SIGNALS: usize = 2;
const DRAINS: usize = 3; // 3..6 counts by `Drain`, 6..9 microseconds

/// Who drains.
#[derive(Clone, Copy)]
pub(crate) enum Drain {
    Present = 0,
    Fence = 1,
    Sync = 2,
}

/// Gives a title submission to the thread if the switch is on and this is
/// not the thread: `Err` gives the arguments back to run here.
#[allow(clippy::type_complexity)]
pub(crate) fn run(
    lists: Vec<crate::list::Detached>,
    order: Vec<usize>,
    queue: usize,
    after: [u64; 2],
) -> Result<(), (Vec<crate::list::Detached>, Vec<usize>)> {
    if !on() || here() {
        return Err((lists, order));
    }
    start();
    let sums = crate::host::submit_check().then(|| crate::host::source_sums(&lists, &order, !FIFO.idle()));
    let fed = crate::heapfeed::announced();
    let epoch = EPOCH.fetch_add(1, Ordering::AcqRel) + 1;
    FIFO.push(Sent(Job::Run { lists, order, queue, after, sums, fed, epoch }));
    Ok(())
}

/// A fence signal goes behind the jobs given before it, if any are
/// waiting or running (and this is not the thread): whether it did.
pub(crate) fn signal_behind(fence: usize, value: u64) -> bool {
    if !on() || here() {
        return false;
    }
    let behind = FIFO.push_if_busy(|| Sent(Job::Signal { fence, value }));
    if behind {
        STATS[SIGNALS].fetch_add(1, Ordering::Relaxed);
    }
    behind
}

/// Waits until every job given before this call is done: their flights
/// are in the line (and their signals set or behind them). Nothing on the
/// thread itself. The caller holds no lock the thread takes (the
/// submission lock, the line's).
pub(crate) fn drain(who: Drain) {
    if !on() || here() {
        return;
    }
    if FIFO.idle() {
        return;
    }
    let _zone = larp_tracy::zone!("submit thread: drain", "for {}", who as usize);
    let began = std::time::Instant::now();
    if FIFO.wait_through() {
        STATS[DRAINS + who as usize].fetch_add(1, Ordering::Relaxed);
        STATS[DRAINS + 3 + who as usize].fetch_add(began.elapsed().as_micros() as u64, Ordering::Relaxed);
    }
}

fn start() {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        if let Err(e) = std::thread::Builder::new().name("larp-submit".into()).spawn(worker) {
            crate::host::fail(format_args!("no thread to prepare submissions on (LARP_SUBMIT_THREAD): {e}"));
        }
    });
}

fn worker() {
    crate::host::frame_thread();
    larp_tracy::thread_name("larp: submit thread");
    HERE.with(|h| h.set(true));
    loop {
        let Sent(job) = {
            let _noted = crate::stall::doing(crate::stall::Doing::Idle, 0);
            FIFO.pop()
        };
        let began = std::time::Instant::now();
        match job {
            Job::Run { lists, order, queue, after, sums, fed, epoch } => {
                let _zone = larp_tracy::zone!("submit thread: a title submission");
                if let Some(sums) = &sums {
                    crate::host::source_check(sums);
                }
                BEFORE.with(|b| b.set(epoch));
                match crate::host::host() {
                    Some(host) => crate::heapfeed::sends_up_to(fed, || host.execute_late_now(lists, order, queue, after)),
                    None => crate::list::recycle(lists, &order),
                }
                BEFORE.with(|b| b.set(u64::MAX));
                STATS[RUNS].fetch_add(1, Ordering::Relaxed);
            }
            Job::Signal { fence, value } => {
                let _zone = larp_tracy::zone!("submit thread: a fence signal");
                if !crate::host::late_signal_now(fence, value) {
                    crate::fence::set(fence as crate::object::This, value);
                }
            }
        }
        STATS[BUSY_US].fetch_add(began.elapsed().as_micros() as u64, Ordering::Relaxed);
        // Only once its flight is in the line: a drain, a signal's look
        // at the FIFO and `pending` count it until then.
        FIFO.finish();
        // What it sent or set may be what a queue waits for: the helper
        // looks (this thread never takes the queues' release lock).
        crate::host::poke_helper();
    }
}

/// For the frame-rate line: per frame, the jobs, the thread's busy time,
/// the signals put behind jobs, the drains that waited and their time,
/// and the most jobs pending at once.
pub(crate) fn line(frames: f64) {
    if !on() {
        return;
    }
    let s: Vec<f64> = STATS.iter().map(|s| s.swap(0, Ordering::Relaxed) as f64 / frames).collect();
    tracing::debug!(
        "submit thread per frame: {:.1} submissions, {:.1} ms busy, {:.1} signals behind them; \
         drains that waited: present {:.1} ({:.2} ms), fence {:.1} ({:.2} ms), synchronous {:.1} ({:.2} ms); \
         most pending at once {}",
        s[RUNS],
        s[BUSY_US] / 1000.0,
        s[SIGNALS],
        s[DRAINS],
        s[DRAINS + 3] / 1000.0,
        s[DRAINS + 1],
        s[DRAINS + 4] / 1000.0,
        s[DRAINS + 2],
        s[DRAINS + 5] / 1000.0,
        FIFO.take_deepest(),
    );
    crate::host::checked_line(frames);
}

#[cfg(test)]
mod tests {
    use super::Fifo;
    use std::sync::Arc;

    #[test]
    fn keeps_order_and_counts_pending() {
        let f: Fifo<u32> = Fifo::new();
        assert!(f.idle());
        assert!(!f.push_if_busy(|| 9), "nothing pending: not pushed");
        f.push(1);
        f.push(2);
        assert!(f.push_if_busy(|| 3));
        assert_eq!(f.pending(), 3);
        assert_eq!(f.try_pop(), Some(1));
        // Popped but not finished: still pending.
        assert_eq!(f.pending(), 3);
        f.finish();
        assert_eq!(f.try_pop(), Some(2));
        f.finish();
        assert_eq!(f.try_pop(), Some(3));
        assert!(!f.idle());
        f.finish();
        assert!(f.idle());
        assert_eq!(f.take_deepest(), 3);
        assert_eq!(f.take_deepest(), 0);
    }

    #[test]
    fn busy_while_last_job_runs() {
        let f: Fifo<u32> = Fifo::new();
        f.push(1);
        assert_eq!(f.try_pop(), Some(1));
        // The queue is empty, but the job still runs: a signal goes behind it.
        assert!(f.push_if_busy(|| 2));
    }

    #[test]
    fn drain_waits_only_for_earlier_jobs() {
        let f = Arc::new(Fifo::<u32>::new());
        assert!(!f.wait_through(), "nothing pushed: no wait");
        f.push(1);
        f.push(2);
        let worker = {
            let f = f.clone();
            std::thread::spawn(move || {
                let mut seen = Vec::new();
                for _ in 0..2 {
                    seen.push(f.pop());
                    std::thread::sleep(std::time::Duration::from_millis(5));
                    f.finish();
                }
                seen
            })
        };
        assert!(f.wait_through());
        // Both earlier jobs are done.
        assert_eq!(f.pending(), 0);
        assert_eq!(worker.join().unwrap(), vec![1, 2]);
        // A drain begun with a job pending waits until it is finished.
        f.push(3);
        let late = f.clone();
        let waiter = std::thread::spawn(move || late.wait_through());
        std::thread::sleep(std::time::Duration::from_millis(5));
        assert_eq!(f.try_pop(), Some(3));
        f.finish();
        assert!(waiter.join().unwrap());
    }
}
