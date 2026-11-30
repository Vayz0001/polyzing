//! `ManualClock`: the test implementation of the timer-capable `Clock`. `advance(d)` wakes every
//! sleeper due at or before the new time, in order, and time never moves on its own.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use polyzing_core::clock::{Clock, Interval, Sleep, UtcMillis};
use tokio::sync::Notify;

/// A clock whose time moves only through [`ManualClock::advance`].
///
/// Clones share one time and one set of sleepers. Every method is safe to call from any thread,
/// inside or outside a tokio runtime, so an OS thread (the store writer) sees the same time as
/// the tasks, and nothing it does can make virtual time jump.
#[derive(Clone, Debug)]
pub struct ManualClock {
    shared: Arc<Shared>,
}

#[derive(Debug)]
struct Shared {
    state: Mutex<State>,
    /// Signalled whenever a new sleeper registers, for [`ManualClock::wait_for_sleepers`].
    registered: Notify,
}

#[derive(Debug)]
struct State {
    now: UtcMillis,
    next_id: u64,
    /// Pending sleepers keyed by deadline, then registration order: the order they wake in.
    sleepers: BTreeMap<SleeperKey, Waker>,
}

type SleeperKey = (UtcMillis, u64);

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        // The state is valid after any panic (every update is a single insert or remove),
        // so a poisoned lock is still safe to use.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl ManualClock {
    /// A clock that reads `start` until it is advanced.
    #[must_use]
    pub fn new(start: UtcMillis) -> Self {
        Self {
            shared: Arc::new(Shared {
                state: Mutex::new(State {
                    now: start,
                    next_id: 0,
                    sleepers: BTreeMap::new(),
                }),
                registered: Notify::new(),
            }),
        }
    }

    /// Moves time forward by `by` (saturating at the latest representable time) and wakes
    /// every sleeper whose deadline is at or before the new time, earliest deadline first and
    /// in registration order among equal deadlines.
    ///
    /// The woken tasks run when their executor next polls them; this does not wait for them.
    pub fn advance(&self, by: Duration) {
        let due = {
            let mut state = self.shared.lock();
            state.now = state.now.saturating_add(by);
            let now = state.now;
            let mut due = Vec::new();
            while let Some(entry) = state.sleepers.first_entry() {
                if entry.key().0 > now {
                    break;
                }
                due.push(entry.remove());
            }
            due
        };
        // Woken outside the lock: a waker may poll the sleep on this thread.
        for waker in due {
            waker.wake();
        }
    }

    /// How many sleeps are waiting for a deadline still in the future.
    ///
    /// A sleep counts from its first poll until it completes or is dropped.
    #[must_use]
    pub fn pending_sleepers(&self) -> usize {
        self.shared.lock().sleepers.len()
    }

    /// Waits until at least `count` sleeps are pending, so a test can advance only once the
    /// tasks it started have reached their waits.
    ///
    /// Waits forever if they never do.
    pub async fn wait_for_sleepers(&self, count: usize) {
        loop {
            let mut registered = pin!(self.shared.registered.notified());
            // Enabled before the check, so a sleeper registering in between is not missed.
            registered.as_mut().enable();
            if self.pending_sleepers() >= count {
                return;
            }
            registered.await;
        }
    }
}

impl Clock for ManualClock {
    fn now(&self) -> UtcMillis {
        self.shared.lock().now
    }

    fn sleep_until(&self, deadline: UtcMillis) -> Sleep {
        Box::pin(ManualSleep {
            shared: Arc::clone(&self.shared),
            deadline,
            key: None,
        })
    }

    fn interval(&self, period: Duration) -> Interval {
        Interval::new(Arc::new(self.clone()), period)
    }
}

/// A wait on a [`ManualClock`]; registered as a sleeper from its first pending poll.
#[derive(Debug)]
struct ManualSleep {
    shared: Arc<Shared>,
    deadline: UtcMillis,
    key: Option<SleeperKey>,
}

impl Future for ManualSleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let mut state = this.shared.lock();
        if state.now >= this.deadline {
            if let Some(key) = this.key.take() {
                state.sleepers.remove(&key);
            }
            return Poll::Ready(());
        }
        let key = *this.key.get_or_insert_with(|| {
            let id = state.next_id;
            state.next_id += 1;
            (this.deadline, id)
        });
        let newly_registered = match state.sleepers.entry(key) {
            Entry::Occupied(mut entry) => {
                if !entry.get().will_wake(cx.waker()) {
                    entry.insert(cx.waker().clone());
                }
                false
            }
            Entry::Vacant(entry) => {
                entry.insert(cx.waker().clone());
                true
            }
        };
        drop(state);
        if newly_registered {
            this.shared.registered.notify_waiters();
        }
        Poll::Pending
    }
}

impl Drop for ManualSleep {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            self.shared.lock().sleepers.remove(&key);
        }
    }
}
