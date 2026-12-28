use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// Thread-safe capacity controller for keeping a scale-set session alive while
/// dynamically advertising `X-ScaleSetMaxCapacity: 0..N`.
///
/// Keeping the long-poll session open at `0` avoids GitHub's session-reopen
/// assignment stall while ensuring jobs stay queued on GitHub without starting
/// their job timeout clocks.
#[derive(Debug)]
pub struct CapacityController {
    max_slots: AtomicU32,
    paused: AtomicBool,
}

impl CapacityController {
    /// Creates a new capacity controller with an upper bound of `initial_slots`.
    pub fn new(initial_slots: u32) -> Self {
        Self {
            max_slots: AtomicU32::new(initial_slots),
            paused: AtomicBool::new(false),
        }
    }

    /// Updates the desired active slot limit (`0..N`).
    pub fn set_slots(&self, slots: u32) {
        self.max_slots.store(slots, Ordering::Release);
    }

    /// Pauses new job claims immediately (`effective_capacity()` becomes `0`).
    pub fn pause(&self) {
        self.paused.store(true, Ordering::Release);
    }

    /// Resumes job claims up to the configured slot budget.
    pub fn resume(&self) {
        self.paused.store(false, Ordering::Release);
    }

    /// Returns true if manually paused.
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }

    /// Returns the effective `X-ScaleSetMaxCapacity` header value for the next poll.
    pub fn effective_capacity(&self) -> u32 {
        if self.is_paused() {
            0
        } else {
            self.max_slots.load(Ordering::Acquire)
        }
    }
}
