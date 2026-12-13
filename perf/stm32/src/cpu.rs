//! A thread-mode executor that also keeps count of how long the CPU slept,
//! so a benchmark can report the share of the CPU it used.
//!
//! It is embassy's own thread-mode loop (poll, then `WFE`) with a clock read
//! around the `WFE`. Time spent in interrupt handlers while asleep counts as
//! idle; on this firmware those handlers are short.

use core::cell::Cell;

use critical_section::Mutex;
use embassy_executor::{Spawner, raw};
use embassy_time::Instant;
use static_cell::StaticCell;

static IDLE_US: Mutex<Cell<u64>> = Mutex::new(Cell::new(0));

/// Microseconds the CPU has been busy since boot.
pub fn busy_us() -> Option<u64> {
    let idle = critical_section::with(|cs| IDLE_US.borrow(cs).get());
    Some(Instant::now().as_micros().saturating_sub(idle))
}

/// Runs the executor forever, after `init` has spawned the first tasks.
pub fn run(init: impl FnOnce(Spawner)) -> ! {
    static EXECUTOR: StaticCell<raw::Executor> = StaticCell::new();
    // `usize::MAX` is the context embassy's thread-mode pender (enabled by
    // the `executor-thread` feature) answers with `SEV`, waking the `WFE`.
    let executor: &'static raw::Executor = EXECUTOR.init(raw::Executor::new(usize::MAX as *mut ()));
    init(executor.spawner());
    loop {
        // SAFETY: polled from thread mode only, never re-entrantly.
        unsafe { executor.poll() };
        let asleep = Instant::now();
        cortex_m::asm::wfe();
        let idle = asleep.elapsed().as_micros();
        critical_section::with(|cs| {
            let total = IDLE_US.borrow(cs);
            total.set(total.get() + idle);
        });
    }
}
