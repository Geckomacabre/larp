//! `LARP_KEEP_RAM_GB=<n>` (unset or 0: nothing): a hard minimum of `n` GB
//! for this process's working set, so that Windows does not trim the
//! title's memory out to the page file when the PC runs low.
//!
//! Ported from Darner (`DARNER_KEEP_RAM_GB`, `apps/darner/src/play.rs`,
//! issue 568 there): on a 32 GB PC Windows cut the game's working set from
//! 15 GB to 2 GB at once and it ran at half speed for minutes while it read
//! its memory back from disk.
//!
//! Measured here before the port (RTX 4090, 32 GB, 2026-12-06, first run on
//! a cold cache, other programs holding about 17 GB): larp's working set
//! stayed near 11 GB of 24.6 GB private, about 4 GB of RAM stayed free, and
//! Windows read pages back at a median 2,500 a second (peaks 20,000, 80 MB/s).
//! The stretch with 8,000-10,000 a second ran at 1.4-16 fps against 24-27
//! around it. Other programs are paged out instead. A number too large for
//! the PC is refused by Windows (logged) and the run goes on without it.

/// Sets the hard minimum asked for, if any. Run once, before the title starts.
pub fn apply() {
    let Some(gb) = std::env::var("LARP_KEEP_RAM_GB")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|gb| *gb > 0)
    else {
        return;
    };
    match set_minimum(gb << 30) {
        Ok(()) => {
            println!("memory         at least {gb} GB of the title's memory is kept in RAM (LARP_KEEP_RAM_GB)");
            tracing::info!(gb, "memory: hard minimum working set set (LARP_KEEP_RAM_GB)");
        }
        Err(error) => {
            println!("memory         Windows refused to keep {gb} GB in RAM (error {error}); running without it (LARP_KEEP_RAM_GB)");
            tracing::warn!(gb, error, "memory: hard minimum working set refused (LARP_KEEP_RAM_GB)");
        }
    }
}

#[cfg(windows)]
fn set_minimum(min: usize) -> Result<(), u32> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> isize;
        fn SetProcessWorkingSetSizeEx(process: isize, min: usize, max: usize, flags: u32) -> i32;
        fn GetLastError() -> u32;
    }
    // QUOTA_LIMITS_HARDWS_MIN_ENABLE: the minimum is kept even under
    // pressure; QUOTA_LIMITS_HARDWS_MAX_DISABLE: the maximum is only a hint.
    const FLAGS: u32 = 0x1 | 0x8;
    // SAFETY: our own process's pseudo handle and plain sizes.
    unsafe {
        if SetProcessWorkingSetSizeEx(GetCurrentProcess(), min, min.saturating_mul(2), FLAGS) != 0 {
            Ok(())
        } else {
            Err(GetLastError())
        }
    }
}

#[cfg(not(windows))]
fn set_minimum(_min: usize) -> Result<(), u32> {
    // No such knob outside Windows (Wine/Proton run the Windows build).
    Err(0)
}
