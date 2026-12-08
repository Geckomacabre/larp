//! The title's screen-edge vignette from its time cycle
//! (`larp_game::hooks::Vignette`): the settings' `vignette`, its row of the
//! menu, or `LARP_VIGNETTE`.
//!
//! The title's postfx update asks for the time cycle's vignette once a
//! frame, with a request whose intensity the keyframe gives. While the
//! option is off that intensity is made 0 at the call ([`requesting`]):
//! the title keeps only a request above the slot's, so the slot stays the
//! empty request (no vignette) the render side resets it to each frame.
//! Switched back, the next frame's request goes through as the title made
//! it. The hook: `apps/larp` `hooks.rs` `vignette`.

use std::sync::atomic::{AtomicBool, Ordering};

static OFF: AtomicBool = AtomicBool::new(false);

/// The option's value (`crate::settings`): `true` takes the vignette away.
pub fn set_off(off: bool) {
    OFF.store(off, Ordering::Release);
}

pub fn off() -> bool {
    OFF.load(Ordering::Acquire)
}

/// At the time cycle's call of the title's vignette request: the request's
/// intensity, an f32 at `intensity`, is made 0 while the option is off.
///
/// # Safety
/// `intensity` is the request's intensity, writable, on the thread that
/// makes the request.
pub unsafe fn requesting(intensity: *mut f32) {
    if off() {
        // SAFETY: the caller's request.
        unsafe { intensity.write_unaligned(0.0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeroes_the_request_only_while_off() {
        let mut intensity = 0.3f32;
        // SAFETY: an f32 of the test's own.
        unsafe { requesting(&mut intensity) };
        assert_eq!(intensity, 0.3);
        set_off(true);
        unsafe { requesting(&mut intensity) };
        assert_eq!(intensity, 0.0);
        set_off(false);
        let mut next = 0.3f32;
        unsafe { requesting(&mut next) };
        assert_eq!(next, 0.3);
    }
}
